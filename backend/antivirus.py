"""Virus scanner via ClamAV (clamscan).

A scan runs in the panel, not in the browser: it keeps going when the page is closed, and its
report is kept in /var/lib/aurora/antivirus/scans.json so it can be read later. A file the scan
flagged can be moved to quarantine (a root-only folder, out of reach of the web server), put back
where it was, or deleted for good. Only files a scan reported can be acted on.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path

from . import jobs

IS_LINUX = platform.system() == "Linux"
_COUNT_CAP = 500_000  # stop counting beyond this (progress becomes approximate)
DIR = Path(os.environ.get("AURORA_AV_DIR", "/var/lib/aurora/antivirus"))
KEEP = 50             # reports kept
MAX_FOUND = 5000      # flagged files remembered per scan
MAX_NOTES = 200       # error lines remembered per scan
_lock = threading.RLock()
_live: dict[str, dict] = {}    # scans running in this process, by id
_procs: dict[str, subprocess.Popen] = {}
SUMMARY_KEYS = {"Known viruses": "known_viruses", "Engine version": "engine", "Scanned directories": "directories",
                "Scanned files": "files", "Infected files": "infected", "Data scanned": "data_scanned",
                "Data read": "data_read", "Time": "time"}


class AntivirusError(RuntimeError):
    pass


def available() -> bool:
    return bool(IS_LINUX and shutil.which("clamscan"))


def status() -> dict:
    return {
        "available": available(),
        "clamscan": shutil.which("clamscan"),
        "freshclam": shutil.which("freshclam"),
    }


def _count_files(target: Path) -> int:
    if target.is_file():
        return 1
    total = 0
    for _root, _dirs, files in os.walk(target, onerror=lambda e: None):
        total += len(files)
        if total >= _COUNT_CAP:
            break
    return total


# ----------------------------------------------------------------------------- what is kept on disk
def _read(name: str) -> list:
    try:
        data = json.loads((DIR / name).read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _write(name: str, data: list) -> None:
    DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DIR, 0o700)
    except OSError:
        pass
    tmp = DIR / (name + ".part")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, DIR / name)


def _scans() -> list[dict]:
    """Every kept report, newest first. One that says running but is not running here was cut
    short by a panel restart."""
    with _lock:
        scans, changed = _read("scans.json"), False
        for i, s in enumerate(scans):
            if s.get("id") in _live:
                scans[i] = _live[s["id"]]
            elif s.get("status") == "running":
                s["status"], s["finished"], changed = "interrupted", s.get("saved") or s.get("started"), True
        if changed:
            _write("scans.json", scans)
        return scans


def _save(rec: dict) -> None:
    with _lock:
        rec["saved"] = time.time()
        scans = [s for s in _read("scans.json") if s.get("id") != rec["id"]]
        scans.insert(0, rec)
        scans.sort(key=lambda s: s.get("started") or 0, reverse=True)
        _write("scans.json", scans[:KEEP])


def _brief(s: dict) -> dict:
    found = s.get("found") or []
    return {k: s.get(k) for k in ("id", "path", "started", "finished", "status", "total", "scanned", "skipped", "errors",
                                  "current", "summary", "by")} | {
        "infected": len(found), "open": sum(1 for f in found if f.get("state") in ("found", "restored"))}


def history() -> dict:
    scans = _scans()
    running = next((s["id"] for s in scans if s.get("status") == "running"), None)
    return {"scans": [_brief(s) for s in scans], "running": running, "quarantine": _read("quarantine.json")}


def report(scan_id: str) -> dict:
    for s in _scans():
        if s.get("id") == scan_id:
            return {**_brief(s), "found": s.get("found") or [], "notes": s.get("notes") or [], "recursive": s.get("recursive", True)}
    raise AntivirusError("That report is no longer kept")


def remove_report(scan_id: str) -> dict:
    with _lock:
        if scan_id in _live:
            raise AntivirusError("This scan is still running, stop it first")
        scans = _read("scans.json")
        left = [s for s in scans if s.get("id") != scan_id]
        if len(left) == len(scans):
            raise AntivirusError("That report is no longer kept")
        _write("scans.json", left)
    return {"ok": True}


# ----------------------------------------------------------------------------- scanning
def _popen(argv: list[str]) -> subprocess.Popen:
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, errors="replace")


def _take_line(rec: dict, line: str) -> None:
    """One line of clamscan output: "<file>: OK", "<file>: <name> FOUND", a skipped or unreadable
    file, or the summary at the end."""
    if rec.get("_summary"):
        key, _, val = line.partition(":")
        if key.strip() in SUMMARY_KEYS and val.strip():
            rec["summary"][SUMMARY_KEYS[key.strip()]] = val.strip()
        return
    if "SCAN SUMMARY" in line:
        rec["_summary"] = True
        return
    if line.endswith(": OK"):
        rec["scanned"] += 1
        rec["current"] = line[:-4]
    elif line.endswith(" FOUND") and ": " in line:
        path, _, sig = line[:-6].rpartition(": ")
        rec["scanned"] += 1
        rec["current"] = path
        if len(rec["found"]) < MAX_FOUND:
            rec["found"].append({"path": path, "signature": sig, "state": "found"})
    elif ": " in line:
        rec["skipped"] += 1
        if line.endswith("ERROR"):
            rec["errors"] += 1
            if len(rec["notes"]) < MAX_NOTES:
                rec["notes"].append(line)


def scan(path: str, recursive: bool = True, by: str = "") -> jobs.Job:
    if not available():
        raise AntivirusError("ClamAV (clamscan) is not installed. Install 'clamav' from Packages.")
    target = Path(path or "").expanduser()
    if not target.is_absolute():
        raise AntivirusError("Scan path must be absolute")
    target = target.resolve()
    if not target.exists():
        raise AntivirusError("Path does not exist")
    with _lock:
        if _live:
            raise AntivirusError("A scan is already running. Wait for it to finish or stop it.")
        rec = {"id": uuid.uuid4().hex[:12], "path": str(target), "recursive": bool(recursive), "by": by, "started": time.time(),
               "finished": None, "status": "running", "total": 0, "scanned": 0, "skipped": 0, "errors": 0, "current": "",
               "found": [], "notes": [], "summary": {}}
        _live[rec["id"]] = rec
    _save(_public(rec))

    # No --infected, so clamscan prints one line per file and that stream drives the progress.
    # `stdbuf -oL` makes the lines arrive live instead of in one dump at the end.
    prefix = ["stdbuf", "-oL"] if shutil.which("stdbuf") else []
    argv = prefix + ["clamscan", "--stdout"] + (["-r"] if recursive else []) + [str(target)]

    def fn(log):
        rc = None
        try:
            rec["total"] = _count_files(target)
            log.progress(0, "Scanning")
            proc = _popen(argv)
            _procs[rec["id"]] = proc
            last = time.time()
            for line in proc.stdout:
                _take_line(rec, line.rstrip("\n"))
                if time.time() - last > 3:
                    last = time.time()
                    if rec["total"]:
                        log.progress(min(99.0, (rec["scanned"] + rec["skipped"]) * 100.0 / rec["total"]))
                    _save(_public(rec))
            rc = proc.wait()
        finally:
            _procs.pop(rec["id"], None)
            # clamscan: 0 nothing found, 1 something found, 2 some files could not be read.
            if rec.get("_stop"):
                rec["status"] = "stopped"
            elif rec["found"]:
                rec["status"] = "infected"
            elif rc in (0, 1) or (rc == 2 and rec["scanned"]):
                rec["status"] = "clean"
            else:
                rec["status"] = "failed"
            rec["finished"], rec["current"] = time.time(), ""
            with _lock:
                _save(_public(rec))
                _live.pop(rec["id"], None)
        for f in rec["found"]:
            log(f"{f['path']}: {f['signature']} FOUND")
        if rec["status"] == "failed":
            raise AntivirusError(rec["notes"][-1] if rec["notes"] else "clamscan could not run")
        return {"scan": rec["id"], "status": rec["status"], "infected": len(rec["found"])}

    try:
        return jobs.launch_fn(f"clamscan {target}", fn, meta={"kind": "clamscan", "scan": rec["id"], "path": str(target)})
    except Exception:
        with _lock:
            _live.pop(rec["id"], None)
        raise


def _public(rec: dict) -> dict:
    return {k: v for k, v in rec.items() if not k.startswith("_")}


def stop(scan_id: str) -> dict:
    rec, proc = _live.get(scan_id), _procs.get(scan_id)
    if not rec:
        raise AntivirusError("That scan is not running")
    rec["_stop"] = True
    if proc:
        try:
            proc.terminate()
        except OSError:
            pass
    return {"ok": True}


# ClamAV's background updater (clamav-freshclam) keeps freshclam's log file locked, so a second freshclam started
# next to it stops at once with "Failed to lock the log file" (exit 2). The update pauses the background updater,
# runs, and starts it again whatever happened.
UPDATE_SCRIPT = r"""
svc=clamav-freshclam
was=0
if systemctl is-active --quiet "$svc"; then
  was=1
  echo "• Pausing the background updater while this update runs"
  systemctl stop "$svc"
fi
freshclam
rc=$?
if [ "$was" = 1 ]; then
  systemctl start "$svc" && echo "• The background updater is running again"
fi
if [ "$rc" = 1 ]; then echo "• The virus database was already up to date"; rc=0; fi
[ "$rc" = 0 ] && echo "✔ Virus database is up to date"
exit "$rc"
"""


def update_db() -> jobs.Job:
    if not (IS_LINUX and shutil.which("freshclam")):
        raise AntivirusError("freshclam is not installed")
    return jobs.launch("freshclam (update virus DB)", ["bash", "-c", UPDATE_SCRIPT])


# ----------------------------------------------------------------------------- flagged files
def _act(scan_id: str, paths: list[str], states: tuple[str, ...], do) -> dict:
    """Run do(item) on the flagged files of one scan that are named in paths and in one of states."""
    with _lock:
        if scan_id in _live:
            raise AntivirusError("Wait for the scan to finish first")
        scans = _read("scans.json")
        rec = next((s for s in scans if s.get("id") == scan_id), None)
        if not rec:
            raise AntivirusError("That report is no longer kept")
        want, done, failed = set(paths or []), [], []
        for item in rec.get("found") or []:
            if item.get("path") in want and item.get("state") in states:
                try:
                    do(item)
                    done.append(item["path"])
                except (OSError, AntivirusError) as exc:
                    failed.append({"path": item["path"], "why": str(exc)})
        _write("scans.json", scans)
    if not done and not failed:
        raise AntivirusError("Nothing to do: these files were already dealt with")
    return {"done": done, "failed": failed}


def _regular(path: str) -> os.stat_result:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise AntivirusError("The file is no longer there")
    import stat as _stat
    if not _stat.S_ISREG(st.st_mode):
        raise AntivirusError("Not a regular file, left alone")
    return st


def quarantine(scan_id: str, paths: list[str]) -> dict:
    """Move flagged files into the root-only quarantine folder, remembering where they came from."""
    qdir = DIR / "quarantine"

    def do(item):
        st = _regular(item["path"])
        qdir.mkdir(parents=True, exist_ok=True)
        os.chmod(qdir, 0o700)
        qid = uuid.uuid4().hex[:16]
        shutil.move(item["path"], str(qdir / qid))
        try:
            os.chmod(qdir / qid, 0o600)
        except OSError:
            pass
        entry = {"id": qid, "path": item["path"], "signature": item.get("signature", ""), "size": st.st_size,
                 "mode": st.st_mode & 0o7777, "uid": st.st_uid, "gid": st.st_gid, "time": time.time(), "scan": scan_id}
        _write("quarantine.json", [entry] + _read("quarantine.json"))
        item["state"], item["qid"] = "quarantined", qid

    return _act(scan_id, paths, ("found", "restored"), do)


def delete(scan_id: str, paths: list[str]) -> dict:
    """Delete flagged files where they are, for good."""
    def do(item):
        _regular(item["path"])
        os.unlink(item["path"])
        item["state"] = "deleted"

    return _act(scan_id, paths, ("found", "restored"), do)


def _mark(qid: str, state: str) -> None:
    scans = _read("scans.json")
    for s in scans:
        for item in s.get("found") or []:
            if item.get("qid") == qid:
                item["state"] = state
                item.pop("qid", None)
    _write("scans.json", scans)


def _quarantined(ids: list[str], do) -> dict:
    with _lock:
        entries, done, failed = _read("quarantine.json"), [], []
        for e in list(entries):
            if e.get("id") in set(ids or []):
                try:
                    do(e)
                    entries.remove(e)
                    done.append(e["path"])
                except (OSError, AntivirusError) as exc:
                    failed.append({"path": e["path"], "why": str(exc)})
        _write("quarantine.json", entries)
    if not done and not failed:
        raise AntivirusError("That file is not in quarantine any more")
    return {"done": done, "failed": failed}


def restore(ids: list[str]) -> dict:
    """Put quarantined files back where they were, with the owner and permissions they had."""
    def do(e):
        src = DIR / "quarantine" / e["id"]
        if not src.is_file():
            raise AntivirusError("The quarantined copy is missing")
        if os.path.lexists(e["path"]):
            raise AntivirusError("Another file has taken its place, move that one away first")
        if not os.path.isdir(os.path.dirname(e["path"])):
            raise AntivirusError("Its folder no longer exists")
        shutil.move(str(src), e["path"])
        try:
            os.chown(e["path"], e.get("uid", 0), e.get("gid", 0))
        except (OSError, AttributeError):
            pass
        os.chmod(e["path"], e.get("mode", 0o644))
        _mark(e["id"], "restored")

    return _quarantined(ids, do)


def purge(ids: list[str]) -> dict:
    """Delete quarantined files for good."""
    def do(e):
        try:
            os.unlink(DIR / "quarantine" / e["id"])
        except FileNotFoundError:
            pass
        _mark(e["id"], "deleted")

    return _quarantined(ids, do)
