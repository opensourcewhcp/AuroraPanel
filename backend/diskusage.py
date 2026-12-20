"""Disk-usage explorer: per-child directory sizes for drill-down.

Uses `du` on Linux (fast, handles big trees); falls back to a Python walk
elsewhere so it still works on the dev machine.
"""
from __future__ import annotations

import os
import platform
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

IS_LINUX = platform.system() == "Linux"


class DiskUsageError(RuntimeError):
    pass


def _safe_dir(path: str) -> Path:
    p = Path(path or "/").expanduser()
    if not p.is_absolute():
        raise DiskUsageError("Path must be absolute")
    p = p.resolve()
    if not p.exists():
        raise DiskUsageError("No such path")
    if not p.is_dir():
        raise DiskUsageError("Not a directory")
    return p


def _walk_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path, onerror=lambda e: None):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                continue
    return total


def children_sizes(path: str) -> dict:
    target = _safe_dir(path)
    entries = []

    if IS_LINUX:
        # One du call for all immediate children.
        try:
            out = subprocess.run(
                ["du", "-sb", "--", *[str(c) for c in _list_children(target)]],
                capture_output=True, text=True, timeout=120,
            )
            for line in out.stdout.splitlines():
                size_str, _, cpath = line.partition("\t")
                if size_str.isdigit() and cpath:
                    cp = Path(cpath)
                    entries.append({"name": cp.name, "path": str(cp), "size": int(size_str), "is_dir": cp.is_dir()})
        except (subprocess.SubprocessError, OSError) as exc:
            raise DiskUsageError(str(exc)) from exc
    else:
        for child in _list_children(target):
            try:
                size = _walk_size(child) if child.is_dir() else child.lstat().st_size
            except OSError:
                size = 0
            entries.append({"name": child.name, "path": str(child), "size": size, "is_dir": child.is_dir()})

    entries.sort(key=lambda e: e["size"], reverse=True)
    total = sum(e["size"] for e in entries)
    return {"path": str(target), "parent": str(target.parent) if target != target.parent else None,
            "total": total, "entries": entries}


def inodes(path: str) -> dict:
    """Inode (file + folder count) usage per child — like Disk Usage, but counting entries."""
    target = _safe_dir(path)
    fs = None
    if IS_LINUX:
        r = subprocess.run(["df", "--output=itotal,iused,iavail,ipcent,target", str(target)],
                           capture_output=True, text=True, timeout=30)
        rows = r.stdout.strip().splitlines()
        if len(rows) >= 2:
            f = rows[1].split()
            fs = {"total": int(f[0]), "used": int(f[1]), "free": int(f[2]), "percent": int(f[3].rstrip("%") or 0), "mount": f[4]}
    entries = []
    dev = target.stat().st_dev
    # Stay on this filesystem (skips /proc, /sys and other mounts — like du -x).
    children = [c for c in _list_children(target) if _same_dev(c, dev)]
    if IS_LINUX and children:
        out = subprocess.run(["du", "--inodes", "-s", "-x", "--", *[str(c) for c in children]],
                             capture_output=True, text=True, timeout=300)
        for line in out.stdout.splitlines():
            n, _, cpath = line.partition("\t")
            if n.isdigit() and cpath:
                cp = Path(cpath)
                entries.append({"name": cp.name, "path": str(cp), "inodes": int(n), "is_dir": cp.is_dir()})
    else:
        for c in children:
            cnt = 1
            if c.is_dir():
                for _r, dirs, fls in os.walk(c, onerror=lambda e: None):
                    cnt += len(dirs) + len(fls)
            entries.append({"name": c.name, "path": str(c), "inodes": cnt, "is_dir": c.is_dir()})
    entries.sort(key=lambda e: e["inodes"], reverse=True)
    return {"path": str(target), "parent": str(target.parent) if target != target.parent else None,
            "total": sum(e["inodes"] for e in entries), "filesystem": fs, "entries": entries}


def _same_dev(p: Path, dev: int) -> bool:
    try:
        return p.lstat().st_dev == dev
    except OSError:
        return False


def _list_children(target: Path) -> list[Path]:
    children = []
    try:
        with os.scandir(target) as it:
            for entry in it:
                children.append(Path(entry.path))
    except OSError as exc:
        raise DiskUsageError(str(exc)) from exc
    return children


# --------------------------------------------------------------------------- #
#  Progressive scan: answers at once, sizes arrive folder by folder
# --------------------------------------------------------------------------- #
# The old way measured every child in one du call and answered when the last one was done; on "/"
# that also walked every other drive mounted below it. A scan stays on one filesystem (other
# drives show up as their own row), measures a few folders at a time, and is kept for a while so
# going back to a folder is instant.
SCAN_TTL = 600
SCAN_KEEP = 40
SCAN_WORKERS = 4
_scans: dict[str, dict] = {}
_scans_lock = threading.Lock()
_pool = ThreadPoolExecutor(max_workers=SCAN_WORKERS, thread_name_prefix="aurora-du")


def _du_one(path: str) -> int:
    """Disk space one folder takes, without crossing into other filesystems."""
    if IS_LINUX:
        try:
            out = subprocess.run(["du", "-sx", "--block-size=1", "--", path], capture_output=True, text=True, timeout=1800)
            first = out.stdout.partition("\t")[0].strip()
            return int(first) if first.isdigit() else 0
        except (subprocess.SubprocessError, OSError):
            return 0
    return _walk_size(Path(path))


def _measure(state: dict, entry: dict) -> None:
    try:
        entry["size"] = _du_one(entry["path"])
    finally:
        with _scans_lock:
            entry["pending"] = False
            state["pending"] -= 1
            if state["pending"] <= 0:
                state["finished"] = time.time()


def _start_scan(target: Path) -> dict:
    try:
        dev = target.stat().st_dev
    except OSError as exc:
        raise DiskUsageError(str(exc)) from exc
    state = {"path": str(target), "parent": str(target.parent) if target != target.parent else None,
             "started": time.time(), "finished": None, "pending": 0, "entries": [], "elsewhere": []}
    todo = []
    for child in _list_children(target):
        try:
            st = child.lstat()
        except OSError:
            continue
        is_dir = os.path.isdir(child) and not os.path.islink(child)
        entry = {"name": child.name, "path": str(child), "is_dir": is_dir, "size": 0, "pending": False}
        if is_dir:
            try:
                other = child.stat().st_dev != dev
            except OSError:
                other = False
            if other:  # another drive, or a folder that lives in memory (/proc, /sys, /run): not this disk's space
                state["elsewhere"].append(str(child))
                continue
            entry["pending"] = True
            todo.append(entry)
        else:
            entry["size"] = getattr(st, "st_blocks", 0) * 512 or st.st_size
        state["entries"].append(entry)
    state["pending"] = len(todo)
    if not todo:
        state["finished"] = time.time()
    for entry in todo:
        _pool.submit(_measure, state, entry)
    return state


def scan(path: str, refresh: bool = False) -> dict:
    """What a folder's children take on disk. Returns straight away; ask again while done is false."""
    target = _safe_dir(path)
    key = str(target)
    now = time.time()
    with _scans_lock:
        state = _scans.get(key)
        stale = state and state["finished"] and (refresh or now - state["finished"] > SCAN_TTL)
        if state is None or stale:
            state = None
    if state is None:
        state = _start_scan(target)
        with _scans_lock:
            _scans[key] = state
            if len(_scans) > SCAN_KEEP:
                for old in sorted((k for k, v in _scans.items() if v["finished"]), key=lambda k: _scans[k]["finished"])[:len(_scans) - SCAN_KEEP]:
                    del _scans[old]
    with _scans_lock:
        entries = sorted((dict(e) for e in state["entries"]), key=lambda e: (e["pending"], -e["size"], e["name"].lower()))
        done = state["finished"] is not None
        out = {"path": state["path"], "parent": state["parent"], "done": done, "pending": max(0, state["pending"]),
               "total": sum(e["size"] for e in entries), "entries": entries, "elsewhere": list(state["elsewhere"]),
               "age": int(now - state["finished"]) if done else 0}
    try:
        st = os.statvfs(key)
        out["filesystem"] = {"total": st.f_blocks * st.f_frsize, "free": st.f_bavail * st.f_frsize,
                             "used": (st.f_blocks - st.f_bfree) * st.f_frsize}
    except (OSError, AttributeError):
        out["filesystem"] = None
    return out
