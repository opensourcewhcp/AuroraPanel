"""System updates — what's waiting, security first, one click to install, and automatic security updates.

refresh() runs `apt-get update` (daily from the task runner, or on demand) and caches the list of
upgradable packages, marking the ones from a -security pocket. Automatic updates are Debian's own
unattended-upgrades, configured here (security only, or everything; optional restart at a set time).
On Fedora and the Red Hat family the same features run on dnf: `dnf check-upgrade`, security advisories,
and dnf-automatic (dnf5-automatic on Fedora).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import distro, jobs, packages

CACHE = Path("/var/lib/aurora/updates.json")
AUTO_CONF = Path("/etc/apt/apt.conf.d/20auto-upgrades")
UU_CONF = Path("/etc/apt/apt.conf.d/52aurora-unattended")
PATH = distro.PATH
ENV = {"DEBIAN_FRONTEND": "noninteractive", "PATH": PATH, "LC_ALL": "C"}
DNF_AUTO_CONF = Path("/etc/dnf/automatic.conf")


def _auto_timer() -> str:
    return "dnf5-automatic.timer" if distro.has_dnf5() else "dnf-automatic.timer"


def _auto_pkg() -> str:
    return "dnf5-plugin-automatic" if distro.has_dnf5() else "dnf-automatic"


class UpdateError(RuntimeError):
    pass


def _run(argv, timeout=600) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env={**os.environ, **ENV})
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(argv, 1, "", str(e))


def parse_advisories(text: str) -> set[str]:
    """Package names from a list of security advisories, in dnf 5's wording or dnf 4's."""
    names = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "security":  # dnf 5: ID  security  Severity  name-version-release.arch  date time
            names.add(parts[3].rsplit("-", 2)[0])
        elif len(parts) == 3 and parts[1].endswith("/Sec."):  # dnf 4: ID  Severity/Sec.  name-version-release.arch
            names.add(parts[2].rsplit("-", 2)[0])
    return names


def _dnf_security_packages() -> set[str]:
    """Names of the packages that have a security advisory waiting."""
    word = "advisory" if distro.has_dnf5() else "updateinfo"
    return parse_advisories(_run(["dnf", "-q", word, "list", "--updates", "--security"], 180).stdout)


def _dnf_upgradable() -> list[dict]:
    rows = packages.parse_check_upgrade(_run(["dnf", "-q", "check-upgrade"], 300).stdout)
    current = dict(l.split("\t", 1) for l in _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"], 60).stdout.splitlines() if "\t" in l)
    security = _dnf_security_packages() if rows else set()
    pkgs = [{"name": n, "origin": repo, "to": ver, "from": current.get(n, ""), "arch": arch, "security": n in security}
            for n, arch, ver, repo in rows]
    return sorted(pkgs, key=lambda p: (not p["security"], p["name"]))


ZYPP_ENV = {"ZYPP_LOCK_TIMEOUT": "300"}


def _zypper(*args: str, timeout: int = 600) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([*packages.ZYPPER, *args], capture_output=True, text=True, timeout=timeout, env={**os.environ, **ENV, **ZYPP_ENV})
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(args, 1, "", str(e))


def _zypper_upgradable() -> list[dict]:
    """openSUSE. Which of the updates are security fixes isn't told apart here yet: zypper lists those as patches, not packages."""
    rows = packages.zypper_updates(_zypper("list-updates", timeout=300).stdout)
    return sorted(({"name": u["name"], "origin": u["origin"], "to": u["new_version"], "from": u["current"], "arch": u["arch"], "security": False} for u in rows),
                  key=lambda p: p["name"])


def _parse_upgradable() -> list[dict]:
    """`apt list --upgradable` → [{name, from, to, origin, security}]."""
    out = _run(["apt", "list", "--upgradable"], 120).stdout
    pkgs = []
    for line in out.splitlines():
        m = re.match(r"^([^/\s]+)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from: ([^\]]+)\]", line)
        if m:
            name, origin, new, arch, old = m.groups()
            pkgs.append({"name": name, "origin": origin, "to": new, "from": old, "arch": arch,
                         "security": "-security" in origin or "security" in origin.split(",")[0]})
    return sorted(pkgs, key=lambda p: (not p["security"], p["name"]))


def refresh(update_lists: bool = True) -> dict:
    dnf = distro.is_dnf()
    zyp = distro.is_zypper()
    if not shutil.which("apt-get", path=PATH) and not dnf:
        return {"supported": False}
    err = ""
    if update_lists and zyp:
        r = _zypper("refresh", timeout=900)
        if r.returncode != 0:
            err = (r.stderr or r.stdout).strip()[-400:]
    elif update_lists and dnf:
        r = _run(["dnf", "-q", "makecache", "--refresh"], 900)
        if r.returncode != 0:
            err = (r.stderr or r.stdout).strip()[-400:]
    elif update_lists:
        r = _run(["apt-get", "-o", "DPkg::Lock::Timeout=120", "-q", "update"], 900)
        if r.returncode != 0:
            err = (r.stderr or r.stdout).strip()[-400:]
            if "Could not get lock" in err:
                err = ""  # another apt run (e.g. the nightly one) is refreshing the same lists right now
    pkgs = _zypper_upgradable() if zyp else _dnf_upgradable() if dnf else _parse_upgradable()
    data = {"checked": int(time.time()), "packages": pkgs, "total": len(pkgs), "security": sum(p["security"] for p in pkgs),
            "error": err}
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    CACHE.write_text(json.dumps(data))
    return data


def cached() -> dict:
    try:
        return json.loads(CACHE.read_text())
    except (OSError, ValueError):
        return {"checked": 0, "packages": [], "total": 0, "security": 0}


def reboot_info() -> dict:
    need = Path("/var/run/reboot-required").exists()
    if distro.is_dnf():
        # Exit code 1 means a restart is needed. Cache only: this runs on every page load.
        need = _run(["dnf", "-q", "-C", "needs-restarting", "-r"], 60).returncode == 1
    elif distro.is_zypper():
        need = _zypper("needs-rebooting", timeout=60).returncode == 102   # zypper's code for "a restart is needed"
    pkgs = []
    if need:
        try:
            pkgs = sorted(set(Path("/var/run/reboot-required.pkgs").read_text().split()))
        except OSError:
            pass
    running = os.uname().release
    try:
        import psutil
        boot = psutil.boot_time()
    except Exception:
        boot = 0
    return {"required": need, "packages": pkgs, "kernel": running, "boot": boot}


def _dnf_auto_status() -> dict:
    installed = DNF_AUTO_CONF.exists()
    on = _run(["systemctl", "is-enabled", _auto_timer()], 15).stdout.strip() == "enabled"
    mode, reboot, reboot_time = "security", False, "04:00"
    try:
        t = DNF_AUTO_CONF.read_text()
        mode = "all" if re.search(r"(?m)^upgrade_type\s*=\s*default", t) else "security"
        reboot = bool(re.search(r"(?m)^reboot\s*=\s*when-needed", t))
        m = re.search(r"(?m)^# AURORA-REBOOT-TIME (\d\d:\d\d)", t)
        reboot_time = m.group(1) if m else "04:00"
    except OSError:
        pass
    return {"installed": installed, "enabled": installed and on, "mode": mode, "reboot": reboot, "reboot_time": reboot_time, "last": ""}


def auto_status() -> dict:
    if distro.is_dnf():
        return _dnf_auto_status()
    if distro.is_zypper():
        return {"installed": False, "enabled": False, "mode": "security", "reboot": False, "reboot_time": "04:00", "last": "", "unsupported": True}
    installed = shutil.which("unattended-upgrade", path=PATH) is not None
    on = False
    try:
        on = bool(re.search(r'Unattended-Upgrade\s+"1"', AUTO_CONF.read_text()))
    except OSError:
        pass
    mode, reboot, reboot_time = "security", False, "04:00"
    try:
        t = UU_CONF.read_text()
        mode = "all" if "AURORA-MODE all" in t else "security"
        reboot = 'Automatic-Reboot "true"' in t
        m = re.search(r'Automatic-Reboot-Time "(\d\d:\d\d)"', t)
        reboot_time = m.group(1) if m else "04:00"
    except OSError:
        pass
    last = ""
    try:
        log = Path("/var/log/unattended-upgrades/unattended-upgrades.log").read_text(errors="replace").splitlines()
        last = next((l for l in reversed(log) if "Packages that will be upgraded" in l or "No packages found" in l or "All upgrades installed" in l), "")
    except OSError:
        pass
    return {"installed": installed, "enabled": installed and on, "mode": mode, "reboot": reboot, "reboot_time": reboot_time, "last": last[:200]}


def status() -> dict:
    c = cached()
    return {"supported": distro.pkg_manager() is not None, **c, "reboot": reboot_info(), "auto": auto_status(),
            "running": next((j.id for j in jobs.find(updates="install") if j.status == "running"), None)}


def _dnf_set_auto(enabled: bool, mode: str, reboot: bool, reboot_time: str) -> jobs.Job | dict:
    def write():
        DNF_AUTO_CONF.parent.mkdir(parents=True, exist_ok=True)
        DNF_AUTO_CONF.write_text("# Written by AuroraPanel (System > Updates)\n"
                                 f"# AURORA-REBOOT-TIME {reboot_time}\n"
                                 "[commands]\n"
                                 f"upgrade_type = {'default' if mode == 'all' else 'security'}\n"
                                 "download_updates = yes\n"
                                 "apply_updates = yes\n"
                                 f"reboot = {'when-needed' if reboot else 'never'}\n"
                                 f'reboot_command = "shutdown -r {reboot_time} Restart after automatic updates"\n'
                                 "[emitters]\n"
                                 "emit_via = stdio\n", encoding="utf-8")
        r = _run(["systemctl", "enable" if enabled else "disable", "--now", _auto_timer()], 60)
        if r.returncode != 0:
            raise UpdateError(r.stderr.strip() or f"Could not change {_auto_timer()}")

    if enabled and not DNF_AUTO_CONF.exists():
        def fn(log):
            log.progress(5, f"Installing {_auto_pkg()}")
            r = _run(["dnf", "-y", "install", _auto_pkg()], 900)
            log((r.stdout or r.stderr).strip()[-2000:])
            if r.returncode != 0:
                raise UpdateError(f"dnf install {_auto_pkg()} failed")
            write()
            log.progress(100, "Automatic updates on")
            log("✓ Automatic updates are on")
            return {"ok": True}
        return jobs.launch_fn("turn on automatic updates", fn, meta={"updates": "auto"})
    if not enabled and not DNF_AUTO_CONF.exists():
        return {"ok": True, **auto_status()}
    write()
    return {"ok": True, **auto_status()}


def set_auto(enabled: bool, mode: str = "security", reboot: bool = False, reboot_time: str = "04:00") -> jobs.Job | dict:
    if mode not in ("security", "all"):
        raise UpdateError("Choose security or all")
    if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", reboot_time):
        raise UpdateError("Time must look like 04:00")
    if distro.is_zypper():
        raise UpdateError("Automatic updates aren't set up by the panel on openSUSE yet. Install updates from this page, or use the system's own tools.")
    if distro.is_dnf():
        return _dnf_set_auto(enabled, mode, reboot, reboot_time)

    def write():
        AUTO_CONF.write_text('// Written by AuroraPanel (System → Updates)\n'
                             f'APT::Periodic::Update-Package-Lists "{1 if enabled else 0}";\n'
                             f'APT::Periodic::Unattended-Upgrade "{1 if enabled else 0}";\n'
                             'APT::Periodic::AutocleanInterval "7";\n', encoding="utf-8")
        origins = ['"origin=Debian,codename=${distro_codename}-security,label=Debian-Security";',
                   '"origin=Debian,codename=${distro_codename},label=Debian-Security";',
                   '"origin=Ubuntu,archive=${distro_codename}-security";',
                   '"origin=Raspbian,codename=${distro_codename},label=Raspbian";' if mode == "all" else "",
                   '"origin=Raspberry Pi Foundation,codename=${distro_codename},label=Raspberry Pi Foundation";' if mode == "all" else ""]
        if mode == "all":
            origins += ['"origin=Debian,codename=${distro_codename},label=Debian";', '"origin=Debian,codename=${distro_codename}-updates";',
                        '"origin=Ubuntu,archive=${distro_codename}";', '"origin=Ubuntu,archive=${distro_codename}-updates";']
        UU_CONF.write_text(f'// Written by AuroraPanel (System → Updates). AURORA-MODE {mode}\n'
                           'Unattended-Upgrade::Origins-Pattern {\n' + "".join(f"        {o}\n" for o in origins if o) + '};\n'
                           'Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";\n'
                           'Unattended-Upgrade::Remove-Unused-Dependencies "true";\n'
                           f'Unattended-Upgrade::Automatic-Reboot "{"true" if reboot else "false"}";\n'
                           f'Unattended-Upgrade::Automatic-Reboot-Time "{reboot_time}";\n'
                           'Dpkg::Options { "--force-confdef"; "--force-confold"; };\n', encoding="utf-8")

    if enabled and not shutil.which("unattended-upgrade", path=PATH):
        def fn(log):
            log.progress(2, "Installing unattended-upgrades")
            rc = log.apt(["install", "unattended-upgrades"], (5, 90))
            if rc != 0:
                raise UpdateError("apt-get install unattended-upgrades failed")
            write()
            log.progress(100, "Automatic updates on")
            log("✓ Automatic updates are on")
            return {"ok": True}
        return jobs.launch_fn("turn on automatic updates", fn, meta={"updates": "auto"})
    write()
    return {"ok": True, **auto_status()}


def unfinished() -> list[dict]:
    """Packages dpkg left half-done: unpacked but not configured, half-installed, or waiting on a trigger.
    One of these makes every later apt-get end in "Sub-process /usr/bin/dpkg returned an error code"."""
    r = _run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\n"], 60)
    out = []
    for line in (r.stdout or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        st = parts[0].strip()
        # second letter: n not installed, c config files only, i installed; anything else is a package stuck halfway
        if len(st) >= 2 and (st[1] not in "nci" or (len(st) > 2 and st[2].strip())):
            out.append({"name": parts[1], "version": parts[2], "state": {"U": "unpacked, not set up", "F": "set-up failed", "H": "half installed",
                                                                           "W": "waiting for another package", "t": "set-up pending"}.get(st[1], "broken")})
    return out


def repair(log) -> bool:
    """Finish what an interrupted or failed run left behind: set up half-installed packages, then let apt
    fetch whatever they still miss. Returns True when nothing is left unfinished."""
    stuck = unfinished()
    if stuck:
        log(f"• Finishing {len(stuck)} package{'' if len(stuck) == 1 else 's'} left half-installed: " + ", ".join(f"{p['name']} ({p['state']})" for p in stuck[:10]))
    r = _run(["dpkg", "--configure", "-a", "--force-confdef", "--force-confold"], 1800)
    tail = ((r.stdout or "") + (r.stderr or "")).strip()
    if tail:
        log(tail[-3000:])
    if r.returncode != 0 or unfinished():
        log("• Asking apt to repair what is still broken")
        log.apt(["-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-f", "install"], timeout=1800)
    left = unfinished()
    if left:
        log("✖ Still not set up: " + ", ".join(f"{p['name']} ({p['state']})" for p in left[:10]))
    elif stuck:
        log("✓ Repaired")
    return not left


def install(names: list[str] | None = None) -> jobs.Job:
    """Upgrade everything (or only the named packages) with a progress bar. A package an earlier run left
    half-installed is finished first, and when apt fails the panel repairs and tries once more by itself."""
    for j in jobs.find(updates="install"):
        if j.status == "running":
            return j
    pkgs = [n for n in (names or []) if re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,100}", n)]

    def dnf_fn(log):
        log.progress(5, "Downloading and installing updates")
        log(f"• Upgrading {len(pkgs)} package(s)" if pkgs else "• Upgrading every package that has a new version")
        r = _run(["dnf", "-y", "upgrade", *pkgs], 7200)
        log((r.stdout or "").strip()[-4000:])
        if r.returncode != 0:
            raise UpdateError(f"dnf failed (exit {r.returncode}): {(r.stderr or '').strip()[-300:]}")
        data = refresh(update_lists=False)
        info = reboot_info()
        log.progress(100, "Up to date" if not data["total"] else f"{data['total']} left")
        log("✓ Updates installed" + (", restart to finish (new kernel or system libraries)" if info["required"] else ""))
        return {"ok": True, "left": data["total"], "reboot": info["required"]}

    def zypper_fn(log):
        log.progress(5, "Downloading and installing updates")
        log(f"• Upgrading {len(pkgs)} package(s)" if pkgs else "• Upgrading every package that has a new version")
        # Tumbleweed moves as a whole: its own way to update is a distribution upgrade.
        rolling = "tumbleweed" in distro.os_release().get("ID", "")
        args = ["update", "--auto-agree-with-licenses", *pkgs] if pkgs or not rolling else ["dist-upgrade", "--auto-agree-with-licenses"]
        r = _zypper(*args, timeout=7200)
        log((r.stdout or "").strip()[-4000:])
        if r.returncode not in (0, 102, 103, 106):   # done; done and a restart, or a restart of zypper, is advised; a repository was skipped
            raise UpdateError(f"zypper failed (exit {r.returncode}): {(r.stderr or r.stdout or '').strip()[-300:]}")
        data = refresh(update_lists=False)
        info = reboot_info()
        log.progress(100, "Up to date" if not data["total"] else f"{data['total']} left")
        log("✓ Updates installed" + (", restart to finish (new kernel or system libraries)" if info["required"] else ""))
        return {"ok": True, "left": data["total"], "reboot": info["required"]}

    def fn(log):
        log.progress(1, "Checking what's new")
        if unfinished():      # an earlier run stopped halfway: nothing installs until that is finished
            log.progress(2, "Finishing an interrupted install")
            repair(log)
        log.apt(["update"], (2, 10))
        keep = ["-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]
        args = ["install", "--only-upgrade", *keep, *pkgs] if pkgs else [*keep, "full-upgrade"]
        log(f"• Upgrading {len(pkgs)} package(s): {' '.join(pkgs[:20])}{' …' if len(pkgs) > 20 else ''}" if pkgs else "• Upgrading every package that has a new version")
        rc = log.apt(args, (10, 80), timeout=7200)
        if rc != 0:
            log.progress(82, "Repairing and trying again")
            log(f"• apt-get stopped (exit {rc}). Repairing and trying once more")
            ok = repair(log)
            rc = log.apt(args, (85, 95), timeout=7200)
            if rc != 0 or not ok:
                left = unfinished()
                names_left = ", ".join(p["name"] for p in left[:6])
                raise UpdateError((f"{names_left} could not be set up, even after a repair and a second try. " if left else f"apt-get failed twice (exit {rc}). ")
                                  + "The log above shows what its own install script said. Everything else is installed; this package can also be removed under Packages.")
            log("✓ The second try went through")
        log.progress(96, "Cleaning up")
        _run(["apt-get", "-y", "autoremove", "--purge"], 600)
        data = refresh(update_lists=False)
        r = reboot_info()
        log.progress(100, "Up to date" if not data["total"] else f"{data['total']} left")
        log("✓ Updates installed" + (" — restart to finish (new kernel or system libraries)" if r["required"] else ""))
        return {"ok": True, "left": data["total"], "reboot": r["required"]}

    return jobs.launch_fn("install updates", zypper_fn if distro.is_zypper() else dnf_fn if distro.is_dnf() else fn, meta={"updates": "install"})


def reboot(delay_min: int = 1) -> dict:
    delay_min = max(1, min(60, int(delay_min)))
    r = _run(["shutdown", "-r", f"+{delay_min}", "Restart requested from AuroraPanel"], 30)
    if r.returncode != 0:
        raise UpdateError(r.stderr.strip() or "shutdown failed")
    return {"ok": True, "in_minutes": delay_min}


def cancel_reboot() -> dict:
    _run(["shutdown", "-c"], 30)
    return {"ok": True}
