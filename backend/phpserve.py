"""PHP under Apache: make sure .php files are run, never handed out as text.

Apache runs PHP in one of two ways: its own module (mod_php), or PHP-FPM through the FastCGI proxy. A server can
have PHP-FPM installed and running while Apache is not connected to it (Debian only prints a hint to run a2enmod
and a2enconf). Apache then serves every .php file as plain text, source code and passwords included.

This module keeps two promises:
  1. repair(): when PHP-FPM is there and nothing runs PHP for Apache, connect the two.
  2. a guard config that is always on: when nothing can run PHP, Apache answers 403 for PHP files.
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

from . import distro, problems

IS_LINUX = platform.system() == "Linux"
PATH = distro.PATH
APACHE = Path("/etc/apache2")
GUARD = "zz-aurora-php-guard"
_FILES = r'<FilesMatch "(?i)\.(php[0-9]?|phtml|phar)$">'
GUARD_HEADER = "# Written by AuroraPanel. PHP files are never handed out as text: with nothing to run them, they are refused."
# Always on: covers the moment a PHP module is switched off behind the panel's back.
GUARD_STATIC = "\n".join([
    "<IfModule !php_module>", "<IfModule !php7_module>", "<IfModule !proxy_fcgi_module>",
    _FILES, "    Require all denied", "</FilesMatch>",
    "</IfModule>", "</IfModule>", "</IfModule>", ""])
# Added while the panel sees that nothing runs PHP (the FastCGI proxy may be on for other things).
GUARD_CLOSED = "\n".join(["# Nothing runs PHP on this server right now.", _FILES, "    Require all denied", "</FilesMatch>", ""])


def _run(argv: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env={**os.environ, "PATH": PATH})
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(argv, 1, "", str(e))


def _ver_key(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


def supported() -> bool:
    """Debian-style Apache (a2enmod, a2enconf). On Fedora and Red Hat, httpd comes connected to php-fpm."""
    return IS_LINUX and not distro.is_rpm() and APACHE.is_dir() and bool(shutil.which("a2enconf", path=PATH))


def mod_php() -> str | None:
    """The PHP version Apache's own module runs."""
    vers = [m.group(1) for f in (APACHE / "mods-enabled").glob("php*.load") if (m := re.match(r"php(\d+\.\d+)\.load$", f.name))]
    return max(vers, key=_ver_key) if vers else None


def fpm_versions() -> list[str]:
    """PHP-FPM versions that are installed and that Apache has a config for, newest first."""
    out = []
    for f in (APACHE / "conf-available").glob("php*-fpm.conf"):
        m = re.match(r"php(\d+\.\d+)-fpm\.conf$", f.name)
        if m and shutil.which(f"php-fpm{m.group(1)}", path=PATH):
            out.append(m.group(1))
    return sorted(out, key=_ver_key, reverse=True)


def fpm_wired() -> str | None:
    """The PHP-FPM version Apache hands PHP files to."""
    if not (APACHE / "mods-enabled" / "proxy_fcgi.load").exists():
        return None
    vers = [m.group(1) for f in (APACHE / "conf-enabled").glob("php*-fpm.conf") if (m := re.match(r"php(\d+\.\d+)-fpm\.conf$", f.name))]
    return max(vers, key=_ver_key) if vers else None


def _custom_php() -> bool:
    """Is PHP run in a way of the owner's own: a site with a pool of its own, or a hand-written handler?
    Then PHP files must stay reachable."""
    for d in ("sites-enabled", "conf-enabled"):
        for f in (APACHE / d).glob("*.conf"):
            if f.name == f"{GUARD}.conf":
                continue
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            if "fcgi://" in text or "x-httpd-php" in text or "fcgid-script" in text:
                return True
    return False


def status() -> dict:
    if not supported():
        return {"supported": False, "runs": True, "exposed": False, "mod_php": None, "fpm": None, "fpm_installed": []}
    mod, fpm, have = mod_php(), fpm_wired(), fpm_versions()
    runs = bool(mod or fpm)
    return {"supported": True, "runs": runs, "mod_php": mod, "fpm": fpm, "fpm_installed": have,
            # PHP is on the server but Apache does not run it: the state in which source code leaks.
            "exposed": not runs and bool(have), "guard": (APACHE / "conf-enabled" / f"{GUARD}.conf").exists()}


def runs() -> bool:
    """Does Apache run PHP files?"""
    return status()["runs"]


def _guard_text(closed: bool) -> str:
    return GUARD_HEADER + "\n" + GUARD_STATIC + (GUARD_CLOSED if closed else "")


def _reload() -> bool:
    if _run(["apache2ctl", "configtest"]).returncode != 0:
        return False
    if _run(["systemctl", "is-active", "--quiet", "apache2"]).returncode == 0:
        _run(["systemctl", "reload", "apache2"])
    return True


def _write_guard(closed: bool) -> bool:
    """Keep the guard config in place and enabled. True when something changed."""
    conf = APACHE / "conf-available" / f"{GUARD}.conf"
    text, old = _guard_text(closed), None
    try:
        old = conf.read_text(encoding="utf-8")
    except OSError:
        pass
    on = (APACHE / "conf-enabled" / f"{GUARD}.conf").exists()
    if old == text and on:
        return False
    conf.write_text(text, encoding="utf-8")
    _run(["a2enconf", "-q", GUARD])
    if _run(["apache2ctl", "configtest"]).returncode != 0:
        # Never leave Apache unable to start because of the guard.
        if old is None:
            _run(["a2disconf", "-q", GUARD])
            conf.unlink(missing_ok=True)
        else:
            conf.write_text(old, encoding="utf-8")
        return False
    return True


def connect_fpm(ver: str) -> bool:
    """Hand Apache's PHP files to PHP-FPM. Undone when Apache refuses the result."""
    had_mod = (APACHE / "mods-enabled" / "proxy_fcgi.load").exists()
    _run(["a2enmod", "-q", "proxy_fcgi", "setenvif"])
    _run(["a2enconf", "-q", f"php{ver}-fpm"])
    _run(["systemctl", "enable", "--now", f"php{ver}-fpm"], 120)
    if _run(["apache2ctl", "configtest"]).returncode != 0:
        _run(["a2disconf", "-q", f"php{ver}-fpm"])
        if not had_mod:
            _run(["a2dismod", "-q", "proxy_fcgi"])
        return False
    return True


def repair() -> list[str]:
    """Put right what can be put right, and say what was done (one line each). Safe to call often: when all is
    well it only looks at a few files."""
    if not supported():
        return []
    done = []
    st = status()
    connected = False
    if st["exposed"] and not _custom_php():
        ver = st["fpm_installed"][0]
        if connect_fpm(ver):
            done.append(f"• Apache now runs PHP through PHP-FPM {ver} (it was installed, but Apache was not connected to it, so PHP files were shown as text)")
            connected = True
            st = status()
        else:
            done.append(f"! Apache could not be connected to PHP-FPM {ver}. PHP files are refused until PHP works")
    closed = not st["runs"] and not _custom_php()
    guarded = _write_guard(closed)
    if guarded and closed:
        done.append("• PHP files are refused (403) while nothing runs PHP, so their source is never shown")
    if connected:
        # A newly enabled module needs one full restart; connect_fpm() has already tested the config.
        if _run(["systemctl", "is-active", "--quiet", "apache2"]).returncode == 0:
            _run(["systemctl", "restart", "apache2"], 120)
    elif guarded:
        _reload()
    return done


def repair_quietly() -> list[str]:
    """repair() for callers that must not fail because of it (after a site is created, from the task runner)."""
    try:
        return repair()
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
        return []
