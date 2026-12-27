"""Folder sites without Apache: http://<this server>/<name>, served from /var/www/html/<name> by Nginx or Caddy.

With Apache the Domains page has had these for a long time (backend/sites.py). On a server whose websites run on
Nginx or Caddy the same address works once that server answers the bare address from /var/www/html: Nginx through
its default site, Caddy through a site of its own for the machine's addresses. A folder site is then simply a
folder in there.
"""
from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

from . import caddysites, nginxsites, sites

BASE = nginxsites.WEB_BASE / "html"
INDEX_FILES = ("index.html", "index.htm", "index.php")
OWNERS = Path("/var/lib/aurora/webfolders.json")   # which web server each folder site was made on


OFF = Path("/var/lib/aurora/webfolders-off.json")   # folder sites with access switched off, and the mode to give back


def _read(path: Path) -> dict:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def set_enabled(name: str, enabled: bool) -> dict:
    """Access off: nobody but root may open the folder, so Nginx or Caddy answers Forbidden for it and PHP can't run
    its files. Nothing in the folder changes, and switching it on gives the folder its permissions back."""
    name = _name(name)
    target = BASE / name
    if target.is_symlink() or not target.is_dir() or target.parent != BASE:
        raise FolderError("No folder site with that name")
    off = _read(OFF)
    if enabled:
        mode = off.pop(name, None)
        target.chmod(int(mode, 8) if isinstance(mode, str) and mode.isdigit() else 0o755)
    elif name not in off:
        off[name] = oct(target.stat().st_mode & 0o7777)[2:]
        target.chmod(0)
    OFF.parent.mkdir(parents=True, exist_ok=True)
    OFF.write_text(json.dumps(off, indent=1, sort_keys=True), encoding="utf-8")
    _tell_caddy()
    return {"ok": True, "name": name, "enabled": bool(enabled)}


def _tell_caddy() -> None:
    """Caddy answers Not Found for a folder it can't open. Its site for the machine's address names the closed
    folder sites, so the answer is Forbidden like on Apache and Nginx. Only when that site is already the panel's."""
    try:
        if caddysites.installed() and (caddysites.SITES_DIR / caddysites.DEFAULT_FILE).exists():
            caddysites.ensure_default()
    except Exception as quiet_exc:   # the folder is closed either way
        from . import problems
        problems.quiet(quiet_exc)


def _owners() -> dict:
    try:
        d = json.loads(OWNERS.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _set_owner(name: str, srv: str | None) -> None:
    d = _owners()
    if srv:
        d[name] = srv
    else:
        d.pop(name, None)
    try:
        OWNERS.parent.mkdir(parents=True, exist_ok=True)
        OWNERS.write_text(json.dumps(d, indent=1, sort_keys=True), encoding="utf-8")
    except OSError:
        pass


class FolderError(RuntimeError):
    pass


def server() -> str | None:
    """The web server that answers this machine's own address when Apache isn't the one: the running one first."""
    found = []
    for name, mod in (("nginx", nginxsites), ("caddy", caddysites)):
        try:
            if mod.installed():
                found.append((not mod._active(name), name))
        except OSError:
            continue
    return sorted(found)[0][1] if found else None


def list_folders() -> dict:
    srv = server()
    if not srv:
        return {"supported": False, "server": None, "sites": [], "base": str(BASE)}
    items, owners, off = [], _owners(), _read(OFF)
    try:
        kids = sorted(BASE.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        kids = []
    for d in kids:
        if d.name.startswith(".") or d.is_symlink() or not d.is_dir():
            continue
        try:
            entries = sum(1 for _ in d.iterdir())
        except OSError:
            entries = 0
        items.append({"name": d.name, "path": str(d), "exists": True, "entries": entries, "server": owners.get(d.name) or srv, "owned": d.name in owners, "enabled": d.name not in off, "has_index": any((d / f).is_file() for f in INDEX_FILES)})
    return {"supported": True, "server": srv, "sites": items, "base": str(BASE)}


def _name(name: str) -> str:
    name = (name or "").strip().strip("/")
    if not sites._FOLDER_NAME.match(name) or name.lower() in sites._RESERVED:
        raise FolderError("Use a short name of letters, numbers, dots, dashes or underscores, e.g. mysite")
    return name


def _stock_default_serves_base() -> bool:
    """Is the site Nginx already has as its default one rooted in /var/www/html?"""
    import glob
    import re
    for f in ["/etc/nginx/nginx.conf", *glob.glob("/etc/nginx/conf.d/*.conf"), *glob.glob("/etc/nginx/sites-enabled/*")]:
        try:
            text = open(f, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for block in re.split(r"(?m)^\s*server\s*\{", text)[1:]:
            if re.search(r"(?m)^\s*listen\s[^;#]*\bdefault_server\b", block) and re.search(rf"(?m)^\s*root\s+{re.escape(str(BASE))}/?\s*;", block):
                return True
    return False


def _serve_base(srv: str) -> None:
    """Make the web server answer the machine's own address from /var/www/html."""
    try:
        if srv == "nginx":
            # Debian's and Ubuntu's own default site already answers by IP from this folder: nothing to change then.
            if not nginxsites.ensure_default() and not _stock_default_serves_base():
                raise FolderError("Another Nginx site is set as the default one, so requests by IP address go to it and not to "
                                  f"{BASE}. Remove default_server from that site, or put the folder inside its web folder.")
            nginxsites._open_firewall(False)
        else:
            caddysites.ensure_default()
    except (nginxsites.NginxError, caddysites.CaddyError) as exc:
        raise FolderError(str(exc)) from exc


def create(name: str) -> dict:
    name = _name(name)
    srv = server()
    if not srv:
        raise FolderError("No web server is installed. Add one on the Domains page first.")
    target = BASE / name
    if target.exists():
        raise FolderError(f"{target} already exists, so /{name} is taken. Pick another name.")
    BASE.mkdir(parents=True, exist_ok=True)
    _serve_base(srv)
    target.mkdir()
    (target / "index.html").write_text(
        f"<!doctype html><meta charset=utf-8><title>{name}</title>"
        "<body style='font-family:system-ui;background:#0b0a0a;color:#f4efeb;display:grid;"
        "place-items:center;height:100vh;margin:0'><div style='text-align:center'>"
        f"<h1 style='color:#ff8a33'>/{name}</h1><p>New site created by AuroraPanel.</p></div>", encoding="utf-8")
    nginxsites._run(["chown", "-R", "www-data:www-data", str(target)])
    nginxsites._run(["restorecon", "-R", str(target)])
    _set_owner(name, srv)                      # the mark in the list stays this server's, whichever one runs later
    return {"ok": True, "name": name, "path": str(target), "server": srv}


def remove(name: str) -> dict:
    """The folder goes to the recycle bin: gone from the web, but not gone."""
    name = _name(name)
    target = BASE / name
    if target.is_symlink() or not target.is_dir() or target.parent != BASE:
        raise FolderError("No folder site with that name")
    nginxsites.TRASH.mkdir(parents=True, exist_ok=True)
    moved = nginxsites.TRASH / f"{name}-{int(time.time())}"
    off = _read(OFF)
    if name in off:                            # in the recycle bin it is an ordinary folder again
        mode = off.pop(name)
        target.chmod(int(mode, 8) if isinstance(mode, str) and mode.isdigit() else 0o755)
        OFF.write_text(json.dumps(off, indent=1, sort_keys=True), encoding="utf-8")
        _tell_caddy()
    shutil.move(str(target), str(moved))
    _set_owner(name, None)
    return {"ok": True, "moved_to": str(moved)}
