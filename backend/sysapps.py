"""System Applications — one-click install/manage for a fixed catalog of server
software (web servers, PHP-FPM, MariaDB, FTP).

Only catalog ids are accepted from the client; package and service names come
from CATALOG, so nothing the user types reaches apt or systemctl. Only one web
server may own port 80: installing/starting a second one requires an explicit
"switch", which stops and disables the running one first.
"""
from __future__ import annotations

import glob
import os
import platform
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import distro
from . import jobs

IS_LINUX = platform.system() == "Linux"
_APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "PATH": distro.PATH}
# Wait for a background apt/unattended-upgrades run instead of failing on the lock.
_APT = ["apt-get", "-o", "DPkg::Lock::Timeout=600", "-y"]

CATALOG: dict[str, dict] = {
    "apache": {
        "name": "Apache", "group": "web", "pkg": "apache2", "service": "apache2",
        "procs": ("apache2",), "ram": "~25–60 MB",
        "desc": "The classic web server. Needed for .htaccess, phpMyAdmin and the panel's Apache tools.",
    },
    "nginx": {
        "name": "Nginx", "group": "web", "pkg": "nginx", "service": "nginx",
        "procs": ("nginx",), "ram": "~5–15 MB",
        "desc": "Fast, event-driven web server and reverse proxy. Pair with PHP-FPM for PHP.",
    },
    "lighttpd": {
        "name": "Lighttpd", "group": "web", "pkg": "lighttpd", "service": "lighttpd",
        "procs": ("lighttpd",), "ram": "~2–5 MB",
        "desc": "Smallest footprint — a good fit for a Pi Zero or very low-memory boards.",
    },
    "caddy": {
        "name": "Caddy", "group": "web", "pkg": "caddy", "service": "caddy",
        "procs": ("caddy",), "ram": "~15–30 MB",
        "desc": "Modern web server that obtains and renews HTTPS certificates automatically.",
    },
    "openlitespeed": {
        "name": "OpenLiteSpeed", "group": "web", "pkg": "openlitespeed", "service": "lshttpd",
        "procs": ("litespeed", "lshttpd", "openlitespeed", "lsphp"), "ram": "~30–60 MB",
        "desc": "LiteSpeed's open-source web server: fast with PHP, with a WebAdmin console of its own. Installed from LiteSpeed's package repository.",
    },
    "nodejs": {
        "name": "Node.js", "group": "extra", "pkg": "nodejs", "service": None, "also": ["npm"],
        "procs": ("node",), "ram": "depends on the app",
        "desc": "JavaScript runtime with npm: for Node apps and for building front ends.",
    },
    "phpfpm": {
        "name": "PHP-FPM", "group": "extra", "pkg": "php-fpm", "service": None,
        "procs": ("php-fpm",), "ram": "~20–40 MB",
        "desc": "PHP process manager used by Nginx, Lighttpd and Caddy to run PHP sites.",
    },
    "mariadb": {
        "name": "MariaDB", "group": "db", "pkg": "mariadb-server", "service": "mariadb",
        "procs": ("mariadbd", "mysqld"), "ram": "~80–150 MB",
        "desc": "MySQL-compatible database server (WordPress, most PHP apps).",
    },
    "postgresql": {
        "name": "PostgreSQL", "group": "db", "pkg": "postgresql", "service": "postgresql",
        "procs": ("postgres",), "ram": "~30–60 MB",
        "desc": "Advanced open-source SQL database (Django, Rails, Nextcloud, many Python apps).",
    },
    "redis": {
        "name": "Redis", "group": "db", "pkg": "redis-server", "service": "redis-server",
        "procs": ("redis-server",), "ram": "~5–30 MB",
        "desc": "In-memory key-value store for caches, sessions and queues (WordPress object cache, Laravel, Nextcloud). Listens on this server only.",
    },
    "memcached": {
        "name": "Memcached", "group": "extra", "pkg": "memcached", "service": "memcached",
        "procs": ("memcached",), "ram": "~5–70 MB",
        "desc": "Simple in-memory cache that speeds up PHP and Python sites. Listens on this server only.",
    },
    "vsftpd": {
        "name": "vsftpd", "group": "extra", "pkg": "vsftpd", "service": "vsftpd",
        "procs": ("vsftpd",), "ram": "~1–3 MB",
        "desc": "Lightweight, secure FTP server for uploading site files.",
    },
}
WEB_SERVERS = [k for k, v in CATALOG.items() if v["group"] == "web"]

# Server software the panel installs on demand (requires.COMPONENTS) — listed here too so it can be
# started, stopped and configured in one place. "view" is the panel page that configures it.
SERVER_APPS: dict[str, dict] = {
    "mail": {"units": ["postfix", "dovecot", *(["opendkim", "spamassassin", "spamass-milter"] if distro.is_dnf() else ["rspamd", "redis-server"])], "procs": ("master", "smtpd", "qmgr", "pickup", "dovecot", "imap", "pop3", "lmtp", "auth", "rspamd", "opendkim", "spamd", "spamass-milter", "redis-server"),
             "view": "email", "ram": "~120–200 MB"},
    "webmail": {"units": [], "procs": (), "view": "mailaccounts", "ram": "runs inside Apache/PHP", "ext": "/webmail/", "name": "Webmail"},
    "dav": {"units": ["radicale"], "procs": ("radicale",), "view": "calendars", "ram": "~20–30 MB", "name": "Calendars & Contacts"},
    "bind9": {"units": ["named"], "procs": ("named",), "view": "zones", "ram": "~15–40 MB", "name": "DNS server"},
    "modsecurity": {"units": [], "procs": (), "view": "instawaff", "ram": "runs inside Apache", "name": "InstaWAFF firewall"},
    "fail2ban": {"units": ["fail2ban"], "procs": ("fail2ban-server",), "view": "leech", "ram": "~20–40 MB"},
    "clamav": {"units": ["clamav-freshclam"], "procs": ("freshclam", "clamd"), "view": "virus", "ram": "~10 MB (scans: ~1 GB)", "name": "Antivirus"},
    "ufw": {"units": [], "procs": (), "view": "firewall", "ram": "none (kernel rules)"},  # on/off lives on the Firewall page
    "docker": {"units": ["docker"], "procs": ("dockerd", "containerd"), "view": "dockerapps", "ram": "~60 MB + the apps", "name": "Docker"},
    "certbot": {"units": ["certbot.timer"], "procs": (), "view": "ssl", "ram": "none (runs twice a day)", "name": "Let's Encrypt"},
}
_ACTIONS = {"start", "stop", "restart"}


class SysAppError(RuntimeError):
    pass


class ConflictError(SysAppError):
    """Another web server already owns port 80; the client must confirm a switch."""

    def __init__(self, msg: str, other: str, info: dict | None = None):
        super().__init__(msg)
        self.other = other
        self.info = info or {}


def _app(app_id: str) -> dict:
    if app_id not in CATALOG:
        raise SysAppError("Unknown application")
    return CATALOG[app_id]


def _require_linux():
    if not IS_LINUX or not shutil.which("apt-get") or not shutil.which("systemctl"):
        raise SysAppError("apt/systemd are not available on this host")


def _service(app_id: str) -> str | None:
    svc = CATALOG[app_id]["service"]
    if svc is None and app_id == "phpfpm":
        # Versioned unit, e.g. php8.4-fpm.service.
        units = sorted(glob.glob("/lib/systemd/system/php*-fpm.service") + glob.glob("/usr/lib/systemd/system/php*-fpm.service"))
        svc = Path(units[-1]).stem if units else None
    return svc


def _dpkg_status(pkgs: list[str]) -> dict[str, str | None]:
    """pkg -> installed version, or None when not installed."""
    result: dict[str, str | None] = {p: None for p in pkgs}
    if not IS_LINUX or not shutil.which("dpkg-query"):
        return result
    out = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n", *pkgs],
                         capture_output=True, text=True, timeout=15)
    for line in out.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[1].startswith("ii"):
            result[parts[0]] = parts[2]
    return result


def _dpkg_broken(pkgs: list[str]) -> set[str]:
    """Packages whose install stopped part-way (dpkg "iF" half-configured, "iU" unpacked, …)."""
    if not IS_LINUX or not shutil.which("dpkg-query"):
        return set()
    out = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\n", *pkgs],
                         capture_output=True, text=True, timeout=15)
    broken = set()
    for line in out.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1][:1] == "i" and parts[1][1:2] not in ("i", "n"):
            broken.add(parts[0])
    return broken


# Server software that is on the system without a package: built by hand, or put there by another control
# panel (aaPanel compiles into /www/server and links the programs into /usr/bin). Installing our package on
# top would start a second copy on the same ports, so such an app is reported and otherwise left alone.
# app id -> (program names looked up on PATH, other places it is commonly found).
_EXTERNAL: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "apache": (("apache2", "httpd"), ("/www/server/apache/bin/httpd", "/usr/local/apache2/bin/httpd", "/usr/local/apache/bin/httpd")),
    "nginx": (("nginx",), ("/www/server/nginx/sbin/nginx", "/usr/local/nginx/sbin/nginx")),
    "lighttpd": (("lighttpd",), ()),
    "caddy": (("caddy",), ()),
    "mariadb": (("mariadbd", "mysqld", "mysqld_safe"), ("/www/server/mysql/bin/mysqld", "/usr/local/mysql/bin/mysqld")),
    "postgresql": (("postgres",), ("/www/server/pgsql/bin/postgres", "/usr/local/pgsql/bin/postgres")),
    "redis": (("redis-server",), ("/www/server/redis/src/redis-server",)),
    "memcached": (("memcached",), ("/usr/local/memcached/bin/memcached",)),
    "vsftpd": (("vsftpd",), ()),
}
_EXT_PATH = distro.BASE_PATH + ":/usr/local/sbin:/usr/local/bin"


def _owned(path: str) -> bool:
    """Does a package own this file? Asked of the system's own package manager, for the link and what it points to."""
    for p in dict.fromkeys((path, os.path.realpath(path))):
        argv = ["rpm", "-qf", p] if distro.is_dnf() else ["dpkg-query", "-S", p]
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=15, env={"PATH": distro.BASE_PATH, "LC_ALL": "C"})
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0:
            return True
    return False


def _unpackaged(app_id: str) -> str | None:
    """Where this app's server program is, when it is there and no package owns it."""
    if not IS_LINUX or app_id not in _EXTERNAL:
        return None
    names, places = _EXTERNAL[app_id]
    found = next((p for p in (shutil.which(n, path=_EXT_PATH) for n in names) if p), None) \
        or next((p for p in places if os.path.isfile(p)), None)
    if not found or _owned(found):
        return None
    return os.path.realpath(found)


def external(app_id: str) -> str | None:
    """Path of an app that was installed outside the panel's package (see _EXTERNAL), else None."""
    if not IS_LINUX or app_id not in _EXTERNAL:
        return None
    pkg = CATALOG[app_id]["pkg"]
    if _dpkg_status([pkg]).get(pkg) or pkg in _dpkg_broken([pkg]) or (app_id == "postgresql" and _pg_server_pkgs()):
        return None
    return _unpackaged(app_id)


def _refuse_external(app_id: str) -> None:
    path = external(app_id)
    if path:
        raise SysAppError(f"{CATALOG[app_id]['name']} is already on this server at {path}, installed outside this panel "
                          "(by hand or by another control panel). The panel leaves it alone, so two copies never fight over the same port.")


def _pg_server_pkgs() -> dict[str, str]:
    """Installed versioned server packages (postgresql-17 …) -> version. The "postgresql"
    metapackage is optional, so these are what really say Postgres is installed."""
    if not IS_LINUX or not shutil.which("dpkg-query"):
        return {}
    out = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n", "postgresql-[0-9]*"],
                         capture_output=True, text=True, timeout=15)
    return {p[0]: p[2] for p in (l.split("\t") for l in out.stdout.splitlines())
            if len(p) == 3 and p[1].startswith("ii") and re.fullmatch(r"postgresql-\d+", p[0])}


def _active(units: list[str]) -> dict[str, bool]:
    if not units or not shutil.which("systemctl"):
        return {u: False for u in units}
    out = subprocess.run(["systemctl", "is-active", *units], capture_output=True, text=True, timeout=10)
    states = out.stdout.split()
    return {u: (states[i] == "active" if i < len(states) else False) for i, u in enumerate(units)}


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _docroot(app_id: str) -> str | None:
    """The default site's web folder, read from the server's own config."""
    pats = {
        "apache": (["/etc/apache2/sites-enabled/000-default.conf", "/etc/apache2/sites-available/000-default.conf"],
                   r"^\s*DocumentRoot\s+\"?([^\"\s]+)", "/var/www/html"),
        "nginx": (["/etc/nginx/sites-enabled/default", "/etc/nginx/sites-available/default"],
                  r"^\s*root\s+([^;\s]+)\s*;", "/var/www/html"),
        "lighttpd": (["/etc/lighttpd/lighttpd.conf"],
                     r"^\s*server\.document-root\s*=\s*\"([^\"]+)\"", "/var/www/html"),
        "caddy": (["/etc/caddy/Caddyfile"], r"^\s*root\s+\*\s+(\S+)", "/usr/share/caddy"),
    }
    if app_id not in pats:
        return None
    files, rx, default = pats[app_id]
    for f in files:
        m = re.search(rx, _read(f), re.MULTILINE)
        if m:
            return m.group(1)
    return default


def _ram_mb() -> dict[str, float]:
    """Actual resident memory per catalog app (sum over its processes)."""
    try:
        import psutil
    except ImportError:
        return {}
    by_proc = {p: k for k, v in CATALOG.items() for p in v["procs"]}
    totals: dict[str, float] = {}
    for proc in psutil.process_iter(["name", "memory_info"]):
        name = proc.info.get("name") or ""
        mi = proc.info.get("memory_info")
        if not mi:
            continue
        key = by_proc.get(name) or ("phpfpm" if name.startswith("php-fpm") else None)
        if not key:
            key = next((k for k, v in SERVER_APPS.items() if name in v["procs"]), None)
        if key:
            totals[key] = totals.get(key, 0.0) + mi.rss / 1048576
    return {k: round(v, 1) for k, v in totals.items()}


def status() -> dict:
    if not IS_LINUX:
        return {"supported": False, "apps": []}
    versions = _dpkg_status([v["pkg"] for v in CATALOG.values()])
    broken = _dpkg_broken([v["pkg"] for v in CATALOG.values()])
    pg = _pg_server_pkgs()
    if pg:
        versions["postgresql"] = pg[max(pg, key=lambda p: int(p.split("-")[1]))]
    services = {k: _service(k) for k in CATALOG}
    active = _active([s for s in services.values() if s])
    ram = _ram_mb()
    apps = []
    for k, v in CATALOG.items():
        svc = services[k]
        installed = versions.get(v["pkg"]) is not None
        is_broken = not installed and v["pkg"] in broken
        apps.append({
            "external": None if installed or is_broken else _unpackaged(k),
            "id": k, "name": v["name"], "group": v["group"], "desc": v["desc"], "ram_typical": v["ram"],
            "package": v["pkg"], "service": svc, "installed": installed, "version": versions.get(v["pkg"]),
            "broken": is_broken,
            "active": bool(svc and active.get(svc)), "ram_mb": ram.get(k),
            "docroot": _docroot(k) if installed else None,
            "port": _http_port(k) if installed and v["group"] == "web" else None,
        })
    from . import jobs as _jobs, requires
    units = [u for v in SERVER_APPS.values() for u in v["units"]]
    act = _active(units)
    for k, v in SERVER_APPS.items():
        c = requires.COMPONENTS[k]
        pk = c["pkgs"] if not callable(c["pkgs"]) else ["docker.io", "docker compose"]  # chosen per OS at install time
        installed = requires.installed(k)
        running = [j for j in _jobs.find(requires=k) if j.status == "running"]
        # ufw is "active" only when the firewall is on; the unit itself is just its boot loader.
        on = [u for u in v["units"] if act.get(u)]
        apps.append({
            "id": k, "name": v.get("name", c["name"]), "group": "server", "desc": c["desc"], "ram_typical": v["ram"],
            "package": ", ".join(pk[:3]) + ("…" if len(pk) > 3 else ""), "service": ", ".join(v["units"]) or None,
            "installed": installed, "version": None, "broken": False,
            "active": bool(v["units"]) and len(on) == len(v["units"]), "partial": bool(on) and len(on) < len(v["units"]),
            "units": [{"unit": u, "active": bool(act.get(u))} for u in v["units"]],
            "ram_mb": ram.get(k), "docroot": None, "view": v["view"], "ext": v.get("ext"),
            "needs": [n for n in c.get("needs", []) if not requires.installed(n)],
            "job": running[0].id if running else None,
        })
    apps += _docker_dbs()
    return {"supported": True, "apps": apps}


# Databases with no Debian package: installed from the Docker catalog, listed here next to the others.
DOCKER_DBS = ("mongodb", "cassandra", "oracle", "couchdb", "influxdb")


def _docker_dbs() -> list[dict]:
    from . import dockerapps
    insts = {}
    try:
        for name, inst in dockerapps._state().get("apps", {}).items():
            if inst.get("app") in DOCKER_DBS:
                insts.setdefault(inst["app"], []).append(name)
    except (OSError, ValueError, AttributeError):
        pass
    running = set()
    if insts:
        r = dockerapps._run(["docker", "ps", "--format", "{{.Names}}"], 20)
        running = set(r.stdout.split()) if r.returncode == 0 else set()
    out = []
    for k in DOCKER_DBS:
        v = dockerapps.CATALOG[k]
        names = insts.get(k, [])
        out.append({
            "id": k, "name": v["name"], "group": "db", "desc": v["desc"], "ram_typical": v["ram"].replace("≈ ", "~"),
            "package": v["image"], "service": None, "installed": bool(names), "version": None, "broken": False,
            "active": any(n in running for n in names), "ram_mb": None, "docroot": None,
            "docker": True, "containers": names,
        })
    return out


# Cached for the file manager, which asks on every directory listing.
_web_cache: tuple[float, str | None] = (0.0, None)


def web_root() -> str | None:
    """Web folder of the active (else installed) web server, or None if there is none."""
    global _web_cache
    if time.time() - _web_cache[0] < 10:
        return _web_cache[1]
    root = None
    if IS_LINUX:
        versions = _dpkg_status([CATALOG[k]["pkg"] for k in WEB_SERVERS])
        installed = [k for k in WEB_SERVERS if versions.get(CATALOG[k]["pkg"])]
        active = _active([CATALOG[k]["service"] for k in installed])
        # Apache first (the user's default stack), but a running server beats an idle one.
        ranked = sorted(installed, key=lambda k: (not active.get(CATALOG[k]["service"]), k != "apache"))
        for k in ranked:
            d = _docroot(k)
            if d and Path(d).is_dir():
                root = d
                break
    _web_cache = (time.time(), root)
    return root


def web_servers() -> list[dict]:
    """Every web server that is on this machine, from a package or put here by hand: what a page built for
    one of them needs to know about the others."""
    if not IS_LINUX:
        return []
    versions = _dpkg_status([CATALOG[k]["pkg"] for k in WEB_SERVERS])
    units = {k: _service(k) for k in WEB_SERVERS}
    active = _active([u for u in units.values() if u])
    out = []
    for k in WEB_SERVERS:
        v = CATALOG[k]
        installed = versions.get(v["pkg"]) is not None
        outside = None if installed else _unpackaged(k)
        if installed or outside:
            out.append({"id": k, "name": v["name"], "installed": installed, "external": outside, "active": bool(units[k] and active.get(units[k]))})
    return out


def _http_port(app_id: str) -> int:
    from . import webports
    try:
        return webports.http_port(app_id)
    except Exception as quiet_exc:
        from . import problems
        problems.quiet(quiet_exc)
        return 80


def _running_web_server(exclude: str, port: int | None = None) -> str | None:
    """Another web server that is running on the same http port (two on different ports don't collide)."""
    mine = _http_port(exclude) if port is None else port
    others = [k for k in WEB_SERVERS if k != exclude]
    active = _active([CATALOG[k]["service"] for k in others])
    for k in others:
        if active.get(CATALOG[k]["service"]) and _http_port(k) == mine:
            return k
    return None


def _set_port(app_id: str, port) -> None:
    """Move a web server to another http port before it starts (https follows when 443 is taken too)."""
    from . import apacheport, webports
    try:
        if app_id == "apache":
            apacheport.set_port(port, restart=False)
        else:
            webports.set_ports(app_id, http=port, https="auto", restart=False)
    except (webports.PortError, apacheport.PortError) as exc:
        raise SysAppError(str(exc))


def _check_port80(app_id: str, switch: bool, port: int | None = None):
    """Raise ConflictError, or (when switching) stop+disable the web server that has the same port."""
    if CATALOG[app_id]["group"] != "web":
        return
    if port is not None:
        _set_port(app_id, port)
    mine = _http_port(app_id)
    other = _running_web_server(app_id)
    if not other:
        return
    name, other_name = CATALOG[app_id]["name"], CATALOG[other]["name"]
    if external(other):
        raise SysAppError(f"{other_name} is running on port {mine} and was installed outside this panel, so the panel won't stop it. "
                          f"Stop it yourself first if you want {name} here instead.")
    if not switch:
        from . import webports
        msg = f"{other_name} is running on port {mine}. Stop it and switch to {name}?"
        if other == "apache":
            msg += (f"\n\nThe websites in this panel run on Apache, and {name} won't serve them, or the InstaWAFF firewall."
                    " They stay safe, and come back when you switch to Apache again.")
        raise ConflictError(msg, other, {"app": app_id, "app_name": name, "other": other, "other_name": other_name, "port": mine,
                                         "suggested": webports.suggest("http", skip=app_id)})
    svc = CATALOG[other]["service"]
    subprocess.run(["systemctl", "disable", "--now", svc], capture_output=True, text=True, timeout=60)


def _install_beside(app_id: str, port) -> jobs.Job:
    """Install a web server next to the one that is running: keep the package from starting on the busy
    port, move it to its own port, then start it."""
    from . import webports
    v = CATALOG[app_id]
    try:
        port = webports._validate(port, "HTTP port")
    except webports.PortError as exc:
        raise SysAppError(str(exc))
    claimed = webports._claimed(app_id)
    if port in claimed:
        raise SysAppError(f"Port {port} belongs to {claimed[port].capitalize()}. Pick another one.")
    if not webports.free(port):
        raise SysAppError(f"Port {port} is already in use on this server")
    hold = Path("/usr/sbin/policy-rc.d")

    def fn(log):
        made = False
        if not distro.is_dnf() and not hold.exists():
            hold.write_text("#!/bin/sh\n# AuroraPanel: keeps a new web server from starting on a busy port during its install\nexit 101\n", encoding="utf-8")
            hold.chmod(0o755)
            made = True
        try:
            log(f"• Installing {v['name']}, it stays stopped until it has its own port")
            log.apt(["update"], span=(0, 8))  # a fresh server has no package lists yet
            rc = log.apt(["-o", "DPkg::Lock::Timeout=600", "install", v["pkg"]], span=(0, 85))
        finally:
            if made:
                hold.unlink(missing_ok=True)
        if rc != 0:
            raise SysAppError(f"Installing {v['name']} failed, see the lines above")
        log.progress(88, "Setting the port")
        try:
            if app_id == "apache":
                # Apache's port is kept in its own place (the Apache tools read it from there).
                from . import apacheport
                try:
                    apacheport.set_port(port, restart=False)
                except apacheport.PortError as exc:
                    raise SysAppError(str(exc))
                r = {"http": port, "https": 443}
            else:
                r = webports.set_ports(app_id, http=port, https="auto", restart=False)
        except webports.PortError as exc:
            raise SysAppError(str(exc))
        log(f"• {v['name']} set to port {r['http']}" + (f", https on {r['https']}" if r["https"] != 443 else ""))
        log.progress(94, "Starting")
        _ols_unit(v["service"])
        out = subprocess.run(["systemctl", "enable", "--now", v["service"]], capture_output=True, text=True, timeout=120)
        subprocess.run(["systemctl", "restart", v["service"]], capture_output=True, text=True, timeout=120)
        if not _active([v["service"]]).get(v["service"]):
            raise SysAppError(f"{v['name']} is installed but didn't start: " + (out.stderr or out.stdout).strip()[-300:])
        log.progress(100, "Done")
        log(f"✓ {v['name']} runs on port {r['http']}, next to the other web server")
        return {"ok": True, "port": r["http"]}

    return jobs.launch_fn(f"install {v['name']} on port {port}", fn, meta={"app": app_id})


OLS_HOME = Path("/usr/local/lsws")
OLS_REPO_LIST = Path("/etc/apt/sources.list.d/litespeed.list")
OLS_KEYRING = Path("/usr/share/keyrings/litespeed.gpg")
OLS_KEYS = ("https://rpms.litespeedtech.com/debian/lst_repo.gpg", "https://rpms.litespeedtech.com/debian/lst_debian_repo.gpg")


OLS_RPM_REPO = Path("/etc/yum.repos.d/litespeed.repo")
OLS_RPM_KEY = Path("/etc/pki/rpm-gpg/RPM-GPG-KEY-litespeed")


def _dearmor(data: bytes) -> bytes:
    """Signing keys as apt wants them (binary), without needing gpg: a clean system doesn't have it.
    Binary keys pass through; ASCII-armored blocks are decoded."""
    import base64
    if b"-----BEGIN PGP" not in data:
        return data
    out, block, inside = b"", [], False
    for line in data.splitlines():
        line = line.strip()
        if line.startswith(b"-----BEGIN PGP"):
            inside, block = True, []
        elif line.startswith(b"-----END PGP"):
            out += base64.b64decode(b"".join(block))
            inside = False
        elif inside and line and b":" not in line and not line.startswith(b"="):   # not a header, not the checksum
            block.append(line)
    return out


def _ols_repo(log) -> None:
    """OpenLiteSpeed comes from LiteSpeed's own package repository: Debian, Ubuntu and the Red Hat family."""
    if distro.is_dnf():
        major = distro.el_major()
        if not major:
            raise SysAppError("LiteSpeed publishes OpenLiteSpeed for Debian, Ubuntu and the Red Hat family, not for Fedora.")
        if not OLS_RPM_REPO.exists():
            # The repository file LiteSpeed's own setup script writes (their repo package has no build for every release).
            key_url = "https://rpms.litespeedtech.com/centos/RPM-GPG-KEY-litespeed" + ("2025" if major > 9 else "")
            k = subprocess.run(["curl", "-fsSL", "--max-time", "60", key_url], capture_output=True, timeout=90)
            if k.returncode != 0 or not k.stdout:
                raise SysAppError("Could not download LiteSpeed's package signing key: " + (k.stderr or b"no answer").decode("utf-8", "replace")[-200:])
            try:
                OLS_RPM_KEY.parent.mkdir(parents=True, exist_ok=True)
                OLS_RPM_KEY.write_bytes(k.stdout)
                base = f"https://rpms.litespeedtech.com/centos/{major}"
                OLS_RPM_REPO.write_text("".join(
                    f"[{name}]\nname=LiteSpeed Tech {title}Repository for EL {major}\nbaseurl={base}/{path}$basearch/\nenabled=1\ngpgcheck=1\ngpgkey=file://{OLS_RPM_KEY}\n\n"
                    for name, title, path in (("litespeed", "", ""), ("litespeed-update", "Update ", "update/"))), encoding="utf-8")
            except OSError as exc:
                raise SysAppError(f"Could not add LiteSpeed's package repository: {exc}")
        # Its PHP needs libraries the release itself doesn't carry (libgd: "nothing provides libgd.so.103" without
        # them). These are the repositories LiteSpeed's own setup script adds: EPEL, and from release 9 on Remi and CRB.
        # Best effort: where one can't be added, dnf names what is missing in the lines of the install itself.
        def add(what: str, argv: list[str]) -> None:
            e = subprocess.run(argv, capture_output=True, text=True, timeout=600)
            log(f"• Added {what}, which OpenLiteSpeed's PHP needs" if e.returncode == 0 else f"! Could not add {what}: " + (e.stderr or e.stdout).strip()[-200:])

        def have(pkg: str) -> bool:
            return subprocess.run(["rpm", "-q", pkg], capture_output=True, text=True, timeout=60).returncode == 0

        if not have("epel-release"):
            add("the EPEL repository", ["dnf", "-y", "install", "epel-release"])
        if major >= 9:
            if not have("remi-release"):
                add("the Remi repository", ["dnf", "-y", "install", f"https://rpms.remirepo.net/enterprise/remi-release-{major}.rpm"])
            subprocess.run(["dnf", "config-manager", "--set-enabled", "crb"], capture_output=True, text=True, timeout=120)
        # The server binary needs libatomic and its package doesn't ask for it (seen on AlmaLinux 9 on ARM:
        # "error while loading shared libraries: libatomic.so.1", installed but never starting).
        if not have("libatomic"):
            subprocess.run(["dnf", "-y", "install", "libatomic"], capture_output=True, text=True, timeout=600)
        log("• Added LiteSpeed's package repository")
        return
    if OLS_REPO_LIST.exists() and OLS_KEYRING.exists():
        return
    codename = distro.os_release().get("VERSION_CODENAME") or ""
    if not re.fullmatch(r"[a-z]{3,20}", codename):
        raise SysAppError("Could not tell which release of Debian or Ubuntu this is, so LiteSpeed's package repository can't be added.")
    keys = b""
    for url in OLS_KEYS:
        k = subprocess.run(["curl", "-fsSL", "--max-time", "60", url], capture_output=True, timeout=90)
        if k.returncode != 0 or not k.stdout:
            raise SysAppError("Could not download LiteSpeed's package signing key: " + (k.stderr or b"no answer").decode("utf-8", "replace")[-200:])
        keys += k.stdout
    OLS_KEYRING.parent.mkdir(parents=True, exist_ok=True)
    OLS_KEYRING.write_bytes(_dearmor(keys))
    OLS_KEYRING.chmod(0o644)
    OLS_REPO_LIST.write_text(f"deb [signed-by={OLS_KEYRING}] https://rpms.litespeedtech.com/debian/ {codename} main\n", encoding="utf-8")
    log(f"• Added LiteSpeed's package repository ({codename})")


OLS_UNIT_DIR = Path("/etc/systemd/system")


def _ols_unit(service: str) -> None:
    """The Debian package doesn't always register its systemd unit (seen on a clean Debian 13: "Unit lshttpd.service
    does not exist", with the server started outside systemd). The unit file ships with the server: put it in place."""
    if subprocess.run(["systemctl", "cat", service], capture_output=True, text=True, timeout=30).returncode == 0:
        return
    shipped = OLS_HOME / "admin/misc/lshttpd.service"
    if not shipped.exists():
        return
    subprocess.run([str(OLS_HOME / "bin/lswsctrl"), "stop"], capture_output=True, text=True, timeout=60)   # the copy running outside systemd
    try:
        (OLS_UNIT_DIR / f"{service}.service").write_text(shipped.read_text(encoding="utf-8"), encoding="utf-8")
    except OSError:
        return
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True, timeout=60)


def ols_set_admin_password(password: str) -> None:
    """The WebAdmin console's login (user admin). A fresh install has a well-known one."""
    php = next((p for p in (OLS_HOME / "admin/fcgi-bin/admin_php", OLS_HOME / "admin/fcgi-bin/admin_php5") if p.exists()), None)
    if not php:
        raise SysAppError("OpenLiteSpeed's WebAdmin console isn't installed")
    r = subprocess.run([str(php), "-q", str(OLS_HOME / "admin/misc/htpasswd.php"), password], capture_output=True, text=True, timeout=30)
    digest = (r.stdout or "").strip().splitlines()[-1] if (r.stdout or "").strip() else ""
    if r.returncode != 0 or not digest.startswith("$"):
        raise SysAppError("Could not set the WebAdmin password: " + (r.stderr or r.stdout).strip()[-200:])
    f = OLS_HOME / "admin/conf/htpasswd"
    f.write_text(f"admin:{digest}\n", encoding="utf-8")
    f.chmod(0o600)
    try:
        shutil.chown(f, "lsadm", "lsadm")
    except (LookupError, OSError):
        pass


def _install_ols(switch: bool, port) -> jobs.Job:
    """OpenLiteSpeed: add LiteSpeed's repository, install without starting (a fresh one listens on 8088, this
    panel's own port), move it to its port, replace the well-known WebAdmin password, then start."""
    from . import webports
    v = CATALOG["openlitespeed"]
    if port is not None:
        try:
            port = webports._validate(port, "HTTP port")
        except webports.PortError as exc:
            raise SysAppError(str(exc))
        claimed = webports._claimed("openlitespeed")
        if port in claimed:
            raise SysAppError(f"Port {port} belongs to {claimed[port].capitalize()}. Pick another one.")
        if not webports.free(port):
            raise SysAppError(f"Port {port} is already in use on this server")
    else:
        _check_port80("openlitespeed", switch)   # asks, or stops the server that has port 80
        port = 80
    hold = Path("/usr/sbin/policy-rc.d")

    def fn(log):
        log.progress(2, "Adding LiteSpeed's package repository")
        _ols_repo(log)
        made = False
        if not distro.is_dnf() and not hold.exists():
            hold.write_text("#!/bin/sh\n# AuroraPanel: keeps a new web server from starting before it has its port\nexit 101\n", encoding="utf-8")
            hold.chmod(0o755)
            made = True
        try:
            log.apt(["update"], span=(4, 12))
            rc = log.apt(["install", v["pkg"]], span=(12, 85))
        finally:
            if made:
                hold.unlink(missing_ok=True)
        if rc != 0:
            raise SysAppError("Installing OpenLiteSpeed failed, see the lines above")
        subprocess.run(["systemctl", "stop", v["service"]], capture_output=True, text=True, timeout=90)   # the Red Hat package starts it
        log.progress(88, "Setting the port")
        try:
            r = webports.set_ports("openlitespeed", http=port, https="auto", restart=False)
        except webports.PortError as exc:
            raise SysAppError(str(exc))
        log(f"• OpenLiteSpeed set to port {r['http']}")
        try:
            import secrets
            ols_set_admin_password(secrets.token_urlsafe(18))
            log("• The WebAdmin console (port 7080) got a random password in place of the well-known one. Set your own with the gear button.")
        except SysAppError as exc:
            log(f"! {exc}")
        try:
            from . import firewall
            firewall.allow_ports(f"{r['http']}/tcp")
        except Exception as quiet_exc:
            from . import problems
            problems.quiet(quiet_exc)
        log.progress(94, "Starting")
        _ols_unit(v["service"])
        out = subprocess.run(["systemctl", "enable", "--now", v["service"]], capture_output=True, text=True, timeout=120)
        subprocess.run(["systemctl", "restart", v["service"]], capture_output=True, text=True, timeout=120)
        if not _active([v["service"]]).get(v["service"]):
            raise SysAppError("OpenLiteSpeed is installed but didn't start: " + (out.stderr or out.stdout).strip()[-300:])
        log.progress(100, "Done")
        log(f"✓ OpenLiteSpeed runs on port {r['http']}")
        return {"ok": True, "port": r["http"]}

    return jobs.launch_fn("install OpenLiteSpeed", fn, meta={"app": "openlitespeed"})


def install(app_id: str, switch: bool = False, port: int | None = None) -> jobs.Job:
    _require_linux()
    if app_id in SERVER_APPS:
        from . import requires
        try:
            return requires.install(app_id)
        except requires.RequiresError as e:
            raise SysAppError(str(e))
    v = _app(app_id)
    _refuse_external(app_id)
    global _web_cache
    _web_cache = (0.0, None)
    if app_id == "openlitespeed" and _dpkg_status([v["pkg"]]).get(v["pkg"]) is None:
        if distro.is_dnf() and not distro.el_major():      # said before anything starts, not half-way through a job
            raise SysAppError("LiteSpeed publishes OpenLiteSpeed for Debian, Ubuntu and the Red Hat family, not for Fedora.")
        return _install_ols(switch, port)
    if port is not None and v["group"] == "web" and _dpkg_status([v["pkg"]]).get(v["pkg"]) is None:
        return _install_beside(app_id, port)
    _check_port80(app_id, switch, port if v["group"] == "web" else None)
    if v["pkg"] in _dpkg_broken([v["pkg"]]):
        # A previous install stopped part-way: finish configuring it, then let apt fix up the rest.
        script = f"dpkg --force-confold --configure -a; {' '.join(_APT)} -f install && {' '.join(_APT)} install {v['pkg']}"
        return jobs.launch(f"repair {v['name']}", ["bash", "-c", script], env=_APT_ENV, meta={"app": app_id})
    return jobs.apt_install(f"install {v['name']}", [v["pkg"], *v.get("also", [])], meta={"app": app_id}, name=v["name"],
                            after=_start_after_install(app_id) if v["group"] == "web" else None)


def _start_after_install(app_id: str):
    """A web server that was just installed should be running when its job says done. Debian's packages start
    themselves, the Red Hat family's don't, and some systems hold package starts back: after "switch to Apache"
    that left the old server stopped and the new one not started, so nothing answered."""
    def after(log):
        svc = CATALOG[app_id].get("service")
        if not svc or _running_web_server(app_id):      # another server took the port meanwhile: leave it, say nothing
            return
        r = subprocess.run(["systemctl", "enable", "--now", svc], capture_output=True, text=True, timeout=120)
        global _web_cache
        _web_cache = (0.0, None)
        log(f"• {CATALOG[app_id]['name']} started" if r.returncode == 0 else f"! {CATALOG[app_id]['name']} is installed but didn't start: {(r.stderr or r.stdout).strip()[-300:]}")
    return after


def uninstall(app_id: str) -> jobs.Job:
    _require_linux()
    v = _app(app_id)
    _refuse_external(app_id)
    if app_id == "redis" and not distro.is_dnf():  # Fedora's spam filter doesn't use Redis
        from . import requires
        if requires.installed("mail"):
            raise SysAppError("Email's spam filter (Rspamd) uses Redis, so it stays while Email is installed")
    global _web_cache
    _web_cache = (0.0, None)
    pkgs = [v["pkg"]]
    if app_id == "postgresql":
        # "postgresql" is a metapackage; the server itself is the versioned postgresql-NN.
        pkgs += list(_pg_server_pkgs())
    # "remove" (not purge): config files, site content and database files stay on disk.
    return jobs.launch(f"uninstall {v['name']}", [*_APT, "remove", *pkgs], env=_APT_ENV, meta={"app": app_id})


def control(app_id: str, action: str, switch: bool = False, port: int | None = None) -> dict:
    _require_linux()
    if action not in _ACTIONS:
        raise SysAppError("Invalid action")
    if app_id in SERVER_APPS:
        units = SERVER_APPS[app_id]["units"]
        if not units:
            raise SysAppError("This runs inside Apache — restart Apache instead")
        if action == "start":
            cmds = [["systemctl", "enable", "--now", *units]]
        else:
            cmds = [["systemctl", action, *units]]
        for cmd in cmds:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if out.returncode != 0:
                raise SysAppError(out.stderr.strip() or f"systemctl {action} failed")
        return {"ok": True, "service": " ".join(units), "action": action}
    _app(app_id)
    _refuse_external(app_id)
    svc = _service(app_id)
    if not svc:
        raise SysAppError("This application has no service (is it installed?)")
    if action in ("start", "restart"):
        _check_port80(app_id, switch, port)
    cmds = [["systemctl", action, svc]]
    if action == "start":
        cmds.append(["systemctl", "enable", svc])  # a switched-to server should survive a reboot
        if CATALOG[app_id]["group"] == "web":
            # Only one can have a port. Left enabled, another on the same port would race this one for it at every boot.
            for other in WEB_SERVERS:
                if other != app_id and _http_port(other) == _http_port(app_id) and _dpkg_status([CATALOG[other]["pkg"]]).get(CATALOG[other]["pkg"]):
                    subprocess.run(["systemctl", "disable", CATALOG[other]["service"]], capture_output=True, text=True, timeout=60)
    for cmd in cmds:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if out.returncode != 0:
            raise SysAppError(out.stderr.strip() or f"systemctl {action} {svc} failed")
    global _web_cache
    _web_cache = (0.0, None)
    return {"ok": True, "service": svc, "action": action}
