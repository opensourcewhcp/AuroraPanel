"""The ports Nginx, Lighttpd and Caddy answer on, so more than one web server can run on the same machine.

Apache keeps its own setting (apacheport.py): it serves the panel's websites. The other three default to
80 (and 443 for https) like any web server, and can be moved: the panel rewrites the port in the files that
server reads, checks the result with the server's own config test, opens the firewall and restarts it. If
the server refuses the new files, everything is put back.

    nginx     `listen` lines in nginx.conf, sites-available and conf.d (the panel's Nginx sites included)
    lighttpd  server.port in lighttpd.conf
    caddy     http_port / https_port in the Caddyfile's global options, and the stock `:80` site
"""
from __future__ import annotations

import platform
import re
import shutil
import socket
import subprocess
from pathlib import Path

from . import config, problems

IS_LINUX = platform.system() == "Linux"
APPS = ("nginx", "lighttpd", "caddy", "openlitespeed")
DEFAULTS = {"http": 80, "https": 443}
CANDIDATES = {"http": (8081, 8080, 8000, 8880, 9080, 8082, 8090), "https": (8443, 8444, 9443, 4443, 10443)}
PANEL_PORT = 8088
NGINX_DIR = Path("/etc/nginx")
LIGHTTPD_CONF = Path("/etc/lighttpd/lighttpd.conf")
CADDYFILE = Path("/etc/caddy/Caddyfile")
UNITS = {"nginx": "nginx", "lighttpd": "lighttpd", "caddy": "caddy", "openlitespeed": "lshttpd"}
OLS_CONF = Path("/usr/local/lsws/conf/httpd_config.conf")
_OLS_LISTENER = re.compile(r"(?ms)^[ \t]*listener[ \t]+\S+[ \t]*\{(.*?)^[ \t]*\}")
_OLS_ADDR = re.compile(r"(?m)^([ \t]*address[ \t]+\S*:)(\d+)[ \t]*$")
_LISTEN = re.compile(r"(?m)^(\s*listen\s+(?:[^\s;]*:)?)(\d+)(?=[\s;])")
_REDIRECT = re.compile(r"https://\$host(?::\d+)?\$request_uri")
_LIGHTTPD_PORT = re.compile(r"(?m)^[ \t]*server\.port[ \t]*=[ \t]*(\d+)[ \t]*$")
_CADDY_GLOBAL = re.compile(r"\A((?:[ \t]*(?:#[^\n]*)?\n)*)\{[ \t]*\n(.*?)^\}[ \t]*\n?", re.S | re.M)


class PortError(RuntimeError):
    pass


# --------------------------------------------------------------------------- reading
def _saved() -> dict:
    d = config.load_config().get("web_ports")
    return d if isinstance(d, dict) else {}


def _port(v, default: int) -> int:
    try:
        p = int(v)
    except (TypeError, ValueError):
        return default
    return p if 1 <= p <= 65535 else default


def ports(app: str) -> dict:
    """{"http": n, "https": n} for any of the four web servers."""
    if app == "apache":
        from . import apacheport
        return {"http": apacheport.get_port(), "https": DEFAULTS["https"]}
    s = _saved().get(app) or {}
    out = {k: _port(s.get(k), d) for k, d in DEFAULTS.items()}
    if app == "openlitespeed":  # the file is what counts: a fresh install listens on 8088, this panel's own port
        try:
            out.update(ols_ports(OLS_CONF.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            pass
    if app == "lighttpd":  # its settings form writes the file too, so the file is what counts
        try:
            m = _LIGHTTPD_PORT.search(LIGHTTPD_CONF.read_text(encoding="utf-8", errors="replace"))
            if m:
                out["http"] = _port(m.group(1), out["http"])
        except OSError:
            pass
    return out


def ols_ports(text: str) -> dict:
    """The ports of OpenLiteSpeed's listeners: the first plain one is http, the first secure one https."""
    out = {}
    for m in _OLS_LISTENER.finditer(text or ""):
        addr = _OLS_ADDR.search(m.group(1))
        if not addr:
            continue
        kind = "https" if re.search(r"(?m)^[ \t]*secure[ \t]+1[ \t]*$", m.group(1)) else "http"
        out.setdefault(kind, int(addr.group(2)))
    return out


def http_port(app: str) -> int:
    return ports(app)["http"]


def https_port(app: str) -> int:
    return ports(app)["https"]


def free(port: int) -> bool:
    """Nothing is listening on that port right now."""
    for family, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        try:
            s = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((addr, port))
        except OSError as exc:
            if getattr(exc, "errno", None) in (98, 10048, 13, 10013):  # in use (or not ours to take)
                return False
        finally:
            s.close()
    return True


def _claimed(skip: str = "") -> dict[int, str]:
    """Ports the other web servers are set to, whether they run right now or not."""
    out: dict[int, str] = {PANEL_PORT: "this panel"}
    for app in ("apache", *APPS):
        if app != skip:
            out.setdefault(ports(app)["http"], app)
    return out


def suggest(kind: str = "http", skip: str = "", avoid: tuple = ()) -> int:
    claimed = _claimed(skip)
    for c in CANDIDATES[kind]:
        if c not in claimed and c not in avoid and free(c):
            return c
    return CANDIDATES[kind][0]


def _validate(port, label: str) -> int:
    try:
        p = int(port)
    except (TypeError, ValueError):
        raise PortError(f"{label}: enter a port number")
    if not 1 <= p <= 65535:
        raise PortError(f"{label}: between 1 and 65535")
    if p == PANEL_PORT:
        raise PortError(f"{PANEL_PORT} is this panel's own port")
    return p


# --------------------------------------------------------------------------- Caddy's global options
def caddy_global(text: str) -> dict[str, str]:
    """The one-line options in the Caddyfile's global block (the first { ... } of the file)."""
    m = _CADDY_GLOBAL.match(text or "")
    out: dict[str, str] = {}
    if not m:
        return out
    depth = 0
    for line in m.group(2).splitlines():
        s = line.split("#", 1)[0].strip()
        if depth == 0 and s and not s.endswith("{") and s != "}":
            key, _, val = s.partition(" ")
            out[key] = val.strip()
        depth += s.count("{") - s.count("}")
    return out


def caddy_set_global(text: str, changes: dict[str, str | None]) -> str:
    """Set (or with None, remove) one-line global options, keeping everything else in the block."""
    text = text or ""
    m = _CADDY_GLOBAL.match(text)
    body = m.group(2).splitlines() if m else []
    kept, depth = [], 0
    for line in body:
        s = line.split("#", 1)[0].strip()
        key = s.partition(" ")[0]
        if not (depth == 0 and key in changes and not s.endswith("{")):
            kept.append(line)
        depth += s.count("{") - s.count("}")
    kept += [f"\t{k} {v}" for k, v in changes.items() if v is not None]
    block = "{\n" + "\n".join(kept) + "\n}\n" if kept else ""
    if m:
        rest = text[m.end():]
        return m.group(1) + block + (rest if block or not rest.startswith("\n") else rest[1:])
    return (block + "\n" + text) if block else text


# --------------------------------------------------------------------------- writing
def _nginx_files() -> list[Path]:
    out = [NGINX_DIR / "nginx.conf"]
    for folder, pattern in (("sites-available", "*"), ("conf.d", "*.conf"), ("conf.d", "*.conf.off")):
        d = NGINX_DIR / folder
        if d.is_dir():
            out += sorted(p for p in d.glob(pattern) if p.is_file())
    return [p for p in out if p.exists()]


def _rewrite(app: str, path: Path, text: str, old: dict, new: dict) -> str:
    if app == "nginx":
        swap = {old[k]: new[k] for k in DEFAULTS if old[k] != new[k]}
        text = _LISTEN.sub(lambda m: m.group(1) + str(swap.get(int(m.group(2)), m.group(2))), text)
        if path.name.startswith("aurora-site-"):
            text = _REDIRECT.sub("https://$host" + ("" if new["https"] == 443 else f":{new['https']}") + "$request_uri", text)
        return text
    if app == "openlitespeed":
        swap = {old[k]: new[k] for k in DEFAULTS if old[k] != new[k]}
        return _OLS_ADDR.sub(lambda m: m.group(1) + str(swap.get(int(m.group(2)), m.group(2))), text)
    if app == "lighttpd":
        line = f"server.port = {new['http']}"
        return _LIGHTTPD_PORT.sub(line, text, count=1) if _LIGHTTPD_PORT.search(text) else text.rstrip("\n") + f"\n{line}\n"
    text = caddy_set_global(text, {"http_port": None if new["http"] == 80 else str(new["http"]),
                                   "https_port": None if new["https"] == 443 else str(new["https"])})
    return re.sub(rf"(?m)^:{old['http']}(?=[ \t]*\{{)", f":{new['http']}", text)


def _check_cmd(app: str) -> list[str] | None:
    cmd = {"nginx": ["nginx", "-t"], "lighttpd": ["lighttpd", "-tt", "-f", str(LIGHTTPD_CONF)],
           "caddy": ["caddy", "validate", "--adapter", "caddyfile", "--config", str(CADDYFILE)]}.get(app)
    return cmd if cmd and shutil.which(cmd[0]) else None   # OpenLiteSpeed has no check of its own: its start is the check


def _active(unit: str) -> bool:
    return subprocess.run(["systemctl", "is-active", "--quiet", unit], capture_output=True).returncode == 0


def set_ports(app: str, http=None, https=None, restart: bool = True) -> dict:
    """Move a web server to other ports. `https="auto"` keeps 443 when it is free and picks another when it isn't."""
    if app not in APPS:
        raise PortError("Unknown web server")
    old = ports(app)
    new = dict(old)
    if http is not None:
        new["http"] = _validate(http, "HTTP port")
    if https == "auto":
        if not (free(old["https"]) or (IS_LINUX and _active(UNITS[app]))):
            new["https"] = suggest("https", avoid=(new["http"],))
    elif https is not None and app != "lighttpd":
        new["https"] = _validate(https, "HTTPS port")
    if new["http"] == new["https"]:
        raise PortError("HTTP and HTTPS need two different ports")
    for kind in DEFAULTS:
        if new[kind] == old[kind]:
            continue
        if new[kind] != old["http"] and new[kind] != old["https"] and not free(new[kind]):
            raise PortError(f"Port {new[kind]} is already in use on this server")
    files = _nginx_files() if app == "nginx" else [LIGHTTPD_CONF] if app == "lighttpd" else [OLS_CONF] if app == "openlitespeed" else [CADDYFILE]
    backups: dict[Path, str] = {}
    changed: list[str] = []

    def restore():
        for f, txt in backups.items():
            try:
                f.write_text(txt, encoding="utf-8")
            except OSError:
                pass

    def remember(values: dict):
        cfg = config.load_config()
        saved = cfg.get("web_ports") if isinstance(cfg.get("web_ports"), dict) else {}
        saved[app] = values
        cfg["web_ports"] = saved
        config.save_config(cfg)

    unit = UNITS[app]
    try:
        if IS_LINUX and new != old:
            for f in files:
                if not f.exists():
                    continue
                txt = f.read_text(encoding="utf-8", errors="replace")
                t2 = _rewrite(app, f, txt, old, new)
                if t2 != txt:
                    backups[f] = txt
                    f.write_text(t2, encoding="utf-8")
                    changed.append(str(f))
            cmd = _check_cmd(app)
            if changed and cmd:
                t = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                if t.returncode != 0:
                    raise PortError("The server rejected the new port, nothing was changed:\n" + (t.stderr or t.stdout).strip()[-500:])
        remember(new)
        if IS_LINUX:
            extra = [f"{new[k]}/tcp" for k in DEFAULTS if new[k] != DEFAULTS[k] and not (k == "https" and app == "lighttpd")]
            if extra:
                try:
                    from . import firewall
                    # firewalld is handled by open_ports; with ufw switched on the port needs its own allow rule
                    if not firewall.open_ports(*extra) and firewall.available() and not firewall._firewalld() and firewall.status().get("active"):
                        for p in extra:
                            firewall.add_rule("allow", p.split("/")[0], "tcp")
                except Exception as quiet_exc:
                    problems.quiet(quiet_exc)
            if restart and changed and _active(unit):
                r = subprocess.run(["systemctl", "restart", unit], capture_output=True, text=True, timeout=90)
                if r.returncode != 0 or not _active(unit):
                    raise PortError("The server didn't start on the new port, so it was put back:\n" + (r.stderr or r.stdout).strip()[-300:])
        return {"ok": True, "app": app, **new, "changed": changed}
    except Exception:
        restore()
        remember(old)
        if IS_LINUX and restart and changed and shutil.which("systemctl"):
            subprocess.run(["systemctl", "restart", unit], capture_output=True, text=True, timeout=90)
        raise
