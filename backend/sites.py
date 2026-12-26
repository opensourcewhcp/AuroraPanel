"""Domains → per-site settings (cPanel "Manage the Domain").

Each Aurora-managed site is one Apache conf in sites-available, regenerated from
a settings dict that is embedded in the file itself as a JSON comment:

    # aurora-settings: {"server_name": "...", ...}

Existing hand-written sites are *adopted*: their settings are inferred from the
conf, and on first save the original is kept as <conf>.aurora-bak.

Every write is checked with `apache2ctl configtest`; a failing config is rolled
back so a bad setting can never take Apache down.
"""
from __future__ import annotations

import ipaddress
import json
import platform
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import distro
from . import jobs, sslcerts
from . import problems

IS_LINUX = platform.system() == "Linux"
APACHE = Path("/etc/apache2")
AVAIL = APACHE / "sites-available"
ENABLED = APACHE / "sites-enabled"
SSL_DIR = APACHE / "ssl" / "aurora"
LE_LIVE = Path("/etc/letsencrypt/live")
DEFAULT_DOCROOT_BASE = Path("/var/www")
SYSTEM_CONFS = {"000-default.conf", "default-ssl.conf"}
MARK = "# aurora-settings:"
_SSL_MODE = re.compile(r"(?m)^# aurora-ssl-mode: (selfsigned|custom)\n?")
_CX_BEGIN, _CX_END = "# aurora-custom begin", "# aurora-custom end"
_CX_BLOCK = re.compile(rf"\n[ \t]*{re.escape(_CX_BEGIN)}.*?{re.escape(_CX_END)}[ \t]*", re.S)
_HOST = re.compile(r"^(?=.{1,253}$)(\*\.)?([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")

DEFAULTS = {
    "server_name": "", "aliases": [], "docroot": "", "enabled": True,
    "www": "none",                       # none | force_www | force_bare
    "ssl": "none",                       # none | selfsigned | letsencrypt | custom
    "cert": "", "key": "", "chain": "",
    "force_https": False, "hsts": False,
    "redirect_url": "", "redirect_code": 301,
    "indexes": False, "allow_override": True,
    "gzip": True, "cache_static": False, "security_headers": True,
    "maintenance": False, "custom": "",
    "php_pool": "",                      # isolated: PHP runs in this PHP-FPM pool (Security → Site Isolation)
}


class SiteError(RuntimeError):
    pass


def _require():
    # The folder too: on Fedora and Red Hat the apache2ctl command is the panel's own and is there without Apache.
    if not (IS_LINUX and shutil.which("apache2ctl") and AVAIL.is_dir()):
        raise SiteError("Apache is not available on this host")


def _run(argv, timeout=30):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


# --------------------------------------------------------------------------- #
# Reading existing confs
# --------------------------------------------------------------------------- #
def _blocks(text: str) -> list[dict]:
    """Split a conf into VirtualHost blocks with the directives we care about."""
    out = []
    for m in re.finditer(r"<VirtualHost\s+([^>]+)>(.*?)</VirtualHost>", text, re.S | re.I):
        addr, body = m.group(1), m.group(2)
        port = (re.search(r":(\d+)", addr) or [None, "80"])[1]

        def d(name):
            mm = re.search(rf"(?im)^\s*{name}\s+(.+?)\s*$", body)
            return mm.group(1).strip().strip('"') if mm else None
        out.append({
            "port": int(port), "server_name": d("ServerName"),
            "aliases": " ".join(re.findall(r"(?im)^\s*ServerAlias\s+(.+?)\s*$", body)).split(),
            "docroot": d("DocumentRoot"), "ssl": bool(re.search(r"(?im)^\s*SSLEngine\s+on", body)),
            "cert": d("SSLCertificateFile"), "key": d("SSLCertificateKeyFile"), "chain": d("SSLCertificateChainFile"),
            "https_redirect": bool(re.search(r"(?im)^\s*(RewriteRule\s+\S+\s+https://|Redirect\s+(permanent|301)?\s*/\s+https://)", body)),
            "redirect": re.search(r"(?im)^\s*Redirect\s+(301|302|permanent|temp)?\s*/\s+(\S+)", body),
            "indexes": bool(re.search(r"(?im)^\s*Options\s+.*(?<![-\w])\+?Indexes", body)),
            "allow_override": bool(re.search(r"(?im)^\s*AllowOverride\s+All", body)),
            "hsts": "Strict-Transport-Security" in body,
        })
    return out


def _settings_from_conf(path: Path) -> dict:
    text = path.read_text(errors="replace")
    for line in text.splitlines()[:5]:
        if line.startswith(MARK):
            try:
                return {**DEFAULTS, **json.loads(line[len(MARK):]), "_managed": True}
            except ValueError:
                break
    blocks = _blocks(text)
    if not blocks:
        raise SiteError(f"No VirtualHost found in {path.name}")
    http = next((b for b in blocks if not b["ssl"]), None)
    https = next((b for b in blocks if b["ssl"]), None)
    main = https or http
    s = dict(DEFAULTS)
    s.update(server_name=(main["server_name"] or path.stem), aliases=main["aliases"],
             docroot=main["docroot"] or "", indexes=main["indexes"], allow_override=main["allow_override"],
             gzip=False, security_headers=False, hsts=bool(https and https["hsts"]))
    if https:
        le = str(LE_LIVE) in (https["cert"] or "")
        own = (https["cert"] or "") == str(SSL_DIR / f"{_slug(s['server_name'])}.crt")
        picked = _SSL_MODE.search(text)  # the choice made in the panel wins over guessing from the path
        s.update(ssl=picked.group(1) if picked else "letsencrypt" if le else "selfsigned" if own else "custom",
                 cert=https["cert"] or "", key=https["key"] or "", chain=https["chain"] or "")
    if http and http["https_redirect"]:
        s["force_https"] = True
    elif main["redirect"] and not main["redirect"].group(2).startswith("https://%{"):
        code = main["redirect"].group(1) or "302"
        s.update(redirect_url=main["redirect"].group(2), redirect_code=301 if code in ("301", "permanent") else 302)
    m = _CX_BLOCK.search(text)
    if m:  # built-in sites keep panel-added directives in a marked block
        s["custom"] = "\n".join(l[4:] if l.startswith("    ") else l.strip()
                                for l in m.group(0).strip().splitlines()[1:-1])
    s["_managed"] = False
    return s


def _conf_for(name: str) -> Path | None:
    # System sites are addressed by conf file: 000-default and default-ssl often share one ServerName.
    # The path is built from the constant, never from the request string.
    for known in SYSTEM_CONFS:
        if known == name and (AVAIL / known).is_file():
            return AVAIL / known
    name = name.lower()
    for f in sorted(AVAIL.glob("*.conf")):
        try:
            for b in _blocks(f.read_text(errors="replace")):
                if (b["server_name"] or "").lower() == name:
                    return f
        except OSError:
            continue
    # Confs without a ServerName (stock default-ssl.conf) are listed under their file stem.
    for f in sorted(AVAIL.glob("*.conf")):
        try:
            if f.stem.lower() == name and _settings_from_conf(f)["server_name"].lower() == name:
                return f
        except (SiteError, OSError):
            continue
    return None


def _cert_info(s: dict) -> dict | None:
    path = s.get("cert")
    if s.get("ssl") == "selfsigned":
        path = str(SSL_DIR / f"{_slug(s['server_name'])}.crt")
    elif s.get("ssl") == "letsencrypt":
        path = str(LE_LIVE / s["server_name"] / "fullchain.pem")
    if not path or not Path(path).exists():
        return None
    return sslcerts._inspect(Path(path))


HTTPS_FIRST_LINK = "000-default-ssl.conf"   # the built-in https site's link, named so Apache loads it first


def _link_path(conf_name: str) -> Path:
    """Where the enabled link of a conf lives. The built-in https site is linked as 000-default-ssl.conf
    so it stays the default for port 443: a request without a server name (by IP address) then gets the
    built-in site instead of whichever named site sorts first, which Apache would answer with 421."""
    if conf_name == "default-ssl.conf":
        first = ENABLED / HTTPS_FIRST_LINK
        if first.exists() or not (ENABLED / conf_name).exists():
            return first
    return ENABLED / conf_name


def _enabled(conf_name: str) -> bool:
    return _link_path(conf_name).exists() or (ENABLED / conf_name).exists()


def ensure_https_first() -> bool:
    """Move the built-in https site's link to 000-default-ssl.conf (a2ensite names it default-ssl.conf).
    Returns True when the layout changed. Apache is asked first; a refusal puts the old link back."""
    old = ENABLED / "default-ssl.conf"
    new = ENABLED / HTTPS_FIRST_LINK
    if not (old.exists() or old.is_symlink()) or new.exists():
        return False
    if old.is_symlink():
        target = os.readlink(old)
        new.symlink_to(target)
        old.unlink()
    else:
        old.rename(new)   # a hand-edited copy keeps its text, only the name changes
    test = _run(["apache2ctl", "configtest"])
    if test.returncode != 0:
        if new.is_symlink():
            new.unlink(missing_ok=True)
            old.symlink_to(target)
        else:
            new.rename(old)
        return False
    if _run(["systemctl", "reload", "apache2"]).returncode != 0:
        _run(["systemctl", "restart", "apache2"])
    return True


def _live_path(conf_name: str) -> Path | None:
    """A hand-copied regular file in sites-enabled for this conf (under either name), or None."""
    names = [HTTPS_FIRST_LINK, conf_name] if conf_name == "default-ssl.conf" else [conf_name]
    for n in names:
        e = ENABLED / n
        if e.exists() and not e.is_symlink():
            return e
    return None


def _hand_copy(conf: Path) -> bool:
    """True when sites-enabled/<conf> is a regular file (someone copied and edited it there) instead of
    the link a2ensite makes. Apache loads it fine, but a2ensite/a2dissite can't manage it."""
    return _live_path(conf.name) is not None


def _live_conf(conf: Path) -> Path:
    """The file Apache actually loads: a hand-copied regular file in sites-enabled wins over sites-available."""
    return _live_path(conf.name) or conf


def _has_http(conf: Path) -> bool:
    try:
        return any(b["port"] == 80 for b in _blocks(_live_conf(conf).read_text(errors="replace")))
    except OSError:
        return False


def _dir_has_index(docroot: str) -> bool | None:
    """Whether the document root has an index page (None: no folder to look in)."""
    try:
        d = Path(docroot or "")
        if not docroot or not d.is_dir():
            return None
        return any((d / f).is_file() for f in _INDEX_FILES)
    except OSError:
        return None


def _server_state() -> dict:
    """The sites listed here are Apache's. If Apache isn't running, nothing is serving them, whatever else holds port 80."""
    from . import sysapps
    try:
        return {"apache_active": bool(sysapps._active(["apache2"]).get("apache2")), "other": sysapps._running_web_server("apache")}
    except (OSError, subprocess.SubprocessError, KeyError):
        return {"apache_active": True, "other": None}  # can't tell: no warning rather than a wrong one


def list_sites() -> dict:
    if not (IS_LINUX and AVAIL.exists()):
        return {"supported": False, "sites": []}
    sites = []
    for f in sorted(AVAIL.glob("*.conf")):
        if f.name.startswith("aurora-docker-"):
            continue  # a Docker app's HTTPS front (own port, no ServerName): managed on the Docker page
        system = f.name in SYSTEM_CONFS
        try:
            s = _settings_from_conf(_live_conf(f) if system else f)
        except (SiteError, OSError):
            continue
        cert = _cert_info(s) if s["ssl"] != "none" else None
        if system:  # what visitors really get: apache2.conf and the folder's .htaccess count too
            try:
                s["indexes"] = _file_list_state(f)["on"]
            except (SiteError, OSError):
                pass
        sites.append({
            "server_name": s["server_name"], "aliases": s["aliases"], "docroot": s["docroot"],
            "conf": f.name, "enabled": _enabled(f.name), "managed": s["_managed"],
            "system": system, "ssl": s["ssl"], "force_https": s["force_https"],
            "has_http": _has_http(f) if system else True, "hand_copy": system and _hand_copy(f),
            "redirect_url": s["redirect_url"], "maintenance": s["maintenance"],
            "indexes": s["indexes"], "has_index": _dir_has_index(s["docroot"]),
            "cert_expires": cert.get("expires") if cert else None,
            "cert_self_signed": cert.get("self_signed") if cert else None,
        })
    # The http built-in site gets its https from default-ssl: show that on its row.
    https = next((x for x in sites if x["conf"] == "default-ssl.conf" and x["enabled"]), None)
    for x in sites:
        if x["system"] and x["has_http"] and https:
            x["https_via"] = {"ssl": https["ssl"], "cert_expires": https["cert_expires"]}
            if x["force_https"] and x["docroot"] == https["docroot"]:
                # Port 80 only redirects: what visitors get is the https site's file list, on both rows.
                x["indexes"] = https["indexes"]
                x["indexes_linked"] = https["indexes_linked"] = True
    from . import catchall
    try:
        bare = catchall.status()
    except OSError:
        bare = {"supported": False}
    return {"supported": True, "sites": sites, "certbot": bool(shutil.which("certbot")), "server": _server_state(), "bare": bare}


def _builtin_https() -> dict | None:
    """The built-in https site (default-ssl) — it serves https for the http built-in site's address."""
    conf = AVAIL / "default-ssl.conf"
    if not conf.is_file():
        return None
    try:
        s = _settings_from_conf(_live_conf(conf))
    except (SiteError, OSError):
        return None
    enabled = _enabled(conf.name)
    ssl = s["ssl"] if enabled else "none"
    return {"conf": conf.name, "enabled": enabled, "ssl": ssl, "cert": s["cert"], "key": s["key"], "chain": s["chain"],
            "cert_info": _cert_info(s) if ssl != "none" else None}


def get_site(name: str) -> dict:
    _require()
    conf = _conf_for(name)
    if not conf:
        raise SiteError("No site found with that name")
    system = conf.name in SYSTEM_CONFS
    src = _live_conf(conf) if system else conf
    s = _settings_from_conf(src)
    if system:
        try:
            s["indexes"] = _file_list_state(conf)["on"]
        except (SiteError, OSError):
            pass
    cert = _cert_info(s) if s["ssl"] != "none" else None
    has_http = _has_http(conf) if system else True
    return {"settings": {k: v for k, v in s.items() if not k.startswith("_")}, "managed": s["_managed"],
            "conf": conf.name, "system": system, "enabled": _enabled(conf.name),
            "hand_copy": system and _hand_copy(conf), "has_http": has_http, "https": _builtin_https() if system and has_http else None,
            "cert": cert, "certbot": bool(shutil.which("certbot")),
            "le_available": (LE_LIVE / s["server_name"] / "fullchain.pem").exists(),
            "config_text": src.read_text(errors="replace")[:30000]}


# --------------------------------------------------------------------------- #
# Validation + rendering
# --------------------------------------------------------------------------- #
def _slug(name: str) -> str:
    return name.lower().replace("*", "wildcard")


def _is_ip(name: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(name), ipaddress.IPv4Address)
    except ValueError:
        return False


def _clean(settings: dict) -> dict:
    s = {**DEFAULTS, **{k: v for k, v in (settings or {}).items() if k in DEFAULTS}}
    s["server_name"] = (s["server_name"] or "").strip().lower()
    ip = _is_ip(s["server_name"])
    if not (ip or _HOST.match(s["server_name"])):
        raise SiteError("Enter a valid domain or IPv4 address, e.g. example.com or 192.168.0.100")
    if ip:
        if s["www"] != "none":
            raise SiteError("www handling doesn't apply to an IP address")
        if s["ssl"] == "letsencrypt":
            raise SiteError("Let's Encrypt can't issue certificates for an IP — use self-signed instead")
    aliases = []
    for a in s["aliases"] or []:
        a = str(a).strip().lower()
        if not a or a == s["server_name"] or a in aliases:
            continue
        if not (_HOST.match(a) or _is_ip(a)):
            raise SiteError(f"Invalid alias: {a}")
        aliases.append(a)
    bare = s["server_name"][4:] if s["server_name"].startswith("www.") else s["server_name"]
    if s["www"] in ("force_www", "force_bare"):
        other = bare if s["server_name"].startswith("www.") else "www." + bare
        if other not in aliases:
            aliases.append(other)
    s["aliases"] = aliases
    if s["www"] not in ("none", "force_www", "force_bare"):
        raise SiteError("Invalid www setting")
    root = (s["docroot"] or "").strip() or str(DEFAULT_DOCROOT_BASE / _slug(s["server_name"]))
    if not root.startswith("/") or ".." in root or any(c in root for c in "\n\"'<>"):
        raise SiteError("Document root must be an absolute path")
    s["docroot"] = root.rstrip("/") or "/"
    if s["ssl"] not in ("none", "selfsigned", "letsencrypt", "custom"):
        raise SiteError("Invalid SSL mode")
    if s["ssl"] == "none" and (s["force_https"] or s["hsts"]):
        raise SiteError("Force HTTPS / HSTS need an SSL certificate — pick one under HTTPS first")
    if s["ssl"] == "letsencrypt" and not (LE_LIVE / s["server_name"] / "fullchain.pem").exists():
        raise SiteError("No Let's Encrypt certificate yet — click “Issue / renew certificate” under HTTPS; "
                        "the site switches to it by itself once it's issued")
    if s["ssl"] == "custom":
        for k in ("cert", "key"):
            p = (s[k] or "").strip()
            if not p or not Path(p).is_file():
                raise SiteError(f"Custom SSL {k} file not found: {p or '(empty)'}")
        if s["chain"] and not Path(s["chain"]).is_file():
            raise SiteError(f"Chain file not found: {s['chain']}")
    url = (s["redirect_url"] or "").strip()
    if url and not re.match(r"^https?://[^\s\"'<>]+$", url):
        raise SiteError("Redirect must be a full http(s):// URL")
    s["redirect_url"] = url
    s["redirect_code"] = 302 if int(s["redirect_code"] or 301) == 302 else 301
    for k in ("enabled", "force_https", "hsts", "indexes", "allow_override", "gzip", "cache_static", "security_headers", "maintenance"):
        s[k] = bool(s[k])
    custom = s["custom"] or ""
    if re.search(r"(?i)</?\s*VirtualHost", custom):
        raise SiteError("Custom directives can't open or close a VirtualHost")
    s["custom"] = custom.strip()[:8000]
    pool = str(s.get("php_pool") or "")
    if pool and not re.fullmatch(r"aurora-[a-z0-9-]{1,48}", pool):
        raise SiteError("Invalid PHP pool")
    s["php_pool"] = pool
    return s


def _ssl_paths(s: dict) -> tuple[str, str, str]:
    if s["ssl"] == "selfsigned":
        return str(SSL_DIR / f"{_slug(s['server_name'])}.crt"), str(SSL_DIR / f"{_slug(s['server_name'])}.key"), ""
    if s["ssl"] == "letsencrypt":
        d = LE_LIVE / s["server_name"]
        return str(d / "fullchain.pem"), str(d / "privkey.pem"), ""
    return s["cert"], s["key"], s["chain"]


_MAINT = ('"<!doctype html><title>Maintenance</title><body style=\'font-family:system-ui;background:#0b0a0a;'
          'color:#f4efeb;display:grid;place-items:center;height:100vh;margin:0\'><div style=\'text-align:center\'>'
          '<h1>Be right back</h1><p>We are doing some maintenance. Please check again soon.</p></div>"')


def _content(s: dict, scheme: str) -> list[str]:
    name, root, esc = s["server_name"], s["docroot"], re.escape(s["server_name"])
    # Isolated sites share Apache (www-data), which is in every site user's group.
    # SymLinksIfOwnerMatch stops a site symlinking to another site's files or /etc/shadow:
    # Apache follows a symlink only when the link and its target have the same owner.
    sym = "+SymLinksIfOwnerMatch" if s.get("php_pool") else "+FollowSymLinks"
    L = [f"    <Directory {root}>",
         f"        Options {'+' if s['indexes'] else '-'}Indexes {sym}",
         f"        AllowOverride {'All' if s['allow_override'] else 'None'}",
         "        Require all granted",
         "    </Directory>"]
    rw = []
    bare = name[4:] if name.startswith("www.") else name
    if s["www"] == "force_www":
        rw += [f"    RewriteCond %{{HTTP_HOST}} ^{re.escape(bare)}$ [NC]",
               f"    RewriteRule ^ {scheme}://www.{bare}%{{REQUEST_URI}} [R=301,L]"]
    elif s["www"] == "force_bare":
        rw += [f"    RewriteCond %{{HTTP_HOST}} ^www\\.{re.escape(bare)}$ [NC]",
               f"    RewriteRule ^ {scheme}://{bare}%{{REQUEST_URI}} [R=301,L]"]
    if s["maintenance"]:
        rw += ["    RewriteCond %{REQUEST_URI} !^/\\.well-known/",
               "    RewriteRule ^ - [R=503,L]"]
        L.append(f"    ErrorDocument 503 {_MAINT}")
    if rw:
        L += ["    RewriteEngine On"] + rw
    if s["redirect_url"]:
        L.append(f"    Redirect {s['redirect_code']} / {s['redirect_url']}")
    if s["gzip"]:
        L += ["    <IfModule mod_deflate.c>",
              "        AddOutputFilterByType DEFLATE text/html text/plain text/css text/xml application/xml application/javascript application/json image/svg+xml",
              "    </IfModule>"]
    if s["cache_static"]:
        L += ["    <IfModule mod_expires.c>", "        ExpiresActive On",
              '        ExpiresByType image/* "access plus 1 month"',
              '        ExpiresByType font/* "access plus 1 month"',
              '        ExpiresByType text/css "access plus 1 week"',
              '        ExpiresByType application/javascript "access plus 1 week"',
              "    </IfModule>"]
    if s["security_headers"]:
        L += ["    <IfModule mod_headers.c>",
              '        Header always set X-Frame-Options "SAMEORIGIN"',
              '        Header always set X-Content-Type-Options "nosniff"',
              '        Header always set Referrer-Policy "strict-origin-when-cross-origin"',
              "        Header always setifempty Content-Security-Policy \"frame-ancestors 'self'\"",
              "    </IfModule>"]
    if scheme == "https" and s["hsts"]:
        L += ['    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"']
    slug = _slug(name)
    L += [f"    ErrorLog ${{APACHE_LOG_DIR}}/{slug}-error.log",
          f"    CustomLog ${{APACHE_LOG_DIR}}/{slug}-access.log combined"]
    if s.get("php_pool"):
        # Isolated: PHP runs as the site's own user in its PHP-FPM pool (overrides mod_php for this site).
        L += ['    <FilesMatch "\\.(php|phtml|phar)$">',
              f'        SetHandler "proxy:unix:/run/php/{s["php_pool"]}.sock|fcgi://localhost"',
              "    </FilesMatch>"]
    if s["custom"]:
        L += ["    # --- custom directives ---"] + ["    " + ln for ln in s["custom"].splitlines()]
    return L


def render(s: dict) -> str:
    from . import apacheport
    port = apacheport.get_port()  # Apache's plain-http port, 80 unless the admin moved it (Software → Apache)
    head = [f"<VirtualHost *:{port}>", f"    ServerName {s['server_name']}"]
    if s["aliases"]:
        head.append(f"    ServerAlias {' '.join(s['aliases'])}")
    head.append(f"    DocumentRoot {s['docroot']}")
    out = ["# Managed by AuroraPanel — change it in Domains → Manage; manual edits get overwritten.",
           MARK + " " + json.dumps(s, separators=(",", ":")), ""]
    if s["force_https"] and s["ssl"] != "none":
        out += head + [f"    <Directory {s['docroot']}>", "        Require all granted", "    </Directory>",
                       "    RewriteEngine On",
                       "    RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/",
                       "    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]",
                       "</VirtualHost>"]
    else:
        out += head + _content(s, "http") + ["</VirtualHost>"]
    if s["ssl"] != "none":
        cert, key, chain = _ssl_paths(s)
        out += ["", "<IfModule mod_ssl.c>", head[0].replace(f":{port}>", ":443>")] + head[1:] + [
            "    SSLEngine on", f"    SSLCertificateFile {cert}", f"    SSLCertificateKeyFile {key}"]
        if chain:
            out.append(f"    SSLCertificateChainFile {chain}")
        out += _content(s, "https") + ["</VirtualHost>", "</IfModule>"]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #
def _ensure_selfsigned(s: dict, force: bool = False) -> None:
    crt, key, _ = _ssl_paths(s)
    if Path(crt).exists() and Path(key).exists() and not force:
        return
    SSL_DIR.mkdir(parents=True, exist_ok=True)
    san = ",".join(f"{'IP' if _is_ip(n) else 'DNS'}:{n}" for n in [s["server_name"], *s["aliases"]])
    r = _run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "825",
              "-keyout", key, "-out", crt, "-subj", f"/CN={s['server_name']}", "-addext", f"subjectAltName={san}",
              "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth"], 60)
    if r.returncode != 0:
        raise SiteError(r.stderr.strip() or "openssl failed")
    Path(key).chmod(0o600)


def regenerate_selfsigned(name: str) -> dict:
    """Make a fresh self-signed certificate (new key, new dates, current names) for a site that uses one.
    The old files are put back if Apache rejects the new ones."""
    _require()
    conf = _conf_for(name)
    if not conf:
        raise SiteError("No site found with that name")
    if conf.name in SYSTEM_CONFS:
        if _has_http(conf):
            conf = AVAIL / "default-ssl.conf"
        s = _settings_from_conf(_live_conf(conf))
        if s["server_name"] and not (_is_ip(s["server_name"]) or _HOST.match(s["server_name"])):
            s["server_name"] = _local_ip()
    else:
        s = _settings_from_conf(conf)
    s = {**s, "ssl": "selfsigned", "aliases": [a for a in s["aliases"] if _is_ip(a) or _HOST.match(a)]}
    crt, key, _ = _ssl_paths(s)
    if conf.name not in SYSTEM_CONFS and _settings_from_conf(conf)["ssl"] != "selfsigned":
        raise SiteError("This site doesn't use a self-signed certificate")
    if conf.name in SYSTEM_CONFS and (_settings_from_conf(_live_conf(conf))["cert"] or "") != crt:
        raise SiteError("Pick Self-signed and click Apply certificate first — this site uses other certificate files")
    old = {p: Path(p).read_bytes() for p in (crt, key) if Path(p).exists()}
    _ensure_selfsigned(s, force=True)
    test = _run(["apache2ctl", "configtest"])
    if test.returncode != 0:
        for pth, data in old.items():
            Path(pth).write_bytes(data)
        raise SiteError("Apache rejected the new certificate, the old one was kept:\n" + (test.stderr + test.stdout)[:1500])
    if _run(["systemctl", "reload", "apache2"]).returncode != 0:
        _run(["systemctl", "restart", "apache2"])
    return {"ok": True, "cert": crt}


def _needed_mods(s: dict) -> list[str]:
    mods = ["rewrite"]
    if s["ssl"] != "none":
        mods.append("ssl")
    if s["security_headers"] or s["hsts"]:
        mods.append("headers")
    if s["gzip"]:
        mods.append("deflate")
    if s["cache_static"]:
        mods.append("expires")
    if s.get("php_pool"):
        mods.append("proxy_fcgi")
    return mods


def _apply(conf: Path, text: str, enabled: bool, mods: list[str]) -> dict:
    """Write conf, configtest, enable/disable, reload — or roll back."""
    old = conf.read_text() if conf.exists() else None
    for m in mods:
        if not (APACHE / "mods-enabled" / f"{m}.load").exists():
            _run(["a2enmod", "-q", m])
    conf.write_text(text, encoding="utf-8")
    was_enabled = (ENABLED / conf.name).exists()
    if enabled and not was_enabled:
        _run(["a2ensite", "-q", conf.name])
    if not enabled and was_enabled:
        _run(["a2dissite", "-q", conf.name])
    test = _run(["apache2ctl", "configtest"])
    if test.returncode != 0:
        if old is None:
            _run(["a2dissite", "-q", conf.name])
            conf.unlink(missing_ok=True)
        else:
            conf.write_text(old, encoding="utf-8")
            if was_enabled and not (ENABLED / conf.name).exists():
                _run(["a2ensite", "-q", conf.name])
        err = "\n".join(l for l in (test.stderr + test.stdout).splitlines() if "AH00558" not in l).strip()
        raise SiteError("Apache rejected the config, nothing was changed:\n" + err[:1500])
    r = _run(["systemctl", "reload", "apache2"])
    if r.returncode != 0:
        _run(["systemctl", "restart", "apache2"])
    _catchall()
    return {"ok": True}


def _catchall() -> None:
    """The bare address must not show one of the websites: see backend/catchall.py."""
    from . import catchall
    catchall.ensure_quietly()


def _ensure_docroot(s: dict) -> None:
    root = Path(s["docroot"])
    if root.exists():
        return
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.html").write_text(
        f"<!doctype html><meta charset=utf-8><title>{s['server_name']}</title>"
        "<body style='font-family:system-ui;background:#0b0a0a;color:#f4efeb;display:grid;"
        "place-items:center;height:100vh;margin:0'><div style='text-align:center'>"
        f"<h1 style='color:#ff8a33'>{s['server_name']}</h1><p>New site created by AuroraPanel.</p></div>",
        encoding="utf-8")
    _run(["chown", "-R", "www-data:www-data", str(root)])


def create_site(settings: dict) -> dict:
    _require()
    s = _clean(settings)
    conf = _conf_for(s["server_name"])
    if conf and conf.name in SYSTEM_CONFS:
        # This address is Apache's built-in site, and Apache can't have two sites with one name. A folder
        # given with it means "serve this folder at http://<address>/<folder name>" — a folder site.
        sys_root = (_settings_from_conf(_live_conf(conf))["docroot"] or "").rstrip("/")
        raw = ((settings or {}).get("docroot") or "").strip().rstrip("/")
        if not raw or raw == sys_root:
            raise SiteError(f"{s['server_name']} is Apache's built-in site, which already serves {sys_root or '?'} at "
                            f"http://{s['server_name']}/ — open it with Manage to change it. To add a site at "
                            f"http://{s['server_name']}/<name>, enter a folder such as {sys_root or '/var/www/html'}/mysite.")
        r = create_folder_site(Path(raw).name, raw)
        return {**r, "folder_site": True, "server_name": s["server_name"], "docroot": r["path"],
                "url": f"http://{s['server_name']}/{r['name']}/"}
    if conf:
        raise SiteError("A site with that name already exists")
    conf = AVAIL / f"{_slug(s['server_name'])}.conf"
    if conf.exists():
        raise SiteError(f"{conf.name} already exists")
    _ensure_docroot(s)
    if s["ssl"] == "selfsigned":
        _ensure_selfsigned(s)
    _apply(conf, render(s), s["enabled"], _needed_mods(s))
    # A new site is the moment someone uploads PHP: make sure Apache runs it instead of showing it.
    from . import phpserve
    return {"ok": True, "server_name": s["server_name"], "docroot": s["docroot"], "php": phpserve.repair_quietly()}


def save_site(original_name: str, settings: dict) -> dict:
    _require()
    conf = _conf_for(original_name)
    if not conf:
        raise SiteError("No site found with that name")
    if conf.name in SYSTEM_CONFS:
        raise SiteError("System default sites are read-only here")
    if "php_pool" not in (settings or {}):  # an older page that doesn't know isolation must not switch it off
        settings = {**settings, "php_pool": _settings_from_conf(conf).get("php_pool", "")}
    s = _clean(settings)
    if s["server_name"] != original_name.lower() and _conf_for(s["server_name"]):
        raise SiteError("Another site already uses that name")
    managed = _settings_from_conf(conf).get("_managed")
    if not managed:
        bak = conf.with_name(conf.name + ".aurora-bak")
        if not bak.exists():
            shutil.copy2(conf, bak)
    _ensure_docroot(s)
    if s["ssl"] == "selfsigned":
        _ensure_selfsigned(s)
    _apply(conf, render(s), s["enabled"], _needed_mods(s))
    return {"ok": True, "adopted": not managed}


def quick_toggle(name: str, key: str, value: bool) -> dict:
    """List-page switches (Force HTTPS, enabled, maintenance, file list)."""
    if key not in ("force_https", "enabled", "maintenance", "hsts", "indexes"):
        raise SiteError("Unsupported toggle")
    cur = get_site(name)
    if cur["system"]:
        if key == "enabled":
            return _set_system_enabled(AVAIL / cur["conf"], bool(value))
        if key == "force_https":
            return _set_system_force_https(AVAIL / cur["conf"], bool(value))
        if key == "indexes":
            return _set_system_indexes(AVAIL / cur["conf"], bool(value))
        raise SiteError("System default sites can only be enabled/disabled, use Force HTTPS or switch the file list")
    s = cur["settings"]
    if key == "force_https" and value and s["ssl"] == "none":
        s["ssl"] = "selfsigned"   # needs *a* cert; upgrade to Let's Encrypt from Manage
    if key == "hsts" and value and s["ssl"] == "none":
        raise SiteError("Turn on HTTPS for this site first — HSTS only makes sense with a working certificate")
    s[key] = bool(value)
    return save_site(name, s)


def _set_system_enabled(conf: Path, enabled: bool) -> dict:
    """a2ensite/a2dissite a stock conf without touching its contents."""
    link = _link_path(conf.name)
    was_enabled = _enabled(conf.name)
    if enabled == was_enabled:
        return {"ok": True}
    if _live_path(conf.name) is not None:
        # sites-enabled holds a copy that was edited in place (under either name: the built-in https site's may be
        # 000-default-ssl.conf), and a copy can't be switched off. Make it the normal link first: its text stays as
        # Apache serves it and both files are backed up, so switching the site on again brings it back as it was.
        adopt_system_conf(conf.name)
        link = _link_path(conf.name)
    first = conf.name == "default-ssl.conf"
    if enabled:
        if "SSLEngine" in conf.read_text(errors="replace") and not (APACHE / "mods-enabled" / "ssl.load").exists():
            _run(["a2enmod", "-q", "ssl"])
        if first:
            link.symlink_to(f"../sites-available/{conf.name}")
            r = subprocess.CompletedProcess([], 0, "", "")
        else:
            r = _run(["a2ensite", "-q", conf.name])
    else:
        if first:
            for lp in (ENABLED / HTTPS_FIRST_LINK, ENABLED / conf.name):
                if lp.is_symlink():
                    lp.unlink()
            r = subprocess.CompletedProcess([], 0, "", "")
        else:
            r = _run(["a2dissite", "-q", conf.name])
    if r.returncode != 0 or _enabled(conf.name) != enabled:
        raise SiteError((r.stderr + r.stdout).strip() or f"Could not {'enable' if enabled else 'disable'} {conf.name}")
    test = _run(["apache2ctl", "configtest"])
    if test.returncode != 0:
        if first:
            if enabled:
                link.unlink(missing_ok=True)
            else:
                link.symlink_to(f"../sites-available/{conf.name}")
        else:
            _run(["a2dissite" if enabled else "a2ensite", "-q", conf.name])
        err = "\n".join(l for l in (test.stderr + test.stdout).splitlines() if "AH00558" not in l).strip()
        raise SiteError("Apache rejected the config, nothing was changed:\n" + err[:1500])
    r = _run(["systemctl", "reload", "apache2"])
    if r.returncode != 0:
        _run(["systemctl", "restart", "apache2"])
    _catchall()
    return {"ok": True}


_FH_BEGIN, _FH_END = "# aurora-force-https begin", "# aurora-force-https end"
_FH_BLOCK = re.compile(rf"\n[ \t]*{re.escape(_FH_BEGIN)}.*?{re.escape(_FH_END)}[ \t]*", re.S)
SITE_BAK = Path("/var/lib/aurora/site-backups")


def adopt_system_conf(conf_name: str) -> dict:
    """Turn a hand-copied sites-enabled/<conf> (a regular file) back into Apache's normal layout:
    its text becomes sites-available/<conf> and sites-enabled/<conf> a link to it, like a2ensite
    makes. What Apache serves doesn't change by a byte — the live text is the one kept — but the
    site can be turned on and off again. Both originals go to /var/lib/aurora/site-backups."""
    _require()
    if conf_name not in SYSTEM_CONFS:
        raise SiteError("Only the two built-in sites can be fixed this way")
    conf = AVAIL / conf_name
    if not _hand_copy(conf):
        return {"ok": True, "changed": False}
    live = _live_path(conf_name)
    link = _link_path(conf_name)
    ts = int(time.time())
    SITE_BAK.mkdir(parents=True, exist_ok=True)
    text = live.read_text(errors="replace")
    shutil.copy2(live, SITE_BAK / f"{conf_name}.enabled.{ts}")
    old_avail = conf.read_text(errors="replace") if conf.exists() else None
    if old_avail is not None:
        shutil.copy2(conf, SITE_BAK / f"{conf_name}.available.{ts}")
    conf.write_text(text, encoding="utf-8")
    live.unlink()
    link.symlink_to(f"../sites-available/{conf_name}")
    test = _run(["apache2ctl", "configtest"])
    if test.returncode != 0:  # put everything back exactly as it was
        link.unlink(missing_ok=True)
        live.write_text(text, encoding="utf-8")
        if old_avail is None:
            conf.unlink(missing_ok=True)
        else:
            conf.write_text(old_avail, encoding="utf-8")
        err = "\n".join(l for l in (test.stderr + test.stdout).splitlines() if "AH00558" not in l).strip()
        raise SiteError("Apache rejected the config, nothing was changed:\n" + err[:1500])
    if _run(["systemctl", "reload", "apache2"]).returncode != 0:
        _run(["systemctl", "restart", "apache2"])
    return {"ok": True, "changed": True, "backups": [f"{SITE_BAK}/{conf_name}.enabled.{ts}"] + ([f"{SITE_BAK}/{conf_name}.available.{ts}"] if old_avail is not None else [])}


SNAKEOIL = Path("/etc/ssl/certs/ssl-cert-snakeoil.pem")


def _https_first() -> None:
    """Turn on default-ssl (with Debian's self-signed "snakeoil" certificate, made if missing) so https answers."""
    ssl_conf = AVAIL / "default-ssl.conf"
    if not ssl_conf.is_file():
        return
    if "ssl-cert-snakeoil" in ssl_conf.read_text(errors="replace") and not SNAKEOIL.exists():
        if not shutil.which("make-ssl-cert"):
            _run(["apt-get", "install", "-y", "-q", "ssl-cert"])
        _run(["make-ssl-cert", "generate-default-snakeoil", "--force-overwrite"])
    _set_system_enabled(ssl_conf, True)


def _set_system_force_https(conf: Path, on: bool) -> dict:
    """Add/remove a marked redirect inside a stock conf's :80 VirtualHost; the rest of the file is untouched."""
    live = _live_conf(conf)
    text = live.read_text(errors="replace")
    bare = _FH_BLOCK.sub("", text)
    if on:
        from . import apacheport
        hport = apacheport.get_port()
        http = re.search(rf"(?m)^[ \t]*<VirtualHost\s+[^>]*:{hport}\s*>.*?(?=\n[ \t]*</VirtualHost>)", bare, re.S | re.I)
        if not http:
            raise SiteError(f"{conf.name} has no http (port {hport}) part — turn on Force HTTPS on the default (http) site instead")
        if ":443" not in (lambda r: r.stdout + r.stderr)(_run(["apache2ctl", "-S"])):
            # A fresh server serves nothing on 443 yet: turn on Apache's own https site (self-signed until a
            # Let's Encrypt certificate replaces it) instead of sending the owner off to find it.
            _https_first()
            if ":443" not in (lambda r: r.stdout + r.stderr)(_run(["apache2ctl", "-S"])):
                raise SiteError("Nothing is serving HTTPS (port 443) yet, and the built-in https site couldn't be turned on. "
                                "Add a certificate to a site first (Manage → SSL)")
        new = bare[:http.end()] + "\n".join([
            "", f"    {_FH_BEGIN}", "    RewriteEngine On",
            "    RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/",
            "    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]", f"    {_FH_END}"]) + bare[http.end():]
    else:
        if bare == text:
            if any(b["https_redirect"] for b in _blocks(text)):
                raise SiteError(f"The HTTPS redirect in {live} was written by hand — remove it there")
            return {"ok": True}
        new = bare
    if new == text:
        return {"ok": True}
    SITE_BAK.mkdir(parents=True, exist_ok=True)
    shutil.copy2(live, SITE_BAK / f"{conf.name}.{int(time.time())}")
    if on and not (APACHE / "mods-enabled" / "rewrite.load").exists():
        _run(["a2enmod", "-q", "rewrite"])
    live.write_text(new, encoding="utf-8")
    test = _run(["apache2ctl", "configtest"])
    if test.returncode != 0:
        live.write_text(text, encoding="utf-8")
        err = "\n".join(l for l in (test.stderr + test.stdout).splitlines() if "AH00558" not in l).strip()
        raise SiteError("Apache rejected the config, nothing was changed:\n" + err[:1500])
    r = _run(["systemctl", "reload", "apache2"])
    if r.returncode != 0:
        _run(["systemctl", "restart", "apache2"])
    if on:
        _fl_follow_https(conf)
    return {"ok": True}


def set_system_ssl(conf_name: str, mode: str, cert: str = "", key: str = "", chain: str = "") -> dict:
    """Change the certificate of the built-in https site (default-ssl) — only its SSLCertificate* lines.
    "none" turns the site off instead; picking a certificate turns it back on."""
    _require()
    conf = AVAIL / conf_name
    if conf_name not in SYSTEM_CONFS or not conf.is_file():
        raise SiteError("Only Apache's built-in https site is changed here — use Manage → Save for other sites")
    if _has_http(conf):  # the http built-in site's https is served by default-ssl
        if not (AVAIL / "default-ssl.conf").is_file():
            raise SiteError("Apache's built-in https site (default-ssl.conf) is missing, so there's nothing to put a certificate on")
        conf_name, conf = "default-ssl.conf", AVAIL / "default-ssl.conf"
    if mode == "none":
        return _set_system_enabled(conf, False)
    live = _live_conf(conf)
    text = live.read_text(errors="replace")
    s = _settings_from_conf(live)
    if mode == "selfsigned":
        name = s["server_name"] if (_is_ip(s["server_name"]) or _HOST.match(s["server_name"])) else _local_ip()
        own = {**s, "ssl": "selfsigned", "server_name": name, "aliases": [a for a in s["aliases"] if _is_ip(a) or _HOST.match(a)]}
        _ensure_selfsigned(own)
        cert, key, chain = _ssl_paths(own)
    elif mode == "custom":
        cert, key, chain = (cert or "").strip(), (key or "").strip(), (chain or "").strip()
        for label, pth in (("certificate", cert), ("private key", key)):
            if not pth.startswith("/") or not Path(pth).is_file():
                raise SiteError(f"Custom SSL {label} file not found: {pth or '(empty)'}")
        if chain and (not chain.startswith("/") or not Path(chain).is_file()):
            raise SiteError(f"Chain file not found: {chain}")
    else:
        raise SiteError("Pick None, Self-signed or Custom")
    if any(c in cert + key + chain for c in "\n\"'<>"):
        raise SiteError("Invalid certificate path")
    # Remember which option was picked: a Custom certificate can be the same files as the self-signed one.
    new = _SSL_MODE.sub("", text)
    new = f"# aurora-ssl-mode: {mode}\n" + new
    for directive, val in (("SSLCertificateFile", cert), ("SSLCertificateKeyFile", key)):
        rx = re.compile(rf"(?im)^([ \t]*){directive}[ \t]+\S.*$")
        if not rx.search(new):
            raise SiteError(f"{live} has no {directive} line to change")
        new = rx.sub(lambda m: f"{m.group(1)}{directive} {val}", new, count=1)
    chain_rx = re.compile(r"(?im)^([ \t]*)SSLCertificateChainFile[ \t]+\S.*$")
    if chain:
        if chain_rx.search(new):
            new = chain_rx.sub(lambda m: f"{m.group(1)}SSLCertificateChainFile {chain}", new, count=1)
        else:
            new = re.sub(r"(?im)^([ \t]*)(SSLCertificateKeyFile[ \t]+\S.*)$",
                         lambda m: f"{m.group(1)}{m.group(2)}\n{m.group(1)}SSLCertificateChainFile {chain}", new, count=1)
    else:
        new = chain_rx.sub(lambda m: f"{m.group(1)}#SSLCertificateChainFile", new)
    if new != text:
        SITE_BAK.mkdir(parents=True, exist_ok=True)
        shutil.copy2(live, SITE_BAK / f"{conf.name}.{int(time.time())}")
        live.write_text(new, encoding="utf-8")
        test = _run(["apache2ctl", "configtest"])
        if test.returncode != 0:
            live.write_text(text, encoding="utf-8")
            err = "\n".join(l for l in (test.stderr + test.stdout).splitlines() if "AH00558" not in l).strip()
            raise SiteError("Apache rejected the certificate, nothing was changed:\n" + err[:1500])
    if not _enabled(conf.name):
        try:
            return _set_system_enabled(conf, True)   # reloads Apache
        except SiteError:
            live.write_text(text, encoding="utf-8")
            raise
    r = _run(["systemctl", "reload", "apache2"])
    if r.returncode != 0:
        _run(["systemctl", "restart", "apache2"])
    return {"ok": True}


def _local_ip() -> str:
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
            so.connect(("192.0.2.1", 80))
            return so.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def save_conf_text(name: str, text: str) -> dict:
    """Replace a site's whole config file (the one Apache loads) — backed up, checked, rolled back if rejected."""
    _require()
    conf = _conf_for(name)
    if not conf:
        raise SiteError("No site found with that name")
    text = (text or "").replace("\r\n", "\n")
    if len(text) > 200_000:
        raise SiteError("Config file too large (200 KB max)")
    if not re.search(r"(?i)<VirtualHost\s", text):
        raise SiteError("The file needs at least one <VirtualHost> block")
    live = _live_conf(conf) if conf.name in SYSTEM_CONFS else conf
    old = live.read_text(errors="replace")
    if text.rstrip("\n") == old.rstrip("\n"):
        return {"ok": True}
    SITE_BAK.mkdir(parents=True, exist_ok=True)
    shutil.copy2(live, SITE_BAK / f"{conf.name}.{int(time.time())}")
    live.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    test = _run(["apache2ctl", "configtest"])
    if test.returncode != 0:
        live.write_text(old, encoding="utf-8")
        err = "\n".join(l for l in (test.stderr + test.stdout).splitlines() if "AH00558" not in l).strip()
        raise SiteError("Apache rejected the file, nothing was changed:\n" + err[:1500])
    if _enabled(conf.name):
        r = _run(["systemctl", "reload", "apache2"])
        if r.returncode != 0:
            _run(["systemctl", "restart", "apache2"])
    return {"ok": True, "backup": str(SITE_BAK)}


def set_system_custom(conf_name: str, custom: str) -> dict:
    """Extra directives for a built-in site, kept in a marked block at the end of its main
    VirtualHost (:80 for 000-default, :443 for default-ssl); the rest of the file is untouched."""
    _require()
    conf = AVAIL / conf_name
    if conf_name not in SYSTEM_CONFS or not conf.is_file():
        raise SiteError("Only Apache's built-in sites are changed here — use Manage → Save for other sites")
    custom = (custom or "").strip()[:8000]
    if re.search(r"(?i)</?\s*VirtualHost", custom):
        raise SiteError("Custom directives can't open or close a VirtualHost")
    if _CX_BEGIN in custom or _CX_END in custom:
        raise SiteError("Custom directives can't contain the panel's markers")
    live = _live_conf(conf)
    text = live.read_text(errors="replace")
    bare = _CX_BLOCK.sub("", text)
    if custom:
        port = "80" if _has_http(conf) else "443"
        vh = re.search(rf"(?m)^[ \t]*<VirtualHost\s+[^>]*:{port}\s*>.*?(?=\n[ \t]*</VirtualHost>)", bare, re.S | re.I)
        if not vh:
            raise SiteError(f"{conf.name} has no port {port} VirtualHost to add directives to")
        block = ["", f"    {_CX_BEGIN}"] + ["    " + ln for ln in custom.splitlines()] + [f"    {_CX_END}"]
        new = bare[:vh.end()] + "\n".join(block) + bare[vh.end():]
    else:
        new = bare
    if new == text:
        return {"ok": True}
    SITE_BAK.mkdir(parents=True, exist_ok=True)
    shutil.copy2(live, SITE_BAK / f"{conf.name}.{int(time.time())}")
    live.write_text(new, encoding="utf-8")
    test = _run(["apache2ctl", "configtest"])
    if test.returncode != 0:
        live.write_text(text, encoding="utf-8")
        err = "\n".join(l for l in (test.stderr + test.stdout).splitlines() if "AH00558" not in l).strip()
        raise SiteError("Apache rejected the directives, nothing was changed:\n" + err[:1500])
    r = _run(["systemctl", "reload", "apache2"])
    if r.returncode != 0:
        _run(["systemctl", "restart", "apache2"])
    return {"ok": True}


_FL_BEGIN, _FL_END = "# aurora-file-list begin", "# aurora-file-list end"
_FL_BLOCK = re.compile(rf"\n[ \t]*{re.escape(_FL_BEGIN)}.*?{re.escape(_FL_END)}[ \t]*", re.S)
_VHOST = re.compile(r"(?m)^[ \t]*<VirtualHost\b[^>]*>.*?(?=\n[ \t]*</VirtualHost>)", re.S | re.I)
_DIR_SEC = re.compile(r"(?m)^[ \t]*<Directory\s+\"?([^\">\n]+?)\"?\s*>(.*?)^[ \t]*</Directory>", re.S | re.I)


def _dir_sections(text: str, docroot: str) -> list[tuple[int, str]]:
    """(path length, body) of every <Directory> in text that covers docroot, in config order."""
    root = docroot.rstrip("/") or "/"
    out = []
    for m in _DIR_SEC.finditer(re.sub(r"(?m)^[ \t]*#.*$", "", text)):
        p = m.group(1).strip()
        if p.startswith("~"):
            continue
        p = p.rstrip("/") or "/"
        if p == "/" or p == root or root.startswith(p + "/"):
            out.append((len(p), m.group(2)))
    return out


def _walk_options(lines, listing: bool, override: bool) -> tuple[bool, bool]:
    """Follow Options / AllowOverride the way Apache merges them: a bare option list replaces what was
    inherited, +/- ones adjust it; the last AllowOverride wins."""
    for ln in lines:
        w = ln.split()
        if len(w) < 2:
            continue
        k, vals = w[0].lower(), [v.lower() for v in w[1:]]
        if k == "options":
            if any(v[0] not in "+-" for v in vals):
                listing = "indexes" in vals or "all" in vals
            elif "+indexes" in vals:
                listing = True
            elif "-indexes" in vals:
                listing = False
        elif k == "allowoverride":
            override = "all" in vals or any(v == "options" or (v.startswith("options=") and ("indexes" in v or "all" in v)) for v in vals)
    return listing, override


def _htaccess_rel(docroot: str) -> str | None:
    """docroot as the .htaccess tools want it (relative to /var/www), None when it lies elsewhere."""
    from . import apache
    try:
        return Path(docroot).resolve().relative_to(apache.APACHE_ROOT).as_posix()
    except (ValueError, OSError):
        return None


def _file_list_state(conf: Path, text: str | None = None) -> dict:
    """Whether a built-in site really lists files: apache2.conf and the site's own <Directory> blocks,
    then the document root's .htaccess when overrides are allowed there (it has the last word)."""
    from . import apache
    if text is None:
        text = _live_conf(conf).read_text(errors="replace")
    vh = _VHOST.search(text)
    m = re.search(r"(?im)^\s*DocumentRoot\s+\"?([^\"\n]+?)\"?\s*$", vh.group(0)) if vh else None
    if not m:
        raise SiteError(f"{conf.name} has no site with a DocumentRoot")
    docroot = m.group(1)
    rules = []
    try:
        rules += _dir_sections((APACHE / "apache2.conf").read_text(errors="replace"), docroot)
    except OSError:
        pass
    rules += _dir_sections(vh.group(0), docroot)
    rules.sort(key=lambda r: r[0])  # Apache applies shorter paths first, same paths in config order
    listing, override = False, False
    for _, body in rules:
        listing, override = _walk_options(body.splitlines(), listing, override)
    on, via = listing, "conf"
    rel = _htaccess_rel(docroot) if override else None
    if rel is not None:
        try:
            ht, _ = _walk_options(apache._read_lines(rel), listing, True)
            if ht != listing:
                on, via = ht, "htaccess"
        except apache.ApacheError:
            pass
    return {"on": on, "via": via, "conf": listing, "docroot": docroot, "htaccess_rel": rel}


def _fl_peers(conf: Path) -> list[Path]:
    """The built-in sites serving the same folder as conf, itself first: http (port 80) and https (port 443)
    usually share one document root, and so one .htaccess."""
    root = _file_list_state(conf)["docroot"]
    out = [conf]
    for name in sorted(SYSTEM_CONFS):
        p = AVAIL / name
        if p == conf or not p.is_file():
            continue
        try:
            if _file_list_state(p)["docroot"] == root:
                out.append(p)
        except (SiteError, OSError):
            pass
    return out


def _fl_linked(peers: list[Path]) -> bool:
    """With Force HTTPS on, port 80 only redirects: there is one file list, the https site's, and both switches are it."""
    try:
        http = [p for p in peers if _has_http(p)]
        https = [p for p in peers if not _has_http(p) and _enabled(p.name)]
        return bool(https) and any(_settings_from_conf(_live_conf(p))["force_https"] for p in http)
    except (SiteError, OSError):
        return False


def _htaccess_without_indexes(lines: list[str]) -> list[str] | None:
    """These .htaccess lines with +Indexes / -Indexes taken out, so each site's own config decides the file
    list. None when a complete "Options ..." list is there: that one replaces whatever the sites say."""
    out = []
    for ln in lines:
        m = re.match(r"(?i)^(\s*)Options\s+(.+?)\s*$", ln)
        if not m:
            out.append(ln)
            continue
        vals = m.group(2).split()
        if any(v[0] not in "+-" for v in vals):
            return None
        rest = [v for v in vals if v.lower() not in ("+indexes", "-indexes")]
        if rest:
            out.append(f"{m.group(1)}Options {' '.join(rest)}")
    return out


def _set_system_indexes(conf: Path, on: bool) -> dict:
    """File list on/off for a built-in site: a marked <Directory> block in its VirtualHost (the rest of the
    file is untouched, and the block goes away again when the file says the same without it).

    http and https each have their own switch. The folder's .htaccess is shared by both, so an Indexes
    setting there is moved into the two site files: the other port keeps exactly what it showed before.
    While Force HTTPS is on, port 80 only redirects, so both switches are one and move together."""
    from . import apache
    peers = _fl_peers(conf)
    linked = _fl_linked(peers)
    want = {p: on if (p == conf or linked) else _file_list_state(p)["on"] for p in peers}
    ts = int(time.time())
    rel = _file_list_state(conf)["htaccess_rel"]
    ht_old = None
    if rel is not None:
        try:
            lines = apache._read_lines(rel)
            freed = _htaccess_without_indexes(lines)
            if freed is not None and freed != lines:
                SITE_BAK.mkdir(parents=True, exist_ok=True)
                (SITE_BAK / f"{conf.name}.htaccess.{ts}").write_text("\n".join(lines) + "\n", encoding="utf-8")
                apache._write_lines(rel, freed)
                ht_old = lines
        except apache.ApacheError:
            ht_old = None  # unreadable: left alone, and the check at the end says what still decides
    old: dict[Path, str] = {}

    def undo():
        for live, text in old.items():
            live.write_text(text, encoding="utf-8")
        if ht_old is not None:
            apache._write_lines(rel, ht_old)

    for p in peers:
        live = _live_conf(p)
        text = live.read_text(errors="replace")
        bare = _FL_BLOCK.sub("", text)
        st = _file_list_state(p, bare)
        new = bare
        if st["conf"] != want[p]:
            vh = _VHOST.search(bare)
            new = bare[:vh.end()] + "\n".join([
                "", f"    {_FL_BEGIN}", f'    <Directory "{st["docroot"]}">', f"        Options {'+' if want[p] else '-'}Indexes",
                "    </Directory>", f"    {_FL_END}"]) + bare[vh.end():]
        if new != text:
            SITE_BAK.mkdir(parents=True, exist_ok=True)
            shutil.copy2(live, SITE_BAK / f"{p.name}.{ts}")
            old[live] = text
            live.write_text(new, encoding="utf-8")
    if old:
        if any(want.values()) and not (APACHE / "mods-enabled" / "autoindex.load").exists():
            _run(["a2enmod", "-q", "autoindex"])
        test = _run(["apache2ctl", "configtest"])
        if test.returncode != 0:
            undo()
            err = "\n".join(l for l in (test.stderr + test.stdout).splitlines() if "AH00558" not in l).strip()
            raise SiteError("Apache rejected the config, nothing was changed:\n" + err[:1500])
        if _run(["systemctl", "reload", "apache2"]).returncode != 0:
            _run(["systemctl", "restart", "apache2"])
    shared = False
    st = _file_list_state(conf)
    if st["on"] != on and st["via"] == "htaccess":
        # A complete Options list in the .htaccess has the last word, for http and https alike: switch it there.
        try:
            apache.set_indexes(st["htaccess_rel"], on, apache.get_indexes(st["htaccess_rel"])["directory_index"])
        except apache.ApacheError as exc:
            raise SiteError(f"{st['docroot']}/.htaccess decides the file list here and couldn't be changed: {exc}") from exc
        shared = True
        st = _file_list_state(conf)
    if st["on"] != on:
        raise SiteError(f"The file list is still {'on' if st['on'] else 'off'}: something else in Apache's config decides it for {st['docroot']}")
    both = len(peers) > 1 and (linked or shared)
    return {"ok": True, **({"both": True, "why": "force_https" if linked else "htaccess"} if both else {})}


def _fl_follow_https(conf: Path) -> None:
    """Force HTTPS was just turned on: from now on visitors only ever see the https site's file list, so the
    http site takes the same setting. Turning Force HTTPS off later then changes nothing about the lists."""
    try:
        https = [p for p in _fl_peers(conf) if not _has_http(p) and _enabled(p.name)]
        if https:
            _set_system_indexes(https[0], _file_list_state(https[0])["on"])
    except (SiteError, OSError) as quiet_exc:
        from . import problems
        problems.quiet(quiet_exc)


def _docroot_deletable(name: str, docroot: str) -> Path:
    """A site's document root may be deleted only when it belongs to that site alone: not a system or
    top-level folder, not the web root, not a home folder, and not shared with (or holding) another site."""
    if not docroot or not Path(docroot).is_absolute():
        raise SiteError("This site has no document root to delete")
    def shared_root(q: Path) -> bool:
        return len(q.parts) <= 3 or q in (Path("/var/www/html"), Path("/var/www"))

    p = Path(docroot).resolve()
    if shared_root(p):
        raise SiteError(f"{p} is a system folder, not deleting it")
    for s in list_sites().get("sites", []):
        if (s["server_name"] or "").lower() == name.lower() or not s.get("docroot"):
            continue
        o = Path(s["docroot"]).resolve()
        if o == p or p in o.parents:
            raise SiteError(f"{p} is also used by {s['server_name']}, not deleting it")
        # Another site served from a folder above ours: that only matters when it's that site's own
        # folder. The default site's /var/www/html holds every site's folder, so it blocks nothing.
        if o in p.parents and not shared_root(o):
            raise SiteError(f"{p} is inside {s['server_name']}'s folder {o}, not deleting it")
    try:
        import pwd
        if any(p == Path(u.pw_dir) or p in Path(u.pw_dir).parents for u in pwd.getpwall() if u.pw_dir.startswith("/home/")):
            raise SiteError(f"{p} is a home folder, not deleting it")
    except ImportError:
        pass
    return p


def _drop_zone(name: str) -> str | None:
    """Deletes the DNS zone that goes with a site (same name, www. aside). Returns the zone's name when one
    was deleted. The site is already gone by then, so a zone that can't be deleted is no reason to fail."""
    from . import dnszones
    zone = name[4:] if name.startswith("www.") else name
    try:
        if not dnszones._path(zone).exists():
            return None
        dnszones.delete_zone(zone)
        return zone
    except (dnszones.ZoneError, OSError) as quiet_exc:
        problems.quiet(quiet_exc)
        return None


def remove_site(name: str, delete_files: bool = False, backup: bool = False, delete_zone: bool = False) -> dict:
    """Removes the Apache site. With backup, the document root is archived under Backups (and the conf kept in
    the site backups) before anything changes; with delete_files the document root goes too. Either option
    runs as a job with a progress log and returns {"job": id}. With delete_zone the site's DNS zone goes too."""
    _require()
    conf = _conf_for(name)
    if not conf:
        raise SiteError("No site found with that name")
    if conf.name in SYSTEM_CONFS:
        raise SiteError("Refusing to remove a system default site")
    if not (delete_files or backup):
        r = _remove_site_conf(conf, name)
        if delete_zone:
            r["zone_deleted"] = _drop_zone(name)
        return r
    docroot = _settings_from_conf(conf)["docroot"]
    root = _docroot_deletable(name, docroot) if delete_files else (Path(docroot) if docroot else None)

    def fn(log):
        if backup:
            SITE_BAK.mkdir(parents=True, exist_ok=True)
            kept = SITE_BAK / f"{conf.name}.removed.{int(time.time())}"
            shutil.copy2(conf, kept)
            log(f"✓ Apache config saved as {kept}")
            if root and root.is_dir():
                from . import backups
                label = "site-" + re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")
                log(f"• Backing up {root} (it will show under Backups as {label}-<date>.tar.gz)…")
                log.progress(None, "Backing up")
                j = backups.create_backup(str(root), label)
                while j.status == "running":
                    time.sleep(0.5)
                if j.status != "done":
                    tail = next((l for l in reversed(list(j.lines)) if l.strip()), "")
                    raise SiteError(f"The backup failed, so nothing was removed: {tail[-200:]}")
                log("✓ Backup saved under Backups")
            else:
                log("• No document root folder to back up")
        log(f"• Removing the Apache site for {name}…")
        _remove_site_conf(conf, name)
        log(f"✓ {name} is no longer served")
        zone = _drop_zone(name) if delete_zone else None
        if zone:
            log(f"✓ DNS zone {zone} deleted")
        if delete_files:
            if root.exists():
                log(f"• Deleting {root}…")
                log.progress(None, "Deleting")
                shutil.rmtree(root)
                log(f"✓ Deleted {root}")
            else:
                log(f"• {root} is already gone")
        return {"ok": True, "deleted": bool(delete_files), "zone_deleted": zone}
    return {"job": jobs.launch_fn(f"Remove domain {name}", fn, meta={"site": name}).id}


def _remove_site_conf(conf: Path, name: str) -> dict:
    _run(["a2dissite", "-q", conf.name])
    conf.unlink(missing_ok=True)
    # the panel's own self-signed certificate for it, and a2dissite's marker
    for leftover in (SSL_DIR / f"{_slug(name)}.crt", SSL_DIR / f"{_slug(name)}.key",
                     Path("/var/lib/apache2/site/disabled_by_admin") / conf.stem):
        leftover.unlink(missing_ok=True)
    _run(["systemctl", "reload", "apache2"])
    _catchall()
    try:
        from . import shadow
        shadow.drop(f"site:{name}")
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Let's Encrypt
# --------------------------------------------------------------------------- #
def certbot_install() -> jobs.Job:
    env = {"DEBIAN_FRONTEND": "noninteractive", "PATH": distro.PATH}
    return jobs.launch("install certbot", ["apt-get", "-y", "install", "certbot"], env=env)


# Mail domains that exist only on your own network: Let's Encrypt refuses them ("invalid email address").
_LOCAL_MAIL = re.compile(r"(\.(local|lan|home|internal|intranet|localdomain|localhost|test|example|invalid|home\.arpa)|^[0-9.]+|^\[.*\])$", re.I)


def le_email_problem(email: str) -> str:
    """Why Let's Encrypt would refuse this address ("" = fine). Empty is fine: no expiry emails."""
    email = (email or "").strip()
    if not email:
        return ""
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        return "That email address doesn't look right"
    dom = email.rsplit("@", 1)[1]
    if _LOCAL_MAIL.search(dom) or "." not in dom:
        return (f"Let's Encrypt only accepts an email on a real internet domain — {dom} exists only on your network. "
                "Use your normal email address, or leave it empty (certificates still renew automatically; you just "
                "won't get Let's Encrypt's reminder emails).")
    return ""


def issue_letsencrypt(name: str, email: str, include_aliases: bool = True, force: bool = False) -> jobs.Job:
    _require()
    if not shutil.which("certbot"):
        raise SiteError("certbot is not installed")
    email = (email or "").strip()
    why = le_email_problem(email)
    if why:
        raise SiteError(why)
    s = get_site(name)["settings"]
    if _is_ip(s["server_name"]):
        raise SiteError("Let's Encrypt can't issue certificates for an IP address")
    names = [s["server_name"]] + ([a for a in s["aliases"] if not a.startswith("*") and not _is_ip(a)] if include_aliases else [])
    argv = ["certbot", "certonly", "--webroot", "-w", s["docroot"], "--non-interactive", "--agree-tos",
            *(["-m", email] if email else ["--register-unsafely-without-email"]),
            "--force-renewal" if force else "--keep-until-expiring", "--cert-name", s["server_name"]]
    for n in names:
        argv += ["-d", n]
    return jobs.launch(f"Let's Encrypt: {s['server_name']}", argv)


# --------------------------------------------------------------------------- #
# Folder sites: http(s)://<this Pi>/<name>
# --------------------------------------------------------------------------- #
# One panel-owned conf holds every folder site. A folder inside the default
# site's document root is served by that site already, so it only gets a
# <Directory> block (.htaccess on); a folder anywhere else also needs an Alias,
# which Apache applies on every site this Pi hosts.
FOLDER_CONF = APACHE / "conf-available" / "zz-aurora-folders.conf"
FOLDER_MARK = "# aurora-folders:"
# Mixed case is allowed and kept as typed: the folder's name is the URL, and Linux paths are case-sensitive.
_FOLDER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
_RESERVED = {"phpmyadmin", "phppgadmin", "webdisk", "icons", "server-status", "server-info", "cgi-bin", "javascript", "manual", ".well-known"}


def default_docroot() -> Path:
    """DocumentRoot of the stock :80 site (000-default), which answers on the Pi's IP."""
    conf = AVAIL / "000-default.conf"
    try:
        for b in _blocks(_live_conf(conf).read_text(errors="replace")):
            if b["docroot"]:
                return Path(b["docroot"])
    except OSError:
        pass
    return DEFAULT_DOCROOT_BASE / "html"


def _folder_state() -> list[dict]:
    try:
        first = FOLDER_CONF.read_text(errors="replace").splitlines()[0]
        if first.startswith(FOLDER_MARK):
            return json.loads(first[len(FOLDER_MARK):])
    except (OSError, IndexError, ValueError):
        pass
    return []


def _folder_render(items: list[dict]) -> str:
    out = [FOLDER_MARK + " " + json.dumps(items), "# Written by AuroraPanel (Domains → Folder sites). Edit them in the panel.", ""]
    for it in items:
        out.append(f"# /{it['name']}")
        if it["alias"]:
            out.append(f'Alias "/{it["name"]}" "{it["path"]}"')
        # Access switched off: the folder and what is in it stay, visitors get "Forbidden" until it is switched on again.
        out += [f'<Directory "{it["path"]}">', f"    Options {'+' if it.get('indexes') else '-'}Indexes +FollowSymLinks", "    AllowOverride All",
                "    Require all denied" if it.get("disabled") else "    Require all granted", "</Directory>", ""]
    return "\n".join(out)


def _folder_apply(items: list[dict]) -> None:
    """Write the conf, keep it only if apache2ctl accepts it, then reload."""
    old = FOLDER_CONF.read_text(errors="replace") if FOLDER_CONF.exists() else None
    was_on = (APACHE / "conf-enabled" / FOLDER_CONF.name).exists()
    FOLDER_CONF.write_text(_folder_render(items), encoding="utf-8")
    if not was_on:
        _run(["a2enconf", "-q", FOLDER_CONF.stem])
    test = _run(["apache2ctl", "configtest"])
    if test.returncode != 0:
        if old is None:
            _run(["a2disconf", "-q", FOLDER_CONF.stem])
            FOLDER_CONF.unlink(missing_ok=True)
        else:
            FOLDER_CONF.write_text(old, encoding="utf-8")
            if not was_on:
                _run(["a2disconf", "-q", FOLDER_CONF.stem])
        err = "\n".join(l for l in (test.stderr + test.stdout).splitlines() if "AH00558" not in l).strip()
        raise SiteError("Apache rejected the config, nothing was changed:\n" + err[:1500])
    if _run(["systemctl", "reload", "apache2"]).returncode != 0:
        _run(["systemctl", "restart", "apache2"])


def list_folder_sites() -> dict:
    if not (IS_LINUX and AVAIL.exists()):
        return {"supported": False, "sites": [], "base": ""}
    items = _folder_state()
    for it in items:
        d = Path(it["path"])
        it["exists"] = d.is_dir()
        it["indexes"] = bool(it.get("indexes"))
        it["enabled"] = not it.get("disabled")
        # Without an index page and with the file list off, Apache answers 403 Forbidden.
        it["has_index"] = it["exists"] and any((d / f).is_file() for f in _INDEX_FILES)
    base = default_docroot()
    return {"supported": True, "sites": items, "found": _folders_found(base, items), "base": str(base)}


def _folders_found(base: Path, items: list[dict]) -> list[dict]:
    """Folders that already sit in the default site's DocumentRoot without being set up as folder
    sites (made by hand, by scp, by an older install). Apache serves them at /<name>/ anyway; the
    panel lists them so they can be adopted. Document roots of the domain sites are left out."""
    taken = {str(Path(it["path"])) for it in items} | {it["name"] for it in items}
    try:
        taken |= {str(Path(s["docroot"])) for s in list_sites().get("sites", []) if s.get("docroot")}
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
    found = []
    try:
        kids = sorted(base.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return found
    for d in kids:
        if d.name.startswith(".") or d.is_symlink() or not d.is_dir() or str(d) in taken or d.name in taken:
            continue
        try:
            n = sum(1 for _ in d.iterdir())
            mtime = int(d.stat().st_mtime)
        except OSError:
            continue
        found.append({"name": d.name, "path": str(d), "entries": n, "mtime": mtime,
                      "has_index": any((d / f).is_file() for f in _INDEX_FILES),
                      "addable": bool(_FOLDER_NAME.match(d.name)) and d.name.lower() not in _RESERVED})
    return found


_INDEX_FILES = ("index.html", "index.htm", "index.php", "index.xhtml", "index.cgi", "index.pl")


def set_folder_site_indexes(name: str, on: bool) -> dict:
    """Turn Apache's automatic file list on or off for a folder site (used when it has no index page)."""
    _require()
    items = _folder_state()
    it = next((x for x in items if x["name"] == (name or "").strip().strip("/")), None)
    if not it:
        raise SiteError("No folder site with that name")
    it["indexes"] = bool(on)
    _folder_apply(items)
    return {"ok": True}


def set_folder_site_enabled(name: str, on: bool) -> dict:
    """Switch visitors' access to a folder site off or on again. Nothing in the folder changes."""
    _require()
    items = _folder_state()
    it = next((x for x in items if x["name"] == (name or "").strip().strip("/")), None)
    if not it:
        raise SiteError("No folder site with that name")
    if on:
        it.pop("disabled", None)
    else:
        it["disabled"] = True
    _folder_apply(items)
    return {"ok": True, "enabled": bool(on)}


def create_folder_site(name: str, path: str = "") -> dict:
    _require()
    name = (name or "").strip().strip("/")
    if not _FOLDER_NAME.match(name) or name.lower() in _RESERVED:
        raise SiteError("Use a short name of letters, numbers, dots, dashes or underscores, e.g. mysite")
    base = default_docroot()
    path = (path or "").strip().rstrip("/") or str(base / name)
    if not path.startswith("/") or ".." in path.split("/") or any(c in path for c in "\n\"'<>$`\\"):
        raise SiteError("The folder must be an absolute path, e.g. /var/www/html/" + name)
    target = Path(path)
    if len(target.parts) < 3 or str(target) in ("/etc", "/usr", "/var", "/root", "/home", "/var/lib", "/var/log"):
        raise SiteError("Pick a folder of its own for the site, e.g. /var/www/" + name)
    items = _folder_state()
    if any(it["name"] == name for it in items):
        raise SiteError(f"/{name} is already a folder site")
    in_root = target.parent == base and target.name == name
    if not in_root and (base / name).exists():
        raise SiteError(f"{base / name} already exists, so /{name} is taken — pick another name")
    if not target.exists():
        target.mkdir(parents=True)
        (target / "index.html").write_text(
            f"<!doctype html><meta charset=utf-8><title>{name}</title>"
            "<body style='font-family:system-ui;background:#0b0a0a;color:#f4efeb;display:grid;"
            "place-items:center;height:100vh;margin:0'><div style='text-align:center'>"
            f"<h1 style='color:#ff8a33'>/{name}</h1><p>New site created by AuroraPanel.</p></div>",
            encoding="utf-8")
        _run(["chown", "-R", "www-data:www-data", str(target)])
    elif not target.is_dir():
        raise SiteError(f"{target} exists and isn't a folder")
    items.append({"name": name, "path": str(target), "alias": not in_root, "created": int(time.time())})
    _folder_apply(items)
    return {"ok": True, "name": name, "path": str(target), "alias": not in_root}


def _folder_deletable(path: Path) -> Path:
    """The folder of a folder site may be deleted only when it's clearly just that: not /, not a top-level
    folder, not the web root, not a website's own folder, not a home folder (the File Manager's rules)."""
    if not path or not path.is_absolute():
        raise SiteError("The folder site has no folder to delete")
    p = path.resolve()
    if len(p.parts) <= 3 or p == Path("/var/www/html"):
        raise SiteError(f"{p} is a system folder — not deleting it")
    try:
        from . import files
        if files._protected(p):
            raise SiteError(f"{p} is protected (a web root, website or home folder) — not deleting it")
    except ImportError:
        pass
    return p


def remove_folder_site(name: str, delete_files: bool = False, backup: bool = False) -> dict:
    """Stops serving /<name> through the panel's conf. With delete_files the folder goes too — after a
    backup under Backups when asked — as a job with a progress log: returns {"job": id} then."""
    _require()
    name = (name or "").strip().strip("/").lower()
    items = _folder_state()
    item = next((it for it in items if it["name"] == name), None)
    if not item:
        raise SiteError("No folder site with that name")
    path = Path(item.get("path") or "")
    if delete_files:
        path = _folder_deletable(path)  # refuse before touching Apache
    keep = [it for it in items if it["name"] != name]
    if keep:
        _folder_apply(keep)
    else:
        _run(["a2disconf", "-q", FOLDER_CONF.stem])
        FOLDER_CONF.unlink(missing_ok=True)
        if _run(["systemctl", "reload", "apache2"]).returncode != 0:
            _run(["systemctl", "restart", "apache2"])
    try:
        from . import shadow
        shadow.drop(f"folder:{name}")
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
    if not delete_files:
        return {"ok": True}

    def fn(log):
        if not path.exists():
            log(f"• {path} is already gone")
            return {"ok": True, "deleted": False}
        if backup:
            from . import backups
            label = "folder-site-" + re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")
            log(f"• Backing up {path} first (it will show under Backups as {label}-<date>.tar.gz)…")
            log.progress(None, "Backing up")
            j = backups.create_backup(str(path), label)
            while j.status == "running":
                time.sleep(0.5)
            if j.status != "done":
                tail = next((l for l in reversed(list(j.lines)) if l.strip()), "")
                raise SiteError(f"The backup failed, so nothing was deleted: {tail[-200:]}")
            log(f"✓ Backup saved under Backups")
        log(f"• Deleting {path}…")
        log.progress(None, "Deleting")
        shutil.rmtree(path)
        log(f"✓ Deleted {path}")
        return {"ok": True, "deleted": True}
    return {"job": jobs.launch_fn(f"Delete folder site /{name}", fn, meta={"folder_site": name}).id}
