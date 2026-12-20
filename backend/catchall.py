"""The server's bare IP address (and any name nobody set up) must not show one of the websites.

Apache hands a request whose name it doesn't know to the first site on that port. With several domains on one
address and Apache's built-in https site switched off, that makes https://<the IP>/ show whichever site sorts
first, and the same goes for a stranger's domain pointed at the address.

So the panel keeps a site of its own in front of the others, only for the ports that have no built-in site in
front already. It answers 404 and belongs to nobody. It lives in conf-enabled, which Apache reads before
sites-enabled, so it is first without being listed among the websites.
"""
from __future__ import annotations

import platform
import re
import shutil
import subprocess
from pathlib import Path

from . import problems

IS_LINUX = platform.system() == "Linux"
APACHE = Path("/etc/apache2")
NAME = "000-aurora-catchall"
HOST = "aurora-catchall.invalid"
HEADER = ("# Written by AuroraPanel. Requests for the server's bare address, or for a name no website here uses, end here\n"
          "# instead of at whichever website comes first. To show a website on the bare address, turn on Apache's built-in\n"
          "# site in Domains: this file then goes away by itself.\n")
MESSAGE = "No website is set up at this address."
ACME_ROOT = "/var/www/html"   # where AutoSSL puts the proof for names without a website


def _run(argv: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(argv, 1, "", str(e))


def supported() -> bool:
    return IS_LINUX and (APACHE / "sites-enabled").is_dir() and bool(shutil.which("a2enconf")) and bool(shutil.which("apache2ctl"))


def _builtin_on(conf_name: str) -> bool:
    from . import sites
    return sites._enabled(conf_name)


def _listens(port: int) -> bool:
    """Does an enabled website answer on this port?"""
    rx = re.compile(rf"(?im)^\s*<VirtualHost\s+[^>]*:{port}\s*>")
    for f in (APACHE / "sites-enabled").glob("*.conf"):
        try:
            if rx.search(f.read_text(errors="replace")):
                return True
        except OSError:
            continue
    return False


def _builtin_https_first() -> None:
    """A built-in https site that was switched on by hand (a2ensite) is linked as default-ssl.conf, which sorts
    after most domains: Apache would still hand the bare address to another site. Give it the first place."""
    try:
        from . import sites
        if sites._enabled("default-ssl.conf"):
            sites.ensure_https_first()
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)


def wanted() -> dict:
    """The ports that need the catch-all: websites answer there, and no built-in site stands in front."""
    return {"http": _listens(80) and not _builtin_on("000-default.conf"),
            "https": _listens(443) and not _builtin_on("default-ssl.conf")}


def _cert() -> tuple[Path, Path] | None:
    """A self-signed certificate for the catch-all (no name on it: it speaks for nobody)."""
    from . import sites
    crt, key = sites.SSL_DIR / "aurora-catchall.crt", sites.SSL_DIR / "aurora-catchall.key"
    if crt.exists() and key.exists():
        return crt, key
    sites.SSL_DIR.mkdir(parents=True, exist_ok=True)
    r = _run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "3650", "-keyout", str(key), "-out", str(crt),
              "-subj", "/CN=localhost", "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth"])
    if r.returncode != 0 or not crt.exists():
        return None
    key.chmod(0o600)
    return crt, key


def render(http: bool, https: bool, cert: tuple[Path, Path] | None) -> str:
    # Two things still pass, because they belong to the server and not to a website: Let's Encrypt's proof for
    # names without a site of their own (the mail host), and the mail settings that mail programs look up.
    body = ["    ServerName " + HOST,
            f"    Alias /.well-known/acme-challenge/ {ACME_ROOT}/.well-known/acme-challenge/",
            f"    <Directory {ACME_ROOT}/.well-known/acme-challenge/>", "        Require all granted", "        Options None",
            "        AllowOverride None", "    </Directory>",
            r"    RedirectMatch 404 ^/(?!\.well-known/|mail/config-v1\.1\.xml$)", f'    ErrorDocument 404 "{MESSAGE}"']
    out = [HEADER]
    if http:
        out += ["<VirtualHost *:80>", *body, "</VirtualHost>", ""]
    if https and cert:
        out += ["<IfModule ssl_module>", "<VirtualHost *:443>", *body, "    SSLEngine on",
                f"    SSLCertificateFile {cert[0]}", f"    SSLCertificateKeyFile {cert[1]}", "</VirtualHost>", "</IfModule>", ""]
    return "\n".join(out)


def _reload() -> None:
    if _run(["systemctl", "is-active", "--quiet", "apache2"]).returncode == 0:
        if _run(["systemctl", "reload", "apache2"]).returncode != 0:
            _run(["systemctl", "restart", "apache2"], 120)


def ensure() -> bool:
    """Put the catch-all in place, change it or take it away, as the sites now stand. True when Apache was changed."""
    if not supported():
        return False
    conf = APACHE / "conf-available" / f"{NAME}.conf"
    link = APACHE / "conf-enabled" / f"{NAME}.conf"
    _builtin_https_first()
    w = wanted()
    if not (w["http"] or w["https"]):
        if not (conf.exists() or link.exists()):
            return False
        _run(["a2disconf", "-q", NAME])
        conf.unlink(missing_ok=True)
        _reload()
        return True
    text = render(w["http"], w["https"], _cert() if w["https"] else None)
    old = conf.read_text(encoding="utf-8") if conf.exists() else None
    if old == text and link.exists():
        return False
    conf.write_text(text, encoding="utf-8")
    _run(["a2enconf", "-q", NAME])
    if _run(["apache2ctl", "configtest"]).returncode != 0:
        # Never leave Apache unable to start because of it.
        if old is None:
            _run(["a2disconf", "-q", NAME])
            conf.unlink(missing_ok=True)
        else:
            conf.write_text(old, encoding="utf-8")
        return False
    _reload()
    return True


def ensure_quietly() -> bool:
    """ensure() for callers that must not fail because of it (after a site is saved, from the task runner)."""
    try:
        return ensure()
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
        return False


def status() -> dict:
    """What the bare address shows on each port: "builtin" (Apache's built-in site, the owner's choice),
    "closed" (404 from the catch-all) or "none" (no website answers on that port at all)."""
    if not supported():
        return {"supported": False}
    w = wanted()
    live = (APACHE / "conf-enabled" / f"{NAME}.conf").exists()
    text = (APACHE / "conf-enabled" / f"{NAME}.conf").read_text(errors="replace") if live else ""

    def port(key: str, conf: str, vhost: str) -> str:
        if _builtin_on(conf):
            return "builtin"
        if w[key]:
            return "closed" if vhost in text else "open"   # open = a website shows there until ensure() has run
        return "none"
    return {"supported": True, "http": port("http", "000-default.conf", "*:80>"), "https": port("https", "default-ssl.conf", "*:443>")}


def close() -> dict:
    """Show nothing on the bare address: switch Apache's built-in sites off, which leaves the catch-all in front."""
    if not supported():
        return {"supported": False}
    from . import sites
    for conf in ("000-default.conf", "default-ssl.conf"):
        if sites._enabled(conf):
            sites._set_system_enabled(sites.AVAIL / conf, False)
    ensure()
    return status()
