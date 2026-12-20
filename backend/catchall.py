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
MESSAGE = "Nothing here yet. Created by AuroraPanel at Aurosonic Speed."   # plain fallback when the page can't be written
MARK = "<!-- aurora-placeholder"
PAGE_URL = "/aurora-nothing-here.html"
PAGE_FILE = Path("/usr/local/share/aurorapanel/bare/index.html")   # outside every website, readable by the web server
# What the bare address shows while the owner has put nothing of their own there.
PAGE = """<!doctype html>
<!-- aurora-placeholder 1 -->
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Nothing here yet</title>
<style>
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#e9eef5;background:#05070d;overflow:hidden;display:grid;place-items:center}
.sky{position:fixed;inset:-25%;filter:blur(110px);opacity:.34;pointer-events:none}
.sky i{position:absolute;border-radius:50%;animation:drift 18s ease-in-out infinite alternate}
.sky i:nth-child(1){width:55%;height:38%;left:6%;top:8%;background:#18e0a4}
.sky i:nth-child(2){width:48%;height:34%;right:4%;top:22%;background:#3f7bff;animation-duration:23s;animation-delay:-6s}
.sky i:nth-child(3){width:40%;height:30%;left:28%;bottom:6%;background:#b14dff;animation-duration:27s;animation-delay:-11s}
@keyframes drift{from{transform:translate3d(-6%,-4%,0) scale(1) rotate(-6deg)}to{transform:translate3d(7%,6%,0) scale(1.18) rotate(8deg)}}
.stars{position:fixed;inset:0;background-image:radial-gradient(1px 1px at 12% 18%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 34% 72%,#fff 50%,transparent 51%),radial-gradient(1.5px 1.5px at 58% 26%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 76% 61%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 88% 14%,#fff 50%,transparent 51%),radial-gradient(1.5px 1.5px at 22% 88%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 66% 90%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 46% 46%,#fff 50%,transparent 51%);opacity:.55;animation:twinkle 5s ease-in-out infinite alternate}
@keyframes twinkle{to{opacity:.25}}
main{position:relative;max-width:560px;margin:24px;padding:44px 40px 36px;text-align:center;border-radius:28px;background:rgba(10,14,24,.62);border:1px solid rgba(255,255,255,.12);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);box-shadow:0 30px 80px rgba(0,0,0,.55)}
svg{width:84px;height:84px;margin-bottom:10px}
.ribbon{stroke-dasharray:260;stroke-dashoffset:260;animation:draw 1.6s cubic-bezier(.2,.8,.2,1) forwards}
.ribbon:nth-of-type(2){animation-delay:.18s}.ribbon:nth-of-type(3){animation-delay:.36s}
@keyframes draw{to{stroke-dashoffset:0}}
h1{margin:0 0 10px;font-size:clamp(26px,5vw,36px);line-height:1.15;letter-spacing:-.02em}
p{margin:0 auto;max-width:42ch;color:#b7c2d3}
.sig{margin-top:26px;padding-top:20px;border-top:1px solid rgba(255,255,255,.1);font-size:15px;color:#a3afc2;letter-spacing:.01em}
.sig b{font-weight:700;background:linear-gradient(90deg,#18e0a4,#6fa8ff,#c58bff);-webkit-background-clip:text;background-clip:text;color:transparent}
.sig a{color:inherit;text-decoration:none}
.sig a:hover b{filter:brightness(1.25)}
@media (prefers-reduced-motion:reduce){.sky i,.stars,.ribbon{animation:none}.ribbon{stroke-dashoffset:0}}
</style>
</head>
<body>
<div class="sky" aria-hidden="true"><i></i><i></i><i></i></div>
<div class="stars" aria-hidden="true"></div>
<main>
<svg viewBox="0 0 96 96" fill="none" stroke-linecap="round" stroke-width="7" aria-hidden="true">
<path class="ribbon" stroke="#18e0a4" d="M10 66c14-34 30-46 44-28s22 14 32-18"/>
<path class="ribbon" stroke="#6fa8ff" d="M10 78c16-30 32-40 46-24s20 12 30-12"/>
<path class="ribbon" stroke="#c58bff" d="M12 88c18-24 34-32 46-20s18 10 26-6"/>
</svg>
<h1>Nothing here yet.</h1>
<p>This server is awake and answering, but no website lives at this address. Try the site's own name instead.</p>
<p class="sig"><a href="https://aurora51.com" rel="noopener">Created by <b>AuroraPanel</b> at Aurosonic Speed</a></p>
</main>
</body>
</html>
"""
# The page a fresh web server puts into its folder. It is nobody's website, so it is not shown for the owner.
STOCK_PAGES = ("Apache2 Debian Default Page", "Apache2 Ubuntu Default Page", "Apache2 Default Page", "Welcome to nginx!",
               "Test Page for the Apache HTTP Server", "Testing 123..")
INDEX_NAMES = ("index.html", "index.cgi", "index.pl", "index.php", "index.xhtml", "index.htm")   # Apache's own order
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


def _error_document() -> str:
    return f"ErrorDocument 404 {PAGE_URL}" if PAGE_FILE.is_file() else f'ErrorDocument 404 "{MESSAGE}"'


def write_page() -> bool:
    """Keep the placeholder page on disk where the web server can read it. True when it is there."""
    try:
        if not PAGE_FILE.is_file() or PAGE_FILE.read_text(encoding="utf-8") != PAGE:
            PAGE_FILE.parent.mkdir(parents=True, exist_ok=True)
            PAGE_FILE.write_text(PAGE, encoding="utf-8")
            PAGE_FILE.chmod(0o644)
            for d in (PAGE_FILE.parent, PAGE_FILE.parent.parent):
                d.chmod(0o755)
        return True
    except OSError as quiet_exc:
        problems.quiet(quiet_exc)
        return PAGE_FILE.is_file()


def brand_stock_page() -> bool:
    """The built-in site's folder still holds the web server's stock page ("It works"): put the placeholder there
    instead, so the bare address says the same over http as over https. A page of the owner's own is never
    touched, and the stock page is kept next to the placeholder's own copy. True when the file was replaced."""
    if not _builtin_on("000-default.conf"):
        return False
    from . import sites
    f = sites.default_docroot() / "index.html"
    try:
        if not f.is_file():
            return False
        text = f.read_text(errors="replace")
        ours = MARK in text[:400]
        if ours and text == PAGE:
            return False
        if not ours and not any(s in text[:6000] for s in STOCK_PAGES):
            return False   # the owner's page
        if not ours:
            keep = PAGE_FILE.parent / "stock-index.html"
            keep.parent.mkdir(parents=True, exist_ok=True)
            if not keep.exists():
                keep.write_text(text, encoding="utf-8")
        f.write_text(PAGE, encoding="utf-8")
        return True
    except OSError as quiet_exc:
        problems.quiet(quiet_exc)
        return False


def shown_folder() -> Path | None:
    """The folder the owner set up for the bare address: the built-in site's folder, once it holds a page of the
    owner's own. None while the built-in site is off (the owner shows nothing by IP), the folder has no index
    page, or it still holds only the web server's stock page."""
    if not _builtin_on("000-default.conf"):
        return None
    from . import sites
    root = sites.default_docroot()
    for name in INDEX_NAMES:
        f = root / name
        if not f.is_file():
            continue
        try:
            head = f.read_text(errors="replace")[:6000]
        except OSError:
            return None
        return None if MARK in head or any(s in head for s in STOCK_PAGES) else root
    return None


def render(http: bool, https: bool, cert: tuple[Path, Path] | None, folder: Path | None = None) -> str:
    # Two things still pass, because they belong to the server and not to a website: Let's Encrypt's proof for
    # names without a site of their own (the mail host), and the mail settings that mail programs look up.
    body = ["    ServerName " + HOST,
            f"    Alias /.well-known/acme-challenge/ {ACME_ROOT}/.well-known/acme-challenge/",
            f"    <Directory {ACME_ROOT}/.well-known/acme-challenge/>", "        Require all granted", "        Options None",
            "        AllowOverride None", "    </Directory>",
            f"    Alias {PAGE_URL} {PAGE_FILE}", f"    <Directory {PAGE_FILE.parent}>", "        Require all granted",
            "        Options None", "        AllowOverride None", "    </Directory>",
            r"    RedirectMatch 404 ^/(?!\.well-known/|mail/config-v1\.1\.xml$|aurora-nothing-here\.html$)", "    " + _error_document()]
    out = [HEADER]
    if http:
        out += ["<VirtualHost *:80>", *body, "</VirtualHost>", ""]
    if https and cert and folder:
        # The owner put a page of their own into the built-in site's folder: https by IP shows it, as http does.
        body = ["    ServerName " + HOST, f'    DocumentRoot "{folder}"', f'    <Directory "{folder}">', "        Options FollowSymLinks",
                "        AllowOverride All", "        Require all granted", "    </Directory>"]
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
    write_page()
    brand_stock_page()
    _builtin_https_first()
    w = wanted()
    if not (w["http"] or w["https"]):
        if not (conf.exists() or link.exists()):
            return False
        _run(["a2disconf", "-q", NAME])
        conf.unlink(missing_ok=True)
        _reload()
        return True
    text = render(w["http"], w["https"], _cert() if w["https"] else None, shown_folder() if w["https"] else None)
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
    """What the bare address shows on each port: "builtin" (Apache's built-in site, the owner's choice), "folder"
    (https shows the page the owner put into the built-in site's folder), "closed" (an error, 404, from the
    catch-all) or "none" (no website answers on that port at all)."""
    if not supported():
        return {"supported": False}
    w = wanted()
    live = (APACHE / "conf-enabled" / f"{NAME}.conf").exists()
    text = (APACHE / "conf-enabled" / f"{NAME}.conf").read_text(errors="replace") if live else ""

    def port(key: str, conf: str, vhost: str) -> str:
        if _builtin_on(conf):
            return "builtin"
        if w[key]:
            if vhost not in text:
                return "open"   # a website shows there until ensure() has run
            return "folder" if key == "https" and "DocumentRoot" in text else "closed"
        return "none"
    folder = ""
    try:
        from . import sites
        folder = str(sites.default_docroot())
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
    return {"supported": True, "http": port("http", "000-default.conf", "*:80>"), "https": port("https", "default-ssl.conf", "*:443>"),
            "folder": folder}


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
