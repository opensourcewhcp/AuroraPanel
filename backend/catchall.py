"""The server's bare IP address (and any name nobody set up) must not show one of the websites.

Apache hands a request whose name it doesn't know to the first site on that port. With several domains on one
address and Apache's built-in https site switched off, that makes https://<the IP>/ show whichever site sorts
first, and the same goes for a stranger's domain pointed at the address.

So the panel keeps a site of its own in front of the others, only for the ports that have no built-in site in
front already. It answers 404 and belongs to nobody. It lives in conf-enabled, which Apache reads before
sites-enabled, so it is first without being listed among the websites.
"""
from __future__ import annotations

import base64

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
# What the bare address shows while the owner has put nothing of their own there. One file, nothing loaded from
# anywhere: the panel's logo travels inside it.
LOGO_FILE = Path(__file__).resolve().parent.parent / "frontend" / "img" / "logo-mark-128.png"


def _logo_tag() -> str:
    try:
        data = base64.b64encode(LOGO_FILE.read_bytes()).decode("ascii")
    except OSError:
        return ""   # a copy of the panel without its images still gets the page, minus the picture
    return f'<div class="mark"><img src="data:image/png;base64,{data}" width="96" height="96" alt="AuroraPanel"></div>'


PAGE = """<!doctype html>
<!-- aurora-placeholder 2 -->
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Nothing here yet</title>
<style>
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#eaf0f8;background:radial-gradient(120% 90% at 50% 0%,#0b1630 0%,#070b18 55%,#04060c 100%);overflow:hidden;display:grid;place-items:center}
.sky{position:fixed;inset:-20%;filter:blur(90px);opacity:.42;pointer-events:none}
.sky i{position:absolute;border-radius:50%;animation:drift 20s ease-in-out infinite alternate}
.sky i:nth-child(1){width:52%;height:36%;left:4%;top:4%;background:#12d6a6}
.sky i:nth-child(2){width:46%;height:34%;right:2%;top:16%;background:#2f7df6;animation-duration:26s;animation-delay:-7s}
.sky i:nth-child(3){width:42%;height:30%;left:30%;bottom:2%;background:#8b3dff;animation-duration:31s;animation-delay:-13s}
@keyframes drift{from{transform:translate3d(-5%,-3%,0) scale(1) rotate(-5deg)}to{transform:translate3d(6%,5%,0) scale(1.16) rotate(7deg)}}
.stars{position:fixed;inset:0;pointer-events:none;background-image:radial-gradient(1px 1px at 12% 18%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 34% 72%,#fff 50%,transparent 51%),radial-gradient(1.5px 1.5px at 58% 26%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 76% 61%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 88% 14%,#fff 50%,transparent 51%),radial-gradient(1.5px 1.5px at 22% 88%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 66% 90%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 46% 46%,#fff 50%,transparent 51%),radial-gradient(1px 1px at 5% 55%,#fff 50%,transparent 51%),radial-gradient(1.5px 1.5px at 94% 78%,#fff 50%,transparent 51%);opacity:.6;animation:twinkle 6s ease-in-out infinite alternate}
@keyframes twinkle{to{opacity:.28}}
.shade{position:fixed;inset:0;pointer-events:none;background:radial-gradient(70% 60% at 50% 50%,transparent 40%,rgba(2,4,10,.6) 100%)}
main{position:relative;width:min(560px,calc(100% - 40px));padding:48px 44px 34px;text-align:center;border-radius:30px;background:linear-gradient(180deg,rgba(18,26,44,.72),rgba(8,12,22,.72));border:1px solid rgba(255,255,255,.1);backdrop-filter:blur(22px) saturate(140%);-webkit-backdrop-filter:blur(22px) saturate(140%);box-shadow:0 40px 100px rgba(0,0,0,.6),inset 0 1px 0 rgba(255,255,255,.08);animation:rise .9s cubic-bezier(.2,.8,.2,1) both}
main::before{content:"";position:absolute;inset:0 18% auto;height:1px;background:linear-gradient(90deg,transparent,#12d6a6,#2f7df6,#8b3dff,transparent);opacity:.9}
@keyframes rise{from{opacity:0;transform:translateY(18px) scale(.985)}to{opacity:1;transform:none}}
.mark{position:relative;width:96px;height:96px;margin:0 auto 22px;animation:float 7s ease-in-out infinite}
.mark::before{content:"";position:absolute;inset:-34px;border-radius:50%;background:radial-gradient(closest-side,rgba(47,125,246,.38),rgba(139,61,255,.16) 55%,transparent 75%);filter:blur(6px);animation:glow 5s ease-in-out infinite alternate}
.mark img{position:relative;display:block;width:96px;height:96px;filter:drop-shadow(0 10px 22px rgba(18,214,166,.28))}
@keyframes float{50%{transform:translateY(-6px)}}
@keyframes glow{from{opacity:.65}to{opacity:1}}
.live{display:inline-flex;align-items:center;gap:8px;margin:0 0 16px;padding:5px 13px 5px 11px;border-radius:999px;font-size:12.5px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:#bfeee0;background:rgba(18,214,166,.1);border:1px solid rgba(18,214,166,.28)}
.live i{width:8px;height:8px;border-radius:50%;background:#12d6a6;box-shadow:0 0 0 0 rgba(18,214,166,.6);animation:pulse 2.2s ease-out infinite}
@keyframes pulse{to{box-shadow:0 0 0 9px rgba(18,214,166,0)}}
h1{margin:0 0 12px;font-size:clamp(28px,5.4vw,40px);line-height:1.12;letter-spacing:-.025em;font-weight:750;background:linear-gradient(180deg,#fff,#c9d6ea);-webkit-background-clip:text;background-clip:text;color:transparent}
p{margin:0 auto;max-width:40ch;color:#b4c0d3}
.sig{max-width:none;margin-top:30px;padding-top:20px;border-top:1px solid rgba(255,255,255,.09);font-size:14.5px;color:#9aa7bb;letter-spacing:.01em}
.sig b{font-weight:700;background:linear-gradient(90deg,#12d6a6,#4f9bff,#a56bff);-webkit-background-clip:text;background-clip:text;color:transparent}
.sig a{color:inherit;text-decoration:none}
.sig a:hover b{filter:brightness(1.25)}
@media (max-width:480px){main{padding:38px 24px 28px;border-radius:24px}}
@media (prefers-reduced-motion:reduce){.sky i,.stars,.mark,.mark::before,.live i,main{animation:none}}
</style>
</head>
<body>
<div class="sky" aria-hidden="true"><i></i><i></i><i></i></div>
<div class="stars" aria-hidden="true"></div>
<div class="shade" aria-hidden="true"></div>
<main>
__LOGO__
<div class="live"><i></i>Server online</div>
<h1>Nothing here yet.</h1>
<p>This server is awake and answering, but no website lives at this address. Try the site's own name instead.</p>
<p class="sig"><a href="https://aurora51.com" rel="noopener">Created by <b>AuroraPanel</b> at Aurosonic Speed</a></p>
</main>
</body>
</html>
""".replace("__LOGO__", _logo_tag())

# The page a website shows for an address that isn't there. Same look, its own words.
NOT_FOUND_URL = "/aurora-404.html"
NOT_FOUND_FILE = PAGE_FILE.parent / "404.html"
NOT_FOUND_NAME = "aurora-404"
_NOT_FOUND_CSS = """.code{margin:0 0 4px;font-size:clamp(68px,15vw,116px);font-weight:800;line-height:1;letter-spacing:-.045em;background:linear-gradient(90deg,#12d6a6,#4f9bff,#a56bff);-webkit-background-clip:text;background-clip:text;color:transparent}
.poem{font-size:17px;line-height:1.8;color:#c5d0e0}
</style>"""
_NOT_FOUND_BODY = """<div class="code">404</div>
<h1>Page Not Found</h1>
<p class="poem">We checked the server,<br>We checked the fridge.<br>We found your page.<br>It&rsquo;s in the fridge.</p>
"""


def _not_found_page() -> str:
    page = PAGE.replace("<!-- aurora-placeholder 2 -->", "<!-- aurora-404 1 -->", 1).replace("<title>Nothing here yet</title>", "<title>404 - Page Not Found</title>", 1)
    page = page.replace("</style>", _NOT_FOUND_CSS, 1)
    start, end = page.index('<div class="live">'), page.index('<p class="sig">')
    return page[:start] + _NOT_FOUND_BODY + page[end:]


NOT_FOUND_PAGE = _not_found_page()
NOT_FOUND_CONF = f"""# Written by AuroraPanel: the page a website here shows for an address that isn't there.
# A website with an ErrorDocument 404 of its own (in its settings or an .htaccess file) keeps that one.
Alias {NOT_FOUND_URL} {NOT_FOUND_FILE}
<Directory {NOT_FOUND_FILE.parent}>
    Require all granted
</Directory>
ErrorDocument 404 {NOT_FOUND_URL}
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


def write_not_found_page() -> bool:
    """Keep the "Page Not Found" page on disk where any web server can read it. True when it is there."""
    try:
        if not NOT_FOUND_FILE.is_file() or NOT_FOUND_FILE.read_text(encoding="utf-8") != NOT_FOUND_PAGE:
            NOT_FOUND_FILE.parent.mkdir(parents=True, exist_ok=True)
            NOT_FOUND_FILE.write_text(NOT_FOUND_PAGE, encoding="utf-8")
            NOT_FOUND_FILE.chmod(0o644)
            for d in (NOT_FOUND_FILE.parent, NOT_FOUND_FILE.parent.parent):
                d.chmod(0o755)
        return True
    except OSError as quiet_exc:
        problems.quiet(quiet_exc)
        return NOT_FOUND_FILE.is_file()


def ensure_not_found() -> bool:
    """Give every website on Apache the panel's "Page Not Found" page for addresses that aren't there, unless the
    site has one of its own. True when Apache was changed. Apache is asked first: a refusal leaves everything as it was."""
    if not supported():
        return False
    conf = APACHE / "conf-available" / f"{NOT_FOUND_NAME}.conf"
    link = APACHE / "conf-enabled" / f"{NOT_FOUND_NAME}.conf"
    if not write_not_found_page():
        return False
    old = conf.read_text(encoding="utf-8") if conf.exists() else None
    if old == NOT_FOUND_CONF and link.exists():
        return False
    conf.write_text(NOT_FOUND_CONF, encoding="utf-8")
    _run(["a2enconf", "-q", NOT_FOUND_NAME])
    if _run(["apache2ctl", "configtest"]).returncode != 0:
        if old is None:
            _run(["a2disconf", "-q", NOT_FOUND_NAME])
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


def show_builtin() -> dict:
    """The way back from close(): switch Apache's built-in sites on again, so the bare address shows the web folder
    (and folder sites, phpMyAdmin and webmail answer by IP again)."""
    if not supported():
        return {"supported": False}
    from . import sites
    for conf in ("000-default.conf", "default-ssl.conf"):
        path = sites.AVAIL / conf
        if path.is_file() and not sites._enabled(conf):
            sites._set_system_enabled(path, True)
    ensure()
    return status()


def close() -> dict:
    """Show nothing on the bare address: switch Apache's built-in sites off, which leaves the catch-all in front."""
    if not supported():
        return {"supported": False}
    from . import sites
    done = []
    try:
        for conf in ("000-default.conf", "default-ssl.conf"):
            if not sites._enabled(conf):
                continue
            path = sites.AVAIL / conf
            sites._set_system_enabled(path, False)
            done.append(path)
    except sites.SiteError:
        # Both or neither: http closed with https still open would be half an answer.
        for path in done:
            try:
                sites._set_system_enabled(path, True)
            except sites.SiteError as quiet_exc:
                problems.quiet(quiet_exc)
        raise
    ensure()
    return status()
