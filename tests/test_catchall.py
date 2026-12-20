"""The bare IP address never shows one of the websites; and the virus database update next to the background updater."""
from __future__ import annotations

from pathlib import Path

import pytest

from backend import antivirus, catchall

ROOT = Path(__file__).resolve().parent.parent
SITE80 = "<VirtualHost *:80>\n    ServerName shop.example.com\n</VirtualHost>\n"
SITE443 = SITE80 + "<VirtualHost *:443>\n    ServerName shop.example.com\n</VirtualHost>\n"


@pytest.fixture
def apache(monkeypatch, tmp_path):
    """A Debian-style /etc/apache2 in a temp folder. builtin = the built-in sites that are switched on."""
    root = tmp_path / "apache2"
    for d in ("conf-enabled", "conf-available", "sites-enabled", "sites-available", "ssl"):
        (root / d).mkdir(parents=True)
    st = {"calls": [], "configtest": 0, "builtin": set(), "root": root}

    def run(argv, timeout=60):
        st["calls"].append(argv)
        if argv[0] == "a2enconf":
            (root / "conf-enabled" / f"{argv[-1]}.conf").write_text((root / "conf-available" / f"{argv[-1]}.conf").read_text())
        elif argv[0] == "a2disconf":
            (root / "conf-enabled" / f"{argv[-1]}.conf").unlink(missing_ok=True)
        elif argv[0] == "apache2ctl":
            return catchall.subprocess.CompletedProcess(argv, st["configtest"], "", "")
        return catchall.subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(catchall, "APACHE", root)
    monkeypatch.setattr(catchall, "_run", run)
    monkeypatch.setattr(catchall, "supported", lambda: True)
    monkeypatch.setattr(catchall, "_builtin_on", lambda conf: conf in st["builtin"])
    monkeypatch.setattr(catchall, "_cert", lambda: (root / "ssl" / "c.crt", root / "ssl" / "c.key"))
    monkeypatch.setattr(catchall, "_builtin_https_first", lambda: st["calls"].append(["https-first"]))
    from backend import sites
    web = tmp_path / "www" / "html"
    web.mkdir(parents=True)
    monkeypatch.setattr(sites, "default_docroot", lambda: web)
    monkeypatch.setattr(catchall, "PAGE_FILE", tmp_path / "share" / "bare" / "index.html")
    st["web"] = web
    st["site"] = lambda name, text: (root / "sites-enabled" / name).write_text(text)
    st["live"] = lambda: (root / "conf-enabled" / "000-aurora-catchall.conf")
    return st


def test_https_by_ip_is_closed_when_only_domains_answer_there(apache):
    apache["builtin"] = {"000-default.conf"}          # http has Apache's built-in site, https has none
    apache["site"]("shop.example.com.conf", SITE443)
    assert catchall.status()["https"] == "open"        # before: the first website would show
    assert catchall.ensure() is True
    text = apache["live"]().read_text()
    assert "<VirtualHost *:443>" in text and "<VirtualHost *:80>" not in text
    assert "ServerName aurora-catchall.invalid" in text and "SSLCertificateFile" in text
    st = catchall.status()
    assert (st["http"], st["https"], st["folder"]) == ("builtin", "closed", str(apache["web"]))
    assert ["systemctl", "reload", "apache2"] in apache["calls"]


def test_both_ports_closed_when_no_built_in_site_is_on(apache):
    apache["site"]("shop.example.com.conf", SITE443)
    catchall.ensure()
    text = apache["live"]().read_text()
    assert text.index("<VirtualHost *:80>") < text.index("<VirtualHost *:443>")
    assert (catchall.status()["http"], catchall.status()["https"]) == ("closed", "closed")


def test_nothing_changes_the_second_time(apache):
    apache["site"]("shop.example.com.conf", SITE443)
    catchall.ensure()
    apache["calls"].clear()
    assert catchall.ensure() is False
    assert not [c for c in apache["calls"] if c[0] in ("systemctl", "a2enconf")]


def test_it_goes_away_when_the_owner_turns_the_built_in_sites_on(apache):
    apache["site"]("shop.example.com.conf", SITE443)
    catchall.ensure()
    apache["builtin"] = {"000-default.conf", "default-ssl.conf"}
    assert catchall.ensure() is True
    assert not apache["live"]().exists() and not (apache["root"] / "conf-available" / "000-aurora-catchall.conf").exists()
    assert (catchall.status()["http"], catchall.status()["https"]) == ("builtin", "builtin")


def test_no_websites_means_no_catch_all(apache):
    assert catchall.ensure() is False and not apache["live"]().exists()
    assert (catchall.status()["http"], catchall.status()["https"]) == ("none", "none")


def test_a_site_on_port_80_only_does_not_open_a_443_catch_all(apache):
    apache["site"]("plain.example.com.conf", SITE80)
    catchall.ensure()
    text = apache["live"]().read_text()
    assert "<VirtualHost *:80>" in text and "*:443" not in text


def test_apache_refusing_it_leaves_nothing_behind(apache):
    apache["site"]("shop.example.com.conf", SITE443)
    apache["configtest"] = 1
    assert catchall.ensure() is False
    assert not apache["live"]().exists()
    assert ["systemctl", "reload", "apache2"] not in apache["calls"]


def test_certificate_proofs_and_mail_settings_still_pass():
    import re
    text = catchall.render(True, True, (Path("/c.crt"), Path("/c.key")))
    rx = re.compile(re.search(r"RedirectMatch 404 (\S+)", text).group(1))
    for refused in ("/", "/index.php", "/wp-admin/", "/auroradash/", "/phpmyadmin", "/mail/other"):
        assert rx.search(refused), refused
    for passes in ("/.well-known/acme-challenge/token", "/.well-known/autoconfig/mail/config-v1.1.xml", "/mail/config-v1.1.xml", "/aurora-nothing-here.html"):
        assert not rx.search(passes), passes
    assert "Alias /.well-known/acme-challenge/ /var/www/html/.well-known/acme-challenge/" in text
    assert text.count("ServerName aurora-catchall.invalid") == 2


def test_close_switches_the_built_in_sites_off(apache, monkeypatch):
    from backend import sites
    apache["builtin"] = {"000-default.conf", "default-ssl.conf"}
    apache["site"]("shop.example.com.conf", SITE443)
    off = []
    monkeypatch.setattr(sites, "_enabled", lambda conf: conf in apache["builtin"])
    monkeypatch.setattr(sites, "_set_system_enabled", lambda conf, on: (off.append((conf.name, on)), apache["builtin"].discard(conf.name)))
    r = catchall.close()
    assert (r["http"], r["https"]) == ("closed", "closed")
    assert off == [("000-default.conf", False), ("default-ssl.conf", False)]


def test_ensure_quietly_never_raises(monkeypatch):
    def boom():
        raise OSError("disk")
    monkeypatch.setattr(catchall, "ensure", boom)
    assert catchall.ensure_quietly() is False


def test_site_changes_refresh_the_catch_all():
    src = (ROOT / "backend" / "sites.py").read_text(encoding="utf-8")
    assert src.count("_catchall()") >= 4  # after a site is saved, removed, a built-in site is switched, plus the helper
    js = (ROOT / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    assert "function bareNote(parent, bare, reload)" in js and "Show nothing by IP" in js


def test_virus_database_update_steps_around_the_background_updater():
    s = antivirus.UPDATE_SCRIPT
    assert s.index('systemctl stop "$svc"') < s.index("\nfreshclam\n") < s.index('systemctl start "$svc"')
    assert 'if [ "$rc" = 1 ]' in s and s.rstrip().endswith('exit "$rc"')


def test_a_built_in_https_site_enabled_by_hand_is_moved_to_the_front(monkeypatch):
    from backend import sites
    moved = []
    monkeypatch.setattr(sites, "_enabled", lambda conf: conf == "default-ssl.conf")
    monkeypatch.setattr(sites, "ensure_https_first", lambda: moved.append(1) or True)
    catchall._builtin_https_first()
    assert moved == [1]
    monkeypatch.setattr(sites, "_enabled", lambda conf: False)
    catchall._builtin_https_first()
    assert moved == [1]


# ----------------------------------------------------------------------------- what the bare address says
def test_placeholder_page_is_self_contained_and_signed():
    p = catchall.PAGE
    assert "Created by <b>AuroraPanel</b> at Aurosonic Speed" in p and p.startswith("<!doctype html>")
    assert catchall.MARK in p[:200] and 'name="robots" content="noindex' in p
    assert "<script" not in p and "\u2014" not in p
    # nothing is loaded from elsewhere: the only address in it is the link in the signature
    assert p.count("http") == 1 and 'href="https://aurora51.com"' in p


def test_the_catch_all_answers_with_the_placeholder_page(apache):
    apache["builtin"] = {"000-default.conf"}
    apache["site"]("shop.example.com.conf", SITE443)
    catchall.ensure()
    text = apache["live"]().read_text()
    assert catchall.PAGE_FILE.read_text(encoding="utf-8") == catchall.PAGE
    assert "ErrorDocument 404 /aurora-nothing-here.html" in text and f"Alias /aurora-nothing-here.html {catchall.PAGE_FILE}" in text


def test_the_stock_page_of_the_web_server_is_replaced_and_kept(apache):
    apache["builtin"] = {"000-default.conf"}
    idx = apache["web"] / "index.html"
    idx.write_text("<html><title>Apache2 Ubuntu Default Page: It works</title></html>")
    assert catchall.brand_stock_page() is True
    assert idx.read_text(encoding="utf-8") == catchall.PAGE
    assert "Apache2 Ubuntu Default Page" in (catchall.PAGE_FILE.parent / "stock-index.html").read_text()
    assert catchall.brand_stock_page() is False          # already ours, nothing to do
    idx.write_text(catchall.PAGE.replace("Nothing here yet.", "An older wording."), encoding="utf-8")
    assert catchall.brand_stock_page() is True           # an older placeholder of ours is brought up to date
    assert idx.read_text(encoding="utf-8") == catchall.PAGE


def test_the_owners_own_page_is_never_touched_and_is_shown_over_https(apache):
    apache["builtin"] = {"000-default.conf"}
    apache["site"]("shop.example.com.conf", SITE443)
    idx = apache["web"] / "index.html"
    idx.write_text("<h1>My server</h1>")
    assert catchall.brand_stock_page() is False and idx.read_text() == "<h1>My server</h1>"
    assert catchall.shown_folder() == apache["web"]
    catchall.ensure()
    text = apache["live"]().read_text()
    assert f'DocumentRoot "{apache["web"]}"' in text and "RedirectMatch" not in text
    assert catchall.status()["https"] == "folder"


def test_no_page_or_only_a_placeholder_means_no_folder(apache):
    apache["builtin"] = {"000-default.conf"}
    assert catchall.shown_folder() is None                       # empty folder
    (apache["web"] / "index.html").write_text(catchall.PAGE, encoding="utf-8")
    assert catchall.shown_folder() is None                       # the panel's placeholder
    (apache["web"] / "index.html").write_text("<title>Apache2 Debian Default Page: It works</title>")
    assert catchall.shown_folder() is None                       # the web server's stock page
    (apache["web"] / "index.html").write_text("<h1>mine</h1>")
    apache["builtin"] = set()
    assert catchall.shown_folder() is None                       # the owner shows nothing by IP
    assert catchall.brand_stock_page() is False
