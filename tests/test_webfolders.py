"""Folder sites (http://<this server>/<name>) on a server whose websites run on Nginx or Caddy, not Apache."""
import subprocess

import pytest

from backend import caddysites as C, nginxsites as N, webfolders as W


@pytest.fixture
def web(monkeypatch, tmp_path):
    base = tmp_path / "www" / "html"
    st = {"calls": [], "nginx": True, "caddy": False, "nginx_active": True, "caddy_active": False, "default_ok": True}
    monkeypatch.setattr(W, "BASE", base)
    monkeypatch.setattr(N, "TRASH", tmp_path / "trash")
    monkeypatch.setattr(W, "OWNERS", tmp_path / "webfolders.json")
    monkeypatch.setattr(W, "OFF", tmp_path / "webfolders-off.json")
    monkeypatch.setattr(N, "installed", lambda: st["nginx"])
    monkeypatch.setattr(C, "installed", lambda: st["caddy"])
    monkeypatch.setattr(N, "_active", lambda unit: st["nginx_active"])
    monkeypatch.setattr(C, "_active", lambda unit: st["caddy_active"])
    monkeypatch.setattr(N, "ensure_default", lambda: st["calls"].append("nginx default") or st["default_ok"])
    monkeypatch.setattr(C, "ensure_default", lambda: st["calls"].append("caddy default") or True)
    monkeypatch.setattr(N, "_open_firewall", lambda https: st["calls"].append("firewall"))
    monkeypatch.setattr(N, "_run", lambda argv, timeout=60: st["calls"].append(argv[0]) or subprocess.CompletedProcess(argv, 0, "", ""))
    st["base"] = base
    return st


def test_a_folder_site_is_a_folder_the_web_server_answers_by_ip(web):
    r = W.create("mysite")
    assert r["server"] == "nginx" and r["path"] == str(web["base"] / "mysite")
    assert "/mysite" in (web["base"] / "mysite" / "index.html").read_text()
    assert web["calls"][:2] == ["nginx default", "firewall"] and "chown" in web["calls"]
    got = W.list_folders()
    assert got["supported"] and got["server"] == "nginx" and got["base"] == str(web["base"])
    assert [(f["name"], f["has_index"]) for f in got["sites"]] == [("mysite", True)]


def test_caddy_serves_them_when_it_is_the_one_running(web):
    web.update(caddy=True, caddy_active=True, nginx_active=False)
    assert W.server() == "caddy"
    assert W.create("docs")["server"] == "caddy" and web["calls"][0] == "caddy default"
    web.update(nginx_active=True, caddy_active=False)
    assert W.server() == "nginx"


@pytest.mark.parametrize("name", ["", "../etc", "a b", "phpmyadmin", ".well-known", "x/y", "-lead"])
def test_names_that_are_not_a_plain_folder_are_refused(web, name):
    with pytest.raises(W.FolderError, match="short name"):
        W.create(name)
    assert not web["base"].exists() or not list(web["base"].iterdir())


def test_nothing_is_overwritten_and_nothing_made_without_a_web_server(web):
    W.create("mysite")
    with pytest.raises(W.FolderError, match="already exists"):
        W.create("mysite")
    web.update(nginx=False)
    with pytest.raises(W.FolderError, match="No web server"):
        W.create("other")
    assert W.list_folders() == {"supported": False, "server": None, "sites": [], "base": str(web["base"])}


def test_debians_own_default_site_already_serves_the_web_folder(web, monkeypatch):
    """Debian and Ubuntu ship Nginx with a default site rooted in /var/www/html: folder sites work with it as it is."""
    web["default_ok"] = False
    monkeypatch.setattr(W, "_stock_default_serves_base", lambda: True)
    assert W.create("mysite")["server"] == "nginx" and (web["base"] / "mysite" / "index.html").exists()


def test_another_default_site_in_nginx_is_said_plainly(web, monkeypatch):
    web["default_ok"] = False
    monkeypatch.setattr(W, "_stock_default_serves_base", lambda: False)
    with pytest.raises(W.FolderError, match="default one"):
        W.create("mysite")
    assert not (web["base"] / "mysite").exists()


def test_removing_moves_the_folder_to_the_recycle_bin(web, tmp_path):
    W.create("mysite")
    (web["base"] / "mysite" / "page.html").write_text("keep me")
    r = W.remove("mysite")
    assert not (web["base"] / "mysite").exists()
    assert (tmp_path / "trash").is_dir() and (tmp_path / "trash" / r["moved_to"].replace("\\", "/").rsplit("/", 1)[1] / "page.html").read_text() == "keep me"
    with pytest.raises(W.FolderError, match="No folder site"):
        W.remove("mysite")
    with pytest.raises(W.FolderError):
        W.remove("../trash")


def test_caddy_answers_the_machines_own_addresses_from_the_web_folder(monkeypatch):
    monkeypatch.setattr(C, "_run", lambda argv, timeout=60: subprocess.CompletedProcess(argv, 0, "2: eth0    inet 192.168.0.100/24 brd 192.168.0.255 scope global eth0\n", ""))
    monkeypatch.setattr(N, "_ports", lambda app="nginx": (80, 443))
    t = C.render_default("/run/php/php8.4-fpm.sock")
    assert "http://localhost, http://127.0.0.1, http://192.168.0.100 {" in t and "root * /var/www/html" in t
    assert "php_fastcgi unix//run/php/php8.4-fpm.sock" in t and "rewrite * /404.html" in t
    monkeypatch.setattr(N, "_ports", lambda app="nginx": (8081, 8444))            # next to another web server
    assert "http://192.168.0.100:8081 {" in C.render_default(None) and "php_fastcgi" not in C.render_default(None)


def test_the_routes_exist_and_need_a_login(client):
    for method, path in (("get", "/api/webfolders"), ("post", "/api/webfolders/create"), ("post", "/api/webfolders/remove"), ("post", "/api/webfolders/enabled")):
        assert getattr(client, method)(path, **({} if method == "get" else {"json": {"name": "x"}})).status_code == 401


def test_a_folder_site_keeps_the_mark_of_the_server_it_was_made_on(web, monkeypatch):
    """Made on Nginx, then the user switches to Caddy: the list still says Nginx for it."""
    assert W.create("mysite")["server"] == "nginx"
    monkeypatch.setattr(W, "server", lambda: "caddy")
    (web["base"] / "byhand").mkdir()
    got = {f["name"]: f["server"] for f in W.list_folders()["sites"]}
    assert got == {"byhand": "caddy", "mysite": "nginx"}       # one nobody recorded goes by the server of the moment
    assert {f["name"]: f["owned"] for f in W.list_folders()["sites"]} == {"byhand": False, "mysite": True}
    W.remove("mysite")
    assert "mysite" not in W._owners()


def test_folder_sites_on_nginx_and_caddy_can_keep_shadow_copies(web, monkeypatch, tmp_path):
    from backend import shadow, sites as S
    monkeypatch.setattr(S, "list_sites", lambda: {"sites": []})
    monkeypatch.setattr(S, "list_folder_sites", lambda: {"sites": []})
    W.create("mysite")
    (web["base"] / "byhand").mkdir()
    monkeypatch.setattr(S, "AVAIL", tmp_path / "no-apache")
    assert {t["id"] for t in shadow.targets()} == {"folder:mysite", "folder:byhand"}      # no Apache: every folder is one
    (tmp_path / "apache").mkdir()
    monkeypatch.setattr(S, "AVAIL", tmp_path / "apache")
    assert [t["id"] for t in shadow.targets()] == ["folder:mysite"]                       # with Apache: the ones made on Nginx or Caddy
    assert shadow.targets()[0]["path"] == str(web["base"] / "mysite")


def test_access_to_a_folder_site_can_be_switched_off_and_on_again(web, monkeypatch):
    """The pause button on a folder site of Nginx or Caddy: the folder is closed to the web server, nothing in it changes."""
    modes = []
    real = type(web["base"]).chmod
    monkeypatch.setattr(type(web["base"]), "chmod", lambda self, mode, **k: (modes.append((self.name, mode)), real(self, 0o755))[1])
    W.create("mysite")
    assert W.list_folders()["sites"][0]["enabled"] is True
    assert W.set_enabled("mysite", False) == {"ok": True, "name": "mysite", "enabled": False}
    assert modes[-1] == ("mysite", 0) and W.list_folders()["sites"][0]["enabled"] is False
    W.set_enabled("mysite", False)                                        # twice: the mode to give back isn't lost
    assert len(modes) == 1
    W.set_enabled("mysite", True)
    assert modes[-1][0] == "mysite" and modes[-1][1] != 0 and W.list_folders()["sites"][0]["enabled"] is True
    with pytest.raises(W.FolderError):
        W.set_enabled("nothere", False)
    W.set_enabled("mysite", False)
    W.remove("mysite")                                                    # removed while off: an ordinary folder in the recycle bin
    assert modes[-1][1] != 0 and W._read(W.OFF) == {}


def test_caddy_answers_forbidden_for_a_closed_folder_site(web, monkeypatch, tmp_path):
    """Seen in a clean container: with only the folder closed, Caddy said 404 Not Found, not 403."""
    off = tmp_path / "off.json"
    monkeypatch.setattr(C, "FOLDERS_OFF", off)
    monkeypatch.setattr(C, "_own_addresses", lambda: ["192.168.0.100"])
    monkeypatch.setattr(N, "_ports", lambda app="nginx": (80, 443))
    assert "@closed" not in C.render_default(None)
    off.write_text('{"website1": "755", "bad name;}": "755", "b.site": "750"}', encoding="utf-8")
    t = C.render_default(None)
    assert "\t@closed path /b.site /b.site/* /website1 /website1/*\n\trespond @closed 403" in t and "bad name" not in t
    assert t.index("respond @closed 403") < t.index("file_server")
