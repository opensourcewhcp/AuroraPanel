"""Web servers side by side: each on its own port, and the conflict question only when two want the same one."""
import subprocess

import pytest

from backend import sysapps, webports


@pytest.fixture
def box(tmp_path, monkeypatch):
    ng = tmp_path / "nginx"
    (ng / "sites-available").mkdir(parents=True)
    (ng / "conf.d").mkdir()
    (ng / "nginx.conf").write_text("http {\n}\n", encoding="utf-8")
    (ng / "sites-available" / "default").write_text("server {\n\tlisten 80 default_server;\n\tlisten [::]:80 default_server;\n}\n", encoding="utf-8")
    (ng / "conf.d" / "aurora-site-a.example.conf").write_text(
        "server {\n    listen 80;\n    location / { return 301 https://$host$request_uri; }\n}\nserver {\n    listen 443 ssl;\n    listen 127.0.0.1:9000;\n}\n", encoding="utf-8")
    light = tmp_path / "lighttpd.conf"
    light.write_text('server.document-root = "/var/www/html"\nserver.port = 80\n', encoding="utf-8")
    caddy = tmp_path / "Caddyfile"
    caddy.write_text("# stock\n:80 {\n\troot * /usr/share/caddy\n\tfile_server\n}\n", encoding="utf-8")
    monkeypatch.setattr(webports, "NGINX_DIR", ng)
    monkeypatch.setattr(webports, "LIGHTTPD_CONF", light)
    monkeypatch.setattr(webports, "CADDYFILE", caddy)
    monkeypatch.setattr(webports, "IS_LINUX", True)
    busy = {80, 443, 8081}
    monkeypatch.setattr(webports, "free", lambda port: port not in busy)
    monkeypatch.setattr(webports, "_check_cmd", lambda app: None)
    monkeypatch.setattr(webports, "_active", lambda unit: False)
    from backend import firewall
    opened = []
    monkeypatch.setattr(firewall, "open_ports", lambda *p: opened.extend(p) or list(p))
    ufw = []
    monkeypatch.setattr(firewall, "add_rule", lambda action, port, proto="tcp": ufw.append((action, port, proto)))
    return {"nginx": ng, "lighttpd": light, "caddy": caddy, "opened": opened, "busy": busy, "ufw": ufw}


def test_defaults_and_suggestion(box):
    assert webports.ports("nginx") == {"http": 80, "https": 443}
    assert webports.suggest("http", skip="nginx") == 8080          # 8081 is busy
    assert webports.suggest("https") == 8443


def test_nginx_moves_every_listen_line_and_the_redirect(box):
    r = webports.set_ports("nginx", http=8080, https="auto")
    assert (r["http"], r["https"]) == (8080, 8443)                 # 443 is taken, so https moves too
    site = (box["nginx"] / "conf.d" / "aurora-site-a.example.conf").read_text()
    assert "listen 8080;" in site and "listen 8443 ssl;" in site and "listen 127.0.0.1:9000;" in site
    assert "https://$host:8443$request_uri" in site
    assert "listen [::]:8080 default_server;" in (box["nginx"] / "sites-available" / "default").read_text()
    assert webports.ports("nginx") == {"http": 8080, "https": 8443}
    assert box["opened"] == ["8080/tcp", "8443/tcp"]
    box["busy"].clear()                                            # the other server is stopped
    webports.set_ports("nginx", http=80, https=443)                # and back again
    site = (box["nginx"] / "conf.d" / "aurora-site-a.example.conf").read_text()
    assert "listen 80;" in site and "listen 443 ssl;" in site and "https://$host$request_uri" in site


def test_lighttpd_and_caddy(box):
    webports.set_ports("lighttpd", http=8080)
    assert "server.port = 8080" in box["lighttpd"].read_text() and webports.http_port("lighttpd") == 8080
    webports.set_ports("caddy", http=8082)
    text = box["caddy"].read_text()
    assert "http_port 8082" in text and "\n:8082 {" in text and webports.caddy_global(text)["http_port"] == "8082"
    box["busy"].clear()
    webports.set_ports("caddy", http=80)
    assert box["caddy"].read_text() == "# stock\n:80 {\n\troot * /usr/share/caddy\n\tfile_server\n}\n"


def test_bad_ports_are_refused_and_a_failed_check_puts_the_files_back(box, monkeypatch):
    for bad, why in ((8088, "panel"), (0, "between"), ("x", "number"), (8081, "in use")):
        with pytest.raises(webports.PortError, match=why):
            webports.set_ports("nginx", http=bad)
    before = (box["nginx"] / "sites-available" / "default").read_text()
    monkeypatch.setattr(webports, "_check_cmd", lambda app: ["nginx", "-t"])
    monkeypatch.setattr(webports.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "nginx: [emerg] bad"))
    with pytest.raises(webports.PortError, match="rejected"):
        webports.set_ports("nginx", http=8090)
    assert (box["nginx"] / "sites-available" / "default").read_text() == before and webports.http_port("nginx") == 80


def test_with_ufw_on_the_new_port_gets_an_allow_rule(box, monkeypatch):
    from backend import firewall
    monkeypatch.setattr(firewall, "open_ports", lambda *p: [])          # no firewalld here
    monkeypatch.setattr(firewall, "available", lambda: True)
    monkeypatch.setattr(firewall, "_firewalld", lambda: False)
    monkeypatch.setattr(firewall, "status", lambda: {"active": True})
    webports.set_ports("lighttpd", http=8080)
    assert box["ufw"] == [("allow", "8080", "tcp")]
    monkeypatch.setattr(firewall, "status", lambda: {"active": False})  # firewall off: nothing to open
    webports.set_ports("lighttpd", http=8090)
    assert box["ufw"] == [("allow", "8080", "tcp")]


def test_caddy_global_options_keep_what_they_do_not_touch():
    text = "{\n\temail a@b.co\n\tservers {\n\t\tprotocols h1\n\t}\n}\n\nexample.com {\n}\n"
    out = webports.caddy_set_global(text, {"http_port": "8081", "email": None})
    assert "protocols h1" in out and "email" not in out and webports.caddy_global(out) == {"http_port": "8081"}
    assert webports.caddy_set_global(":80 {\n}\n", {"auto_https": "off"}).startswith("{\n\tauto_https off\n}\n\n:80")


def test_two_servers_only_collide_on_the_same_port(monkeypatch):
    monkeypatch.setattr(sysapps, "_active", lambda units: {u: u == "apache2" for u in units})
    ports = {"apache": 80, "nginx": 80, "lighttpd": 80, "caddy": 80}
    monkeypatch.setattr(sysapps, "_http_port", lambda k: ports[k])
    monkeypatch.setattr(sysapps, "external", lambda k: None)
    with pytest.raises(sysapps.ConflictError) as e:
        sysapps._check_port80("nginx", False)
    assert e.value.info["other"] == "apache" and e.value.info["port"] == 80 and e.value.info["app_name"] == "Nginx" and e.value.info["suggested"]
    ports["nginx"] = 8081
    assert sysapps._check_port80("nginx", False) is None           # its own port: no question, nothing stopped
