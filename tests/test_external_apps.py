"""Server software another control panel (or a hand build) put on the machine: reported, and left alone.

Such a server has no package, so the panel used to call it "not installed" and offer to install its own copy
on top, which would have started a second server on the same ports."""
import os
import subprocess
from pathlib import Path

import pytest

from backend import databases, nginxsites as N, sysapps

FRONT = Path(__file__).resolve().parent.parent / "frontend"
AA_NGINX = "/www/server/nginx/sbin/nginx"
AA_MYSQL = "/www/server/mysql/bin/mysqld"


@pytest.fixture
def linux(monkeypatch):
    monkeypatch.setattr(sysapps, "IS_LINUX", True)
    monkeypatch.setattr(sysapps, "_require_linux", lambda: None)
    monkeypatch.setattr(sysapps, "_dpkg_status", lambda pkgs: {p: None for p in pkgs})
    monkeypatch.setattr(sysapps, "_dpkg_broken", lambda pkgs: set())
    monkeypatch.setattr(sysapps, "_pg_server_pkgs", lambda: {})


def test_a_program_no_package_owns_is_external(linux, monkeypatch):
    monkeypatch.setattr(sysapps.shutil, "which", lambda name, path=None: "/usr/bin/nginx" if name == "nginx" else None)
    monkeypatch.setattr(sysapps, "_owned", lambda path: False)
    assert sysapps._unpackaged("nginx") == os.path.realpath("/usr/bin/nginx") == sysapps.external("nginx")
    assert sysapps._unpackaged("caddy") is None and sysapps.external("phpfpm") is None
    # A package's own program (nginx-core without the nginx metapackage, say) is the package manager's business.
    monkeypatch.setattr(sysapps, "_owned", lambda path: True)
    assert sysapps._unpackaged("nginx") is None


def test_the_usual_places_are_checked_when_it_is_not_on_the_path(linux, monkeypatch):
    monkeypatch.setattr(sysapps.shutil, "which", lambda name, path=None: None)
    monkeypatch.setattr(sysapps.os.path, "isfile", lambda p: p == AA_MYSQL)
    monkeypatch.setattr(sysapps, "_owned", lambda path: False)
    assert sysapps._unpackaged("mariadb") == os.path.realpath(AA_MYSQL)
    assert sysapps._unpackaged("nginx") is None


def test_our_own_package_is_never_external(linux, monkeypatch):
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: "/usr/sbin/nginx")
    assert sysapps.external("nginx") == "/usr/sbin/nginx"
    monkeypatch.setattr(sysapps, "_dpkg_status", lambda pkgs: {p: "1.26" for p in pkgs})
    assert sysapps.external("nginx") is None
    monkeypatch.setattr(sysapps, "_dpkg_status", lambda pkgs: {p: None for p in pkgs})
    monkeypatch.setattr(sysapps, "_dpkg_broken", lambda pkgs: set(pkgs))  # half-installed: Repair handles it
    assert sysapps.external("nginx") is None
    monkeypatch.setattr(sysapps, "IS_LINUX", False)
    assert sysapps.external("nginx") is None


def test_owned_asks_the_package_manager_about_the_link_and_its_target(monkeypatch):
    asked = []

    def run(argv, **kw):
        asked.append(argv)
        return subprocess.CompletedProcess(argv, 1, "", "no path found")
    monkeypatch.setattr(sysapps.subprocess, "run", run)
    monkeypatch.setattr(sysapps.distro, "is_dnf", lambda: False)
    monkeypatch.setattr(sysapps.os.path, "realpath", lambda p: AA_NGINX)
    assert sysapps._owned("/usr/bin/nginx") is False
    assert asked == [["dpkg-query", "-S", "/usr/bin/nginx"], ["dpkg-query", "-S", AA_NGINX]]
    def gone(argv, **kw):
        raise OSError("no such program")
    monkeypatch.setattr(sysapps.subprocess, "run", gone)
    assert sysapps._owned("/usr/bin/nginx") is False     # no package manager to ask: nobody owns it
    monkeypatch.setattr(sysapps.distro, "is_dnf", lambda: True)
    monkeypatch.setattr(sysapps.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "nginx-1.26", ""))
    assert sysapps._owned("/usr/sbin/nginx") is True


def test_install_start_and_uninstall_are_refused(linux, monkeypatch):
    launched = []
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: AA_NGINX if app_id == "nginx" else None)
    monkeypatch.setattr(sysapps.jobs, "launch", lambda *a, **k: launched.append(a))
    monkeypatch.setattr(sysapps.jobs, "apt_install", lambda *a, **k: launched.append(a))
    monkeypatch.setattr(sysapps.subprocess, "run", lambda *a, **k: launched.append(a))
    for call in (lambda: sysapps.install("nginx"), lambda: sysapps.install("nginx", True), lambda: sysapps.uninstall("nginx"),
                 lambda: sysapps.control("nginx", "stop"), lambda: sysapps.control("nginx", "restart", True)):
        with pytest.raises(sysapps.SysAppError, match="outside this panel") as e:
            call()
        assert AA_NGINX in str(e.value) and not isinstance(e.value, sysapps.ConflictError)
    assert launched == []


def test_another_panels_web_server_is_never_stopped_to_make_room(linux, monkeypatch):
    ran = []
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: AA_NGINX if app_id == "nginx" else None)
    monkeypatch.setattr(sysapps, "_running_web_server", lambda exclude: "nginx")
    monkeypatch.setattr(sysapps.subprocess, "run", lambda *a, **k: ran.append(a))
    monkeypatch.setattr(sysapps.jobs, "launch", lambda *a, **k: ran.append(a))
    monkeypatch.setattr(sysapps.jobs, "apt_install", lambda *a, **k: ran.append(a))
    for switch in (False, True):
        with pytest.raises(sysapps.SysAppError, match="won't stop it") as e:
            sysapps.install("apache", switch)
        assert not isinstance(e.value, sysapps.ConflictError)  # no "switch?" question: the answer is no
    assert ran == []


def test_databases_page_reports_it_and_offers_no_install(linux, monkeypatch):
    monkeypatch.setattr(databases, "IS_LINUX", True)
    monkeypatch.setattr(databases.shutil, "which", lambda name, path=None: f"/usr/bin/{name}")
    monkeypatch.setattr(databases.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 1, "", "no packages found"))
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: AA_MYSQL if app_id == "mariadb" else None)
    st = databases.mysql_status()
    assert st == {"installed": False, "running": False, "broken": False, "external": AA_MYSQL}
    assert databases.mysql_available() is False
    with pytest.raises(databases.DatabaseError, match="outside this panel"):
        databases.mysql_require()
    with pytest.raises(databases.DatabaseError, match="outside this panel"):
        databases.install_pkg("mariadb-server")
    # The package itself, installed: nothing external about it.
    monkeypatch.setattr(databases.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "ii \nactive\n", ""))
    assert databases.mysql_status()["external"] is None and databases.mysql_status()["installed"] is True


def test_postgres_status_carries_it_too(linux, monkeypatch):
    monkeypatch.setattr(databases, "IS_LINUX", True)
    monkeypatch.setattr(databases.shutil, "which", lambda name, path=None: None)
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: "/www/server/pgsql/bin/postgres")
    assert databases.pg_status() == {"installed": False, "running": False, "external": "/www/server/pgsql/bin/postgres"}
    with pytest.raises(databases.DatabaseError, match="outside this panel"):
        databases.pg_require()


def test_nginx_websites_stays_out_when_the_settings_live_elsewhere(linux, monkeypatch, tmp_path):
    monkeypatch.setattr(N.shutil, "which", lambda name, path=None: f"/usr/bin/{name}")
    monkeypatch.setattr(N, "_active", lambda unit: False)
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: AA_NGINX)
    monkeypatch.setattr(N, "CONF_DIR", tmp_path / "missing")
    assert N.external() == AA_NGINX and N.installed() is False
    st = N.status()
    assert st["installed"] is False and st["external"] == AA_NGINX and st["sites"] == []
    with pytest.raises(N.NginxError, match="isn't installed"):
        N.create({"server_name": "a.example"})
    # A hand build that does use /etc/nginx/conf.d keeps working as before.
    (tmp_path / "conf.d").mkdir()
    monkeypatch.setattr(N, "CONF_DIR", tmp_path / "conf.d")
    assert N.external() is None and N.installed() is True


def test_the_pages_show_it_without_an_install_button():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    card = app_js[app_js.index("function externalCard(a)"):app_js.index("function card(a)")]
    assert "Managed elsewhere" in card and "a.external" in card and "doInstall" not in card and "doCtl" not in card
    assert "if (a.external) return externalCard(a);" in app_js
    offer = app_js[app_js.index("function dbOffer("):app_js.index("const install = !d.installed;")]
    assert "if (d.external)" in offer and "is managed outside this panel" in offer and "sysappInstall" not in offer
    nginx_js = (FRONT / "js" / "nginx.js").read_text(encoding="utf-8")
    assert "if (d.external)" in nginx_js and "aren't managed here" in nginx_js


def test_nothing_is_external_off_linux(monkeypatch):
    monkeypatch.setattr(sysapps, "IS_LINUX", False)
    assert sysapps._unpackaged("nginx") is None and sysapps.external("mariadb") is None


def test_status_marks_it_and_keeps_it_not_installed(linux, monkeypatch):
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: AA_NGINX if app_id == "nginx" else None)
    monkeypatch.setattr(sysapps, "_dpkg_status", lambda pkgs: {p: ("2.4" if p == "apache2" else None) for p in pkgs})
    monkeypatch.setattr(sysapps, "_dpkg_broken", lambda pkgs: {"mariadb-server"} & set(pkgs))
    monkeypatch.setattr(sysapps, "_active", lambda units: {u: False for u in units})
    monkeypatch.setattr(sysapps, "_ram_mb", lambda: {})
    monkeypatch.setattr(sysapps, "_docroot", lambda k: None)
    monkeypatch.setattr(sysapps, "SERVER_APPS", {})
    monkeypatch.setattr(sysapps, "_docker_dbs", lambda: [])
    apps = {a["id"]: a for a in sysapps.status()["apps"]}
    assert apps["nginx"]["external"] == AA_NGINX and apps["nginx"]["installed"] is False
    assert apps["apache"]["external"] is None and apps["apache"]["installed"] is True
    assert apps["mariadb"]["external"] is None and apps["mariadb"]["broken"] is True   # half-installed: Repair, not "elsewhere"
    assert apps["caddy"]["external"] is None


def test_ordinary_installs_still_go_ahead(linux, monkeypatch):
    """Nothing external on the machine: the same apt jobs as before are started."""
    started = []
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: None)
    monkeypatch.setattr(sysapps, "_running_web_server", lambda exclude: None)
    monkeypatch.setattr(sysapps.jobs, "apt_install", lambda title, pkgs, **k: started.append((title, pkgs[-1])) or "job")
    assert sysapps.install("nginx") == "job" and databases.install_pkg("mariadb-server") == "job" and databases.install_pkg("phpmyadmin") == "job"
    assert started == [("install Nginx", "nginx"), ("install mariadb-server", "mariadb-server"), ("install phpmyadmin", "phpmyadmin")]
    with pytest.raises(databases.DatabaseError, match="Unsupported"):
        databases.install_pkg("rm -rf")


OLS_CONF = """serverName
tuning  {
  maxConnections          10000
  maxSSLConnections       10000
  keepAliveTimeout        5
  maxKeepAliveReq         10000
  enableGzipCompress      1
}
listener Default{
    address                  *:8088
    secure                   0
    map                      Example *
}
"""


def test_openlitespeed_ports_are_read_from_and_written_to_its_listeners():
    """A fresh OpenLiteSpeed listens on 8088, which is this panel's own port."""
    from backend import webports
    assert webports.ols_ports(OLS_CONF) == {"http": 8088}
    both = OLS_CONF + "listener SSL {\n    address   *:443\n    secure    1\n}\n"
    assert webports.ols_ports(both) == {"http": 8088, "https": 443}
    out = webports._rewrite("openlitespeed", webports.OLS_CONF, both, {"http": 8088, "https": 443}, {"http": 80, "https": 443})
    assert "address                  *:80\n" in out and "*:8088" not in out and "address   *:443" in out
    assert webports._check_cmd("openlitespeed") is None and "openlitespeed" in webports.APPS and webports.UNITS["openlitespeed"] == "lshttpd"


def test_openlitespeed_and_nodejs_are_in_the_catalog(linux, monkeypatch):
    assert sysapps.CATALOG["openlitespeed"]["group"] == "web" and "openlitespeed" in sysapps.WEB_SERVERS
    assert sysapps.CATALOG["nodejs"]["group"] == "extra" and sysapps.CATALOG["nodejs"]["also"] == ["npm"]
    started = []
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: None)
    monkeypatch.setattr(sysapps.jobs, "apt_install", lambda title, pkgs, **k: started.append((title, pkgs)) or "job")
    assert sysapps.install("nodejs") == "job" and started == [("install Node.js", ["nodejs", "npm"])]
    # LiteSpeed has no packages for Fedora: said plainly, before anything is added
    monkeypatch.setattr(sysapps.distro, "is_dnf", lambda: True)
    monkeypatch.setattr(sysapps.distro, "el_major", lambda: None)
    with pytest.raises(sysapps.SysAppError, match="not for Fedora"):
        sysapps._ols_repo(lambda line: None)
    monkeypatch.setattr(sysapps, "_dpkg_status", lambda pkgs: {})
    monkeypatch.setattr(sysapps, "_install_ols", lambda switch, port: pytest.fail("no job on Fedora"))
    with pytest.raises(sysapps.SysAppError, match="not for Fedora"):
        sysapps.install("openlitespeed")


def test_openlitespeed_settings_change_only_what_was_asked(monkeypatch, tmp_path):
    from backend import appconfig, webports
    conf, admin = tmp_path / "httpd_config.conf", tmp_path / "admin_config.conf"
    conf.write_text(OLS_CONF, encoding="utf-8")
    admin.write_text("listener adminListener{\n  address               *:7080\n  secure                1\n}\n", encoding="utf-8")
    applied, passwords = [], []
    monkeypatch.setattr(appconfig, "OLS_CONF", conf)
    monkeypatch.setattr(appconfig, "OLS_ADMIN_CONF", admin)
    monkeypatch.setattr(webports, "OLS_CONF", conf)
    monkeypatch.setattr(appconfig, "_apply", lambda writes, validate, unit, action="reload", extra_rollback=None: (applied.append((sorted(p.name for p in writes), validate, unit, action)), [p.write_text(t, encoding="utf-8") for p, t in writes.items()]))
    monkeypatch.setattr(appconfig, "_active", lambda unit: False)
    monkeypatch.setattr(appconfig.__dict__["sysapps"] if "sysapps" in appconfig.__dict__ else __import__("backend.sysapps", fromlist=["x"]), "ols_set_admin_password", lambda p: passwords.append(p))
    s = appconfig.openlitespeed_settings()
    assert s["values"]["http_port"] == "8088" and s["values"]["maxConnections"] == "10000" and s["values"]["enableGzipCompress"] == "On"
    assert s["values"]["admin_port"] == "7080" and s["values"]["admin_password"] == ""
    assert [g["title"] for g in s["schema"]] == ["Ports", "Server", "WebAdmin console"]
    appconfig.openlitespeed_save({"maxConnections": "2000", "enableGzipCompress": "Off", "admin_port": "7443"})
    text = conf.read_text(encoding="utf-8")
    assert "maxConnections          2000" in text and "enableGzipCompress      0" in text and "keepAliveTimeout        5" in text and "*:8088" in text
    assert "*:7443" in admin.read_text(encoding="utf-8") and applied[-1][1:] == (None, "lshttpd", "restart")
    with pytest.raises(appconfig.AppConfigError, match="12 characters"):
        appconfig.openlitespeed_save({"admin_password": "short"})
    appconfig.openlitespeed_save({"admin_password": "a-long-enough-password"})
    assert passwords == ["a-long-enough-password"]
    with pytest.raises(appconfig.AppConfigError, match="taken"):
        appconfig.openlitespeed_save({"admin_port": "8088"})
    with pytest.raises(appconfig.AppConfigError, match="Unknown setting"):
        appconfig.openlitespeed_save({"rm": "-rf"})


def test_package_signing_keys_are_made_binary_without_gpg():
    """A clean Debian has no gpg: the first try at installing OpenLiteSpeed there ended in "No such file: gpg"."""
    import base64
    raw = bytes(range(200)) * 3
    b64 = base64.b64encode(raw)
    armored = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: x\n\n" + b"\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + b"\n=AbCd\n-----END PGP PUBLIC KEY BLOCK-----\n"
    assert sysapps._dearmor(armored) == raw and sysapps._dearmor(armored + armored) == raw + raw
    assert sysapps._dearmor(raw) == raw                                   # already binary: left as it is


def test_openlitespeed_gets_its_systemd_unit_when_the_package_left_it_out(monkeypatch, tmp_path):
    """Clean Debian 13: the package was installed, but "Unit lshttpd.service does not exist"."""
    home, units, ran = tmp_path / "lsws", tmp_path / "units", []
    (home / "admin/misc").mkdir(parents=True)
    units.mkdir()
    (home / "admin/misc/lshttpd.service").write_text("[Service]\nExecStart=/usr/local/lsws/bin/lswsctrl start\n", encoding="utf-8")
    known = {"rc": 1}
    monkeypatch.setattr(sysapps, "OLS_HOME", home)
    monkeypatch.setattr(sysapps, "OLS_UNIT_DIR", units)
    monkeypatch.setattr(sysapps.subprocess, "run", lambda argv, **k: (ran.append(argv), subprocess.CompletedProcess(argv, known["rc"] if argv[:2] == ["systemctl", "cat"] else 0, "", ""))[1])
    sysapps._ols_unit("lshttpd")
    assert "lswsctrl start" in (units / "lshttpd.service").read_text(encoding="utf-8") and ["systemctl", "daemon-reload"] in ran
    ran.clear()
    known["rc"] = 0                                                       # the unit is there: nothing is touched
    (units / "lshttpd.service").unlink()
    sysapps._ols_unit("lshttpd")
    assert ran == [["systemctl", "cat", "lshttpd"]] and not (units / "lshttpd.service").exists()


def test_openlitespeed_repository_on_the_red_hat_family(linux, monkeypatch, tmp_path):
    """AlmaLinux 9: the repo package LiteSpeed used to publish answers 404 for el9. The repository file is written here."""
    repo, key, got = tmp_path / "litespeed.repo", tmp_path / "rpm-gpg" / "KEY", []
    monkeypatch.setattr(sysapps, "OLS_RPM_REPO", repo)
    monkeypatch.setattr(sysapps, "OLS_RPM_KEY", key)
    monkeypatch.setattr(sysapps.distro, "is_dnf", lambda: True)
    monkeypatch.setattr(sysapps.distro, "el_major", lambda: 9)
    monkeypatch.setattr(sysapps.subprocess, "run", lambda argv, **k: (got.append(argv), subprocess.CompletedProcess(argv, 0, b"KEYDATA", b""))[1])
    sysapps._ols_repo(lambda line: None)
    text = repo.read_text(encoding="utf-8")
    assert "baseurl=https://rpms.litespeedtech.com/centos/9/$basearch/" in text and "baseurl=https://rpms.litespeedtech.com/centos/9/update/$basearch/" in text
    assert f"gpgkey=file://{key}" in text and key.read_bytes() == b"KEYDATA" and got[0][-1].endswith("RPM-GPG-KEY-litespeed")
    assert not any(a[:3] == ["dnf", "-y", "install"] for a in got)       # rpm -q said EPEL and Remi are there (rc 0 in this test)
    assert ["dnf", "config-manager", "--set-enabled", "crb"] in got
    got.clear()
    sysapps._ols_repo(lambda line: None)                                  # already there: no key is fetched again
    assert not any(a[0] == "curl" for a in got)


def test_a_web_server_runs_when_its_install_job_is_done(linux, monkeypatch):
    """Clean container, "Install Apache" with "switch": Caddy was stopped, Apache installed but not started, nothing answered."""
    got, ran, lines = {}, [], []
    monkeypatch.setattr(sysapps, "_unpackaged", lambda app_id: None)
    monkeypatch.setattr(sysapps, "_dpkg_status", lambda pkgs: {})
    monkeypatch.setattr(sysapps, "_dpkg_broken", lambda pkgs: set())
    monkeypatch.setattr(sysapps, "_check_port80", lambda app_id, switch, port=None: None)
    monkeypatch.setattr(sysapps.jobs, "apt_install", lambda title, pkgs, **k: got.update(k) or "job")
    monkeypatch.setattr(sysapps.subprocess, "run", lambda argv, **k: (ran.append(argv), subprocess.CompletedProcess(argv, 0, "", ""))[1])
    assert sysapps.install("nginx") == "job" and callable(got["after"])
    monkeypatch.setattr(sysapps, "_running_web_server", lambda app_id: None)
    got["after"](lines.append)
    assert ran == [["systemctl", "enable", "--now", "nginx"]] and lines == ["• Nginx started"]
    ran.clear()
    monkeypatch.setattr(sysapps, "_running_web_server", lambda app_id: "caddy")   # the port went to someone else meanwhile
    got["after"](lines.append)
    assert ran == []
    got.clear()
    sysapps.install("nodejs")
    assert got.get("after") is None                                               # nothing to start
