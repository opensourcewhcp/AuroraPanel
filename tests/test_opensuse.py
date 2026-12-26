"""openSUSE: the Debian-named commands are answered through zypper, and its Apache keeps its own /etc/apache2."""
import subprocess

import pytest

from backend import distro, fedora_compat as fc, packages, updates


@pytest.fixture
def suse(monkeypatch):
    monkeypatch.setattr(fc, "is_suse", lambda: True)


@pytest.mark.parametrize("text,suse_family", [
    ('NAME="openSUSE Leap"\nID="opensuse-leap"\nID_LIKE="suse opensuse"\n', True),
    ('NAME="openSUSE Tumbleweed"\nID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n', True),
    ('NAME="SLES"\nID="sles"\nID_LIKE="suse"\n', True),
    ('NAME="Fedora Linux"\nID=fedora\n', False),
    ('NAME="Debian GNU/Linux"\nID=debian\n', False),
    ('NAME="AlmaLinux"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n', False),
])
def test_the_suse_family_is_recognised(monkeypatch, text, suse_family):
    monkeypatch.setattr(fc, "os_release", lambda: dict(line.replace('"', "").split("=", 1) for line in text.splitlines()))
    assert fc.is_suse() is suse_family


@pytest.mark.parametrize("deb,rpm", [
    ("apache2", ["apache2"]), ("nginx", ["nginx"]), ("caddy", ["caddy"]),
    ("mariadb-server", ["mariadb"]), ("mariadb-client", ["mariadb-client"]),
    ("libapache2-mod-php", ["apache2-mod_php8", "php8"]),
    ("php-gd", ["php8-gd"]), ("php8.3-gd", ["php8-gd"]), ("php-fpm", ["php8-fpm"]), ("php-xml", ["php8-dom", "php8-xmlreader", "php8-xmlwriter"]),
    ("php-json", []), ("cron", ["cronie"]), ("ufw", ["firewalld"]), ("bind9", ["bind"]), ("docker.io", ["docker"]),
])
def test_debian_packages_map_to_opensuse_ones(suse, deb, rpm):
    assert fc.rpms_for(deb) == rpm


@pytest.mark.parametrize("unit,real", [
    ("apache2", "apache2"), ("apache2.service", "apache2.service"), ("cron", "cron"), ("php8.3-fpm", "php-fpm"),
    ("mysql", "mariadb"), ("ssh", "sshd"), ("bind9.service", "named.service"), ("nginx", "nginx"), ("postgresql@16-main", "postgresql"),
])
def test_service_names_on_opensuse(suse, unit, real):
    assert fc.unit_name(unit) == real


def test_apt_get_goes_through_zypper(suse, monkeypatch):
    calls, started = [], []
    monkeypatch.setattr(fc, "zypper", lambda *a: calls.append(a) or 0)
    monkeypatch.setattr(fc, "dnf", lambda *a: pytest.fail("dnf was called on openSUSE"))
    monkeypatch.setattr(fc, "setup", lambda: calls.append(("setup",)))
    monkeypatch.setattr(fc, "run", lambda *a, **k: started.append(a))
    assert fc.apt_get(["-o", "APT::Status-Fd=1", "-y", "update"]) == 0
    assert fc.apt_get(["-y", "install", "--no-install-recommends", "nginx", "php-gd"]) == 0
    assert fc.apt_get(["-y", "remove", "mariadb-server"]) == 0
    assert calls == [("refresh",), ("install", "--auto-agree-with-licenses", "--no-recommends", "nginx", "php8-gd"), ("setup",), ("remove", "mariadb")]
    assert started == [("systemctl", "enable", "--now", "nginx")]       # Debian starts a service it installs, zypper doesn't


def test_a_failed_zypper_install_sets_nothing_up(suse, monkeypatch):
    monkeypatch.setattr(fc, "zypper", lambda *a: 104)
    monkeypatch.setattr(fc, "setup", lambda: pytest.fail("setup ran"))
    assert fc.apt_get(["install", "nope"]) == 104


def test_zypper_waits_for_another_zypper(monkeypatch):
    codes = [7, 7, 0]
    monkeypatch.setattr(fc.time, "sleep", lambda s: None)
    monkeypatch.setattr(fc.subprocess, "call", lambda argv, env=None: (env["ZYPP_LOCK_TIMEOUT"] == "600") and codes.pop(0))
    assert fc.zypper("install", "x") == 0 and codes == []


def test_zypper_codes_that_mean_done_count_as_success(monkeypatch):
    for rc, want in ((0, 0), (102, 0), (103, 0), (106, 0), (104, 104), (4, 4)):
        monkeypatch.setattr(fc.subprocess, "call", lambda argv, **k: rc)
        assert fc.zypper("install", "x") == want


def test_candidates_are_read_from_zypper_search(suse, monkeypatch, capsys):
    table = ("Loading repository data...\nS  | Name   | Type    | Version      | Arch   | Repository\n---+--------+---------+--------------+--------+-----------\n"
             "   | nginx  | package | 1.21.5-1.1   | x86_64 | Main\n   | nginx  | package | 1.21.4-1.1   | x86_64 | Old\n")
    monkeypatch.setattr(fc, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, table if a[0] == "zypper" else "", ""))
    assert fc.suse_candidates(["nginx", "caddy"]) == {"nginx": "1.21.5-1.1"}
    assert fc.apt_cache(["policy", "nginx", "caddy"]) == 0
    out = capsys.readouterr().out
    assert "nginx:\n  Installed: (none)\n  Candidate: 1.21.5-1.1" in out and "caddy:\n  Installed: (none)\n  Candidate: (none)" in out


def test_apache_modules_use_opensuses_own_switch(suse, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(fc, "AP", tmp_path)
    (tmp_path / "mods-enabled").mkdir()
    monkeypatch.setattr(fc.subprocess, "call", lambda argv, **k: calls.append(argv) or 0)
    assert fc.a2("a2enmod", ["-q", "rewrite", "ssl", "php8.3", "mpm_prefork"]) == 0
    assert calls == [["/usr/sbin/a2enmod", "rewrite"], ["/usr/sbin/a2enmod", "ssl"], ["/usr/sbin/a2enflag", "SSL"], ["/usr/sbin/a2enmod", "php8"]]
    assert {p.name for p in (tmp_path / "mods-enabled").iterdir()} == {"rewrite.load", "ssl.load", "php8.3.load"}
    assert fc.a2("a2dismod", ["rewrite"]) == 0 and not (tmp_path / "mods-enabled/rewrite.load").exists()
    monkeypatch.setattr(fc.os.path, "exists", lambda p: p in ("/usr/sbin/start_apache2", "/usr/sbin/httpd"))
    assert fc.apache_argv(["-S"]) == ["/usr/sbin/start_apache2", "-S"]
    assert fc.apache_argv(["configtest"]) == ["/usr/sbin/start_apache2", "-t"]      # there is no apachectl to know the word
    assert fc.apache_argv(["graceful"]) == ["/usr/bin/systemctl", "reload", "apache2"]
    assert fc.apache_argv(["restart"]) == ["/usr/bin/systemctl", "restart", "apache2"]


def test_the_panel_knows_zypper(monkeypatch):
    monkeypatch.setattr(distro, "is_suse", lambda: True)
    monkeypatch.setattr(distro.shutil, "which", lambda name, path=None: f"/usr/bin/{name}" if name in ("zypper", "dnf") else None)
    assert distro.pkg_manager() == "zypper" and distro.is_zypper() and distro.is_rpm() and not distro.is_dnf()
    monkeypatch.setattr(distro, "is_suse", lambda: False)
    assert distro.pkg_manager() == "dnf" and distro.is_rpm() and not distro.is_zypper()
    monkeypatch.setattr(distro.shutil, "which", lambda name, path=None: "/usr/bin/apt-get" if name == "apt-get" else None)
    assert distro.pkg_manager() == "apt" and not distro.is_rpm()


def test_pages_that_do_not_speak_zypper_yet_say_so(monkeypatch):
    monkeypatch.setattr(packages, "IS_LINUX", True)
    monkeypatch.setattr(packages.distro, "pkg_manager", lambda: "zypper")
    with pytest.raises(packages.PackageError, match="zypper"):
        packages.upgradable()
    monkeypatch.setattr(updates, "cached", lambda: {})
    monkeypatch.setattr(updates, "reboot_info", lambda: {})
    monkeypatch.setattr(updates, "auto_status", lambda: {})
    assert updates.status()["supported"] is False
