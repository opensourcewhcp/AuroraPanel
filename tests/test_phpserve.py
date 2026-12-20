"""PHP under Apache: PHP files are run or refused, never handed out as text."""
from __future__ import annotations

import pytest

from backend import phpserve, requires


@pytest.fixture
def apache(monkeypatch, tmp_path):
    """A Debian-style /etc/apache2 in a temp folder, with a2enmod/a2enconf/systemctl played by Python."""
    root = tmp_path / "apache2"
    for d in ("mods-enabled", "mods-available", "conf-enabled", "conf-available", "sites-enabled"):
        (root / d).mkdir(parents=True)
    state = {"calls": [], "configtest": 0, "fpm_bins": set()}

    def run(argv, timeout=60):
        state["calls"].append(argv)
        cmd, args = argv[0], [a for a in argv[1:] if a != "-q"]
        if cmd == "a2enmod":
            for m in args:
                (root / "mods-enabled" / f"{m}.load").write_text("")
        elif cmd == "a2dismod":
            for m in args:
                (root / "mods-enabled" / f"{m}.load").unlink(missing_ok=True)
        elif cmd == "a2enconf":
            for c in args:
                (root / "conf-enabled" / f"{c}.conf").write_text((root / "conf-available" / f"{c}.conf").read_text())
        elif cmd == "a2disconf":
            for c in args:
                (root / "conf-enabled" / f"{c}.conf").unlink(missing_ok=True)
        elif cmd == "apache2ctl":
            return phpserve.subprocess.CompletedProcess(argv, state["configtest"], "", "")
        return phpserve.subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(phpserve, "APACHE", root)
    monkeypatch.setattr(phpserve, "_run", run)
    monkeypatch.setattr(phpserve, "supported", lambda: True)
    monkeypatch.setattr(phpserve.shutil, "which", lambda name, path=None: f"/usr/sbin/{name}" if name in state["fpm_bins"] else None)

    def fpm(ver):
        state["fpm_bins"].add(f"php-fpm{ver}")
        (root / "conf-available" / f"php{ver}-fpm.conf").write_text("# fpm handler\n")
    state.update(root=root, fpm=fpm)
    return state


def cmds(state, name):
    return [c for c in state["calls"] if c[0] == name]


def test_fpm_installed_but_not_connected_is_the_leak_and_gets_connected(apache):
    apache["fpm"]("8.5")
    st = phpserve.status()
    assert st["exposed"] and not st["runs"] and st["fpm_installed"] == ["8.5"]
    done = phpserve.repair()
    assert any("PHP-FPM 8.5" in d and d.startswith("•") for d in done)
    st = phpserve.status()
    assert st["runs"] and st["fpm"] == "8.5" and not st["exposed"]
    assert ["a2enmod", "-q", "proxy_fcgi", "setenvif"] in apache["calls"]
    assert ["systemctl", "enable", "--now", "php8.5-fpm"] in apache["calls"]
    assert ["systemctl", "restart", "apache2"] in apache["calls"]
    # The guard is in place, and does not close PHP now that it runs.
    guard = (apache["root"] / "conf-enabled" / "zz-aurora-php-guard.conf").read_text()
    assert "<IfModule !proxy_fcgi_module>" in guard and "Nothing runs PHP" not in guard


def test_all_well_means_nothing_is_touched_the_second_time(apache):
    apache["fpm"]("8.5")
    phpserve.repair()
    apache["calls"].clear()
    assert phpserve.repair() == []
    assert not cmds(apache, "systemctl") and not cmds(apache, "a2enconf") and not cmds(apache, "a2enmod")


def test_newest_fpm_wins(apache):
    apache["fpm"]("8.2")
    apache["fpm"]("8.10")
    phpserve.repair()
    assert phpserve.fpm_wired() == "8.10"


def test_mod_php_is_left_alone(apache):
    (apache["root"] / "mods-enabled" / "php8.4.load").write_text("")
    apache["fpm"]("8.5")
    assert phpserve.status()["runs"] and phpserve.mod_php() == "8.4"
    phpserve.repair()
    assert not cmds(apache, "a2enmod") and phpserve.fpm_wired() is None


def test_no_php_at_all_closes_php_files(apache):
    done = phpserve.repair()
    assert any("refused (403)" in d for d in done)
    guard = (apache["root"] / "conf-enabled" / "zz-aurora-php-guard.conf").read_text()
    assert "Nothing runs PHP" in guard and guard.count("Require all denied") == 2
    assert ["systemctl", "reload", "apache2"] in apache["calls"]
    # Once PHP arrives, the closed part goes and the always-on part stays.
    apache["fpm"]("8.5")
    phpserve.repair()
    guard = (apache["root"] / "conf-enabled" / "zz-aurora-php-guard.conf").read_text()
    assert "Nothing runs PHP" not in guard and guard.count("Require all denied") == 1


def test_a_site_with_its_own_php_handler_is_not_closed_or_rewired(apache):
    apache["fpm"]("8.5")
    (apache["root"] / "sites-enabled" / "shop.conf").write_text('SetHandler "proxy:unix:/run/php/shop.sock|fcgi://localhost"\n')
    assert phpserve.repair() == []
    assert phpserve.fpm_wired() is None
    assert "Nothing runs PHP" not in (apache["root"] / "conf-enabled" / "zz-aurora-php-guard.conf").read_text()


def test_apache_refusing_the_change_undoes_it(apache):
    apache["fpm"]("8.5")
    apache["configtest"] = 1
    done = phpserve.repair()
    assert any(d.startswith("!") for d in done)
    assert phpserve.fpm_wired() is None and not (apache["root"] / "mods-enabled" / "proxy_fcgi.load").exists()
    # A guard that Apache refuses is not left behind either.
    assert not (apache["root"] / "conf-enabled" / "zz-aurora-php-guard.conf").exists()
    assert ["systemctl", "restart", "apache2"] not in apache["calls"]


def test_guard_matches_php_files_only():
    import re
    rx = re.compile(r"(?i)\.(php[0-9]?|phtml|phar)$")
    assert all(rx.search(n) for n in ("index.php", "x.PHP", "old.php5", "t.phtml", "a.phar"))
    assert not any(rx.search(n) for n in ("index.html", "php.txt", "photo.phpx.jpg", "readme.php.bak"))


def test_php_counts_as_ready_only_when_apache_runs_it(apache):
    apache["fpm"]("8.5")
    assert requires._apache_php() is False  # installed, not connected: the App Installer must not call this ready
    phpserve.repair()
    assert requires._apache_php() is True


def test_repair_quietly_never_raises(monkeypatch):
    def boom():
        raise OSError("disk")
    monkeypatch.setattr(phpserve, "repair", boom)
    assert phpserve.repair_quietly() == []


def test_unsupported_systems_are_left_alone(monkeypatch):
    monkeypatch.setattr(phpserve, "supported", lambda: False)
    assert phpserve.repair() == [] and phpserve.status()["runs"] is True
