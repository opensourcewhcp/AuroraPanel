"""Email on any Dovecot: the newest from Dovecot's own repository where it exists, the system's own (2.3 too) elsewhere."""
import io
import urllib.error

import pytest

from backend import jobs, mail, requires
from tests.test_mail import H, state

RELEASE = "Suite: bookworm\nArchitectures: amd64\nComponents: main\n"
KEY = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n"


def test_nothing_refuses_the_mail_server():
    assert mail.dovecot_ok() == (True, "")
    assert "precheck" not in requires.COMPONENTS["mail"]


def test_series_decides_the_syntax(monkeypatch):
    monkeypatch.setattr(mail.shutil, "which", lambda *a, **k: "/usr/sbin/dovecot")
    for out, want in (("2.3.16 (7e2e900c1a)\n", (2, 3)), ("2.4.5-2+debian12 (0cbb641e3e)\n", (2, 4)), ("", (2, 4))):
        monkeypatch.setattr(mail, "_run", lambda *a, _o=out, **k: type("R", (), {"stdout": _o, "returncode": 0})())
        assert mail.dovecot_series() == want
    monkeypatch.setattr(mail.shutil, "which", lambda *a, **k: None)
    assert mail.dovecot_series() == (2, 4)


def test_conf_for_24_and_23():
    new = mail.render_dovecot_conf(5000, "/c.pem", "/k.pem", (2, 4))
    assert new.startswith(mail.HEADER + "dovecot_config_version = 2.4.0\n") and "ssl_server_cert_file = /c.pem" in new
    assert "passdb passwd-file {" in new and "    listen = 127.0.0.1" in new and mail._dovecot_conf_is_24(new)
    old = mail.render_dovecot_conf(5000, "/c.pem", "/k.pem", (2, 3))
    assert old.startswith(mail.HEADER + "protocols = imap pop3 lmtp sieve\n") and not mail._dovecot_conf_is_24(old)
    for line in ("ssl_cert = </c.pem", "ssl_key = </k.pem", "mail_location = maildir:~/Maildir", f"mail_home = {mail.VMAIL}/%d/%n",
                 "disable_plaintext_auth = yes", "  quota = count:User quota", "  quota_vsizes = yes",
                 "  sieve = file:~/sieve;active=~/.dovecot.sieve", f"  sieve_before = {mail.SIEVE_GLOBAL}",
                 "  sieve_extensions = +vacation-seconds +editheader", "  mail_plugins = $mail_plugins sieve",
                 f"  args = scheme=SHA512-CRYPT username_format=%u {mail.DC_USERS}", "    special_use = \\Junk",
                 "    address = 127.0.0.1", "first_valid_uid = 5000"):
        assert line in old.splitlines(), line
    # nothing of the 2.4 syntax may be left in it: Dovecot 2.3 refuses to start on an unknown setting
    for word in ("dovecot_config_version", "ssl_server_cert_file", "mail_driver", "auth_allow_cleartext", "%{", "sieve_script", "    listen ="):
        assert word not in old, word
    assert old.count("{") == old.count("}")


def test_users_file_for_24_and_23():
    assert f"alice@ex.com:{H}::::::userdb_quota_storage_size=100M" in mail.render_dovecot_users(state(), (2, 4))
    old = mail.render_dovecot_users(state(), (2, 3))
    assert f"alice@ex.com:{H}::::::userdb_quota_rule=*:storage=100M" in old and "nologin=y" in old.split("bob@ex.com:")[1]


def _apt_system(monkeypatch, tmp_path, os_release, arch="amd64", have_dovecot=False):
    monkeypatch.setattr(mail.distro, "is_dnf", lambda: False)
    monkeypatch.setattr(mail.shutil, "which", lambda name, **k: None if name == "dovecot" and not have_dovecot else f"/usr/bin/{name}")
    monkeypatch.setattr(mail, "_run", lambda *a, **k: type("R", (), {"stdout": arch + "\n", "returncode": 0})())
    real = mail.Path

    def path(p):
        return tmp_path / "os-release" if str(p) == "/etc/os-release" else real(p)
    (tmp_path / "os-release").write_text(os_release)
    monkeypatch.setattr(mail, "Path", path)
    monkeypatch.setattr(mail, "DOVECOT_KEY", tmp_path / "keyrings" / "aurora-dovecot.asc")
    monkeypatch.setattr(mail, "DOVECOT_LIST", tmp_path / "aurora-dovecot.list")
    monkeypatch.setattr(mail.os, "chmod", lambda *a, **k: None)


BOOKWORM = 'ID=debian\nVERSION_CODENAME=bookworm\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'


def test_repository_is_added_where_dovecot_publishes(monkeypatch, tmp_path):
    _apt_system(monkeypatch, tmp_path, BOOKWORM)
    asked = []
    monkeypatch.setattr(mail, "_fetch", lambda url, timeout=20: asked.append(url) or (KEY if "GPG" in url else RELEASE.encode()))
    assert "Added" in mail.dovecot_repo_add()[0]
    assert asked[0] == "https://repo.dovecot.org/ce-2.4-latest/debian/bookworm/dists/bookworm/Release"
    line = mail.DOVECOT_LIST.read_text().splitlines()[-1]
    assert line == f"deb [arch=amd64 signed-by={mail.DOVECOT_KEY}] https://repo.dovecot.org/ce-2.4-latest/debian/bookworm bookworm main"
    assert mail.DOVECOT_KEY.read_bytes() == KEY
    assert mail.dovecot_repo_remove() and not mail.DOVECOT_LIST.exists() and not mail.DOVECOT_KEY.exists()
    assert mail.dovecot_repo_remove() == []


@pytest.mark.parametrize("os_release,want", [
    ('ID=ubuntu\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n', "ubuntu/noble"),
    ('ID=linuxmint\nID_LIKE="ubuntu debian"\nVERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\n', "ubuntu/noble"),
    ('ID=raspbian\nID_LIKE=debian\nVERSION_CODENAME=bookworm\n', "debian/bookworm"),
])
def test_repository_name_of_derivatives(monkeypatch, tmp_path, os_release, want):
    _apt_system(monkeypatch, tmp_path, os_release)
    asked = []
    monkeypatch.setattr(mail, "_fetch", lambda url, timeout=20: asked.append(url) or (KEY if "GPG" in url else RELEASE.encode()))
    mail.dovecot_repo_add()
    assert f"/ce-2.4-latest/{want}/dists/" in asked[0]


def test_no_packages_for_this_system_means_its_own_dovecot(monkeypatch, tmp_path):
    # another architecture (a Raspberry Pi on bookworm)
    _apt_system(monkeypatch, tmp_path, BOOKWORM, arch="arm64")
    monkeypatch.setattr(mail, "_fetch", lambda url, timeout=20: RELEASE.encode())
    assert "publishes no packages for bookworm on arm64" in mail.dovecot_repo_add()[0] and not mail.DOVECOT_LIST.exists()

    # a release Dovecot has no folder for (Ubuntu 22.04)
    def gone(url, timeout=20):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO())
    _apt_system(monkeypatch, tmp_path, 'ID=ubuntu\nVERSION_CODENAME=jammy\n')
    monkeypatch.setattr(mail, "_fetch", gone)
    assert "publishes no packages for jammy" in mail.dovecot_repo_add()[0] and not mail.DOVECOT_LIST.exists()


def test_unreachable_or_odd_repository_never_stops_the_install(monkeypatch, tmp_path):
    _apt_system(monkeypatch, tmp_path, BOOKWORM)

    def down(url, timeout=20):
        raise urllib.error.URLError("timed out")
    monkeypatch.setattr(mail, "_fetch", down)
    assert "could not be reached" in mail.dovecot_repo_add()[0] and not mail.DOVECOT_LIST.exists()
    monkeypatch.setattr(mail, "_fetch", lambda url, timeout=20: b"<html>captive portal</html>" if "GPG" in url else RELEASE.encode())
    assert "could not be reached" in mail.dovecot_repo_add()[0]
    assert not mail.DOVECOT_LIST.exists() and not mail.DOVECOT_KEY.exists()


def test_an_installed_dovecot_and_dnf_systems_are_left_alone(monkeypatch, tmp_path):
    _apt_system(monkeypatch, tmp_path, BOOKWORM, have_dovecot=True)
    monkeypatch.setattr(mail, "_fetch", lambda *a, **k: pytest.fail("must not go online"))
    assert mail.dovecot_repo_add() == []
    _apt_system(monkeypatch, tmp_path, BOOKWORM)
    monkeypatch.setattr(mail.distro, "is_dnf", lambda: True)
    assert mail.dovecot_repo_add() == []


def test_conf_follows_dovecot_to_another_series(monkeypatch, tmp_path):
    conf = tmp_path / "dovecot.conf"
    monkeypatch.setattr(mail, "DC_CONF", conf)
    monkeypatch.setattr(mail, "_tls_paths", lambda s: ("/c.pem", "/k.pem"))
    monkeypatch.setattr(mail, "_vmail_ids", lambda: (5000, 5000))
    monkeypatch.setattr(mail.os, "chmod", lambda *a, **k: None)
    monkeypatch.setattr(mail, "dovecot_series", lambda: (2, 4))
    assert mail._sync_dovecot_conf({}) is False  # no file yet
    conf.write_text(mail.render_dovecot_conf(5000, "/c.pem", "/k.pem", (2, 3)), encoding="utf-8")
    assert mail._sync_dovecot_conf({}) is True and mail._dovecot_conf_is_24(conf.read_text(encoding="utf-8"))
    assert mail._sync_dovecot_conf({}) is False  # already right
    monkeypatch.setattr(mail, "dovecot_series", lambda: (2, 3))
    assert mail._sync_dovecot_conf({}) is True and "ssl_cert = </c.pem" in conf.read_text(encoding="utf-8")
    conf.write_text("# somebody's own configuration\nprotocols = imap\n", encoding="utf-8")
    monkeypatch.setattr(mail, "dovecot_series", lambda: (2, 4))
    assert mail._sync_dovecot_conf({}) is False and "somebody" in conf.read_text(encoding="utf-8")


def test_install_falls_back_to_the_systems_packages(monkeypatch):
    """Dovecot's repository was added, apt fails twice: the repository is dropped and the install tried once more."""
    calls, state_ = [], {"repo": True}
    comp = {"name": "Thing", "icon": "mail", "size": "", "desc": "", "pkgs": ["thing"], "check": lambda: not state_["repo"],
            "fallback": lambda: [state_.update(repo=False), "• dropped"][1:] if state_["repo"] else []}
    monkeypatch.setitem(requires.COMPONENTS, "thing", comp)
    monkeypatch.setattr(requires.shutil, "which", lambda *a, **k: "/usr/bin/apt-get")
    monkeypatch.setattr(requires.distro, "is_dnf", lambda: False)
    monkeypatch.setattr(requires, "_run", lambda *a, **k: type("R", (), {"stdout": "", "stderr": "", "returncode": 0})())

    def apt(self, args, span=(0.0, 100.0), timeout=1800, env=None):
        calls.append(args[0])
        return 0 if args[0] == "update" else (100 if state_["repo"] else 0)
    monkeypatch.setattr(jobs._Log, "apt", apt)
    job = requires.install("thing")
    job.thread.join(30) if getattr(job, "thread", None) else None
    for _ in range(300):
        if job.status != "running":
            break
        __import__("time").sleep(0.05)
    assert job.status == "done", list(job.lines)
    assert calls == ["update", "install", "install", "update", "install"]
    assert "• dropped" in job.lines
