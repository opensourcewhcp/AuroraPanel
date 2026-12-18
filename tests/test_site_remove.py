"""Deleting a domain: which document roots may go with it."""
from pathlib import Path

import pytest

from backend import sites


def _sites(monkeypatch, *pairs):
    monkeypatch.setattr(sites, "list_sites", lambda: {"sites": [{"server_name": n, "docroot": d} for n, d in pairs]})


def test_own_folder_may_be_deleted(monkeypatch, tmp_path):
    root = tmp_path / "www" / "a.example.com"
    root.mkdir(parents=True)
    _sites(monkeypatch, ("a.example.com", str(root)), ("b.example.com", str(tmp_path / "www" / "b")))
    assert sites._docroot_deletable("a.example.com", str(root)) == root.resolve()


@pytest.mark.parametrize("docroot", ["", "relative/path", "/var/www", "/var/www/html", "/srv"])
def test_system_or_missing_folders_are_refused(monkeypatch, docroot):
    _sites(monkeypatch)
    with pytest.raises(sites.SiteError):
        sites._docroot_deletable("a.example.com", docroot)


def test_folder_shared_with_another_site_is_refused(monkeypatch, tmp_path):
    root = tmp_path / "www" / "shared"
    _sites(monkeypatch, ("a.example.com", str(root)), ("b.example.com", str(root)))
    with pytest.raises(sites.SiteError, match="b.example.com"):
        sites._docroot_deletable("a.example.com", str(root))


def test_folder_holding_another_site_is_refused(monkeypatch, tmp_path):
    root = tmp_path / "www" / "parent"
    _sites(monkeypatch, ("a.example.com", str(root)), ("sub.example.com", str(root / "sub")))
    with pytest.raises(sites.SiteError, match="sub.example.com"):
        sites._docroot_deletable("a.example.com", str(root))


def test_folder_under_the_default_web_root_may_be_deleted(monkeypatch, tmp_path):
    """000-default serves /var/www/html, which holds every site's folder: it must not block deleting one."""
    from pathlib import PurePosixPath

    class P(PurePosixPath):  # Linux paths on any platform, nothing to resolve
        def resolve(self):
            return self
    monkeypatch.setattr(sites, "Path", P)
    root = P("/var/www/html/a.example.com")
    _sites(monkeypatch, ("a.example.com", str(root)), ("192.168.0.100", "/var/www/html"), ("x", "/var/www"))
    assert sites._docroot_deletable("a.example.com", str(root)) == root


def test_folder_inside_another_sites_own_folder_is_refused(monkeypatch, tmp_path):
    parent = tmp_path / "www" / "b.example.com"
    root = parent / "sub"
    root.mkdir(parents=True)
    _sites(monkeypatch, ("a.example.com", str(root)), ("b.example.com", str(parent)))
    with pytest.raises(sites.SiteError, match="b.example.com"):
        sites._docroot_deletable("a.example.com", str(root))


def test_plain_remove_needs_no_job(monkeypatch, tmp_path):
    conf = tmp_path / "a.conf"
    conf.write_text("")
    monkeypatch.setattr(sites, "_require", lambda: None)
    monkeypatch.setattr(sites, "_conf_for", lambda n: conf)
    called = []
    monkeypatch.setattr(sites, "_remove_site_conf", lambda c, n: called.append(n) or {"ok": True})
    assert sites.remove_site("a.example.com") == {"ok": True}
    assert called == ["a.example.com"]


def _plain_remove(monkeypatch, tmp_path):
    from backend import dnszones
    conf = tmp_path / "a.conf"
    conf.write_text("")
    monkeypatch.setattr(sites, "_require", lambda: None)
    monkeypatch.setattr(sites, "_conf_for", lambda n: conf)
    monkeypatch.setattr(sites, "_remove_site_conf", lambda c, n: {"ok": True})
    monkeypatch.setattr(dnszones, "ZONE_DIR", tmp_path)
    monkeypatch.setattr(dnszones, "_unpublish", lambda d: None)
    return tmp_path / "db.test.example.com"


def test_zone_goes_with_the_site_when_asked(monkeypatch, tmp_path):
    zone = _plain_remove(monkeypatch, tmp_path)
    zone.write_text("")
    assert sites.remove_site("www.test.example.com", delete_zone=True) == {"ok": True, "zone_deleted": "test.example.com"}
    assert not zone.exists() and list(tmp_path.glob("db.test.example.com.deleted-*"))


def test_zone_stays_unless_asked_and_a_missing_zone_is_fine(monkeypatch, tmp_path):
    zone = _plain_remove(monkeypatch, tmp_path)
    zone.write_text("")
    assert sites.remove_site("test.example.com") == {"ok": True}
    assert zone.exists()
    zone.unlink()
    assert sites.remove_site("test.example.com", delete_zone=True) == {"ok": True, "zone_deleted": None}
    assert sites.remove_site("192.168.0.9", delete_zone=True) == {"ok": True, "zone_deleted": None}
