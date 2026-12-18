"""A zone's own nameservers (ns1.example.com) always have an address, and old saved zones reach BIND."""
import pytest

from backend import dnszones as dz

D = "example.com"
IP = "203.0.113.7"


@pytest.fixture
def zones(tmp_path, monkeypatch):
    monkeypatch.setattr(dz, "ZONE_DIR", tmp_path / "bind")
    monkeypatch.setattr(dz, "NAMED_LOCAL", tmp_path / "named.conf.local")
    monkeypatch.setattr(dz, "bind_installed", lambda: False)
    monkeypatch.setattr(dz, "_local_ip", lambda: "192.0.2.1")
    monkeypatch.setattr(dz, "_live_ns", lambda d: [])
    monkeypatch.setattr(dz.shutil, "which", lambda *a, **k: None)
    dz.create_zone(D, IP)
    return tmp_path


def recs(t, name=None):
    return [r for r in dz.get_zone(D)["records"] if r["type"] == t and (name is None or r["name"] == f"{name}.{D}.")]


def index(t, name):
    return next(i for i, r in enumerate(dz.get_zone(D)["records"]) if r["type"] == t and r["name"] == f"{name}.{D}.")


def without(name):
    """Take a nameserver's address out of the file by hand, the way an older panel could leave it."""
    p = dz._path(D)
    p.write_text("".join(l for l in p.read_text().splitlines(True) if not (l.startswith(f"{name}.{D}.") and "\tA\t" in l.replace(" ", "\t"))))


def test_new_nameserver_record_gets_the_address_of_the_others(zones):
    r = dz.add_record(D, {"type": "NS", "name": "@", "target": f"ns3.{D}"})
    assert r["fixed"] == [f"added A ns3.{D} → {IP}"] and recs("A", "ns3")[0]["address"] == IP


def test_address_named_ns3_becomes_a_nameserver(zones):
    r = dz.add_record(D, {"type": "A", "name": "ns3", "address": "203.0.113.9"})
    assert r["fixed"] == [f"added NS {D} → ns3.{D}"] and f"ns3.{D}" in dz.get_zone(D)["ns_zone"]
    assert dz.add_record(D, {"type": "A", "name": "nsa", "address": IP})["fixed"] == []


def test_zone_on_someone_elses_nameservers_is_left_alone(zones):
    for n in ("ns1", "ns2"):
        i = next(i for i, r in enumerate(dz.get_zone(D)["records"]) if r["type"] == "NS" and r["target"] == f"{n}.{D}.")
        dz.update_record(D, i, {"type": "NS", "name": "@", "target": f"{n}.provider.net"})
    assert dz.add_record(D, {"type": "A", "name": "ns3", "address": IP})["fixed"] == []
    assert dz.get_zone(D)["ns_zone"] == ["ns1.provider.net", "ns2.provider.net"] and dz.get_zone(D)["ns_glue"] == []


def test_broken_zone_is_reported_and_repaired(zones):
    without("ns1")
    assert dz.get_zone(D)["ns_missing"] == [f"ns1.{D}"]
    assert dz.repair_zone(D)["fixed"] == [f"added A ns1.{D} → {IP}"]
    assert dz.get_zone(D)["ns_missing"] == [] and dz.repair_zone(D)["fixed"] == []


def test_last_address_of_a_nameserver_cant_be_deleted(zones):
    with pytest.raises(dz.ZoneError, match="needs an address"):
        dz.delete_record(D, index("A", "ns2"))
    assert recs("A", "ns2")
    dz.delete_record(D, next(i for i, r in enumerate(dz.get_zone(D)["records"]) if r["type"] == "NS" and r["target"].startswith("ns2.")))
    dz.delete_record(D, index("A", "ns2"))
    assert not recs("A", "ns2")


def test_second_copy_of_a_record_is_dropped(zones):
    r = dz.add_record(D, {"type": "A", "name": "@", "address": IP, "ttl": 600})
    assert r["fixed"] == [f"removed a second copy of A {D}"]
    apex = [x for x in recs("A") if x["name"] == D + "."]
    assert len(apex) == 1 and apex[0]["ttl"] == 600


def test_zones_saved_before_bind_are_served_once_it_is_there(zones, monkeypatch):
    without("ns1")
    dz.NAMED_LOCAL.write_text("//\n")
    monkeypatch.setattr(dz, "bind_installed", lambda: True)
    monkeypatch.setattr(dz, "apply_options", lambda: {})
    monkeypatch.setattr(dz.subprocess, "run", lambda *a, **k: dz.subprocess.CompletedProcess(a, 0, "", ""))
    assert dz.publish_saved() == [f"• Zone {D} is served now (added A ns1.{D} → {IP})"]
    assert f'zone "{D}"' in dz.NAMED_LOCAL.read_text() and dz.publish_saved() == []


def test_own_nameservers_are_not_taken_for_secondaries(zones, monkeypatch):
    monkeypatch.setattr(dz, "_my_ips", lambda: {IP})
    monkeypatch.setattr(dz, "_ips", lambda h: ["198.51.100.4"])  # public DNS still names the previous server
    assert dz.detected_secondaries() == {}
