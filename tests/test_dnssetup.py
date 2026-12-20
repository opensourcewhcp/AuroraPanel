"""DNS setup: where a domain's DNS lives, the records it needs, the live check, and the Cloudflare writer."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from backend import dnssetup, dnszones

ROOT = Path(__file__).resolve().parent.parent
IP = "23.95.61.87"
KEY = "v=DKIM1; k=rsa; p=AAAABBBB"


class FakeMail:
    SELECTOR = "aurora"

    def __init__(self, domains=(), host="mail.example.com"):
        self._d, self._h = {d: {} for d in domains}, host

    def load(self):
        return {"domains": self._d, "hostname": self._h}

    def hostname(self, s=None):
        return self._h

    def is_local(self, d):
        return False

    def dkim_record(self, d):
        return KEY

    def _suggest_spf(self, d, current, ip):
        if not current:
            return f"v=spf1 +a +mx +ip4:{ip} ~all"
        return current if f"ip4:{ip}" in current else current.replace(" ~all", f" +ip4:{ip} ~all")

    def _public_ip(self):
        return IP


@pytest.fixture
def world(monkeypatch, tmp_path):
    """A fake internet: dns[(name, type)] = answers, sites = names with a website here, mail = FakeMail."""
    import backend
    w = {"dns": {}, "sites": set()}
    monkeypatch.setattr(dnssetup, "_query", lambda name, rtype, nameservers=None: sorted(w["dns"].get((name, rtype), [])))
    monkeypatch.setattr(dnssetup, "_site_names", lambda: set(w["sites"]))
    monkeypatch.setattr(dnssetup, "_server_ip", lambda: IP)
    monkeypatch.setattr(dnssetup, "CF_FILE", tmp_path / "dns" / "cloudflare.json")
    monkeypatch.setattr(dnszones, "ZONE_DIR", tmp_path / "bind")
    monkeypatch.setattr(dnszones, "_my_ips", lambda: {IP})

    def mail(domains=(), host="mail.example.com"):
        m = FakeMail(domains, host)
        monkeypatch.setattr(backend, "mail", m, raising=False)
        monkeypatch.setitem(__import__("sys").modules, "backend.mail", m)
        return m
    w["mail"] = mail
    mail()
    return w


def test_provider_is_named_from_the_nameservers():
    assert dnssetup.provider_of(["audrey.ns.cloudflare.com", "damiete.ns.cloudflare.com"])["id"] == "cloudflare"
    assert dnssetup.provider_of(["dns1.registrar-servers.com"])["name"] == "Namecheap"
    assert dnssetup.provider_of(["ns1.example.com"]) is None


def test_where_finds_the_zone_of_a_subdomain_and_its_provider(world):
    world["dns"][("example.com", "NS")] = ["audrey.ns.cloudflare.com", "damiete.ns.cloudflare.com"]
    w = dnssetup.where("shop.example.com")
    assert (w["zone"], w["provider"]["id"], w["here"], w["local"]) == ("example.com", "cloudflare", False, False)


def test_where_knows_when_this_server_answers(world):
    world["dns"].update({("example.com", "NS"): ["ns1.example.com"], ("ns1.example.com", "A"): [IP]})
    w = dnssetup.where("example.com")
    assert w["here"] and w["provider"] is None


def test_local_names_and_bad_names(world):
    assert dnssetup.where("mysite.test")["local"] is True
    with pytest.raises(dnssetup.DnsSetupError):
        dnssetup.where("not a domain")


def test_wanted_for_a_website_with_www(world):
    world["sites"] = {"example.com", "www.example.com"}
    recs = dnssetup.wanted("example.com")
    assert [(r["type"], r["host"], r["value"], r["proxy"]) for r in recs] == [("A", "@", IP, True), ("CNAME", "www", "example.com", True)]


def test_wanted_for_mail_never_proxies_and_carries_the_dkim_key(world):
    world["sites"] = {"example.com"}
    world["mail"](["example.com"])
    recs = {(r["type"], r["host"]): r for r in dnssetup.wanted("example.com")}
    assert recs[("A", "mail")]["value"] == IP and recs[("A", "mail")]["proxy"] is False
    assert recs[("MX", "@")]["value"] == "mail.example.com" and recs[("MX", "@")]["priority"] == 10
    assert recs[("TXT", "aurora._domainkey")]["value"] == KEY
    assert recs[("TXT", "_dmarc")]["value"].startswith("v=DMARC1")
    assert f"ip4:{IP}" in next(r["value"] for r in recs.values() if r.get("kind") == "spf")


def test_wanted_host_names_are_relative_to_the_zone(world):
    world["sites"] = {"shop.example.com"}
    assert dnssetup.wanted("shop.example.com", "example.com")[0]["host"] == "shop"


def test_overview_tells_missing_from_in_place_and_proxied(world):
    world["sites"] = {"example.com", "www.example.com"}
    world["dns"].update({("example.com", "NS"): ["audrey.ns.cloudflare.com"], ("example.com", "A"): ["104.21.5.9"]})
    o = dnssetup.overview("example.com")
    st = {r["host"]: r["status"] for r in o["records"]}
    assert st == {"@": "proxied", "www": "missing"} and o["todo"] == 1 and not o["done"]
    world["dns"][("www.example.com", "CNAME")] = ["example.com"]
    world["dns"][("example.com", "A")] = [IP]
    o = dnssetup.overview("example.com")
    assert o["done"] and {r["status"] for r in o["records"]} == {"ok"}


def test_overview_flags_a_record_that_points_at_the_old_host(world):
    world["sites"] = {"example.com"}
    world["mail"](["example.com"])
    world["dns"].update({("example.com", "NS"): ["dns1.registrar-servers.com"], ("example.com", "A"): ["184.94.213.212"],
                         ("example.com", "MX"): ["10 mx1.old-host.net"], ("example.com", "TXT"): ["v=spf1 include:old-host.net ~all"]})
    o = dnssetup.overview("example.com")
    by = {(r["type"], r["host"], r.get("kind")): r for r in o["records"]}
    assert by[("A", "@", None)]["status"] == "different" and by[("A", "@", None)]["found"] == "184.94.213.212"
    assert by[("MX", "@", None)]["status"] == "different"
    assert by[("TXT", "@", "spf")]["status"] == "different"
    assert by[("TXT", "_dmarc", "dmarc")]["status"] == "missing"


def test_zone_text_can_be_imported(world):
    world["sites"] = {"example.com", "www.example.com"}
    world["mail"](["example.com"])
    text = dnssetup.zone_text("example.com", dnssetup.wanted("example.com"))
    assert f"example.com.\t3600\tIN\tA\t{IP}" in text
    assert "www.example.com.\t3600\tIN\tCNAME\texample.com." in text
    assert "IN\tMX\t10 mail.example.com." in text and '"v=DKIM1; k=rsa; p=AAAABBBB"' in text
    z = dnszones.parse(text, "example.com")
    assert len(z["records"]) == len(dnssetup.wanted("example.com"))


# ----------------------------------------------------------------------------- Cloudflare
class FakeCF:
    """Cloudflare's API, in memory."""

    def __init__(self, zones=("example.com",), records=()):
        self.zones, self.calls, self.n = set(zones), [], 0
        self.records = [dict(r, id=f"r{i}") for i, r in enumerate(records)]

    def __call__(self, method, path, token, payload=None):
        self.calls.append((method, path))
        assert token == "tok_" + "a" * 30
        if path == "/user/tokens/verify":
            return {"success": True, "result": {"status": "active"}}
        m = re.match(r"/zones\?name=(.+)", path)
        if m:
            return {"success": True, "result": [{"id": "z1"}] if m.group(1) in self.zones else []}
        m = re.match(r"/zones/z1/dns_records\?name=([^&]+)", path)
        if m:
            return {"success": True, "result": [r for r in self.records if r["name"] == m.group(1)]}
        if method == "POST":
            self.n += 1
            self.records.append(dict(payload, id=f"n{self.n}"))
        elif method == "PUT":
            rid = path.rsplit("/", 1)[1]
            self.records = [dict(payload, id=rid) if r["id"] == rid else r for r in self.records]
        elif method == "DELETE":
            rid = path.rsplit("/", 1)[1]
            self.records = [r for r in self.records if r["id"] != rid]
        return {"success": True, "result": {}}

    def find(self, rtype, name):
        return [r for r in self.records if r["type"] == rtype and r["name"] == name]


TOKEN = "tok_" + "a" * 30


def test_token_is_checked_saved_for_root_only_and_never_handed_back(world, monkeypatch):
    monkeypatch.setattr(dnssetup, "_cf", FakeCF())
    with pytest.raises(dnssetup.DnsSetupError):
        dnssetup.cf_connect("short")
    st = dnssetup.cf_connect(f"  {TOKEN} ")
    assert st["connected"] and "token" not in json.dumps({k: v for k, v in st.items() if k != "token_url"})
    assert json.loads(dnssetup.CF_FILE.read_text())["token"] == TOKEN
    assert dnssetup.where("mysite.test")["cf_connected"] is True
    assert dnssetup.cf_forget()["connected"] is False and not dnssetup.CF_FILE.exists()


def test_an_inactive_token_is_refused(world, monkeypatch):
    monkeypatch.setattr(dnssetup, "_cf", lambda *a, **k: {"success": True, "result": {"status": "disabled"}})
    with pytest.raises(dnssetup.DnsSetupError, match="not active"):
        dnssetup.cf_connect(TOKEN)
    assert not dnssetup.CF_FILE.exists()


def test_apply_needs_a_token(world):
    with pytest.raises(dnssetup.DnsSetupError, match="Connect Cloudflare"):
        dnssetup.cf_apply("example.com")


def test_apply_adds_what_is_missing_and_keeps_mail_unproxied(world, monkeypatch):
    cf = FakeCF()
    monkeypatch.setattr(dnssetup, "_cf", cf)
    dnssetup.cf_connect(TOKEN)
    world["sites"] = {"example.com", "www.example.com"}
    world["mail"](["example.com"])
    world["dns"][("example.com", "NS")] = ["audrey.ns.cloudflare.com"]
    r = dnssetup.cf_apply("example.com", True)
    assert len(r["changed"]) == 7 and r["review"] == []
    assert cf.find("A", "example.com")[0]["proxied"] is True and cf.find("CNAME", "www.example.com")[0]["proxied"] is True
    assert cf.find("A", "mail.example.com")[0]["proxied"] is False
    assert cf.find("MX", "example.com")[0]["priority"] == 10 and "proxied" not in cf.find("MX", "example.com")[0]
    assert all(x["comment"] == "AuroraPanel" for x in cf.records)
    # A second run finds everything in place and writes nothing.
    before = [dict(x) for x in cf.records]
    assert dnssetup.cf_apply("example.com", True)["changed"] == [] and cf.records == before


def test_apply_repoints_the_old_address_and_leaves_foreign_records(world, monkeypatch):
    cf = FakeCF(records=[
        {"type": "A", "name": "example.com", "content": "184.94.213.212", "proxied": False},
        {"type": "MX", "name": "example.com", "content": "mx1.old-host.net", "priority": 10},
        {"type": "TXT", "name": "example.com", "content": '"v=spf1 include:old-host.net ~all"'},
        {"type": "TXT", "name": "example.com", "content": '"google-site-verification=abc"'},
        {"type": "TXT", "name": "_dmarc.example.com", "content": '"v=DMARC1; p=reject"'},
        {"type": "CNAME", "name": "shop.example.com", "content": "shops.someone-else.com"},
    ])
    monkeypatch.setattr(dnssetup, "_cf", cf)
    dnssetup.cf_connect(TOKEN)
    world["sites"] = {"example.com"}
    world["mail"](["example.com"])
    world["dns"][("example.com", "NS")] = ["audrey.ns.cloudflare.com"]
    r = dnssetup.cf_apply("example.com")
    assert [x["content"] for x in cf.find("A", "example.com")] == [IP]
    assert any("changed from 184.94.213.212" in c for c in r["changed"])
    assert sorted(x["content"] for x in cf.find("MX", "example.com")) == ["mail.example.com", "mx1.old-host.net"]
    assert any("mx1.old-host.net" in x for x in r["review"])
    txt = [x["content"] for x in cf.find("TXT", "example.com")]
    # The SPF record keeps what it allowed and gains this server; the unrelated TXT record is not touched.
    assert sorted(txt) == ['"google-site-verification=abc"', f"v=spf1 include:old-host.net +ip4:{IP} ~all"]
    assert cf.find("TXT", "_dmarc.example.com")[0]["content"] == '"v=DMARC1; p=reject"'
    assert cf.find("CNAME", "shop.example.com")[0]["content"] == "shops.someone-else.com"


def test_apply_leaves_several_addresses_for_the_owner(world, monkeypatch):
    cf = FakeCF(records=[{"type": "A", "name": "example.com", "content": "1.1.1.1"}, {"type": "A", "name": "example.com", "content": "2.2.2.2"}])
    monkeypatch.setattr(dnssetup, "_cf", cf)
    dnssetup.cf_connect(TOKEN)
    world["sites"] = {"example.com"}
    r = dnssetup.cf_apply("example.com")
    assert r["changed"] == [] and "2 records" in r["review"][0] and len(cf.find("A", "example.com")) == 2


def test_apply_says_when_the_domain_is_not_in_the_account(world, monkeypatch):
    monkeypatch.setattr(dnssetup, "_cf", FakeCF(zones=()))
    dnssetup.cf_connect(TOKEN)
    with pytest.raises(dnssetup.DnsSetupError, match="Add the domain in Cloudflare first"):
        dnssetup.cf_apply("example.com")


def test_remove_takes_only_the_records_that_point_here(world, monkeypatch):
    cf = FakeCF(records=[
        {"type": "A", "name": "example.com", "content": IP},
        {"type": "CNAME", "name": "www.example.com", "content": "example.com"},
        {"type": "A", "name": "mail.example.com", "content": IP},
        {"type": "MX", "name": "example.com", "content": "mail.example.com"},
        {"type": "TXT", "name": "example.com", "content": "v=spf1 mx ~all"},
        {"type": "A", "name": "blog.example.com", "content": "9.9.9.9"},
    ])
    monkeypatch.setattr(dnssetup, "_cf", cf)
    dnssetup.cf_connect(TOKEN)
    r = dnssetup.cf_remove("example.com")
    assert r["removed"] == ["A @", "CNAME www"]
    assert sorted((x["type"], x["name"]) for x in cf.records) == [("A", "blog.example.com"), ("A", "mail.example.com"), ("MX", "example.com"), ("TXT", "example.com")]


def test_cloudflare_errors_come_back_as_plain_words(monkeypatch):
    class Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return json.dumps({"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}).encode()
    monkeypatch.setattr(dnssetup.urllib.request, "urlopen", lambda req, timeout=0: Resp())
    with pytest.raises(dnssetup.DnsSetupError, match="Cloudflare: Authentication error"):
        dnssetup._cf("GET", "/zones", "x")


def test_cloudflare_proxy_addresses_are_recognised():
    assert dnssetup._behind_cloudflare("104.21.5.9") and dnssetup._behind_cloudflare("172.67.1.1")
    assert not dnssetup._behind_cloudflare(IP) and not dnssetup._behind_cloudflare("nonsense")


# ----------------------------------------------------------------------------- routes and interface
def test_routes_hand_over_to_the_module(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import app as appmod, auth
    appmod.app.dependency_overrides[auth.require_auth] = lambda: "tester"
    seen = []
    monkeypatch.setattr(dnssetup, "where", lambda d: seen.append(("where", d)) or {"domain": d})
    monkeypatch.setattr(dnssetup, "cf_apply", lambda d, p: seen.append(("apply", d, p)) or {"changed": []})

    def boom(token):
        raise dnssetup.DnsSetupError("bad token")
    monkeypatch.setattr(dnssetup, "cf_connect", boom)
    try:
        c = TestClient(appmod.app)
        assert c.get("/api/dns/where", params={"domain": "a.com"}).json() == {"domain": "a.com"}
        assert c.post("/api/dns/cloudflare/apply", json={"domain": "a.com", "proxied": True}).status_code == 200
        r = c.post("/api/dns/cloudflare/connect", json={"token": "x"})
        assert r.status_code == 400 and r.json()["detail"] == "bad token"
    finally:
        appmod.app.dependency_overrides.pop(auth.require_auth, None)
    assert seen == [("where", "a.com"), ("apply", "a.com", True)]


def test_interface_offers_the_records_after_a_domain_is_created():
    js = (ROOT / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    assert "function dnsSetupModal(domain, note)" in js and "async function openDns(domain)" in js
    assert "One step is left: its DNS records." in js
    assert "Add them to Cloudflare for me" in js and "Copy all as a zone file" in js
    assert "Records for your DNS provider" in js
    assert "Also remove its website records at Cloudflare" in js
    # The API token goes into a password field and is never drawn back.
    assert 'type: "password", placeholder: "Cloudflare API token"' in js
