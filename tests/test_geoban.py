"""Country bans: the country lists (download stubbed), the firewall sets, and the Slack buttons for
the wider bans (network, country)."""
import io
import json
import subprocess
import tarfile

import pytest

from backend import geoban, guard, slackbot

ZONES4 = {"ru": "5.8.0.0/24\n5.8.1.0/24\n77.88.0.0/18\n", "us": "8.8.8.0/24\n173.239.216.0/21\n", "zz": "9.9.9.0/24\n",
          "nu": "49.156.48.0/22\nnot-an-address; drop table\n"}
ZONES6 = {"ru": "2a02:6b8::/32\n", "us": "2001:4860::/32\n"}


def _tar(zones):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for cc, text in zones.items():
            data = text.encode()
            m = tarfile.TarInfo(f"./{cc}.zone")
            m.size = len(data)
            tar.addfile(m, io.BytesIO(data))
        evil = tarfile.TarInfo("../../etc/passwd")  # a name outside the folder is never written
        evil.size = 1
        tar.addfile(evil, io.BytesIO(b"x"))
    return buf.getvalue()


@pytest.fixture
def geo(tmp_path, monkeypatch):
    monkeypatch.setattr(geoban, "DIR", tmp_path / "geo")
    monkeypatch.setattr(geoban, "_download", lambda url: _tar(ZONES6 if "ipv6" in url else ZONES4))
    geoban._idx.clear()
    # the real lists are large: the size check would refuse this small one
    real = geoban._zones
    monkeypatch.setattr(geoban, "_zones", lambda blob, fam: _Big(real(blob, fam)) if fam == 4 else real(blob, fam))
    assert geoban.refresh() is True
    return tmp_path


class _Big(dict):
    """Passes the "is the download complete" check without 150 countries of test data."""
    def __len__(self):
        return 200

    def values(self):
        return [range(30000)]


def test_country_of_and_zones(geo):
    assert geoban.country_of("5.8.1.77") == "RU" and geoban.country_of("173.239.216.119") == "US"
    assert geoban.country_of("2a02:6b8::1") == "RU" and geoban.country_of("::ffff:8.8.8.8") == "US"
    assert geoban.country_of("192.168.1.1") == "" and geoban.country_of("1.1.1.1") == "" and geoban.country_of("junk") == ""
    assert geoban.country_of("9.9.9.9") == ""  # "zz": registered to no country, never offered
    v4, v6 = geoban.zones("ru")
    assert v4 == ["5.8.0.0-5.8.1.255", "77.88.0.0-77.88.63.255"]  # neighbours are merged
    assert v6 == ["2a02:6b8::-2a02:6b8:ffff:ffff:ffff:ffff:ffff:ffff"]
    assert geoban.zones("nu")[0] == ["49.156.48.0-49.156.51.255"]  # the junk line is dropped
    assert geoban.zones("XX") == ([], [])
    assert geoban.info("RU") == {"n4": 2, "n6": 1, "addrs": 512 + 16384}
    assert not (geo.parent / "etc").exists() and not list(geo.rglob("passwd"))
    assert geoban.name("RU") == "Russia" and geoban.flag("ru") == "\U0001f1f7\U0001f1fa" and geoban.name("QQ") == "QQ"
    with pytest.raises(geoban.GeoError):
        geoban.code("Russia")


def test_a_failed_download_keeps_the_old_lists(geo, monkeypatch):
    def down(url):
        raise OSError("offline")
    monkeypatch.setattr(geoban, "_download", down)
    assert geoban.refresh(force=True) is False and geoban.country_of("5.8.1.77") == "RU"
    assert geoban.refresh() is False  # fresh enough: no download at all


def test_no_lists_and_no_network(tmp_path, monkeypatch):
    monkeypatch.setattr(geoban, "DIR", tmp_path / "none")
    monkeypatch.setattr(geoban, "_download", lambda url: (_ for _ in ()).throw(OSError("offline")))
    geoban._idx.clear()
    assert geoban.country_of("5.8.1.77") == ""  # quietly unknown: the button is simply not offered
    assert geoban.zones("RU", fetch=False) == ([], [])
    with pytest.raises(geoban.GeoError):
        geoban.zones("RU")


@pytest.fixture
def nft(geo, monkeypatch):
    calls = []

    def run(args, check=True, input=None, timeout=30):
        calls.append((" ".join(args[1:]), input or ""))
        return subprocess.CompletedProcess(args, 0, "", "")
    monkeypatch.setattr(guard, "_nft", lambda: "nft")
    monkeypatch.setattr(guard, "_run", run)
    monkeypatch.setattr(guard, "_table_exists", lambda: True)
    monkeypatch.setattr(guard, "_set_elements", lambda name: {})
    monkeypatch.setattr(guard, "_f2b_jails_by_ip", lambda: {})
    monkeypatch.setattr(guard, "default_route", lambda: {"ip": "192.168.0.100", "gateway": "192.168.0.1"})
    monkeypatch.setattr(guard.shutil, "which", lambda *a, **k: None)
    for name in ("STATE", "NFT_FILE", "UNIT", "BAN_HELPER"):
        monkeypatch.setattr(guard, name, geo / name.lower())
    return calls


def test_country_ban_loads_the_sets_and_lifts_again(nft):
    r = guard.ban("country:ru", "spam", None, "8.8.8.8", "IP Blocker")
    assert r["ban"]["cidr"] == "Russia (RU)" and r["replaced"] == []
    script = [i for c, i in nft if c == "-f -"][-1]
    assert "add set inet aurora_guard geo4 { type ipv4_addr; flags interval; auto-merge; }" in script
    assert "5.8.0.0-5.8.1.255" in script and "2a02:6b8::-" in script
    assert "add rule inet aurora_guard guard_input ct state new,invalid ip saddr @geo4 counter drop" in script  # a table from before
    boot = guard.NFT_FILE.read_text()
    assert "set geo4" in boot and "77.88.0.0-77.88.63.255" in boot and "ip6 saddr @geo6 counter drop" in boot
    assert boot.index("@trust4 return") < boot.index("@geo4")  # trusted addresses stay allowed
    assert guard.status_of(["5.8.1.77", "8.8.8.8"]) == {"5.8.1.77": "banned"}
    assert guard.ban_range("5.8.1.77") == "country:RU" and guard.ban_range("8.8.8.8") == ""
    c = guard.listing()["countries"][0]
    assert (c["cc"], c["name"], c["target"], c["ranges"], c["reason"]) == ("RU", "Russia", "country:RU", 3, "spam")
    with pytest.raises(guard.GuardError, match="already"):
        guard.ban_country("RU")
    guard.unban("country:RU")
    script = [i for c, i in nft if c == "-f -"][-1]
    assert "flush set inet aurora_guard geo4" in script and "5.8.0.0" not in script
    assert guard.status_of(["5.8.1.77"]) == {} and guard.listing()["countries"] == []


def test_country_ban_refusals(nft):
    with pytest.raises(guard.GuardError, match="yourself"):  # the admin's own country, from the panel
        guard.ban("country:US", "", None, "8.8.8.8")
    with pytest.raises(guard.GuardError, match="no end date"):
        guard.ban("country:RU", "", 3600)
    with pytest.raises(guard.GuardError, match="No address ranges"):
        guard.ban_country("XX")
    assert guard._country("country: ru ") == "RU" and guard._country("203.0.113.0/24") == "" and guard._country("country:russia") == ""


@pytest.fixture
def slack(geo, monkeypatch):
    monkeypatch.setattr(slackbot, "STATE", geo / "slack.json")
    state = {}
    monkeypatch.setattr(slackbot, "_ip_state", lambda ip: state.get(ip, ""))
    monkeypatch.setattr(slackbot, "_ban_range", lambda ip: state.get("range:" + ip, ""))
    monkeypatch.setattr(slackbot, "_respond", lambda url, body: state.setdefault("sent", []).append(body))
    monkeypatch.setattr(slackbot, "_audit", lambda *a, **k: None)
    slackbot._info_cache.clear()
    return state


IP = "173.239.216.119"
INFO = {"net": "173.239.216.0/21", "name": "EXAMPLE-NET", "cc": "US"}


def test_netinfo_finds_the_network_and_the_country(slack, monkeypatch):
    from backend import abuse
    monkeypatch.setattr(abuse, "lookup", lambda ip, timeout=15: {"start": "173.239.216.0", "end": "173.239.223.255", "network": "EXAMPLE-NET <x>"})
    assert slackbot._netinfo(IP) == {"cc": "US", "net": "173.239.216.0/21", "name": "EXAMPLE-NET x"}
    slackbot._info_cache.clear()
    monkeypatch.setattr(abuse, "lookup", lambda ip, timeout=15: {"start": "173.0.0.0", "end": "173.255.255.255", "network": "BIG"})
    assert slackbot._netinfo(IP) == {"cc": "US"}  # a /8 is not a one-click ban
    slackbot._info_cache.clear()
    monkeypatch.setattr(abuse, "lookup", lambda ip, timeout=15: 1 / 0)
    assert slackbot._netinfo(IP) == {"cc": "US"} and slackbot._netinfo("192.168.1.5") == {}


def test_wider_ban_buttons(slack, monkeypatch):
    calls = []
    monkeypatch.setattr(guard, "ban", lambda t, *a, **k: calls.append(("ban", t)))
    monkeypatch.setattr(guard, "ban_country", lambda cc, *a, **k: calls.append(("country", cc)))
    monkeypatch.setattr(guard, "unban_country", lambda cc: calls.append(("uncountry", cc)))
    s = slackbot._default()
    btn = lambda info=INFO: {e["action_id"]: e for e in slackbot.ip_actions(IP, None, s, info)["elements"]}
    b = btn()
    assert list(b) == ["ban", "banrange", "bannet", "bancountry", "trust"]
    assert "173.239.216.0/21" in b["bannet"]["text"]["text"] and "EXAMPLE-NET" in b["bannet"]["confirm"]["text"]["text"]
    assert "2,048 addresses" in b["bannet"]["confirm"]["text"]["text"]
    assert "United States" in b["bancountry"]["text"]["text"] and len(b["bancountry"]["confirm"]["text"]["text"]) <= 300
    assert json.loads(b["ban"]["value"])["inf"] == INFO  # rides along, so a click needs no second lookup
    assert slackbot._do("bannet", json.loads(b["bannet"]["value"]), "ann") == "🚫 Banned range 173.239.216.0/21"
    assert slackbot._do("bancountry", json.loads(b["bancountry"]["value"]), "ann") == "🚫 Banned country United States (US)"
    assert calls == [("ban", "173.239.216.0/21"), ("country", "US")]
    # banned with its /24: only what is wider is still offered
    slack.update({IP: "banned", "range:" + IP: "173.239.216.0/24"})
    assert list(btn()) == ["unban", "bannet", "bancountry", "trust"]
    # banned with its country: one button, the reverse
    slack["range:" + IP] = "country:US"
    after = btn()
    assert list(after) == ["unban", "trust"] and "Unban country" in after["unban"]["text"]["text"]
    assert "country" in slackbot._state_line(IP) and "United States" in slackbot._state_line(IP)
    assert slackbot._do("unban", json.loads(after["unban"]["value"]), "ann") == "↩ Unbanned country United States (US)"
    assert calls[-1] == ("uncountry", "US")
    # the network equal to the /24 is not shown twice; nothing wider for a trusted address
    slack.clear()
    assert list(btn({"net": "173.239.216.0/24"})) == ["ban", "banrange", "trust"]
    slack[IP] = "trusted"
    assert list(btn()) == ["ban", "untrust"]
    with pytest.raises(slackbot.SlackError):  # a country the address is not in isn't ours
        slackbot._do("bancountry", {"ip": IP, "cc": "RU"}, "ann")
    with pytest.raises(slackbot.SlackError):
        slackbot._do("bancountry", {"ip": IP}, "ann")


def test_buttons_survive_a_click(slack, monkeypatch):
    """After a click the message is rebuilt from what its buttons carry: no second lookup."""
    monkeypatch.setattr(slackbot, "_netinfo", lambda ip: 1 / 0)
    s = slackbot._default()
    blocks = [slackbot.ip_actions(IP, None, s, INFO)]
    slack.update({IP: "banned", "range:" + IP: "country:US"})
    out = slackbot._rebuild(blocks, "line", s)
    assert [e["action_id"] for e in out[0]["elements"]] == ["unban", "trust"]
    slack.clear()
    again = slackbot._rebuild(out, "line", s)
    assert [e["action_id"] for e in again[0]["elements"]] == ["ban", "banrange", "bannet", "bancountry", "trust"]
    head = {"type": "section", "block_id": "head", "text": {"type": "mrkdwn", "text": f"x\n`{IP}` · 🚫 *Banned now* (country 🇺🇸 United States)"}}
    assert slackbot._rebuild([head], "l", s)[0]["text"]["text"].endswith("· Not banned")


def test_aurora_command_bans_a_country(slack, monkeypatch):
    calls = []
    monkeypatch.setattr(guard, "ban_country", lambda cc, *a, **k: calls.append(("ban", cc)))
    monkeypatch.setattr(guard, "unban_country", lambda cc: calls.append(("unban", cc)))
    s = slackbot._default()
    s["allowed"] = ["U0123ABCD"]
    slackbot._save(s)
    cmd = lambda text: slackbot.handle_command({"user_id": "U0123ABCD", "user_name": "ann", "response_url": "https://hooks.slack.com/x", "text": text})
    cmd("ban country ru")
    cmd("unban country RU")
    cmd("ban country Russia")
    assert calls == [("ban", "RU"), ("unban", "RU")]
    assert "Banned country Russia (RU)" in slack["sent"][0]["text"] and "two letters" in slack["sent"][2]["text"]
