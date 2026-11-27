"""Which country an address is registered in, and every address range of a country.

Used to ban a whole country (guard.py) and to offer that as a button in Slack (slackbot.py).

The data is the public per-country zone lists from ipdeny.com (built from the registries' own
allocation records: ARIN, RIPE, APNIC, LACNIC, AFRINIC). They are downloaded on first use, kept in
/var/lib/aurora/geo and refreshed every two weeks. Nothing about this server or its visitors is sent:
it is one download of the whole list.

On disk, after a download:
  data/4/ru.zone, data/6/ru.zone   one range per line, merged, ready for an nftables set
  data/idx4.bin, data/idx6.bin     sorted ranges of every country, to find an address's country
  data/meta.json                   per country: how many ranges and IPv4 addresses
"""
from __future__ import annotations

import io
import ipaddress
import json
import os
import re
import shutil
import tarfile
import time
import urllib.request
from array import array
from bisect import bisect_right
from pathlib import Path

DIR = Path("/var/lib/aurora/geo")
SOURCES = {4: "https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz",
           6: "https://www.ipdeny.com/ipv6/ipaddresses/blocks/ipv6-all-zones.tar.gz"}
MAX_AGE = 14 * 86400
RETRY = 3600  # after a failed download, don't try again for an hour


class GeoError(RuntimeError):
    pass


_NAMES = dict(x.split("=", 1) for x in (
    "AD=Andorra|AE=United Arab Emirates|AF=Afghanistan|AG=Antigua and Barbuda|AI=Anguilla|AL=Albania|AM=Armenia|AO=Angola|"
    "AQ=Antarctica|AR=Argentina|AS=American Samoa|AT=Austria|AU=Australia|AW=Aruba|AX=Aland Islands|AZ=Azerbaijan|"
    "BA=Bosnia and Herzegovina|BB=Barbados|BD=Bangladesh|BE=Belgium|BF=Burkina Faso|BG=Bulgaria|BH=Bahrain|BI=Burundi|"
    "BJ=Benin|BL=Saint Barthelemy|BM=Bermuda|BN=Brunei|BO=Bolivia|BQ=Caribbean Netherlands|BR=Brazil|BS=Bahamas|BT=Bhutan|"
    "BW=Botswana|BY=Belarus|BZ=Belize|CA=Canada|CD=DR Congo|CF=Central African Republic|CG=Congo|CH=Switzerland|"
    "CI=Ivory Coast|CK=Cook Islands|CL=Chile|CM=Cameroon|CN=China|CO=Colombia|CR=Costa Rica|CU=Cuba|CV=Cape Verde|"
    "CW=Curacao|CY=Cyprus|CZ=Czechia|DE=Germany|DJ=Djibouti|DK=Denmark|DM=Dominica|DO=Dominican Republic|DZ=Algeria|"
    "EC=Ecuador|EE=Estonia|EG=Egypt|ER=Eritrea|ES=Spain|ET=Ethiopia|EU=Europe, no country given|FI=Finland|FJ=Fiji|FK=Falkland Islands|FM=Micronesia|"
    "FO=Faroe Islands|FR=France|GA=Gabon|GB=United Kingdom|GD=Grenada|GE=Georgia|GF=French Guiana|GG=Guernsey|GH=Ghana|"
    "GI=Gibraltar|GL=Greenland|GM=Gambia|GN=Guinea|GP=Guadeloupe|GQ=Equatorial Guinea|GR=Greece|GT=Guatemala|GU=Guam|"
    "GW=Guinea-Bissau|GY=Guyana|HK=Hong Kong|HN=Honduras|HR=Croatia|HT=Haiti|HU=Hungary|ID=Indonesia|IE=Ireland|IL=Israel|"
    "IM=Isle of Man|IN=India|IO=British Indian Ocean Territory|IQ=Iraq|IR=Iran|IS=Iceland|IT=Italy|JE=Jersey|JM=Jamaica|"
    "JO=Jordan|JP=Japan|KE=Kenya|KG=Kyrgyzstan|KH=Cambodia|KI=Kiribati|KM=Comoros|KN=Saint Kitts and Nevis|KP=North Korea|"
    "KR=South Korea|KW=Kuwait|KY=Cayman Islands|KZ=Kazakhstan|LA=Laos|LB=Lebanon|LC=Saint Lucia|LI=Liechtenstein|"
    "LK=Sri Lanka|LR=Liberia|LS=Lesotho|LT=Lithuania|LU=Luxembourg|LV=Latvia|LY=Libya|MA=Morocco|MC=Monaco|MD=Moldova|"
    "ME=Montenegro|MF=Saint Martin|MG=Madagascar|MH=Marshall Islands|MK=North Macedonia|ML=Mali|MM=Myanmar|MN=Mongolia|"
    "MO=Macau|MP=Northern Mariana Islands|MQ=Martinique|MR=Mauritania|MS=Montserrat|MT=Malta|MU=Mauritius|MV=Maldives|"
    "MW=Malawi|MX=Mexico|MY=Malaysia|MZ=Mozambique|NA=Namibia|NC=New Caledonia|NE=Niger|NF=Norfolk Island|NG=Nigeria|"
    "NI=Nicaragua|NL=Netherlands|NO=Norway|NP=Nepal|NR=Nauru|NU=Niue|NZ=New Zealand|OM=Oman|PA=Panama|PE=Peru|"
    "PF=French Polynesia|PG=Papua New Guinea|PH=Philippines|PK=Pakistan|PL=Poland|PM=Saint Pierre and Miquelon|"
    "PR=Puerto Rico|PS=Palestine|PT=Portugal|PW=Palau|PY=Paraguay|QA=Qatar|RE=Reunion|RO=Romania|RS=Serbia|RU=Russia|"
    "RW=Rwanda|SA=Saudi Arabia|SB=Solomon Islands|SC=Seychelles|SD=Sudan|SE=Sweden|SG=Singapore|SI=Slovenia|SK=Slovakia|"
    "SL=Sierra Leone|SM=San Marino|SN=Senegal|SO=Somalia|SR=Suriname|SS=South Sudan|ST=Sao Tome and Principe|"
    "SV=El Salvador|SX=Sint Maarten|SY=Syria|SZ=Eswatini|TC=Turks and Caicos Islands|TD=Chad|TG=Togo|TH=Thailand|"
    "TJ=Tajikistan|TK=Tokelau|TL=Timor-Leste|TM=Turkmenistan|TN=Tunisia|TO=Tonga|TR=Turkey|TT=Trinidad and Tobago|"
    "TV=Tuvalu|TW=Taiwan|TZ=Tanzania|UA=Ukraine|UG=Uganda|US=United States|UY=Uruguay|UZ=Uzbekistan|VA=Vatican City|"
    "VC=Saint Vincent and the Grenadines|VE=Venezuela|VG=British Virgin Islands|VI=US Virgin Islands|VN=Vietnam|"
    "VU=Vanuatu|WF=Wallis and Futuna|WS=Samoa|XK=Kosovo|YE=Yemen|YT=Mayotte|ZA=South Africa|ZM=Zambia|ZW=Zimbabwe"
).split("|"))


def code(cc) -> str:
    """A two-letter country code, upper case; raises for anything else."""
    cc = str(cc or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", cc):
        raise GeoError("A country is two letters, like RU or CN")
    return cc


def name(cc: str) -> str:
    return _NAMES.get(cc.upper(), cc.upper())


def flag(cc: str) -> str:
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper()) if re.fullmatch(r"[A-Za-z]{2}", cc or "") else ""


# ------------------------------------------------------------------ the data on disk
def _data() -> Path:
    return DIR / "data"


def stamp() -> float:
    """When the data in use was downloaded (0: none yet)."""
    try:
        return (_data() / "meta.json").stat().st_mtime
    except OSError:
        return 0.0


def _download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "AuroraPanel"})
    with urllib.request.urlopen(req, timeout=40) as r:
        return r.read(30_000_000)


def _ranges4(text: str) -> list[tuple[int, int]]:
    out = []
    for line in text.split():
        m = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})", line)
        if not m:
            continue
        a, b, c, d, p = map(int, m.groups())
        if max(a, b, c, d) > 255 or not 8 <= p <= 32:
            continue
        size = 1 << (32 - p)
        start = ((a << 24) | (b << 16) | (c << 8) | d) & ~(size - 1)
        out.append((start, start + size - 1))
    return out


def _ranges6(text: str) -> list[tuple[int, int]]:
    out = []
    for line in text.split():
        try:
            n = ipaddress.IPv6Network(line, strict=False)
        except ValueError:
            continue
        if n.prefixlen >= 16:
            out.append((int(n.network_address), int(n.broadcast_address)))
    return out


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for s, e in sorted(ranges):
        if out and s <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return [(s, e) for s, e in out]


def _zones(blob: bytes, fam: int) -> dict[str, list[tuple[int, int]]]:
    out = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for m in tar:
            mm = re.fullmatch(r"([a-z]{2})\.zone", os.path.basename(m.name))
            if not (mm and m.isfile() and m.size < 20_000_000) or mm.group(1) == "zz":  # zz: registered to no country
                continue
            text = tar.extractfile(m).read().decode("ascii", "replace")
            r = _merge((_ranges4 if fam == 4 else _ranges6)(text))
            if r:
                out[mm.group(1).upper()] = r
    return out


def _build(zones: dict[int, dict[str, list[tuple[int, int]]]], dest: Path) -> None:
    meta = {}
    for fam, by_cc in zones.items():
        (dest / str(fam)).mkdir(parents=True, exist_ok=True)
        addr = ipaddress.IPv4Address if fam == 4 else ipaddress.IPv6Address
        rows = []
        for cc, ranges in by_cc.items():
            (dest / str(fam) / f"{cc.lower()}.zone").write_text(
                "\n".join(str(addr(s)) if s == e else f"{addr(s)}-{addr(e)}" for s, e in ranges) + "\n", encoding="ascii")
            m = meta.setdefault(cc, {"n4": 0, "n6": 0, "addrs": 0})
            m[f"n{fam}"] = len(ranges)
            if fam == 4:
                m["addrs"] = sum(e - s + 1 for s, e in ranges)
            rows += [(s, e, cc) for s, e in ranges]
        rows.sort()
        # IPv6 is indexed by its upper 64 bits: allocations are never smaller than a /64.
        shift = 0 if fam == 4 else 64
        with open(dest / f"idx{fam}.bin", "wb") as fh:
            array("I" if fam == 4 else "Q", [s >> shift for s, _, _ in rows]).tofile(fh)
            array("I" if fam == 4 else "Q", [e >> shift for _, e, _ in rows]).tofile(fh)
            fh.write("".join(cc for _, _, cc in rows).encode("ascii"))
    (dest / "meta.json").write_text(json.dumps(meta, separators=(",", ":")), encoding="ascii")


def refresh(force: bool = False) -> bool:
    """Download the lists when there are none or they are two weeks old. True when new data was written.
    A failed download keeps what is there; it raises only when there is nothing to fall back on."""
    have = stamp()
    now = time.time()
    if have and not force and now - have < MAX_AGE:
        return False
    failed = DIR / "failed"
    try:
        if not force and now - failed.stat().st_mtime < RETRY:
            if have:
                return False
            raise GeoError("The country lists could not be downloaded a moment ago. Try again later.")
    except OSError:
        pass
    try:
        zones = {fam: _zones(_download(url), fam) for fam, url in SOURCES.items()}
        if len(zones[4]) < 150 or sum(len(r) for r in zones[4].values()) < 20000:
            raise GeoError("the list came back incomplete")
        tmp = DIR / f".new.{os.getpid()}"
        shutil.rmtree(tmp, ignore_errors=True)
        _build(zones, tmp)
        old = DIR / f".old.{os.getpid()}"
        if _data().exists():
            _data().rename(old)
        tmp.rename(_data())
        shutil.rmtree(old, ignore_errors=True)
        failed.unlink(missing_ok=True)
        _idx.clear()
        return True
    except Exception as e:
        try:
            DIR.mkdir(parents=True, exist_ok=True)
            failed.write_text(str(e)[:300])
        except OSError:
            pass
        if have:
            return False
        raise GeoError(f"Couldn't download the country address lists ({e})")


def _ready(fetch: bool) -> bool:
    if fetch:
        try:
            refresh()
        except GeoError:
            return False
    return bool(stamp())


# ------------------------------------------------------------------ lookups
_idx: dict[int, tuple[float, array, array, bytes]] = {}


def _index(fam: int):
    path = _data() / f"idx{fam}.bin"
    mt = path.stat().st_mtime
    hit = _idx.get(fam)
    if hit and hit[0] == mt:
        return hit
    typ = "I" if fam == 4 else "Q"
    size = array(typ).itemsize
    n = path.stat().st_size // (2 * size + 2)
    starts, ends = array(typ), array(typ)
    with open(path, "rb") as fh:
        starts.fromfile(fh, n)
        ends.fromfile(fh, n)
        ccs = fh.read(2 * n)
    _idx[fam] = (mt, starts, ends, ccs)
    return _idx[fam]


def country_of(ip: str, fetch: bool = True) -> str:
    """The country an address is registered in ("RU"), or "" when unknown, private, or no data yet.
    fetch=False never touches the network: it answers from what is on disk."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return ""
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if not a.is_global or not _ready(fetch):
        return ""
    try:
        _, starts, ends, ccs = _index(a.version)
    except (OSError, ValueError, EOFError):
        return ""
    x = int(a) if a.version == 4 else int(a) >> 64
    i = bisect_right(starts, x) - 1
    return ccs[2 * i:2 * i + 2].decode("ascii") if i >= 0 and x <= ends[i] else ""


def zones(cc: str, fetch: bool = True) -> tuple[list[str], list[str]]:
    """(IPv4 ranges, IPv6 ranges) of a country, as nftables set elements."""
    cc = code(cc)
    if not _ready(fetch):
        if fetch:
            refresh()  # says why
        return [], []
    out = []
    for fam in (4, 6):
        try:
            lines = (_data() / str(fam) / f"{cc.lower()}.zone").read_text(encoding="ascii").split()
        except OSError:
            lines = []
        out.append([x for x in lines if re.fullmatch(r"[0-9a-fA-F:.]+(-[0-9a-fA-F:.]+)?", x)])
    return out[0], out[1]


def info(cc: str) -> dict:
    """{"n4", "n6", "addrs"} for a country: ranges per family and IPv4 addresses. {} when unknown."""
    try:
        return json.loads((_data() / "meta.json").read_text(encoding="ascii")).get(code(cc), {})
    except (OSError, ValueError, GeoError):
        return {}
