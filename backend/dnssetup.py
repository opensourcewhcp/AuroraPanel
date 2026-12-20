"""DNS setup: where a domain's DNS lives, the records it needs for this server, and whether the world sees them.

A zone file on this server only counts when the domain's nameservers point here. Most domains keep their DNS at
a provider (Cloudflare, the registrar), so the panel says which one it is, lists the exact records to add there,
checks them against the domain's own nameservers, and with a Cloudflare API token adds them itself.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import dnszones, problems

CF_FILE = Path("/var/lib/aurora/dns/cloudflare.json")
CF_API = "https://api.cloudflare.com/client/v4"
CF_TOKEN_URL = "https://dash.cloudflare.com/profile/api-tokens"
UA = "AuroraPanel-DNS/1.0"
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{20,200}$")
_LOCAL_TLDS = ("local", "lan", "home", "internal", "intranet", "localdomain", "localhost", "test", "example", "invalid", "arpa")

# Nameserver name endings and who runs them. "panel" is what the DNS page is called there.
PROVIDERS = [
    ("ns.cloudflare.com", "cloudflare", "Cloudflare", "DNS, Records"),
    ("registrar-servers.com", "namecheap", "Namecheap", "Domain List, Manage, Advanced DNS"),
    ("namecheaphosting.com", "namecheap-hosting", "Namecheap hosting (cPanel)", "cPanel, Zone Editor"),
    ("domaincontrol.com", "godaddy", "GoDaddy", "My Products, DNS"),
    ("awsdns", "route53", "Amazon Route 53", "Hosted zones"),
    ("googledomains.com", "google", "Google Domains", "DNS"),
    ("google.com", "google", "Google Cloud DNS", "Cloud DNS"),
    ("squarespacedns.com", "squarespace", "Squarespace", "Domains, DNS settings"),
    ("digitalocean.com", "digitalocean", "DigitalOcean", "Networking, Domains"),
    ("hetzner.com", "hetzner", "Hetzner", "DNS Console"),
    ("hetzner.de", "hetzner", "Hetzner", "DNS Console"),
    ("linode.com", "linode", "Linode (Akamai)", "Domains"),
    ("ovh.net", "ovh", "OVH", "Web Cloud, Domain names, DNS zone"),
    ("gandi.net", "gandi", "Gandi", "Domain, DNS Records"),
    ("porkbun.com", "porkbun", "Porkbun", "Domain Management, DNS"),
    ("name.com", "namecom", "Name.com", "My Domains, Manage DNS"),
    ("dnsimple.com", "dnsimple", "DNSimple", "DNS"),
    ("azure-dns", "azure", "Azure DNS", "DNS zones"),
    ("nsone.net", "ns1", "NS1", "Zones"),
    ("dynadot.com", "dynadot", "Dynadot", "My Domains, DNS Settings"),
    ("ionos.", "ionos", "IONOS", "Domains & SSL, DNS"),
    ("hostinger.", "hostinger", "Hostinger", "Domains, DNS / Nameservers"),
    ("dns-parking.com", "hostinger", "Hostinger", "Domains, DNS / Nameservers"),
    ("wixdns.net", "wix", "Wix", "Domains, Manage DNS records"),
    ("vultr.com", "vultr", "Vultr", "Products, DNS"),
    ("he.net", "he", "Hurricane Electric", "dns.he.net"),
    ("desec.", "desec", "deSEC", "Domains"),
]

# Addresses Cloudflare's proxy answers with (its published IPv4 ranges): an A record that shows one of these is
# a proxied record, the real address stays hidden.
CF_RANGES = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]


class DnsSetupError(RuntimeError):
    pass


def _dom(domain: str) -> str:
    try:
        return dnszones._dom(domain)
    except dnszones.ZoneError:
        raise DnsSetupError("Enter a domain name, like example.com")


def is_public(d: str) -> bool:
    return d.rsplit(".", 1)[-1] not in _LOCAL_TLDS


def _behind_cloudflare(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in CF_RANGES)


# ----------------------------------------------------------------------------- lookups
def _resolver(nameservers: list[str] | None = None):
    import dns.resolver
    r = dns.resolver.Resolver(configure=not nameservers)
    if nameservers:
        r.nameservers = nameservers
    r.lifetime = 5
    return r


def _query(name: str, rtype: str, nameservers: list[str] | None = None) -> list[str]:
    """Answers as plain text: addresses, host names without the last dot, "10 mail.example.com" for MX, joined TXT."""
    try:
        ans = _resolver(nameservers).resolve(name, rtype)
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
        return []
    out = []
    for rr in ans:
        if rtype == "TXT":
            out.append("".join(p.decode(errors="replace") for p in rr.strings))
        elif rtype == "MX":
            out.append(f"{rr.preference} {str(rr.exchange).rstrip('.').lower()}")
        elif rtype in ("NS", "CNAME"):
            out.append(str(rr.target).rstrip(".").lower())
        else:
            out.append(str(rr))
    return sorted(out)


def provider_of(ns: list[str]) -> dict | None:
    for host in ns:
        for end, pid, name, panel in PROVIDERS:
            if end in host:
                return {"id": pid, "name": name, "panel": panel}
    return None


def _server_ip() -> str:
    """The address the world reaches this server on."""
    try:
        from . import mail
        ip = mail._public_ip()
        if ip and ipaddress.ip_address(ip).is_global:
            return ip
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
    try:
        from . import domains
        return domains.public_ip() or ""
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
        return ""


def where(domain: str) -> dict:
    """Who answers DNS for the domain: this server, a provider, or nobody yet."""
    d = _dom(domain)
    out = {"domain": d, "zone": d, "ns": [], "provider": None, "here": False, "local": not is_public(d),
           "zone_file": False, "delegated": False, "cf_connected": cf_status()["connected"]}
    try:
        out["zone_file"] = dnszones._path(d).exists()
    except (dnszones.ZoneError, OSError):
        pass
    if out["local"]:
        return out
    labels = d.split(".")
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        ns = _query(cand, "NS")
        if ns:
            out.update(zone=cand, ns=ns, delegated=True)
            break
    if not out["ns"]:
        return out
    try:
        out["zone_file"] = out["zone_file"] or dnszones._path(out["zone"]).exists()
    except (dnszones.ZoneError, OSError):
        pass
    out["provider"] = provider_of(out["ns"])
    if not out["provider"]:
        mine = dnszones._my_ips()
        out["here"] = any(ip in mine for host in out["ns"] for ip in _query(host, "A") + _query(host, "AAAA"))
    return out


# ----------------------------------------------------------------------------- what the domain needs
def _site_names() -> set[str]:
    names: set[str] = set()
    try:
        from . import sites
        for s in sites.list_sites().get("sites", []):
            names.update(n.lower() for n in [s.get("server_name"), *(s.get("aliases") or [])] if n)
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
    return names


def _host(name: str, zone: str) -> str:
    """The name as DNS panels want it typed: @ for the domain itself, else the part before it."""
    return "@" if name == zone else name[: -len(zone) - 1] if name.endswith("." + zone) else name + "."


def wanted(domain: str, zone: str = "", ip: str = "", current_spf: str = "") -> list[dict]:
    """The records the domain needs so its website and mail on this server work."""
    d = _dom(domain)
    zone = zone or d
    ip = ip or _server_ip()
    recs: list[dict] = []

    def add(rtype, name, value, group, why, **more):
        recs.append({"type": rtype, "name": name, "host": _host(name, zone), "value": value, "group": group, "why": why,
                     "proxy": False, **more})

    names = _site_names()
    mail_here, mail_host, dkim = False, "", None
    try:
        from . import mail
        s = mail.load()
        mail_here = d in (s.get("domains") or {}) and not mail.is_local(d)
        if mail_here:
            mail_host = (mail.hostname(s) or "").lower().rstrip(".")
            dkim = mail.dkim_record(d)
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
    if ip and (d in names or not mail_here):
        add("A", d, ip, "site", "Sends visitors of the domain to this server", proxy=True)
    if f"www.{d}" in names:
        add("CNAME", f"www.{d}", d, "site", "The www name goes where the domain goes", proxy=True)
    if mail_here and mail_host:
        if ip and mail_host != d and (mail_host == zone or mail_host.endswith("." + zone)):
            add("A", mail_host, ip, "mail", "Where the mail server is. Never proxy this one")
        add("MX", d, mail_host, "mail", "Tells the world which server takes mail for the domain", priority=10)
        if ip:
            try:
                spf = mail._suggest_spf(d, current_spf, ip)
            except Exception as quiet_exc:
                problems.quiet(quiet_exc)
                spf = f"v=spf1 mx ip4:{ip} ~all"
            add("TXT", d, spf, "mail", "SPF: only this server may send mail as the domain", kind="spf")
        if dkim:
            add("TXT", f"{mail.SELECTOR}._domainkey.{d}", dkim, "mail", "DKIM: the key that proves mail is really yours", kind="dkim")
        add("TXT", f"_dmarc.{d}", "v=DMARC1; p=quarantine", "mail", "DMARC: forged mail using the domain goes to spam", kind="dmarc")
    return recs


def _norm(v: str) -> str:
    return re.sub(r"\s+", "", v or "").lower()


def _status(rec: dict, ask, ip: str) -> tuple[str, str]:
    """(ok | proxied | missing | different, what is there now)."""
    t, name, value = rec["type"], rec["name"], rec["value"]
    if t in ("A", "CNAME"):
        if t == "CNAME" and value in ask(name, "CNAME"):
            return "ok", value
        target = value if t == "A" else ip
        found = ask(name, "A")
        if target and target in found:
            return "ok", ", ".join(found)
        if found and all(_behind_cloudflare(x) for x in found):
            return "proxied", ", ".join(found)
        return ("different", ", ".join(found)) if found else ("missing", "")
    if t == "MX":
        found = ask(name, "MX")
        if any(x.split(" ", 1)[-1] == value for x in found):
            return "ok", ", ".join(found)
        return ("different", ", ".join(found)) if found else ("missing", "")
    found = ask(name, "TXT")
    kind = rec.get("kind")
    if kind == "spf":
        cur = next((x for x in found if x.lower().startswith("v=spf1")), "")
        if not cur:
            return "missing", ""
        words = cur.lower().split()
        allowed = any(w.lstrip("+") in (f"ip4:{ip}", "mx", "a") for w in words)
        return ("ok" if allowed else "different"), cur
    if kind == "dmarc":
        cur = next((x for x in found if _norm(x).startswith("v=dmarc1")), "")
        return ("ok", cur) if cur else ("missing", "")
    cur = next((x for x in found if "p=" in x), "")
    if not cur:
        return "missing", ""
    key = lambda x: _norm(x).split("p=", 1)[-1].split(";")[0]  # noqa: E731
    return ("ok" if key(cur) == key(value) else "different"), cur[:80]


def zone_text(domain: str, recs: list[dict]) -> str:
    """The records as a small zone file: Cloudflare and most DNS panels import it in one go."""
    lines = [f"; DNS records of {domain} for this server", f"$ORIGIN {domain}."]
    for r in recs:
        if r["type"] == "TXT":
            s = r["value"].replace("\\", "\\\\").replace('"', '\\"')
            data = " ".join(f'"{s[i:i + 255]}"' for i in range(0, len(s), 255))
        elif r["type"] == "MX":
            data = f"{r.get('priority', 10)} {r['value']}."
        elif r["type"] == "CNAME":
            data = r["value"] + "."
        else:
            data = r["value"]
        lines.append(f"{r['name']}.\t3600\tIN\t{r['type']}\t{data}")
    return "\n".join(lines) + "\n"


def overview(domain: str) -> dict:
    """Everything the DNS setup window shows for one domain."""
    w = where(domain)
    d, ip = w["domain"], _server_ip()
    # Ask the domain's own nameservers: a record added a minute ago shows at once, no cache in between.
    ns_ips = [a for host in w["ns"][:4] for a in _query(host, "A")][:4] if w["ns"] else []
    ask = lambda name, rtype: _query(name, rtype, ns_ips or None)  # noqa: E731
    spf = next((x for x in (ask(d, "TXT") if w["ns"] else []) if x.lower().startswith("v=spf1")), "")
    recs = wanted(d, w["zone"], ip, spf)
    for r in recs:
        if w["local"] or not w["ns"]:
            r["status"], r["found"] = "unknown", ""
        else:
            r["status"], r["found"] = _status(r, ask, ip)
    todo = [r for r in recs if r["status"] in ("missing", "different")]
    return {**w, "ip": ip, "records": recs, "todo": len(todo), "done": bool(recs) and not todo and bool(w["ns"]),
            "zone_text": zone_text(w["zone"], recs), "cloudflare": cf_status()}


# ----------------------------------------------------------------------------- Cloudflare
def _cf_load() -> dict:
    try:
        return json.loads(CF_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def cf_status() -> dict:
    c = _cf_load()
    return {"connected": bool(c.get("token")), "since": c.get("since"), "token_url": CF_TOKEN_URL}


def _cf(method: str, path: str, token: str, payload: dict | None = None) -> dict:
    req = urllib.request.Request(CF_API + path, method=method, data=json.dumps(payload).encode() if payload is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            body = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        raise DnsSetupError(f"Cloudflare can't be reached: {e}")
    try:
        data = json.loads(body or "{}")
    except ValueError:
        raise DnsSetupError("Cloudflare gave an answer the panel can't read")
    if not data.get("success"):
        msg = "; ".join(str(e.get("message", "")) for e in data.get("errors") or [] if isinstance(e, dict)) or "request refused"
        raise DnsSetupError(f"Cloudflare: {msg}")
    return data


def cf_connect(token: str) -> dict:
    """Check the API token with Cloudflare and keep it (readable by root only)."""
    token = (token or "").strip()
    if not _TOKEN.match(token):
        raise DnsSetupError("That doesn't look like a Cloudflare API token. Create one with the Edit zone DNS template and paste it whole")
    res = _cf("GET", "/user/tokens/verify", token).get("result") or {}
    if res.get("status") != "active":
        raise DnsSetupError("Cloudflare says this token is not active")
    CF_FILE.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(CF_FILE.parent, 0o700)
    tmp = CF_FILE.with_name(CF_FILE.name + ".tmp")
    tmp.write_text(json.dumps({"token": token, "since": int(time.time())}), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(CF_FILE)
    return cf_status()


def cf_forget() -> dict:
    CF_FILE.unlink(missing_ok=True)
    return cf_status()


def _cf_token() -> str:
    token = _cf_load().get("token")
    if not token:
        raise DnsSetupError("Connect Cloudflare first: paste an API token")
    return token


def _cf_zone(token: str, zone: str) -> str:
    labels = zone.split(".")
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        res = _cf("GET", f"/zones?name={urllib.parse.quote(cand)}", token).get("result") or []
        if res:
            return res[0]["id"]
    raise DnsSetupError(f"{zone} is not in the Cloudflare account this token can reach. Add the domain in Cloudflare first "
                        "(Add a domain, Free plan is enough), or give the token access to it")


def _cf_records(token: str, zid: str, name: str) -> list[dict]:
    return _cf("GET", f"/zones/{zid}/dns_records?name={urllib.parse.quote(name)}&per_page=100", token).get("result") or []


def _cf_payload(rec: dict, proxied: bool) -> dict:
    p = {"type": rec["type"], "name": rec["name"], "content": rec["value"], "ttl": 1, "comment": "AuroraPanel"}
    if rec["type"] in ("A", "CNAME"):
        p["proxied"] = bool(proxied and rec.get("proxy"))
    if rec["type"] == "MX":
        p["priority"] = int(rec.get("priority", 10))
    return p


def _txt(content: str) -> str:
    """Cloudflare hands TXT content back in quotes, sometimes in several pieces."""
    c = (content or "").strip()
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', c)) if c.startswith('"') else c


def cf_apply(domain: str, proxied: bool = False) -> dict:
    """Add the records the domain needs to its Cloudflare zone. Records that are already right stay as they are,
    a record of ours that points somewhere else is changed, and nothing else in the zone is touched."""
    token = _cf_token()
    w = where(domain)
    d, ip = w["domain"], _server_ip()
    if not ip:
        raise DnsSetupError("The panel can't tell this server's public address, so it can't write the records")
    zid = _cf_zone(token, w["zone"])
    base = f"/zones/{zid}/dns_records"
    spf_now = next((_txt(r["content"]) for r in _cf_records(token, zid, d) if r["type"] == "TXT" and _txt(r["content"]).lower().startswith("v=spf1")), "")
    done, review = [], []
    for rec in wanted(d, w["zone"], ip, spf_now):
        t, name, value = rec["type"], rec["name"], rec["value"]
        label = f"{t} {rec['host']}"
        have = _cf_records(token, zid, name)
        payload = _cf_payload(rec, proxied)
        if t in ("A", "CNAME"):
            same = [r for r in have if r["type"] in ("A", "AAAA", "CNAME")]
            if any(r["type"] == t and r["content"].rstrip(".").lower() == value for r in same):
                continue
            if t == "CNAME" and any(r["type"] == "A" and r["content"] == ip for r in same):
                continue  # www as an address of its own that points here is as good
            if len(same) == 1:
                _cf("PUT", f"{base}/{same[0]['id']}", token, payload)
                done.append(f"{label}: changed from {same[0]['content']} to {value}")
            elif same:
                review.append(f"{label}: {len(same)} records are there already ({', '.join(r['content'] for r in same)}). Left alone, remove the ones you no longer use")
            else:
                _cf("POST", base, token, payload)
                done.append(f"{label}: added, points at {value}")
        elif t == "MX":
            mx = [r for r in have if r["type"] == "MX"]
            if not any(r["content"].rstrip(".").lower() == value for r in mx):
                _cf("POST", base, token, payload)
                done.append(f"{label}: added, mail goes to {value}")
            other = [r["content"] for r in mx if r["content"].rstrip(".").lower() != value]
            if other:
                review.append(f"MX: other mail servers are still listed ({', '.join(other)}). Remove them at Cloudflare if this server takes all mail for {d}")
        else:
            kind = rec.get("kind")
            txt = [r for r in have if r["type"] == "TXT"]
            mine = [r for r in txt if (kind == "spf" and _txt(r["content"]).lower().startswith("v=spf1"))
                    or (kind == "dmarc" and _norm(_txt(r["content"])).startswith("v=dmarc1")) or (kind == "dkim" and "p=" in r["content"])]
            if kind == "dmarc" and mine:
                continue  # a DMARC policy is the owner's choice: one that exists stays
            if any(_norm(_txt(r["content"])) == _norm(value) for r in mine):
                continue
            if mine:
                _cf("PUT", f"{base}/{mine[0]['id']}", token, payload)
                done.append(f"{label}: updated")
            else:
                _cf("POST", base, token, payload)
                done.append(f"{label}: added")
    return {"changed": done, "review": review, **overview(d)}


def cf_remove(domain: str) -> dict:
    """Take the website's records out of the Cloudflare zone when its site is deleted here, so the name doesn't keep
    pointing at this server (a left-over record is how a name gets taken over later). Only records that point here go."""
    token = _cf_token()
    w = where(domain)
    d, ip = w["domain"], _server_ip()
    zid = _cf_zone(token, w["zone"])
    mail_host = ""
    try:
        from . import mail
        s = mail.load()
        if d in (s.get("domains") or {}):
            mail_host = (mail.hostname(s) or "").lower()
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
    removed = []
    for name in (d, f"www.{d}"):
        if name == mail_host:
            continue  # the mail server still lives at this name
        for r in _cf_records(token, zid, name):
            here = (r["type"] == "A" and r["content"] == ip) or (r["type"] == "CNAME" and r["content"].rstrip(".").lower() == d)
            if here:
                _cf("DELETE", f"/zones/{zid}/dns_records/{r['id']}", token)
                removed.append(f"{r['type']} {_host(name, w['zone'])}")
    return {"ok": True, "removed": removed}
