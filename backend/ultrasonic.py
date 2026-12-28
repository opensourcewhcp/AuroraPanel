"""UltraSonic VPN: a tunnel whose traffic is dressed up so a network that blocks VPNs lets it through.

Three disguises, the panel user picks one:
  webrtc  every packet looks like part of a WebRTC video call (STUN + RTP), over UDP.
  obfs    uniform random-looking bytes, no fingerprint at all, over UDP.
  tls     a real TLS (HTTPS) connection over TCP; a visitor without a valid token gets a plain web page.

The engine is one stdlib-only file (ultrasonic_engine.py). This module runs it as a sandboxed systemd
service, keeps its users (one login per device), and hands each user the client: the same file plus the
command that starts a local SOCKS5 proxy. It is a proxy tunnel, not a routed VPN: no subnet, no NAT.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from . import jobs
from .vpncommon import (
    APT_ENV, STATE_DIR, VPNError, control as _control, default_route, endpoint, load_json, require_linux, run,
    save_json, ufw_close, ufw_open, unit_state, valid_name, write_secret,
)

ENGINE_SRC = Path(__file__).with_name("ultrasonic_engine.py")
ENGINE = Path("/usr/local/lib/aurora/ultrasonic/ultrasonic.py")
STATE = STATE_DIR / "ultrasonic.json"
USERS = STATE_DIR / "ultrasonic-users.json"
TLS_DIR = STATE_DIR / "ultrasonic-tls"
CERT = TLS_DIR / "cert.pem"
KEY = TLS_DIR / "key.pem"
UNIT = "aurora-ultrasonic"
UNIT_FILE = Path(f"/etc/systemd/system/{UNIT}.service")
STATS = Path("/run/aurora-ultrasonic/stats.json")
ACCESS = ("internet", "lan")
DISGUISES = ("webrtc", "obfs", "tls")
SOCKS = "127.0.0.1:1080"
TEST_HOST = "aurora51.com"
_DEFAULT = {"port": 3478, "access": "internet", "disguise": "webrtc", "configured": False, "users": []}
_PASSWORD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.~+=@:,-]{11,127}$")
# UDP ports whose own protocol is well known: a disguised call on them stands out, or they are usually taken.
_ODD_PORTS = {53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP", 137: "NetBIOS", 161: "SNMP", 500: "IPsec",
              1900: "UPnP", 4500: "IPsec", 5353: "mDNS (.local names)"}


def _state() -> dict:
    return load_json(STATE, _DEFAULT)


def _proto(disguise: str) -> str:
    return "tcp" if disguise == "tls" else "udp"


def _default_port(disguise: str) -> int:
    return 443 if disguise == "tls" else 3478


def _python() -> str:
    """The system Python when it is new enough (the unit hides /home), else the panel's own."""
    sysdirs = "/usr/bin:/usr/local/bin"
    cand = shutil.which("python3", path=sysdirs)
    if cand:
        r = subprocess.run([cand, "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)"],
                           capture_output=True)
        if r.returncode == 0:
            return cand
    return sys.executable


def _unit_text(s: dict) -> str:
    py = _python()
    home = "read-only" if py.startswith(("/home/", "/root/")) else "yes"
    mode = s["disguise"]
    args = [f"server --listen 0.0.0.0:{s['port']} --users {USERS} --access {s['access']} "
            f"--mode {mode} --stats {STATS}"]
    if mode == "tls":
        args.append(f"--cert {CERT} --key {KEY}")
    return "\n".join([
        "# Managed by AuroraPanel, edits here are overwritten.",
        "[Unit]",
        "Description=UltraSonic VPN server (AuroraPanel)",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"ExecStart={py} {ENGINE} {' '.join(args)}",
        "ExecReload=/bin/kill -HUP $MAINPID",
        # always: a reload signal that lands before the engine is ready ends it "cleanly",
        # and it must come back (with the new users) all the same.
        "Restart=always",
        "RestartSec=2",
        f"RuntimeDirectory={STATS.parent.name}",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        f"ProtectHome={home}",
        f"ReadWritePaths={TLS_DIR}",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
        "AmbientCapabilities=CAP_NET_BIND_SERVICE",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ])


def _write_users(s: dict):
    table = {u["name"]: u["password"] for u in s["users"] if not u.get("disabled")}
    write_secret(USERS, json.dumps(table, indent=2) + "\n")


def _install_engine():
    ENGINE.parent.mkdir(parents=True, exist_ok=True)
    data = ENGINE_SRC.read_bytes().replace(b"\r\n", b"\n")
    if not ENGINE.exists() or ENGINE.read_bytes() != data:
        tmp = ENGINE.with_name(ENGINE.name + ".tmp")
        tmp.write_bytes(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, ENGINE)
        return True
    return False


def _openssl() -> str:
    o = shutil.which("openssl", path=APT_ENV["PATH"] + ":" + os.environ.get("PATH", ""))
    if not o:
        raise VPNError("openssl is needed for the TLS disguise, install it and try again")
    return o


def _ensure_cert(cn: str):
    """A self-signed certificate for the TLS disguise. The client trusts it by its fingerprint
    (handed out with the connect command), not through a certificate authority."""
    if CERT.exists() and KEY.exists():
        return
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    run([_openssl(), "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-keyout", str(KEY), "-out", str(CERT), "-days", "3650", "-subj", f"/CN={cn or 'localhost'}"],
        timeout=60)
    os.chmod(KEY, 0o600)


def _fingerprint() -> str:
    out = run([_openssl(), "x509", "-in", str(CERT), "-noout", "-fingerprint", "-sha256"]).stdout
    return out.split("=", 1)[1].strip().replace(":", "").lower()


def _reload_users(s: dict):
    """New user table without dropping the sessions of everyone else."""
    _write_users(s)
    if unit_state(UNIT)["active"]:
        run(["systemctl", "reload", UNIT], timeout=30)


def _port_busy(port: int, proto: str = "udp") -> bool:
    fam = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
    try:
        with socket.socket(socket.AF_INET, fam) as t:
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind(("0.0.0.0", port))
        return False
    except OSError:
        return True


def install() -> jobs.Job:
    raise VPNError("UltraSonic is part of AuroraPanel, there is nothing to install")


def setup(port=None, access: str = "internet", disguise: str = "webrtc") -> dict:
    """Create the server, or change its options. The users stay."""
    require_linux()
    if disguise not in DISGUISES:
        raise VPNError("Disguise must be webrtc, obfs or tls")
    if access not in ACCESS:
        raise VPNError("Access must be internet or lan")
    proto = _proto(disguise)
    if port is None or port == "":
        port = _default_port(disguise)
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise VPNError("Invalid port")
    if not 1 <= port <= 65535:
        raise VPNError("Invalid port")
    if proto == "udp" and port in _ODD_PORTS:
        raise VPNError(f"UDP {port} belongs to {_ODD_PORTS[port]}. Pick another port, for example 3478.")
    s = _state()
    old_port = s["port"] if s["configured"] else None
    old_proto = _proto(s["disguise"]) if s["configured"] else None
    running = unit_state(UNIT)["active"]
    changed = (port, proto) != (old_port, old_proto)
    if (changed or not running) and _port_busy(port, proto):
        where = "the web server" if proto == "tcp" and port in (443, 80) else "another program"
        raise VPNError(f"{proto.upper()} port {port} is already used by {where} on this server")
    if disguise == "tls":
        _ensure_cert((endpoint() or "localhost").split(":")[0])
    s.update(port=port, access=access, disguise=disguise, configured=True)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    save_json(STATE, s)
    _write_users(s)
    _install_engine()
    UNIT_FILE.write_text(_unit_text(s), encoding="utf-8")
    run(["systemctl", "daemon-reload"], timeout=30)
    if old_port and (old_port, old_proto) != (port, proto):
        ufw_close(old_port, old_proto)
    ufw_open(port, proto)
    run(["systemctl", "enable", UNIT], timeout=30)
    run(["systemctl", "restart", UNIT], timeout=60)
    return status()


def refresh():
    """After a panel update: hand the running service the engine that came with it."""
    s = _state()
    if not s["configured"] or not shutil.which("systemctl"):
        return
    changed = _install_engine()
    text = _unit_text(s)
    if not UNIT_FILE.exists() or UNIT_FILE.read_text(encoding="utf-8", errors="replace") != text:
        UNIT_FILE.write_text(text, encoding="utf-8")
        run(["systemctl", "daemon-reload"], timeout=30, check=False)
        changed = True
    if changed and unit_state(UNIT)["active"]:
        run(["systemctl", "restart", UNIT], timeout=60, check=False)


def _live() -> dict:
    try:
        d = json.loads(STATS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if time.time() - float(d.get("updated") or 0) > 30:
        return {}
    return d.get("users") or {}


def status() -> dict:
    installed = sys.platform.startswith("linux") and bool(shutil.which("systemctl", path=APT_ENV["PATH"]))
    s = _state()
    u = unit_state(UNIT) if installed else {"active": False, "enabled": False}
    live = _live() if u.get("active") else {}
    users = []
    for x in s["users"]:
        l = live.get(x["name"], {})
        users.append({"name": x["name"], "created": x.get("created"), "disabled": bool(x.get("disabled")),
                      "online": bool(l.get("online")) and not x.get("disabled"), "sessions": int(l.get("online") or 0),
                      "last_seen": int(l["last_seen"]) if l.get("last_seen") else None,
                      "endpoint": l.get("addr"), "rx": int(l.get("rx") or 0), "tx": int(l.get("tx") or 0)})
    return {"installed": installed, "configured": bool(s["configured"]) and UNIT_FILE.exists(), **u,
            "port": s["port"], "proto": _proto(s["disguise"]), "access": s["access"], "disguise": s["disguise"],
            "users": users, "keepalive": 10, "socks": SOCKS}


def control(action: str) -> dict:
    if not _state()["configured"]:
        raise VPNError("Set up the UltraSonic server first")
    if action in ("start", "restart"):
        _install_engine()
    return _control(UNIT, action)


def _new_password() -> str:
    while True:
        pw = secrets.token_urlsafe(18)
        if _PASSWORD.match(pw):
            return pw


def _user(s: dict, name: str) -> dict:
    u = next((u for u in s["users"] if u["name"] == name), None)
    if not u:
        raise VPNError("No such user")
    return u


def add_user(name: str, password: str | None = None) -> dict:
    s = _state()
    if not s["configured"]:
        raise VPNError("Set up the UltraSonic server first")
    name = valid_name(name)
    if any(u["name"] == name for u in s["users"]):
        raise VPNError("A user with that name already exists")
    if password:
        if not _PASSWORD.match(password):
            raise VPNError("Password: 12 or more letters, digits or _ . ~ + = @ : , - and it starts with a letter or digit")
    else:
        password = _new_password()
    s["users"].append({"name": name, "password": password, "created": int(time.time())})
    save_json(STATE, s)
    _reload_users(s)
    return {"ok": True, "name": name}


def remove_user(name: str) -> dict:
    s = _state()
    _user(s, name)
    s["users"] = [u for u in s["users"] if u["name"] != name]
    save_json(STATE, s)
    _reload_users(s)
    return {"ok": True}


def set_disabled(name: str, disabled: bool) -> dict:
    s = _state()
    _user(s, name)["disabled"] = bool(disabled)
    save_json(STATE, s)
    _reload_users(s)
    return {"ok": True}


def _client_command(engine: str, s: dict, u: dict, server: str) -> str:
    parts = [engine, "ultrasonic.py", "client",
             "--server", server, "--listen", SOCKS, "--user", u["name"], "--pass", u["password"],
             "--mode", s["disguise"]]
    if s["disguise"] == "tls":
        parts += ["--pin", _fingerprint(), "--sni", server.rsplit(":", 1)[0]]
    return " ".join(parts)


def client_config(name: str) -> dict:
    """What one device needs: the client file and the command that starts it."""
    s = _state()
    u = _user(s, name)
    server = f"{endpoint()}:{s['port']}"
    return {"name": name, "filename": "ultrasonic.py", "script": ENGINE_SRC.read_text(encoding="utf-8").replace("\r\n", "\n"),
            "server": server, "password": u["password"], "socks": SOCKS, "disguise": s["disguise"], "proto": _proto(s["disguise"]),
            "config": _client_command("python3", s, u, server), "windows": _client_command("py", s, u, server)}


# ---- self-test ---------------------------------------------------------------------------------------------
def _stun_ok(port: int) -> bool:
    req = struct.pack(">HHI", 0x0001, 0, 0x2112A442) + os.urandom(12)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as t:
        t.settimeout(3)
        try:
            t.sendto(req, ("127.0.0.1", port))
            data, _ = t.recvfrom(2048)
        except OSError:
            return False
    return len(data) >= 20 and data[:2] == b"\x01\x01" and data[8:20] == req[8:20]


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
        t.bind(("127.0.0.1", 0))
        return t.getsockname()[1]


def _socks_fetch(port: int, host: str, timeout: float = 20) -> bytes:
    """An HTTP HEAD for http://host/ through the SOCKS5 proxy on 127.0.0.1:port."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as c:
        c.settimeout(timeout)
        c.sendall(b"\x05\x01\x00")
        if c.recv(2) != b"\x05\x00":
            return b""
        name = host.encode("idna")
        c.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", 80))
        if c.recv(10)[:2] != b"\x05\x00":
            return b""
        c.sendall(b"HEAD / HTTP/1.0\r\nHost: " + name + b"\r\nConnection: close\r\n\r\n")
        buf = b""
        try:
            while len(buf) < 4096:
                chunk = c.recv(4096)
                if not chunk:
                    break
                buf += chunk
        except OSError:
            pass
        return buf


def selftest() -> jobs.Job:
    """Run a real client on this server against the real port and fetch a page through the tunnel."""
    def fn(log):
        st = status()
        if not st["configured"] or not st["active"]:
            raise VPNError("UltraSonic must be set up and running")
        s = _state()
        user = next((u for u in s["users"] if not u.get("disabled")), None)
        if not user:
            raise VPNError("Add a user first, the self-test signs in as one")
        mode = s["disguise"]
        if mode == "webrtc":
            ok = _stun_ok(s["port"])
            log(f"{'✔' if ok else '✖'} The server answers the call check (STUN) on UDP {s['port']}")
            if not ok:
                raise VPNError("The server did not answer on its UDP port")
        port = _free_tcp_port()
        argv = [sys.executable, str(ENGINE_SRC), "client", "--server", f"127.0.0.1:{s['port']}",
                "--listen", f"127.0.0.1:{port}", "--user", user["name"], "--mode", mode]
        if mode == "tls":
            argv += ["--pin", _fingerprint(), "--sni", "localhost"]
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL, env={**os.environ, "ULTRASONIC_PASS": user["password"]})
        try:
            log(f"• Test client started ({mode}), signed in as {user['name']}")
            up = False
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    up = True
                    break
                except OSError:
                    time.sleep(0.2)
            if not up:
                raise VPNError("The test client did not start")
            reply = _socks_fetch(port, TEST_HOST)
            ok = reply.startswith(b"HTTP/")
            log(f"{'✔' if ok else '✖'} A web page ({TEST_HOST}) came back through the tunnel")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            log("• Stopped the test client")
        if not ok:
            raise VPNError("Nothing came back through the tunnel. Is this server online?")
        log("✔ UltraSonic works. Remote devices additionally need the port forwarded on your router.")
        return {"ok": True}
    return jobs.launch_fn("UltraSonic self-test", fn, meta={"vpn": "ultrasonic"})


def external_evidence(port: int, proto: str) -> str | None:
    """A user connected right now from a public address proves the port is open."""
    s = _state()
    if not s["configured"] or proto != _proto(s["disguise"]) or int(port) != s["port"]:
        return None
    st = status()
    if not st["active"]:
        return None
    lan = default_route().get("lan")
    for u in st["users"]:
        ep = (u["endpoint"] or "").rsplit(":", 1)[0].strip("[]")
        if u["online"] and ep:
            try:
                a = ipaddress.ip_address(ep)
            except ValueError:
                continue
            if not a.is_private and not (lan and a in ipaddress.ip_network(lan)):
                return f"UltraSonic user '{u['name']}' is connected from {ep}"
    return None
