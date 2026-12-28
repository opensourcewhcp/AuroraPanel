"""UltraSonic VPN: the engine really tunnels (loopback, real sockets), keeps strangers and forbidden
addresses out, and the panel module writes the right service, users file and client command."""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import shutil
import socket
import struct
import threading
import time
from pathlib import Path

import pytest

from backend import ultrasonic as us
from backend import ultrasonic_engine as eng
from backend import vpncommon

FRONT = Path(__file__).resolve().parent.parent / "frontend"
PAYLOAD = os.urandom(16_000)   # multi-packet (MAX_DATA 1024) but light enough that coverage tracing of the per-packet thread loops stays fast
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


# ----------------------------------------------------------------------------- the engine, for real
def _free(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def target():
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.end_headers()
            self.wfile.write(PAYLOAD)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


_LIVE = []   # every engine server/client a test starts, stopped after it so no threads linger across the suite


@pytest.fixture(autouse=True)
def _stop_engines():
    yield
    while _LIVE:
        inst = _LIVE.pop()
        try:
            inst.stop()
        except Exception:
            pass


def _server(users, mode="webrtc", **kw):
    port = _free(socket.SOCK_DGRAM)
    srv = eng.Server(f"127.0.0.1:{port}", users, mode=mode, **kw)
    _LIVE.append(srv)
    threading.Thread(target=srv.run, daemon=True).start()
    return srv, port


def _client(port, keys, mode="webrtc") -> int:
    socks = _free()
    cl = eng.Client(f"127.0.0.1:{port}", f"127.0.0.1:{socks}", keys, mode=mode)
    _LIVE.append(cl)
    threading.Thread(target=cl.run, daemon=True).start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", socks), timeout=1).close()
            return socks
        except OSError:
            time.sleep(0.05)
    raise AssertionError("client did not start")


def _get(socks, target, timeout=20, name=None):
    """GET through the SOCKS5 proxy: the body, or None when nothing came back. name = ask by host name."""
    s = socket.create_connection(("127.0.0.1", socks), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        dest = b"\x03" + bytes([len(name)]) + name if name else b"\x01" + socket.inet_aton("127.0.0.1")
        s.sendall(b"\x05\x01\x00" + dest + struct.pack(">H", target))
        assert s.recv(10)[:2] == b"\x05\x00"
        s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
        buf = b""
        while True:
            c = s.recv(65536)
            if not c:
                break
            buf += c
    except socket.timeout:
        return None
    finally:
        s.close()
    return buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else None


def test_a_user_gets_through_and_a_wrong_password_gets_nothing(target):
    alice = eng.Keys.from_credentials("alice", "s3cret-alice-long")
    srv, port = _server([("alice", alice)])
    body = _get(_client(port, eng.Keys.from_credentials("alice", "s3cret-alice-long")), target)
    assert body is not None and hashlib.sha256(body).hexdigest() == DIGEST
    assert _get(_client(port, eng.Keys.from_credentials("alice", "WRONG-password-1")), target, timeout=3) is None
    # asked by host name, as browsers do: the server looks the name up
    named = _get(_client(port, eng.Keys.from_credentials("alice", "s3cret-alice-long")), target, name=b"localhost")
    assert named is not None and hashlib.sha256(named).hexdigest() == DIGEST
    st = srv.stats()["users"]["alice"]
    assert st["online"] >= 1 and st["rx"] > 0 and st["tx"] > len(PAYLOAD) and st["addr"].startswith("127.0.0.1:")


def test_internet_only_keeps_users_off_this_machine_and_the_lan(target):
    keys = eng.Keys.from_credentials("bob", "s3cret-bob-longer")
    _srv, port = _server([("bob", keys)], access="internet")
    assert not _get(_client(port, keys), target, timeout=4)
    _srv, port = _server([("bob", keys)], access="lan")          # the LAN is allowed, loopback still is not
    assert not _get(_client(port, keys), target, timeout=4)


@pytest.mark.parametrize("addr,public,loop", [
    ("1.1.1.1", True, False), ("192.168.0.10", False, False), ("10.0.0.1", False, False), ("100.64.0.1", False, False),
    ("127.0.0.1", False, True), ("169.254.169.254", False, True), ("::1", False, True), ("::ffff:127.0.0.1", False, True),
    ("::ffff:192.168.1.1", False, False), ("0.0.0.0", False, True), ("fe80::1%eth0", False, True), ("2606:4700:4700::1111", True, False),
    ("not-an-ip", False, True),
])
def test_address_classes(addr, public, loop):
    assert eng._is_public(addr) is public and eng._is_loopback_like(addr) is loop


def test_changing_the_users_keeps_the_others_connected(target):
    alice = eng.Keys.from_credentials("alice", "s3cret-alice-long")
    bob = eng.Keys.from_credentials("bob", "s3cret-bob-longer")
    srv, port = _server([("alice", alice), ("bob", bob)])
    a, b = _client(port, alice), _client(port, bob)
    assert _get(a, target) and _get(b, target)
    # a fresh table: alice's credentials are the same (new key object), bob is gone
    srv.set_users([("alice", eng.Keys.from_credentials("alice", "s3cret-alice-long"))])
    body = _get(a, target)
    assert body is not None and hashlib.sha256(body).hexdigest() == DIGEST
    assert _get(b, target, timeout=3) is None
    assert list(srv.stats()["users"]) == ["alice"]


def test_a_silent_client_is_forgotten():
    keys = eng.Keys.from_credentials("carol", "s3cret-carol-long")
    srv = eng.Server(f"127.0.0.1:{_free(socket.SOCK_DGRAM)}", [("carol", keys)])
    ep = srv._endpoint_for(("203.0.113.9", 4000), keys)
    ep.rx_bytes, ep.tx_bytes = 10, 20
    st = ep.open_stream(1)
    ep.last_rx = time.time() - eng.IDLE_TIMEOUT - 1
    srv._expire(time.time())
    assert not srv.endpoints and st.recv() == b"" and not ep.alive
    u = srv.stats()["users"]["carol"]
    assert (u["rx"], u["tx"], u["online"], u["addr"]) == (10, 20, 0, "203.0.113.9:4000")
    srv.sock.close()


def test_server_may_start_with_an_empty_users_file(tmp_path, monkeypatch):
    f = tmp_path / "users.json"
    f.write_text("{}")
    made = {}
    monkeypatch.setattr(eng.Server, "__init__", lambda self, listen, users, **kw: made.update(users=users, **kw))
    monkeypatch.setattr(eng.Server, "run", lambda self: None)
    assert eng.main(["server", "--users", str(f), "--access", "internet", "--stats", "s.json"]) == 0
    assert made == {"users": [], "access": "internet", "stats_path": "s.json", "mode": "webrtc"}
    with pytest.raises(SystemExit):
        eng.main(["server"])


@pytest.mark.skipif(not hasattr(eng.signal, "SIGHUP"), reason="no SIGHUP on this system")
def test_a_reload_signal_during_startup_is_remembered_not_fatal(tmp_path, monkeypatch):
    f = tmp_path / "users.json"
    f.write_text('{"alice": "s3cret-alice-long"}')
    seen = {}

    def init(self, listen, users, **kw):
        self.users = users
        os.kill(os.getpid(), eng.signal.SIGHUP)          # arrives while the server is still being built
        time.sleep(0.05)
        f.write_text('{"alice": "s3cret-alice-long", "bob": "s3cret-bob-longer"}')
    monkeypatch.setattr(eng.Server, "__init__", init)
    monkeypatch.setattr(eng.Server, "set_users", lambda self, users: seen.update(names=[n for n, _k in users]))
    monkeypatch.setattr(eng.Server, "run", lambda self: time.sleep(0.5))
    old = eng.signal.getsignal(eng.signal.SIGHUP)
    try:
        assert eng.main(["server", "--users", str(f)]) == 0
    finally:
        eng.signal.signal(eng.signal.SIGHUP, old)
    assert seen == {"names": ["alice", "bob"]}


def test_client_password_can_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("ULTRASONIC_PASS", "from-the-environment")
    args = type("A", (), {"user": "dave", "password": None, "psk": None})()
    assert eng._client_keys(args).c2s_enc == eng.Keys.from_credentials("dave", "from-the-environment").c2s_enc


# ----------------------------------------------------------------------------- obfs and TLS disguises
def test_obfs_tunnels_data_and_hides_the_server(target):
    keys = eng.Keys.from_credentials("ob", "s3cret-obfs-longer")
    srv, port = _server([("ob", keys)], mode="obfs")
    body = _get(_client(port, keys, mode="obfs"), target, name=b"localhost")
    assert body is not None and hashlib.sha256(body).hexdigest() == DIGEST
    # a plain STUN probe gets no answer in obfs mode (nothing to fingerprint)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as p:
        p.settimeout(2)
        p.sendto(struct.pack(">HHI", 1, 0, 0x2112A442) + os.urandom(12), ("127.0.0.1", port))
        with pytest.raises(socket.timeout):
            p.recvfrom(2048)
    # a webrtc client cannot talk to an obfs server (framing differs)
    assert _get(_client(port, keys, mode="webrtc"), target, timeout=3) is None


def test_obfs_datagrams_are_not_rtp():
    sent = []
    keys = eng.Keys.from_credentials("x", "s3cret-obfs-longer")
    ep = eng.Endpoint(type("S", (), {"sendto": lambda self, d, a: sent.append(bytes(d))})(),
                      ("127.0.0.1", 1), keys, is_server=False, on_syn=None, mode="obfs")
    ep.send_ping()
    # nonce + 1-byte ping + tag, with no 12-byte RTP header in front of it
    assert sent and len(sent[0]) == eng.NONCE_LEN + 1 + eng.TAG_LEN


openssl = shutil.which("openssl")


@pytest.fixture(scope="module")
def tlscert(tmp_path_factory):
    if not openssl:
        pytest.skip("openssl not available to make a test certificate")
    d = tmp_path_factory.mktemp("tls")
    cert, key = d / "cert.pem", d / "key.pem"
    import subprocess as sp
    sp.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=localhost"], check=True,
           stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    fp = sp.run([openssl, "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256"],
                capture_output=True, text=True).stdout.split("=", 1)[1].strip().replace(":", "").lower()
    return str(cert), str(key), fp


def _tls_server(users, cert, key, **kw):
    port = _free(socket.SOCK_STREAM)
    srv = eng.TLSServer(f"127.0.0.1:{port}", users, cert, key, **kw)
    _LIVE.append(srv)
    threading.Thread(target=srv.run, daemon=True).start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            break
        except OSError:
            time.sleep(0.05)
    return srv, port


def _tls_client(port, keys, pin, **kw) -> int:
    socks = _free()
    cl = eng.TLSClient(f"127.0.0.1:{port}", f"127.0.0.1:{socks}", keys, pin=pin, **kw)
    _LIVE.append(cl)
    threading.Thread(target=cl.run, daemon=True).start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", socks), timeout=1).close()
            return socks
        except OSError:
            time.sleep(0.05)
    raise AssertionError("tls client did not start")


@pytest.mark.skipif(os.name == "nt", reason="pytest's stdio capture stalls blocking SSL sockets on Windows; the path is exercised on Linux/CI")
def test_tls_tunnels_data_pins_the_cert_and_serves_a_decoy(target, tlscert):
    cert, key, fp = tlscert
    keys = eng.Keys.from_credentials("tl", "s3cret-tls-longer")
    srv, port = _tls_server([("tl", keys)], cert, key)
    body = _get(_tls_client(port, keys, fp, sni="localhost"), target, name=b"localhost")
    assert body is not None and hashlib.sha256(body).hexdigest() == DIGEST
    # a wrong fingerprint (someone impersonating the server) is refused, so nothing flows
    assert _get(_tls_client(port, keys, "00" * 32, sni="localhost"), target, timeout=4) is None
    # a stranger with no token gets a plain web page, the way a web server answers
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname="localhost") as c:
        c.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        reply = c.recv(4096)
    assert reply.startswith(b"HTTP/1.1 200") and b"<html" in reply.lower()
    st = srv.stats()["users"]["tl"]
    assert st["rx"] > 0 and st["tx"] > len(PAYLOAD) and st["addr"].startswith("127.0.0.1:")


def test_tls_token_is_per_user_and_fixed_length():
    a = eng.tls_token(eng.Keys.from_credentials("a", "s3cret-aaaa-long"))
    b = eng.tls_token(eng.Keys.from_credentials("b", "s3cret-bbbb-long"))
    assert a != b and len(a) == eng.TLS_TOKEN_LEN == 56 and set(a).issubset(set(b"0123456789abcdef"))


# ----------------------------------------------------------------------------- the panel module
@pytest.fixture
def box(tmp_path, monkeypatch):
    """The module on a fake server: its files in a temp folder, systemctl and the firewall recorded."""
    calls = []
    state = {"active": False, "busy": False}
    monkeypatch.setattr(us, "STATE", tmp_path / "ultrasonic.json")
    monkeypatch.setattr(us, "USERS", tmp_path / "users.json")
    monkeypatch.setattr(us, "STATE_DIR", tmp_path)
    monkeypatch.setattr(us, "ENGINE", tmp_path / "lib" / "ultrasonic.py")
    monkeypatch.setattr(us, "UNIT_FILE", tmp_path / "aurora-ultrasonic.service")
    monkeypatch.setattr(us, "STATS", tmp_path / "run" / "stats.json")
    monkeypatch.setattr(us, "require_linux", lambda: None)
    monkeypatch.setattr(us, "_python", lambda: "/usr/bin/python3")
    monkeypatch.setattr(us, "_port_busy", lambda port, proto="udp": state["busy"])
    monkeypatch.setattr(us, "unit_state", lambda unit: {"active": state["active"], "enabled": state["active"]})
    monkeypatch.setattr(us, "endpoint", lambda: "vpn.example.com")
    monkeypatch.setattr(us, "default_route", lambda: {"lan": "192.168.0.0/24"})
    monkeypatch.setattr(us, "_ensure_cert", lambda cn: None)
    monkeypatch.setattr(us, "_fingerprint", lambda: "ab" * 32)
    monkeypatch.setattr(us, "ufw_open", lambda port, proto: calls.append(("open", port, proto)))
    monkeypatch.setattr(us, "ufw_close", lambda port, proto: calls.append(("close", port, proto)))

    def run(argv, **kw):
        calls.append(tuple(argv))
        if argv[:2] == ["systemctl", "restart"]:
            state["active"] = True
    monkeypatch.setattr(us, "run", run)
    monkeypatch.setattr(us.shutil, "which", lambda *a, **k: "/usr/bin/systemctl")
    monkeypatch.setattr(us.sys, "platform", "linux")
    return type("Box", (), {"calls": calls, "state": state, "tmp": tmp_path})()


def test_setup_writes_a_sandboxed_service_and_opens_the_port(box):
    st = us.setup(54323, "internet")
    assert st["configured"] and st["active"] and st["port"] == 54323 and st["access"] == "internet" and st["users"] == []
    unit = us.UNIT_FILE.read_text()
    assert f"ExecStart=/usr/bin/python3 {us.ENGINE} server --listen 0.0.0.0:54323 --users {us.USERS} --access internet --mode webrtc --stats {us.STATS}" in unit
    for line in ("ExecReload=/bin/kill -HUP $MAINPID", "Restart=always", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes",
                 "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "RuntimeDirectory=run"):
        assert line in unit
    assert "--psk" not in unit and "--pass" not in unit           # no secret on a command line
    assert us.ENGINE.read_bytes() == us.ENGINE_SRC.read_bytes().replace(b"\r\n", b"\n")
    assert json.loads(us.USERS.read_text()) == {}
    assert ("open", 54323, "udp") in box.calls and ("systemctl", "enable", us.UNIT) in box.calls
    # a new port closes the old one
    us.setup(3478, "lan")
    assert ("close", 54323, "udp") in box.calls and ("open", 3478, "udp") in box.calls
    assert "--access lan" in us.UNIT_FILE.read_text()


@pytest.mark.parametrize("port,access,msg", [
    (0, "internet", "Invalid port"), (70000, "internet", "Invalid port"), ("x", "internet", "Invalid port"),
    (5353, "internet", "mDNS"), (53, "internet", "DNS"), (3478, "all", "Access must be"), (3478, "", "Access must be"),
])
def test_setup_refuses_bad_options(box, port, access, msg):
    with pytest.raises(vpncommon.VPNError, match=msg):
        us.setup(port, access)
    assert not us.UNIT_FILE.exists()


def test_setup_refuses_a_port_another_program_holds(box):
    box.state["busy"] = True
    with pytest.raises(vpncommon.VPNError, match="already used"):
        us.setup(3478, "internet")
    # its own running server holds the port: saving the same port again is fine
    box.state["busy"] = False
    us.setup(3478, "internet")
    box.state["busy"] = True
    assert us.setup(3478, "lan")["access"] == "lan"


def test_users_reload_the_server_without_a_restart(box):
    with pytest.raises(vpncommon.VPNError, match="Set up"):
        us.add_user("phone")
    us.setup(3478, "internet")
    del box.calls[:]
    assert us.add_user("phone") == {"ok": True, "name": "phone"}
    assert box.calls == [("systemctl", "reload", us.UNIT)]
    pw = json.loads(us.USERS.read_text())["phone"]
    assert us._PASSWORD.match(pw) and len(pw) >= 20
    assert oct(us.USERS.stat().st_mode & 0o777) == "0o600" or os.name == "nt"
    with pytest.raises(vpncommon.VPNError, match="already exists"):
        us.add_user("phone")
    with pytest.raises(vpncommon.VPNError, match="Name"):
        us.add_user("bad name")
    with pytest.raises(vpncommon.VPNError, match="Password"):
        us.add_user("laptop", "-starts-with-dash")
    with pytest.raises(vpncommon.VPNError, match="Password"):
        us.add_user("laptop", "short")
    us.add_user("laptop", "my-own-long-password")
    us.set_disabled("laptop", True)
    assert list(json.loads(us.USERS.read_text())) == ["phone"]       # a disabled user is not handed to the server
    assert [u["disabled"] for u in us.status()["users"]] == [False, True]
    us.remove_user("phone")
    assert json.loads(us.USERS.read_text()) == {} and [u["name"] for u in us.status()["users"]] == ["laptop"]
    with pytest.raises(vpncommon.VPNError, match="No such user"):
        us.remove_user("phone")


def test_status_shows_who_is_online(box):
    us.setup(3478, "internet")
    us.add_user("phone")
    us.add_user("laptop")
    us.set_disabled("laptop", True)
    us.STATS.parent.mkdir()
    now = time.time()
    us.STATS.write_text(json.dumps({"updated": now, "users": {
        "phone": {"online": 2, "last_seen": now - 3, "addr": "8.8.4.4:5000", "rx": 100, "tx": 900},
        "laptop": {"online": 1, "last_seen": now, "addr": "10.0.0.5:1", "rx": 1, "tx": 1}}}))
    phone, laptop = us.status()["users"]
    assert phone["online"] and phone["sessions"] == 2 and phone["endpoint"] == "8.8.4.4:5000" and (phone["rx"], phone["tx"]) == (100, 900)
    assert not laptop["online"]                                       # disabled never counts as online
    assert us.external_evidence(3478, "udp") == "UltraSonic user 'phone' is connected from 8.8.4.4"
    assert us.external_evidence(3478, "tcp") is None and us.external_evidence(1, "udp") is None
    # a stats file nobody refreshes any more is not believed
    us.STATS.write_text(json.dumps({"updated": now - 120, "users": {"phone": {"online": 1}}}))
    assert not us.status()["users"][0]["online"]
    box.state["active"] = False
    assert us.external_evidence(3478, "udp") is None


def test_tls_disguise_writes_a_tcp_service_and_a_pinned_command(box):
    st = us.setup(None, "internet", "tls")                 # no port given: TLS defaults to 443
    assert st["disguise"] == "tls" and st["proto"] == "tcp" and st["port"] == 443
    unit = us.UNIT_FILE.read_text()
    assert "--mode tls" in unit and f"--cert {us.CERT} --key {us.KEY}" in unit and "AmbientCapabilities=CAP_NET_BIND_SERVICE" in unit
    assert ("open", 443, "tcp") in box.calls
    us.add_user("phone", "my-own-long-password")
    c = us.client_config("phone")
    assert c["config"] == ("python3 ultrasonic.py client --server vpn.example.com:443 --listen 127.0.0.1:1080 "
                           "--user phone --pass my-own-long-password --mode tls --pin " + "ab" * 32 + " --sni vpn.example.com")
    assert c["disguise"] == "tls" and c["proto"] == "tcp"
    # switching back to a UDP disguise closes the TCP port and opens the UDP one
    us.setup(3478, "internet", "obfs")
    assert ("close", 443, "tcp") in box.calls and ("open", 3478, "udp") in box.calls
    assert us.status()["disguise"] == "obfs" and us.status()["proto"] == "udp"


def test_setup_refuses_an_unknown_disguise(box):
    with pytest.raises(vpncommon.VPNError, match="Disguise must be"):
        us.setup(3478, "internet", "magic")
    assert not us.UNIT_FILE.exists()


def test_client_gets_the_file_and_the_command(box):
    us.setup(54323, "internet")
    us.add_user("phone", "my-own-long-password")
    c = us.client_config("phone")
    assert c["config"] == "python3 ultrasonic.py client --server vpn.example.com:54323 --listen 127.0.0.1:1080 --user phone --pass my-own-long-password --mode webrtc"
    assert c["windows"].startswith("py ultrasonic.py client --server vpn.example.com:54323 ")
    assert c["disguise"] == "webrtc" and c["proto"] == "udp"
    assert c["filename"] == "ultrasonic.py" and "\r" not in c["script"] and "class Client" in c["script"]
    compile(c["script"], "ultrasonic.py", "exec")
    with pytest.raises(vpncommon.VPNError):
        us.client_config("nobody")


def test_control_and_install(box):
    with pytest.raises(vpncommon.VPNError, match="nothing to install"):
        us.install()
    with pytest.raises(vpncommon.VPNError, match="Set up"):
        us.control("start")
    us.setup(3478, "internet")
    seen = []
    import backend.ultrasonic as mod
    orig = mod._control
    mod._control = lambda unit, action: seen.append((unit, action)) or {"ok": True}
    try:
        assert us.control("restart") == {"ok": True} and seen == [(us.UNIT, "restart")]
    finally:
        mod._control = orig


def test_refresh_hands_the_service_a_new_engine(box):
    us.refresh()                                   # nothing set up: nothing to do
    assert not us.ENGINE.exists()
    us.setup(3478, "internet")
    del box.calls[:]
    us.refresh()                                   # same engine, same unit: left alone
    assert box.calls == []
    us.ENGINE.write_bytes(b"# an older engine\n")
    us.refresh()
    assert us.ENGINE.read_bytes() != b"# an older engine\n" and ("systemctl", "restart", us.UNIT) in box.calls


def test_self_test_probe_and_fetch_talk_to_real_sockets(target):
    keys = eng.Keys.from_credentials("eve", "s3cret-eve-longer")
    _srv, port = _server([("eve", keys)])
    assert us._stun_ok(port) and not us._stun_ok(_free(socket.SOCK_DGRAM))


# ----------------------------------------------------------------------------- the pages
def test_pages_are_wired_and_every_option_explains_what_inspection_sees():
    js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    api = (FRONT / "js" / "api.js").read_text(encoding="utf-8")
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    html = (FRONT / "index.html").read_text(encoding="utf-8")
    assert "ultrasonic: viewUltraSonic," in js and 'data-view="ultrasonic"' in html and "usToggle:" in api
    view = js[js.index("// ---- UltraSonic VPN ----"):js.index("// ---- IPsec / IKEv2 ----")]
    # a selectable disguise: each mode carries its own note on what inspection can see
    for mode in ("webrtc", "obfs", "tls"):
        assert f"    {mode}: {{ label:" in view and f"{mode}: {{ label:" in view
    # the four settings each still have an "i" note
    for key in ("port", "logins", "access", "keepalive"):
        assert f"    {key}: {{ title:" in view and f"US_DPI.{key}" in view
    assert "const disguise = el(\"select\"" in view and "usOpt(d, \"Disguise\"" in view   # Disguise is now a chooser
    assert "Deep Packet Inspection" in view and 'icon("gear", 16)' in view and "usOptionsDialog" in view
    assert "confirmInline" not in view and "innerHTML = `" not in view and "window.confirm" not in view
    # under the three servers, on the same grid as the two cards below it
    assert "[...cards, usCard(d.ultrasonic || {}, load), endpointCard(d.settings, load)," in js
    assert ".vp-cards > .vp-wide { grid-column: 1 / -1; }" in css and ".vp-cards > .vp-span2 { grid-column: span 2; }" in css
