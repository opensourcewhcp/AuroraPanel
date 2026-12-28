#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UltraSonic VPN - single-file, zero-dependency obfuscated tunnel.

Goal: carry your traffic through a tunnel that deep-packet-inspection (DPI)
classifies as an ordinary WebRTC voice/video call, not as a VPN.

How the disguise works (all on plain UDP, like a real call):
  1. The session opens with a STUN Binding exchange (RFC 5389) - the same
     connectivity check WebRTC/ICE does before a call starts.
  2. Every tunnel datagram is carried as the payload of a real RTP packet
     (RFC 3550) with a valid 12-byte header. Large packets are marked as
     VP8 video (payload type 96), small/keepalive packets as Opus audio
     (payload type 111) - the size mix a genuine call produces.
  3. The payload is encrypted and authenticated (encrypt-then-MAC) so it is
     opaque bytes with a trailing tag - structurally just like SRTP's
     encrypted media plus auth tag.

Because QUIC is not available without third-party packages, UltraSonic ships
its own small reliable-ordered transport (Go-Back-N ARQ) and a stream
multiplexer, so many SOCKS5 connections share one obfuscated "call".

Stdlib only. Tested on Python 3.9+ (Raspberry Pi OS, Debian, Ubuntu).

Usage:
    python3 ultrasonic.py keygen
    python3 ultrasonic.py server --listen 0.0.0.0:5353 --psk <KEY>
    python3 ultrasonic.py client --server HOST:5353 --listen 127.0.0.1:1080 --psk <KEY>

Then point any app at the SOCKS5 proxy on 127.0.0.1:1080.

This is privacy / anti-censorship software. Use it in line with the laws that
apply to you.
"""

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import signal
import socket
import ssl
import struct
import sys
import threading
import time

# ----------------------------------------------------------------------------
# Wire constants
# ----------------------------------------------------------------------------

RTP_HEADER_LEN = 12
NONCE_LEN = 12
TAG_LEN = 16
OBFS_OVERHEAD = RTP_HEADER_LEN + NONCE_LEN + TAG_LEN  # 40 bytes

PT_VP8 = 96      # dynamic payload type typically negotiated for VP8 video
PT_OPUS = 111    # dynamic payload type typically negotiated for Opus audio
VIDEO_THRESHOLD = 300

STUN_MAGIC = 0x2112A442

# Inner (reliable-layer) packet kinds
K_DATA = 0
K_ACK = 1
K_PING = 2

# Mux frame commands
C_SYN = 1   # open stream; body = target "host:port"
C_PSH = 2   # stream data
C_FIN = 3   # close stream

MAX_DATA = 1024          # max reliable-layer payload per datagram
WINDOW = 256             # Go-Back-N window, in packets
RTO = 0.2                # retransmission timeout, seconds
PING_INTERVAL = 10.0     # keepalive cadence, seconds
IDLE_TIMEOUT = 600.0     # server forgets a client that has been silent this long
ONLINE_WINDOW = 30.0     # a client heard from within this many seconds counts as online
STATS_INTERVAL = 5.0     # how often the server rewrites its --stats file
RECV_BUF = 2048

MASK32 = 0xFFFFFFFF

_VERBOSE = False   # the CLI turns this on; imported into a test it stays quiet


def _log(msg):
    if _VERBOSE:
        print(msg, flush=True)


def seq_lt(a, b):
    """Serial-number 'a < b' for 32-bit sequence numbers (RFC 1982)."""
    return ((a - b) & MASK32) > 0x7FFFFFFF


def seq_inc(a):
    return (a + 1) & MASK32


def seq_in_window(expected, seq, window):
    """True if expected < seq < expected+window in serial-number space."""
    return seq_lt(expected, seq) and ((seq - expected) & MASK32) < window


# ----------------------------------------------------------------------------
# Crypto (stdlib only): HKDF + SHA256-keystream + HMAC-SHA256, encrypt-then-MAC
# ----------------------------------------------------------------------------

def _hkdf(ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def secret_from_psk(psk):
    """32-byte root secret from a pre-shared key string."""
    return hashlib.sha256(psk.encode("utf-8")).digest()


def secret_from_credentials(username, password):
    """32-byte root secret from username + password (PBKDF2-HMAC-SHA256).

    Both ends derive the same keys from the same credentials; the username is
    used as the salt so two users with the same password still differ.
    """
    salt = b"ultrasonic-vpn/pbkdf2/v1/" + username.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                               200000, dklen=32)


class Keys:
    """Directional key material derived from a 32-byte root secret.

    The root secret comes from either a pre-shared key (secret_from_psk) or a
    username/password pair (secret_from_credentials).
    """

    def __init__(self, secret):
        salt = b"ultrasonic-vpn/obfs/salt/v1"
        km = _hkdf(secret, salt, b"ultrasonic master", 128)
        # client->server and server->client get independent enc/mac keys
        self.c2s_enc = km[0:32]
        self.c2s_mac = km[32:64]
        self.s2c_enc = km[64:96]
        self.s2c_mac = km[96:128]

    @classmethod
    def from_psk(cls, psk):
        return cls(secret_from_psk(psk))

    @classmethod
    def from_credentials(cls, username, password):
        return cls(secret_from_credentials(username, password))


def _keystream(key, nonce, n):
    out = bytearray()
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(key + nonce + struct.pack(">I", counter)).digest()
        counter += 1
    return bytes(out[:n])


def seal(enc_key, mac_key, rtp_header, plaintext):
    """Return nonce || ciphertext || tag (the media payload after the RTP header)."""
    nonce = os.urandom(NONCE_LEN)
    ks = _keystream(enc_key, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, ks))
    tag = hmac.new(mac_key, rtp_header + nonce + ct, hashlib.sha256).digest()[:TAG_LEN]
    return nonce + ct + tag


def open_media(enc_key, mac_key, rtp_header, body):
    """Reverse of seal(). Returns plaintext or None if auth fails / malformed."""
    if len(body) < NONCE_LEN + TAG_LEN:
        return None
    nonce = body[:NONCE_LEN]
    ct = body[NONCE_LEN:-TAG_LEN]
    tag = body[-TAG_LEN:]
    want = hmac.new(mac_key, rtp_header + nonce + ct, hashlib.sha256).digest()[:TAG_LEN]
    if not hmac.compare_digest(tag, want):
        return None
    ks = _keystream(enc_key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, ks))


# ----------------------------------------------------------------------------
# STUN helpers
# ----------------------------------------------------------------------------

def stun_request():
    msg = bytearray(20)
    struct.pack_into(">HH", msg, 0, 0x0001, 0x0000)  # Binding Request, len 0
    struct.pack_into(">I", msg, 4, STUN_MAGIC)
    msg[8:20] = os.urandom(12)                        # transaction id
    return bytes(msg)


def stun_response(req):
    if len(req) < 20 or struct.unpack_from(">I", req, 4)[0] != STUN_MAGIC:
        return None
    msg = bytearray(20)
    struct.pack_into(">HH", msg, 0, 0x0101, 0x0000)  # Binding Success Response
    struct.pack_into(">I", msg, 4, STUN_MAGIC)
    msg[8:20] = req[8:20]
    return bytes(msg)


def is_rtp(pkt):
    return len(pkt) > 0 and (pkt[0] & 0xC0) == 0x80


# ----------------------------------------------------------------------------
# Mux framing
# ----------------------------------------------------------------------------

def mux_frame(cmd, sid, body=b""):
    return struct.pack(">BIH", cmd, sid & MASK32, len(body)) + body


# ----------------------------------------------------------------------------
# Stream: a reliable, ordered byte channel exposed to the SOCKS/relay code
# ----------------------------------------------------------------------------

class Stream:
    def __init__(self, endpoint, sid):
        self.ep = endpoint
        self.sid = sid
        self._buf = bytearray()
        self._eof = False
        self._cv = threading.Condition()

    def feed(self, data):
        with self._cv:
            self._buf += data
            self._cv.notify_all()

    def feed_eof(self):
        with self._cv:
            self._eof = True
            self._cv.notify_all()

    def recv(self, maxn=65536):
        with self._cv:
            while not self._buf and not self._eof:
                self._cv.wait()
            if self._buf:
                n = min(maxn, len(self._buf))
                out = bytes(self._buf[:n])
                del self._buf[:n]
                return out
            return b""  # EOF

    def send(self, data):
        self.ep.send_frame(C_PSH, self.sid, data)

    def close_remote(self):
        self.ep.send_frame(C_FIN, self.sid)


# ----------------------------------------------------------------------------
# Endpoint: obfuscation + Go-Back-N reliability + mux, for one peer address
# ----------------------------------------------------------------------------

class Endpoint:
    def __init__(self, sock, peer, keys, is_server, on_syn, mode="webrtc"):
        self.sock = sock
        self.peer = peer
        self.keys = keys
        self.is_server = is_server
        self.mode = mode   # "webrtc" (RTP framing) or "obfs" (bare sealed bytes)
        self.on_syn = on_syn  # callback(stream, target_addr) for server-side

        if is_server:
            self.send_enc, self.send_mac = keys.s2c_enc, keys.s2c_mac
            self.recv_enc, self.recv_mac = keys.c2s_enc, keys.c2s_mac
        else:
            self.send_enc, self.send_mac = keys.c2s_enc, keys.c2s_mac
            self.recv_enc, self.recv_mac = keys.s2c_enc, keys.s2c_mac

        # RTP header state
        self._rtp_lock = threading.Lock()
        self._rtp_seq = secrets.randbelow(0xFFFF)
        self._rtp_ts = secrets.randbelow(MASK32)
        self._ssrc = secrets.randbits(32)

        # Selective-repeat sender state (guarded by _state)
        self._state = threading.Condition()
        self._base = 0
        self._next = 0
        self._outbuf = {}          # seq -> [payload, last_send_time]
        self._frame_lock = threading.Lock()

        # receiver state (touched only by the single reader thread -> no lock)
        self._expected = 0
        self._recvbuf = {}         # seq -> payload, out-of-order hold
        self._mux = bytearray()

        # streams
        self.streams = {}
        self._streams_lock = threading.Lock()

        self.alive = True
        self._last_tx = 0.0

        # accounting, read by the server for its --stats file and idle expiry
        self.user = None
        self.last_rx = time.time()
        self.rx_bytes = 0
        self.tx_bytes = 0

    # -- obfuscation send -----------------------------------------------------

    def _send_sealed(self, inner):
        if self.mode != "webrtc":
            # obfs: just nonce || ciphertext || tag, no header. The first byte is
            # the random nonce, so the datagram looks like uniform random bytes.
            body = seal(self.send_enc, self.send_mac, b"", inner)
            try:
                self.sock.sendto(body, self.peer)
                self._last_tx = time.time()
                self.tx_bytes += len(body)
            except OSError:
                pass
            return
        big = len(inner) > VIDEO_THRESHOLD
        with self._rtp_lock:
            seq = self._rtp_seq
            self._rtp_seq = (self._rtp_seq + 1) & 0xFFFF
            if big:
                self._rtp_ts = (self._rtp_ts + 3000) & MASK32
            else:
                self._rtp_ts = (self._rtp_ts + 960) & MASK32
            ts = self._rtp_ts
            ssrc = self._ssrc
        hdr = bytearray(RTP_HEADER_LEN)
        hdr[0] = 0x80
        hdr[1] = PT_VP8 if big else PT_OPUS
        struct.pack_into(">H", hdr, 2, seq)
        struct.pack_into(">I", hdr, 4, ts)
        struct.pack_into(">I", hdr, 8, ssrc)
        body = seal(self.send_enc, self.send_mac, bytes(hdr), inner)
        try:
            self.sock.sendto(bytes(hdr) + body, self.peer)
            self._last_tx = time.time()
            self.tx_bytes += RTP_HEADER_LEN + len(body)
        except OSError:
            pass

    # -- reliable sender ------------------------------------------------------

    def send_frame(self, cmd, sid, body=b""):
        """Reliably send one mux frame; frames never interleave on the wire."""
        frame = mux_frame(cmd, sid, body)
        with self._frame_lock:
            off = 0
            while off < len(frame) or (off == 0 and len(frame) == 0):
                chunk = frame[off:off + MAX_DATA]
                off += len(chunk)
                self._send_data_chunk(chunk)
                if len(frame) == 0:
                    break

    def _send_data_chunk(self, chunk):
        with self._state:
            while ((self._next - self._base) & MASK32) >= WINDOW and self.alive:
                self._state.wait(timeout=1.0)
            if not self.alive:
                return
            seq = self._next
            self._outbuf[seq] = [chunk, time.time()]
            self._next = seq_inc(self._next)
        self._send_sealed(struct.pack(">BI", K_DATA, seq) + chunk)

    def _send_ack(self):
        # Cumulative ack (next expected) + a SACK list of out-of-order seqs held.
        sack = sorted(self._recvbuf.keys(),
                      key=lambda s: (s - self._expected) & MASK32)[:32]
        pkt = struct.pack(">BIB", K_ACK, self._expected, len(sack))
        for s in sack:
            pkt += struct.pack(">I", s)
        self._send_sealed(pkt)

    def send_ping(self):
        self._send_sealed(struct.pack(">B", K_PING))

    # -- receive path ---------------------------------------------------------

    def on_inner(self, inner):
        if not inner:
            return
        kind = inner[0]
        if kind == K_DATA:
            if len(inner) < 5:
                return
            seq = struct.unpack_from(">I", inner, 1)[0]
            payload = inner[5:]
            if seq == self._expected:
                self._expected = seq_inc(self._expected)
                self._deliver(payload)
                # drain any contiguous out-of-order packets now unblocked
                while self._expected in self._recvbuf:
                    self._deliver(self._recvbuf.pop(self._expected))
                    self._expected = seq_inc(self._expected)
            elif seq_in_window(self._expected, seq, WINDOW):
                self._recvbuf[seq] = payload  # hold until the gap fills
            # duplicate / too-old / too-far: just re-ACK below
            self._send_ack()
        elif kind == K_ACK:
            if len(inner) < 5:
                return
            cum = struct.unpack_from(">I", inner, 1)[0]
            count = inner[5] if len(inner) > 5 else 0
            sacks = []
            off = 6
            for _ in range(count):
                if off + 4 > len(inner):
                    break
                sacks.append(struct.unpack_from(">I", inner, off)[0])
                off += 4
            with self._state:
                while seq_lt(self._base, cum):
                    self._outbuf.pop(self._base, None)
                    self._base = seq_inc(self._base)
                for s in sacks:
                    self._outbuf.pop(s, None)  # selectively acked; don't resend
                self._state.notify_all()
        elif kind == K_PING:
            pass  # keepalive: receiving it is enough

    def _deliver(self, payload):
        self._mux += payload
        while True:
            if len(self._mux) < 7:
                return
            cmd, sid, ln = struct.unpack_from(">BIH", self._mux, 0)
            if len(self._mux) < 7 + ln:
                return
            body = bytes(self._mux[7:7 + ln])
            del self._mux[:7 + ln]
            self._dispatch(cmd, sid, body)

    def _dispatch(self, cmd, sid, body):
        if cmd == C_SYN:
            if not self.is_server:
                return
            st = Stream(self, sid)
            with self._streams_lock:
                self.streams[sid] = st
            target = body.decode("utf-8", "replace")
            threading.Thread(target=self.on_syn, args=(st, target),
                             daemon=True).start()
        elif cmd == C_PSH:
            with self._streams_lock:
                st = self.streams.get(sid)
            if st:
                st.feed(body)
        elif cmd == C_FIN:
            with self._streams_lock:
                st = self.streams.pop(sid, None)
            if st:
                st.feed_eof()

    # -- timers ---------------------------------------------------------------

    def tick(self, now):
        """Retransmit only the packets still unacked past their RTO; keepalive."""
        resend = []
        with self._state:
            for seq, entry in self._outbuf.items():
                if now - entry[1] >= RTO:
                    entry[1] = now
                    resend.append((seq, entry[0]))
        for seq, chunk in resend:
            self._send_sealed(struct.pack(">BI", K_DATA, seq) + chunk)
        if now - self._last_tx >= PING_INTERVAL:
            self.send_ping()

    def open_stream(self, sid):
        st = Stream(self, sid)
        with self._streams_lock:
            self.streams[sid] = st
        return st

    def drop_stream(self, sid):
        with self._streams_lock:
            self.streams.pop(sid, None)

    def shutdown(self):
        self.alive = False
        with self._state:
            self._outbuf.clear()
            self._state.notify_all()
        with self._streams_lock:
            streams = list(self.streams.values())
            self.streams.clear()
        for st in streams:
            st.feed_eof()   # lets the relay threads of a vanished client finish


# ----------------------------------------------------------------------------
# SOCKS5 (client side)
# ----------------------------------------------------------------------------

def socks5_accept(conn):
    """Perform the SOCKS5 handshake; return target 'host:port' or None."""
    data = _recvn(conn, 2)
    if not data or data[0] != 0x05:
        return None
    nm = data[1]
    if not _recvn(conn, nm):
        return None
    conn.sendall(b"\x05\x00")  # no authentication

    req = _recvn(conn, 4)
    if not req or req[0] != 0x05:
        return None
    cmd, atyp = req[1], req[3]
    if cmd != 0x01:  # only CONNECT
        conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        return None
    if atyp == 0x01:
        raw = _recvn(conn, 4)
        host = socket.inet_ntop(socket.AF_INET, raw)
    elif atyp == 0x03:
        ln = _recvn(conn, 1)
        # The idna codec only knows strict decoding: asking it to "replace" raised
        # on every name, so no request by host name ever got through.
        host = _recvn(conn, ln[0]).decode("idna")
    elif atyp == 0x04:
        raw = _recvn(conn, 16)
        host = "[" + socket.inet_ntop(socket.AF_INET6, raw) + "]"
    else:
        return None
    port = struct.unpack(">H", _recvn(conn, 2))[0]
    conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")  # success
    return "%s:%d" % (host, port)


def _recvn(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


# ----------------------------------------------------------------------------
# Relay between a local TCP socket and a tunnel Stream
# ----------------------------------------------------------------------------

def relay_tcp_stream(tcp, stream, endpoint):
    def tcp_to_stream():
        try:
            while True:
                data = tcp.recv(MAX_DATA)
                if not data:
                    break
                stream.send(data)
        except OSError:
            pass
        finally:
            stream.close_remote()
            endpoint.drop_stream(stream.sid)

    def stream_to_tcp():
        try:
            while True:
                data = stream.recv(65536)
                if not data:
                    break
                tcp.sendall(data)
        except OSError:
            pass
        finally:
            try:
                tcp.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            tcp.close()

    t = threading.Thread(target=tcp_to_stream, daemon=True)
    t.start()
    stream_to_tcp()
    t.join(timeout=5)


# ----------------------------------------------------------------------------
# Client
# ----------------------------------------------------------------------------

class Client:
    def __init__(self, server_addr, listen_addr, keys, mode="webrtc"):
        self.server = _parse_addr(server_addr)
        self.listen = _parse_addr(listen_addr)
        self.keys = keys
        self.mode = mode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        # Bind now so the reader can recvfrom right away. Without a prior send the
        # socket has no local port yet, and on Windows recvfrom on it fails; webrtc
        # happened to bind it in the STUN warmup, obfs has no warmup.
        self.sock.bind(("0.0.0.0", 0))
        self._sid = 1
        self._run = True
        self._srv = None

    def _stun_warmup(self):
        try:
            self.sock.sendto(stun_request(), self.server)
            self.sock.settimeout(1.5)
            self.sock.recvfrom(RECV_BUF)  # ignore contents; just a handshake
        except OSError:
            pass
        finally:
            self.sock.settimeout(None)

    def run(self):
        if self.mode == "webrtc":
            self._stun_warmup()
        self.ep = Endpoint(self.sock, self.server, self.keys,
                           is_server=False, on_syn=None, mode=self.mode)
        threading.Thread(target=self._reader, daemon=True).start()
        threading.Thread(target=self._ticker, daemon=True).start()

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(self.listen)
        srv.listen(128)
        self._srv = srv
        _log("UltraSonic client: SOCKS5 on %s:%d -> server %s:%d"
             % (self.listen[0], self.listen[1], self.server[0], self.server[1]))
        while self._run:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def stop(self):
        self._run = False
        for so in (self.sock, self._srv):
            try:
                so and so.close()
            except OSError:
                pass

    def _handle(self, conn):
        try:
            target = socks5_accept(conn)
        except (OSError, TypeError, ValueError, struct.error):
            conn.close()     # a broken or cut-off SOCKS request
            return
        if not target:
            conn.close()
            return
        sid = self._next_sid()
        stream = self.ep.open_stream(sid)
        self.ep.send_frame(C_SYN, sid, target.encode("utf-8"))
        relay_tcp_stream(conn, stream, self.ep)

    def _next_sid(self):
        with self.ep._streams_lock:
            sid = self._sid
            self._sid += 1
        return sid

    def _reader(self):
        while self._run:
            try:
                pkt, addr = self.sock.recvfrom(RECV_BUF)
            except OSError:
                break
            if self.mode == "webrtc":
                if not is_rtp(pkt) or len(pkt) < RTP_HEADER_LEN:
                    continue
                hdr, body = pkt[:RTP_HEADER_LEN], pkt[RTP_HEADER_LEN:]
            else:
                hdr, body = b"", pkt
            inner = open_media(self.ep.recv_enc, self.ep.recv_mac, hdr, body)
            if inner is not None:
                self.ep.on_inner(inner)

    def _ticker(self):
        while self._run:
            time.sleep(0.02)
            self.ep.tick(time.time())


# ----------------------------------------------------------------------------
# Server
# ----------------------------------------------------------------------------

def _is_public(addr):
    """True for an address on the public internet (not loopback, LAN, link-local...)."""
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global


def _is_loopback_like(addr):
    """Addresses that mean 'this machine itself' or are never routable."""
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return True
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (ip.is_loopback or ip.is_link_local or ip.is_unspecified
            or ip.is_multicast)


class Server:
    def __init__(self, listen_addr, users, access="all", stats_path=None, mode="webrtc"):
        self.mode = mode
        # users: list of (name, Keys). A single --psk server is just one entry.
        # access: what a signed-in client may connect to through the server:
        #   "all"      anything the server can reach (the original behaviour)
        #   "lan"      the internet and private networks, never the server's loopback
        #   "internet" public addresses only
        self.listen = _parse_addr(listen_addr)
        self.users = users
        self.access = access
        self.stats_path = stats_path
        self._totals = {}         # user -> [rx, tx, last_seen, last_addr] of expired sessions
        self._started = time.time()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self.sock.bind(self.listen)
        self.endpoints = {}       # addr -> Endpoint
        self.addr_keys = {}       # addr -> Keys (fast path after first auth)
        self._lock = threading.Lock()
        self._run = True

    def run(self):
        threading.Thread(target=self._ticker, daemon=True).start()
        _log("UltraSonic server: listening on %s:%d (%d user(s))"
             % (self.listen[0], self.listen[1], len(self.users)))
        while self._run:
            try:
                pkt, addr = self.sock.recvfrom(RECV_BUF)
            except OSError:
                break
            if self.mode == "webrtc":
                if not is_rtp(pkt):
                    resp = stun_response(pkt)
                    if resp:
                        try:
                            self.sock.sendto(resp, addr)
                        except OSError:
                            pass
                    continue
                if len(pkt) < RTP_HEADER_LEN:
                    continue
                hdr, body = pkt[:RTP_HEADER_LEN], pkt[RTP_HEADER_LEN:]
            else:
                hdr, body = b"", pkt   # obfs: no header, and no answer to a probe
            keys, inner = self._authenticate(addr, hdr, body)
            if inner is None:
                continue  # wrong credentials / not our traffic
            ep = self._endpoint_for(addr, keys)
            ep.last_rx = time.time()
            ep.rx_bytes += len(pkt)
            ep.on_inner(inner)

    def stop(self):
        self._run = False
        try:
            self.sock.close()
        except OSError:
            pass

    def _authenticate(self, addr, hdr, body):
        """Return (keys, plaintext). Fast path: known address. Otherwise trial
        every configured user's receive key until one authenticates."""
        keys = self.addr_keys.get(addr)
        if keys is not None:
            inner = open_media(keys.c2s_enc, keys.c2s_mac, hdr, body)
            if inner is not None:
                return keys, inner
        for _name, k in list(self.users):
            inner = open_media(k.c2s_enc, k.c2s_mac, hdr, body)
            if inner is not None:
                with self._lock:
                    self.addr_keys[addr] = k
                    old = self.endpoints.get(addr)
                    if old is not None and old.keys is not k:
                        # same address, different login: start a clean session
                        self._retire(addr, old)
                return k, inner
        return None, None

    def _user_of(self, keys):
        for name, k in self.users:
            if k is keys:
                return name
        return None

    def _endpoint_for(self, addr, keys):
        with self._lock:
            ep = self.endpoints.get(addr)
            if ep is None:
                ep = Endpoint(self.sock, addr, keys,
                              is_server=True, on_syn=self._on_syn, mode=self.mode)
                ep.user = self._user_of(keys)
                self.endpoints[addr] = ep
            return ep

    def _retire(self, addr, ep):
        """Forget one client session (caller holds self._lock)."""
        self.endpoints.pop(addr, None)
        self.addr_keys.pop(addr, None)
        if ep.user is not None:
            t = self._totals.setdefault(ep.user, [0, 0, 0.0, ""])
            t[0] += ep.rx_bytes
            t[1] += ep.tx_bytes
            if ep.last_rx >= t[2]:
                t[2], t[3] = ep.last_rx, "%s:%d" % (addr[0], addr[1])
        ep.shutdown()

    def set_users(self, users):
        """Swap the user table while running. Sessions of users that are gone,
        or whose password changed, are dropped; everyone else stays connected."""
        old = {name: k for name, k in self.users}
        kept = []
        for name, k in users:
            prev = old.get(name)
            if prev is not None and prev.c2s_enc == k.c2s_enc:
                kept.append((name, prev))   # same credentials: keep the live key object
            else:
                kept.append((name, k))
        alive = set(id(k) for _n, k in kept)
        with self._lock:
            self.users = kept
            for addr, ep in list(self.endpoints.items()):
                if id(ep.keys) not in alive:
                    self._retire(addr, ep)
            for addr, k in list(self.addr_keys.items()):
                if id(k) not in alive:
                    self.addr_keys.pop(addr, None)

    def _allowed(self, addr):
        if self.access == "internet":
            return _is_public(addr)
        if self.access == "lan":
            return not _is_loopback_like(addr)
        return True

    def _on_syn(self, stream, target):
        host, _, port = target.rpartition(":")
        host = host.strip("[]")
        try:
            upstream = _dial(host, int(port), self._allowed)
        except ValueError:
            upstream = None
        if upstream is None:
            stream.close_remote()
            stream.ep.drop_stream(stream.sid)
            return
        relay_tcp_stream(upstream, stream, stream.ep)

    def stats(self, now=None):
        """Per-user view of who is connected, for the --stats file."""
        now = now or time.time()
        out = {}
        with self._lock:
            for name, _k in self.users:
                t = self._totals.get(name, [0, 0, 0.0, ""])
                out[name] = {"online": 0, "last_seen": t[2] or None, "addr": t[3] or None,
                             "rx": t[0], "tx": t[1]}
            for addr, ep in self.endpoints.items():
                u = out.get(ep.user)
                if u is None:
                    continue
                u["rx"] += ep.rx_bytes
                u["tx"] += ep.tx_bytes
                if now - ep.last_rx <= ONLINE_WINDOW:
                    u["online"] += 1
                if not u["last_seen"] or ep.last_rx >= u["last_seen"]:
                    u["last_seen"] = ep.last_rx
                    u["addr"] = "%s:%d" % (addr[0], addr[1])
        return {"started": self._started, "updated": now, "users": out}

    def _write_stats(self, now):
        tmp = self.stats_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.stats(now), f)
            os.replace(tmp, self.stats_path)
        except OSError:
            pass

    def _expire(self, now):
        with self._lock:
            for addr, ep in list(self.endpoints.items()):
                if now - ep.last_rx > IDLE_TIMEOUT:
                    self._retire(addr, ep)

    def _ticker(self):
        last_slow = 0.0
        last_stats = 0.0
        while self._run:
            time.sleep(0.02)
            now = time.time()
            with self._lock:
                eps = list(self.endpoints.values())
            for ep in eps:
                ep.tick(now)
            if now - last_slow >= 1.0:
                last_slow = now
                self._expire(now)
            if self.stats_path and now - last_stats >= STATS_INTERVAL:
                last_stats = now
                self._write_stats(now)


# ----------------------------------------------------------------------------
# Shared outbound dial (used by the obfs/webrtc mux and by the TLS transport)
# ----------------------------------------------------------------------------

def _dial(host, port, allowed):
    """Connect to host:port, but only to an address the access policy allows. The
    name is resolved here and the address that passed the check is the one dialled,
    so a name cannot point at a forbidden address between the check and the connect."""
    try:
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except (OSError, ValueError, UnicodeError):
        return None
    for family, kind, proto, _canon, sockaddr in infos:
        if not allowed(sockaddr[0]):
            continue
        s = None
        try:
            s = socket.socket(family, kind, proto)
            s.settimeout(15)
            s.connect(sockaddr)
            s.settimeout(None)
            return s
        except OSError:
            if s is not None:
                s.close()
    return None


def _pump(src, dst, count=None):
    """Copy src -> dst until src ends, then close both halves so the other pump stops."""
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
            if count is not None:
                count(len(data))
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


# ----------------------------------------------------------------------------
# TLS transport: a separate disguise. The tunnel is a real TLS connection, so on
# the wire it is an ordinary HTTPS flow. A connection that does not open with a
# valid token is served a plain web page, the way a web server answers a stranger.
# ----------------------------------------------------------------------------

TLS_TOKEN_LEN = 56   # hex of 28 bytes

DECOY_BODY = (b"<!doctype html><html><head><meta charset=\"utf-8\">"
              b"<title>Welcome</title></head><body><h1>It works</h1>"
              b"<p>This site is up and running.</p></body></html>")


def tls_token(keys):
    """A fixed-length per-user token the client sends first. Derived from the user's
    key, so it needs no extra secret, and it is indistinguishable from random."""
    return hmac.new(keys.c2s_mac, b"ultrasonic/tls/token/v1", hashlib.sha256).digest()[:28].hex().encode()


def _blank_stats():
    return {"rx": 0, "tx": 0, "last": 0.0, "addr": "", "online": 0}


class TLSServer:
    def __init__(self, listen_addr, users, certfile, keyfile, access="all",
                 stats_path=None, decoy=None):
        self.listen = _parse_addr(listen_addr)
        self.access = access
        self.stats_path = stats_path
        self.decoy = decoy or DECOY_BODY
        self._started = time.time()
        self._lock = threading.Lock()
        self._stats = {}          # name -> counters (see _blank_stats)
        self._conns = []          # (token, sock) of live authed connections
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile, keyfile)
        self.set_users(users)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(self.listen)
        self.sock.listen(128)
        self._run = True

    def set_users(self, users):
        """Swap the user table. Connections whose token is gone are closed; the rest stay."""
        toks = {tls_token(k): name for name, k in users}
        with self._lock:
            self.users = list(users)
            self.tokens = toks
            dead = [(t, so) for (t, so) in self._conns if t not in toks]
            self._conns = [(t, so) for (t, so) in self._conns if t in toks]
        for _t, so in dead:
            try:
                so.close()
            except OSError:
                pass

    def _allowed(self, addr):
        if self.access == "internet":
            return _is_public(addr)
        if self.access == "lan":
            return not _is_loopback_like(addr)
        return True

    def run(self):
        if self.stats_path:
            threading.Thread(target=self._stats_loop, daemon=True).start()
        _log("UltraSonic server: listening on %s:%d (TLS, %d user(s))"
             % (self.listen[0], self.listen[1], len(self.users)))
        while self._run:
            try:
                raw, addr = self.sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(raw, addr), daemon=True).start()

    def stop(self):
        self._run = False
        try:
            self.sock.close()
        except OSError:
            pass

    def _handle(self, raw, addr):
        raw.settimeout(30)
        try:
            tls = self.ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError):
            try:
                raw.close()
            except OSError:
                pass
            return
        try:
            token = self._read_token(tls)
            name = self.tokens.get(token) if len(token) == TLS_TOKEN_LEN else None
            if name is None:
                self._serve_decoy(tls, token)   # a stranger or a short probe: serve the page
                return
            tls.settimeout(30)
            hb = _recvn(tls, 1)
            host = _recvn(tls, hb[0]) if hb else None
            portb = _recvn(tls, 2)
            if host is None or portb is None:
                return
            tls.settimeout(None)   # the tunnel is long-lived: no read timeout from here on
            self._relay(tls, token, name, addr,
                        host.decode("utf-8", "replace"), struct.unpack(">H", portb)[0])
        except (OSError, ssl.SSLError, ValueError, struct.error):
            pass
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def _read_token(self, tls):
        """Read the fixed-length token a real client sends first. A browser or a prober
        sends something shorter, so give up quickly and let the decoy answer them."""
        tls.settimeout(2)
        buf = b""
        try:
            while len(buf) < TLS_TOKEN_LEN:
                chunk = tls.recv(TLS_TOKEN_LEN - len(buf))
                if not chunk:
                    break
                buf += chunk
        except OSError:
            pass
        return buf

    def _serve_decoy(self, tls, first):
        """Answer a stranger (or a prober) like an ordinary web server would."""
        try:
            tls.settimeout(2)
            while len(first) < 8192 and b"\r\n\r\n" not in first:
                more = tls.recv(4096)
                if not more:
                    break
                first += more
            body = self.decoy
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                        b"Connection: close\r\nContent-Length: " + str(len(body)).encode()
                        + b"\r\n\r\n" + body)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def _relay(self, tls, token, name, addr, host, port):
        up = _dial(host, port, self._allowed)
        if up is None:
            return
        self._open(name, token, tls, addr)
        try:
            t = threading.Thread(target=_pump, args=(tls, up, lambda n: self._count(name, n, 0)), daemon=True)
            t.start()
            _pump(up, tls, lambda n: self._count(name, 0, n))
            t.join(timeout=5)
        finally:
            try:
                up.close()
            except OSError:
                pass
            self._close(name, token, tls)

    def _open(self, name, token, sock, addr):
        with self._lock:
            self._conns.append((token, sock))
            st = self._stats.setdefault(name, _blank_stats())
            st["online"] += 1
            st["last"] = time.time()
            st["addr"] = "%s:%d" % (addr[0], addr[1])

    def _count(self, name, rx, tx):
        with self._lock:
            st = self._stats.setdefault(name, _blank_stats())
            st["rx"] += rx
            st["tx"] += tx
            st["last"] = time.time()

    def _close(self, name, token, sock):
        with self._lock:
            try:
                self._conns.remove((token, sock))
            except ValueError:
                pass
            st = self._stats.get(name)
            if st and st["online"] > 0:
                st["online"] -= 1

    def stats(self, now=None):
        now = now or time.time()
        out = {}
        with self._lock:
            for name, _k in self.users:
                st = self._stats.get(name, _blank_stats())
                out[name] = {"online": st["online"], "last_seen": st["last"] or None,
                             "addr": st["addr"] or None, "rx": st["rx"], "tx": st["tx"]}
        return {"started": self._started, "updated": now, "users": out}

    def _stats_loop(self):
        while self._run:
            time.sleep(STATS_INTERVAL)
            tmp = self.stats_path + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(self.stats(), f)
                os.replace(tmp, self.stats_path)
            except OSError:
                pass


class TLSClient:
    def __init__(self, server_addr, listen_addr, keys, pin=None, sni=None):
        self.server = _parse_addr(server_addr)
        self.listen = _parse_addr(listen_addr)
        self.token = tls_token(keys)
        self.pin = (pin or "").lower() or None   # sha256 hex of the server cert, pinned
        self.sni = sni or None
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.check_hostname = False          # a self-signed server: the pin is the check
        self.ctx.verify_mode = ssl.CERT_NONE
        self._run = True
        self._srv = None

    def run(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(self.listen)
        srv.listen(128)
        self._srv = srv
        _log("UltraSonic client: SOCKS5 on %s:%d -> server %s:%d (TLS)"
             % (self.listen[0], self.listen[1], self.server[0], self.server[1]))
        while self._run:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def stop(self):
        self._run = False
        try:
            self._srv and self._srv.close()
        except OSError:
            pass

    def _handle(self, conn):
        try:
            target = socks5_accept(conn)
        except (OSError, TypeError, ValueError, struct.error):
            conn.close()
            return
        if not target:
            conn.close()
            return
        host, _, port = target.rpartition(":")
        host = host.strip("[]")
        tls = None
        try:
            raw = socket.create_connection(self.server, timeout=15)
            tls = self.ctx.wrap_socket(raw, server_hostname=self.sni)
            if self.pin:
                der = tls.getpeercert(binary_form=True)
                if not der or hashlib.sha256(der).hexdigest() != self.pin:
                    return  # the server is not the one we were told to trust
            hb = host.encode("utf-8")
            tls.sendall(self.token + bytes([len(hb)]) + hb + struct.pack(">H", int(port)))
            tls.settimeout(None)   # long-lived tunnel: do not time out a quiet connection
            conn.settimeout(None)
        except (OSError, ssl.SSLError, ValueError, struct.error):
            if tls is not None:
                try:
                    tls.close()
                except OSError:
                    pass
            conn.close()
            return
        t = threading.Thread(target=_pump, args=(conn, tls), daemon=True)
        t.start()
        _pump(tls, conn)
        t.join(timeout=5)
        for so in (conn, tls):
            try:
                so.close()
            except OSError:
                pass


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------

def _parse_addr(s):
    host, _, port = s.rpartition(":")
    if not host:
        host = "0.0.0.0"
    return (host, int(port))


def main(argv=None):
    p = argparse.ArgumentParser(prog="ultrasonic",
                                description="UltraSonic VPN - WebRTC-disguised tunnel")
    sub = p.add_subparsers(dest="cmd", required=True)

    pk = sub.add_parser("keygen", help="generate a random pre-shared key")

    ps = sub.add_parser("server", help="run the server")
    ps.add_argument("--listen", default="0.0.0.0:5353")
    ps.add_argument("--psk", help="shared pre-shared key (single-secret mode)")
    ps.add_argument("--user", help="single username (with --pass)")
    ps.add_argument("--pass", dest="password", help="single password")
    ps.add_argument("--users", help="path to a JSON file mapping username->password")
    ps.add_argument("--access", choices=("all", "lan", "internet"), default="all",
                    help="what clients may reach: all (default), lan = internet and "
                         "private networks but not this machine's loopback, "
                         "internet = public addresses only")
    ps.add_argument("--stats", help="write who is connected to this JSON file every few seconds")
    ps.add_argument("--mode", choices=("webrtc", "obfs", "tls"), default="webrtc",
                    help="disguise: webrtc (RTP, the default), obfs (random bytes), tls (HTTPS)")
    ps.add_argument("--cert", help="TLS server certificate (tls mode)")
    ps.add_argument("--key", help="TLS server private key (tls mode)")
    ps.add_argument("--decoy-file", help="HTML served to anyone without a valid token (tls mode)")

    pc = sub.add_parser("client", help="run the client (local SOCKS5 proxy)")
    pc.add_argument("--server", required=True)
    pc.add_argument("--listen", default="127.0.0.1:1080")
    pc.add_argument("--psk", help="shared pre-shared key (single-secret mode)")
    pc.add_argument("--user", help="username (with --pass)")
    pc.add_argument("--pass", dest="password",
                    help="password (or set the ULTRASONIC_PASS environment variable)")
    pc.add_argument("--mode", choices=("webrtc", "obfs", "tls"), default="webrtc",
                    help="must match the server's disguise")
    pc.add_argument("--pin", help="sha256 of the server's TLS certificate (tls mode)")
    pc.add_argument("--sni", help="server name to send in the TLS handshake (tls mode)")

    args = p.parse_args(argv)

    if args.cmd == "keygen":
        print(secrets.token_urlsafe(32))
        return 0

    if args.cmd == "server":
        # kill -HUP re-reads the --users file without dropping other sessions.
        # The handler goes in before anything slow, so a HUP that arrives while
        # the server is still starting is remembered and not fatal.
        hup = {"server": None, "pending": False}

        def _reload():
            try:
                hup["server"].set_users(_load_server_users(args))
                _log("UltraSonic server: users reloaded (%d)" % len(hup["server"].users))
            except (OSError, ValueError) as exc:
                _log("UltraSonic server: reload failed: %s" % exc)

        def _on_hup(_sig, _frame):
            if hup["server"] is None:
                hup["pending"] = True
            else:
                # Only start a thread here: the signal can interrupt the receive
                # loop while that holds the server lock.
                threading.Thread(target=_reload, daemon=True).start()

        if hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, _on_hup)
        users = _load_server_users(args)
        if not users and not args.users:
            p.error("server needs --psk, or --user/--pass, or --users FILE")
        if args.mode == "tls":
            if not args.cert or not args.key:
                p.error("tls server needs --cert and --key")
            decoy = None
            if args.decoy_file:
                with open(args.decoy_file, "rb") as f:
                    decoy = f.read()
            server = TLSServer(args.listen, users, args.cert, args.key,
                               access=args.access, stats_path=args.stats, decoy=decoy)
        else:
            server = Server(args.listen, users, access=args.access,
                            stats_path=args.stats, mode=args.mode)
        hup["server"] = server
        if hup["pending"]:
            threading.Thread(target=_reload, daemon=True).start()
        server.run()
        return 0

    if args.cmd == "client":
        keys = _client_keys(args)
        if keys is None:
            p.error("client needs --psk, or --user and --pass")
        if args.mode == "tls":
            TLSClient(args.server, args.listen, keys, pin=args.pin, sni=args.sni).run()
        else:
            Client(args.server, args.listen, keys, mode=args.mode).run()
        return 0
    return 1


def _client_keys(args):
    if args.user and not args.password:
        args.password = os.environ.get("ULTRASONIC_PASS")
    if args.user and args.password:
        return Keys.from_credentials(args.user, args.password)
    if args.psk:
        return Keys.from_psk(args.psk)
    return None


def _load_server_users(args):
    import json
    users = []
    if args.users:
        with open(args.users, "r", encoding="utf-8") as f:
            table = json.load(f)
        for name, pw in table.items():
            users.append((name, Keys.from_credentials(str(name), str(pw))))
    if args.user and args.password:
        users.append((args.user, Keys.from_credentials(args.user, args.password)))
    if args.psk:
        users.append(("(psk)", Keys.from_psk(args.psk)))
    return users


if __name__ == "__main__":
    _VERBOSE = True
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
