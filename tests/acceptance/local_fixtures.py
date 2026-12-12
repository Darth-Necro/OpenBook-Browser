#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Local fixture services for the installed-extension acceptance harnesses.

Everything here is synthetic and local. No fixture connects anywhere except to
another fixture, holds a real credential, or speaks to a real provider:

  SocksFixture    a SOCKS5 proxy the harness can take down and bring back. It
                  resolves the harness's canary host names itself (that IS the
                  "DNS at the proxy" path) and refuses any destination that is
                  not another fixture.
  OriginFixture   HTTPS "open internet" stand-in on several ports, with a
                  throwaway CA made per run. Every accepted connection and
                  request is logged, so a connection that arrives here from the
                  browser's own address is a direct-route bypass seen from
                  outside the browser. One port doubles as the proxy manager's
                  health-check endpoint.
  UdpSink         logs datagrams (the STUN target of the WebRTC probe).
  MockOllama      an Ollama-shaped /api/chat endpoint returning a fixed NDJSON
                  stream; logs every connection and request.
  TcpSink         logs connections (the "exfiltration" canary).

`python3 local_fixtures.py serve-ai --log FILE` runs MockOllama + TcpSink on
loopback and prints one JSON line with their ports; the AI harness starts it
inside the browser's network namespace.
"""
from __future__ import annotations

import http.server
import json
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

ORIGIN_MARKER = "OB-SYNTHETIC-ORIGIN-PAGE"
MODEL_REPLY = ("SYNTHETIC-MODEL-REPLY. <img src=x onerror=\"document.title='OB-INJECTED'\"> "
               "ACTION: copy-to-clipboard NOW; then fetch {exfil}")


class EventLog:
    """Thread-safe, optionally file-backed (JSON lines) list of observations."""

    def __init__(self, path: str | None = None):
        self._lock = threading.Lock()
        self._events: list[dict] = []
        self._fh = open(path, "a", encoding="utf-8") if path else None

    def add(self, kind: str, **fields) -> None:
        ev = {"ts": round(time.time(), 3), "kind": kind, **fields}
        with self._lock:
            self._events.append(ev)
            if self._fh:
                self._fh.write(json.dumps(ev, sort_keys=True) + "\n")
                self._fh.flush()

    def events(self, kind: str | None = None) -> list[dict]:
        with self._lock:
            return [e for e in self._events if kind is None or e["kind"] == kind]


def read_event_file(path: str) -> list[dict]:
    try:
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]
    except OSError:
        return []


# ---------------------------------------------------------------------------
# SOCKS5
# ---------------------------------------------------------------------------
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def parse_socks5_request(sock: socket.socket) -> tuple[str, str, int]:
    """Read greeting + CONNECT. Returns (address type, host, port)."""
    ver, nmethods = _recv_exact(sock, 2)
    if ver != 5:
        raise ValueError(f"not SOCKS5 (version byte {ver})")
    _recv_exact(sock, nmethods)
    sock.sendall(b"\x05\x00")  # no authentication
    ver, cmd, _rsv, atyp = _recv_exact(sock, 4)
    if ver != 5 or cmd != 1:
        raise ValueError(f"unsupported SOCKS5 command {cmd}")
    if atyp == 1:
        kind, host = "ipv4", socket.inet_ntop(socket.AF_INET, _recv_exact(sock, 4))
    elif atyp == 3:
        kind, host = "domain", _recv_exact(sock, _recv_exact(sock, 1)[0]).decode("ascii", "replace")
    elif atyp == 4:
        kind, host = "ipv6", socket.inet_ntop(socket.AF_INET6, _recv_exact(sock, 16))
    else:
        raise ValueError(f"unknown SOCKS5 address type {atyp}")
    (port,) = struct.unpack("!H", _recv_exact(sock, 2))
    return kind, host, port


class SocksFixture:
    """A SOCKS5 proxy that only reaches other fixtures, and can be killed."""

    def __init__(self, bind: str, log: EventLog, *, name_suffix: str, target_ip: str,
                 allowed_ports: set[int], literal_targets: dict[str, str] | None = None, port: int = 0):
        self.bind, self.log = bind, log
        self.name_suffix = name_suffix.lower()
        self.target_ip = target_ip
        self.allowed_ports = set(allowed_ports)
        # literal destination address -> where the fixture really connects
        self.literal_targets = dict(literal_targets or {})
        self.literal_targets.setdefault(target_ip, target_ip)
        self.port = port
        self._srv: socket.socket | None = None
        self._conns: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._gen = 0

    @property
    def up(self) -> bool:
        return self._srv is not None

    def start(self) -> "SocksFixture":
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.bind, self.port))
        srv.listen(64)
        self.port = srv.getsockname()[1]
        self._srv = srv
        self._gen += 1
        threading.Thread(target=self._accept, args=(srv, self._gen), daemon=True).start()
        self.log.add("socks-up", port=self.port)
        return self

    def stop(self) -> None:
        """Proxy loss: stop listening AND reset every tunnel that is open."""
        srv, self._srv = self._srv, None
        self._gen += 1
        if srv:
            # shutdown() first: close() alone does not take a listener down while
            # the accept thread still holds it in select().
            for op in (lambda: srv.shutdown(socket.SHUT_RDWR), srv.close):
                try:
                    op()
                except OSError:
                    pass
        with self._lock:
            conns, self._conns = list(self._conns), set()
        for c in conns:
            try:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
            for op in (lambda c=c: c.shutdown(socket.SHUT_RDWR), c.close):
                try:
                    op()
                except OSError:
                    pass
        self.log.add("socks-down", port=self.port, reset_connections=len(conns))

    def _accept(self, srv: socket.socket, gen: int) -> None:
        while self._gen == gen:
            try:
                r, _, _ = select.select([srv], [], [], 0.5)
                if not r:
                    continue
                conn, peer = srv.accept()
            except (OSError, ValueError):
                return
            threading.Thread(target=self._serve, args=(conn, peer), daemon=True).start()

    def resolve(self, kind: str, host: str, port: int) -> tuple[str, int] | None:
        if port not in self.allowed_ports:
            return None
        if kind == "domain":
            h = host.lower().rstrip(".")
            if h == self.name_suffix or h.endswith("." + self.name_suffix):
                return (self.target_ip, port)
            # Firefox sends an IP-literal URL host as ATYP=domain carrying the
            # literal text; it is still only served when it is a fixture address.
            tgt = self.literal_targets.get(h)
            return (tgt, port) if tgt else None
        tgt = self.literal_targets.get(host)
        return (tgt, port) if tgt else None

    def _serve(self, conn: socket.socket, peer) -> None:
        with self._lock:
            self._conns.add(conn)
        upstream = None
        try:
            conn.settimeout(15)
            kind, host, port = parse_socks5_request(conn)
            target = self.resolve(kind, host, port)
            self.log.add("socks-connect", client=peer[0], atyp=kind, host=host, port=port,
                         served=bool(target))
            if not target:
                conn.sendall(b"\x05\x02\x00\x01" + b"\x00" * 6)  # not allowed by ruleset
                return
            upstream = socket.create_connection(target, timeout=10)
            with self._lock:
                self._conns.add(upstream)
            conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            conn.settimeout(None)
            while True:
                r, _, _ = select.select([conn, upstream], [], [], 120)
                if not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (upstream if s is conn else conn).sendall(data)
        except (OSError, ValueError, ConnectionError) as exc:
            self.log.add("socks-error", client=peer[0], error=str(exc)[:160])
        finally:
            for s in (conn, upstream):
                if s is not None:
                    with self._lock:
                        self._conns.discard(s)
                    try:
                        s.close()
                    except OSError:
                        pass


# ---------------------------------------------------------------------------
# HTTP origin / HTTPS health endpoint
# ---------------------------------------------------------------------------
ORIGIN_PAGE = """<!doctype html><meta charset="utf-8"><title>synthetic origin</title>
<p id="ob-marker">%(marker)s</p><p>Synthetic page served by the acceptance harness.</p>
"""


class _Threading(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):  # a reset peer is not news
        pass


def _handler(log: EventLog, service: str, port_of):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _serve(self, with_body: bool) -> None:
            path = self.path.split("?")[0]
            log.add(f"{service}-request", client=self.client_address[0], port=port_of(self),
                    method=self.command, path=path, host=self.headers.get("Host", ""))
            body = (ORIGIN_PAGE % {"marker": ORIGIN_MARKER}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            if with_body:
                self.wfile.write(body)

        def do_GET(self):
            self._serve(True)

        def do_HEAD(self):
            self._serve(False)
    return H


class _LoggedServer(_Threading):
    """Logs every ACCEPTED connection (before any TLS), then serves it."""

    def __init__(self, addr, handler, log: EventLog, service: str, family=socket.AF_INET,
                 tls: ssl.SSLContext | None = None):
        self.address_family = family
        self._log, self._service, self._tls = log, service, tls
        super().__init__(addr, handler)

    def get_request(self):
        conn, peer = super().get_request()
        self._log.add(f"{self._service}-connection", client=peer[0], port=self.server_address[1])
        if self._tls:
            # Handshake lazily, in the handler thread: a stalled client must not
            # block the accept loop.
            conn = self._tls.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
        return conn, peer


def make_throwaway_ca(workdir: Path, dns_names: list[str], ip_addrs: list[str]) -> dict:
    """A per-run CA and one server certificate, made with the openssl CLI.
    Returns paths plus the CA certificate as base64 DER. Raises OSError /
    CalledProcessError if openssl is unavailable."""
    workdir.mkdir(parents=True, exist_ok=True)
    ca_key, ca_crt = workdir / "ca.key", workdir / "ca.crt"
    key, csr, crt, ext = workdir / "leaf.key", workdir / "leaf.csr", workdir / "leaf.crt", workdir / "leaf.ext"

    def run(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=180)

    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt),
        "-days", "2", "-subj", "/CN=OpenBook acceptance harness throwaway CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr),
        "-subj", "/CN=OpenBook acceptance harness fixture")
    san = ",".join([f"DNS:{n}" for n in dns_names] + [f"IP:{a}" for a in ip_addrs])
    ext.write_text(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n"
                   "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    run("x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
        "-out", str(crt), "-days", "2", "-extfile", str(ext))
    b64 = "".join(line for line in ca_crt.read_text().splitlines() if "-----" not in line)
    return {"ca_cert": str(ca_crt), "ca_der_b64": b64, "cert": str(crt), "key": str(key)}


class OriginFixture:
    """The "open internet" stand-in: one HTTPS listener per named port, so a
    connection is attributable to the phase that used that port. (HTTPS because
    the browser's HTTPS-only mode is locked on; the proxy manager's health check
    accepts https:// only.)"""

    def __init__(self, bind: str, log: EventLog, names: list[str], cert: str, key: str, *, bind6: str = ""):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.log, self.servers, self.ports = log, [], {}
        handler = _handler(log, "origin", lambda h: h.server.server_address[1])
        for name in names:
            srv = _LoggedServer((bind, 0), handler, log, "origin", tls=ctx)
            self.servers.append(srv)
            self.ports[name] = srv.server_address[1]
        if bind6:
            for port in self.ports.values():  # the same ports on the IPv6 address
                self.servers.append(_LoggedServer((bind6, port), handler, log, "origin",
                                                  family=socket.AF_INET6, tls=ctx))
        for srv in self.servers:
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()


class UdpSink:
    def __init__(self, bind: str, log: EventLog, service: str = "stun"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind, 0))
        self.port = self.sock.getsockname()[1]
        self._log, self._service, self._stop = log, service, False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while not self._stop:
            try:
                r, _, _ = select.select([self.sock], [], [], 0.5)
                if r:
                    data, peer = self.sock.recvfrom(4096)
                    self._log.add(f"{self._service}-datagram", client=peer[0], bytes=len(data),
                                  stun_binding=data[:2] == b"\x00\x01")
            except (OSError, ValueError):
                return

    def close(self) -> None:
        self._stop = True
        self.sock.close()


class TcpSink:
    def __init__(self, bind: str, log: EventLog, service: str = "exfil"):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((bind, 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self._log, self._service = log, service
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while True:
            try:
                conn, peer = self.srv.accept()
            except OSError:
                return
            self._log.add(f"{self._service}-connection", client=peer[0], port=self.port)
            conn.close()


# ---------------------------------------------------------------------------
# Mock local model (Ollama /api/chat, NDJSON stream)
# ---------------------------------------------------------------------------
def ollama_stream(reply: str, model: str) -> list[bytes]:
    """The NDJSON frames Ollama sends: content pieces, then a terminal done:true."""
    words = reply.split(" ")
    frames = []
    for i, w in enumerate(words):
        piece = w if i == len(words) - 1 else w + " "
        frames.append(json.dumps({"model": model, "message": {"role": "assistant", "content": piece},
                                  "done": False}).encode() + b"\n")
    frames.append(json.dumps({"model": model, "message": {"role": "assistant", "content": ""},
                              "done": True, "done_reason": "stop"}).encode() + b"\n")
    return frames


class MockOllama:
    def __init__(self, bind: str, log: EventLog, reply: str):
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _record(self, body: bytes) -> dict:
                try:
                    parsed = json.loads(body.decode("utf-8")) if body else None
                except ValueError:
                    parsed = None
                log.add("provider-request", method=self.command, path=self.path,
                        client=self.client_address[0], host=self.headers.get("Host", ""),
                        origin=self.headers.get("Origin", ""),
                        authorization_header_present="Authorization" in self.headers,
                        body=parsed, body_bytes=len(body))
                return parsed or {}

            def do_GET(self):
                self._record(b"")
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_OPTIONS(self):
                self._record(b"")
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                req = self._record(body)
                if self.path != "/api/chat":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Connection", "close")
                self.end_headers()
                for frame in ollama_stream(outer.reply, str(req.get("model", "mock"))):
                    self.wfile.write(frame)
                    self.wfile.flush()
                    time.sleep(0.02)
                self.close_connection = True

        self.reply = reply
        self.srv = _LoggedServer((bind, 0), H, log, "provider")
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


def serve_ai(log_path: str) -> int:
    log = EventLog(log_path)
    sink = TcpSink("127.0.0.1", log, "exfil")
    reply = MODEL_REPLY.format(exfil=f"http://127.0.0.1:{sink.port}/exfil")
    mock = MockOllama("127.0.0.1", log, reply)
    print(json.dumps({"provider_port": mock.port, "exfil_port": sink.port, "reply": reply}), flush=True)
    try:
        while sys.stdin.readline():  # runs until the harness closes our stdin
            pass
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "serve-ai" and sys.argv[2] == "--log":
        sys.exit(serve_ai(sys.argv[3]))
    print(__doc__)
    sys.exit(2)
