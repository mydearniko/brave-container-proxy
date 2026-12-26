"""Local-only proxy, WebRTC and HTTP canaries for the disposable browser profile."""

import base64
import contextlib
import hashlib
import hmac
import html
import http.server
import ipaddress
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path

_TIMEOUT_S = 10.0
_ALLOWED_HOSTS = ("127.0.0.1", "localhost")
TLS_HOST = 'socks-container.test'
RTC_RELAY_HOST = 'relay.container.test'
RELAY_IP = '192.0.2.10'
MAPPED_IP = '198.51.100.20'
_STUN_COOKIE = 0x2112A442

def _test_tls() -> tuple[ssl.SSLContext, str]:
    # No trust-store changes. Only the ephemeral key is pinned in the
    # disposable browser process. The .test name has no public DNS record.
    with tempfile.TemporaryDirectory() as work:
        key, cert = Path(work) / 'key.pem', Path(work) / 'cert.pem'
        subprocess.run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
                        '-x509', '-days', '1', '-subj', f'/CN={TLS_HOST}',
                        '-addext', f'subjectAltName=DNS:{TLS_HOST}',
                        '-keyout', key, '-out', cert], check=True, stderr=subprocess.PIPE)
        der = subprocess.check_output(['openssl', 'pkey', '-in', key, '-pubout', '-outform', 'DER'])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        return context, base64.b64encode(hashlib.sha256(der).digest()).decode('ascii')

def _recv_exact(conn: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = conn.recv(size - len(buf))
        if not chunk:
            raise EOFError("peer closed connection")
        buf.extend(chunk)
    return bytes(buf)

def _http_response(status: str, body: bytes) -> bytes:
    head = (f"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\n"
            "Connection: close\r\n\r\n")
    return head.encode("ascii") + body

class _Socks5Server(socketserver.ThreadingTCPServer):
    tls: ssl.SSLContext | None = None
    spki: str
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, marker: str, target_port: int) -> None:
        self.marker, self.target_port = marker, target_port
        self.accounts: dict[tuple[bytes, bytes], str] = {}
        self.attempts = 0
        self.rejections = 0
        self.protocol_errors = 0
        self.mode = "normal"
        self.rtc: _RtcProbe | None = None
        super().__init__(("127.0.0.1", 0), _Socks5Handler)

    def handle_error(self, *args: object) -> None:
        pass

    @property
    def uri(self) -> str:
        return f"socks5://127.0.0.1:{self.server_address[1]}"

    def authenticate(self, conn: socket.socket, methods: bytes) -> str | None:
        if not self.accounts:
            conn.sendall(b"\x05\x00" if 0 in methods else b"\x05\xff")
            return self.marker if 0 in methods else None
        self.attempts += 1
        # A configured account must never advertise anonymous SOCKS.
        if methods != b"\x02":
            self.protocol_errors += 1
            conn.sendall(b"\x05\xff")
            return None
        if self.mode == "downgrade":
            conn.sendall(b"\x05\x00")
            return self.marker
        conn.sendall(b"\x05\x02")
        version, user_len = _recv_exact(conn, 2)
        user = _recv_exact(conn, user_len)
        password = _recv_exact(conn, _recv_exact(conn, 1)[0])
        if version != 1 or not user or not password:
            self.protocol_errors += 1
            return None
        if self.mode == "truncated":
            conn.sendall(b"\x01")
            return None
        marker = self.accounts.get((user, password))
        if not marker:
            self.rejections += 1
            conn.sendall(b"\x01\x01")
            return None
        conn.sendall(b"\x02\x00" if self.mode == "bad_version" else b"\x01\x00")
        return marker

class _Socks5Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn: socket.socket = self.request
        server: _Socks5Server = self.server
        conn.settimeout(_TIMEOUT_S)
        try:
            ver, nmethods = _recv_exact(conn, 2)
            methods = _recv_exact(conn, nmethods)
            if ver != 5:
                return
            marker = server.authenticate(conn, methods)
            if marker is None:
                return
            ver, cmd, _rsv, atyp = _recv_exact(conn, 4)
            if atyp == 1:
                host = socket.inet_ntop(socket.AF_INET, _recv_exact(conn, 4))
            elif atyp == 3:
                host = _recv_exact(conn, _recv_exact(conn, 1)[0]).decode("utf-8", "replace")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, _recv_exact(conn, 16))
            else:
                conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", _recv_exact(conn, 2))[0]
            if ver != 5 or cmd != 1:
                conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            rtc = server.rtc
            if (rtc is not None and port == rtc.tcp_port
                    and host in (rtc.host, RTC_RELAY_HOST, TLS_HOST)):
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                if host == TLS_HOST:
                    conn = server.tls.wrap_socket(conn, server_side=True)
                rtc.handle_turn(conn, marker, host)
                return
            https = host == TLS_HOST and port == 443 and server.tls is not None
            if not https and (host.lower() not in _ALLOWED_HOSTS or port != server.target_port):
                conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            if https:
                conn = server.tls.wrap_socket(conn, server_side=True)
            header = bytearray()
            while b"\r\n\r\n" not in header:
                chunk = conn.recv(4096)
                if not chunk or len(header) + len(chunk) > 65536:
                    return
                header.extend(chunk)
            parts = bytes(header).split(b"\r\n", 1)[0].split(b" ")
            if len(parts) != 3 or parts[0] != b"GET" or not parts[2].startswith(b"HTTP/"):
                return
            marker = html.escape(marker)
            body = ("<!doctype html><html><head><meta charset='utf-8'>"
                    f"<title>{marker}</title></head>"
                    f"<body><div id='smoke-marker'>{marker}</div></body></html>").encode()
            conn.sendall(_http_response("200 OK", body))
        except (OSError, EOFError):
            pass
        finally:
            if isinstance(conn, ssl.SSLSocket):
                conn.close()


def _xor_address(kind: int, address: str, port: int) -> bytes:
    return struct.pack('!HHHHI', kind, 8, 1, port ^ (_STUN_COOKIE >> 16),
                       int(ipaddress.IPv4Address(address)) ^ _STUN_COOKIE)


def _allocate_request(conn: socket.socket) -> tuple[bytes, bytes]:
    kind, length, cookie, txn = struct.unpack('!HHI12s', _recv_exact(conn, 20))
    if kind != 0x0003 or cookie != _STUN_COOKIE:
        raise ValueError('Expected TURN Allocate')
    return txn, _recv_exact(conn, length)


class _RtcProbe:
    """Observe direct STUN/TURN and serve TURN Allocate only inside SOCKS."""

    def __init__(self) -> None:
        self.udp_hits = self.direct_tcp = 0
        self.allocations: list[tuple[str, str]] = []
        self.closures: list[threading.Event] = []

    def handle_turn(self, conn: socket.socket, marker: str, host: str) -> None:
        # A browser must ignore unauthenticated Allocate success responses.
        # Use the standard TURN challenge with disposable test credentials.
        txn, _ = _allocate_request(conn)
        challenge = (struct.pack('!HHI', 0x0009, 4, 0x0401) +
                     struct.pack('!HH8s', 0x0014, 8, b'rtc.test') +
                     struct.pack('!HH8s', 0x0015, 8, b'testonce'))
        conn.sendall(struct.pack('!HHI12s', 0x0113, len(challenge), _STUN_COOKIE, txn) + challenge)
        txn, request = _allocate_request(conn)
        key = hashlib.md5(b'smoke:rtc.test:smoke').digest()
        integrity = struct.pack('!HH', 0x0008, 20)
        offset = request.rfind(integrity)
        if offset < 0:
            return
        signed = struct.pack('!HHI12s', 0x0003, offset + 24, _STUN_COOKIE, txn) + request[:offset]
        if not hmac.compare_digest(request[offset + 4:offset + 24], hmac.digest(key, signed, 'sha1')):
            return
        # RFC 8656 Allocate success. Reserved documentation addresses make
        # relay candidates distinguishable from any of the runner's addresses.
        attrs = (_xor_address(0x0016, RELAY_IP, 50000) +
                 _xor_address(0x0020, MAPPED_IP, 50001) +
                 struct.pack('!HHI', 0x000D, 4, 600))
        self.allocations.append((marker, host))
        closed = threading.Event()
        self.closures.append(closed)
        signed = struct.pack('!HHI12s', 0x0103, len(attrs) + 24, _STUN_COOKIE, txn) + attrs
        conn.sendall(signed + integrity + hmac.digest(key, signed, 'sha1'))
        try:
            while conn.recv(1024):
                pass  # A Refresh by itself does not prove TCP closed.
        except ConnectionResetError:
            pass
        closed.set()


class _LocalCanary:
    def verify_request(self, request, client_address):
        return client_address[0] in self.local_ips


class _StunServer(_LocalCanary, socketserver.UDPServer):
    pass


class _TurnServer(_LocalCanary, socketserver.TCPServer):
    pass


class _Canary:
    def __init__(self, port: int) -> None:
        self.port = port
        self.url = f"http://127.0.0.1:{port}/probe"
        self._hits = 0
        self._lock = threading.Lock()

    @property
    def hits(self) -> int:
        return self._hits

class _OriginServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    request_queue_size = 64
    canary: _Canary

    def handle_error(self, *args: object) -> None:
        pass

class _OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.close_connection = True
        path = self.path.split('?', 1)[0]
        if path == '/rtc':
            status, body = '200 OK', b'RTC control'
        elif path == '/probe':
            canary = self.server.canary
            with canary._lock:
                canary._hits += 1
            status, body = "200 OK", b"DIRECT"
        else:
            status, body = "404 Not Found", b""
        try:
            self.wfile.write(_http_response(status, body))
        except OSError:
            pass

    def log_message(self, *args: object) -> None:
        pass

@contextlib.contextmanager
def _serve(server: socketserver.BaseServer) -> Iterator[None]:
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)

@contextlib.contextmanager
def proxy(marker: str, target_port: int) -> Iterator[str]:
    server = _Socks5Server(marker, target_port)
    with _serve(server):
        yield server.uri

@contextlib.contextmanager
def auth_proxy(target_port: int, accounts: dict[tuple[bytes, bytes], str]) -> Iterator[_Socks5Server]:
    server = _Socks5Server("UNEXPECTED_ANONYMOUS", target_port)
    server.accounts = accounts
    server.tls, server.spki = _test_tls()
    with _serve(server):
        yield server

@contextlib.contextmanager
def rtc_probe(server: _Socks5Server) -> Iterator[_RtcProbe]:
    probe = _RtcProbe()

    class Stun(socketserver.BaseRequestHandler):
        def handle(self):
            data, _ = self.request
            if len(data) >= 20 and struct.unpack_from('!I', data, 4)[0] == _STUN_COOKIE:
                probe.udp_hits += 1

    class Turn(socketserver.BaseRequestHandler):
        def handle(self):
            probe.direct_tcp += 1

    # WebRTC may exclude loopback adapters. Bind only the runner's private
    # address and accept packets from the local machine, never forward them.
    local = {'127.0.0.1'}
    with contextlib.suppress(OSError):
        local.update(addr[4][0] for addr in socket.getaddrinfo(
            socket.gethostname(), None, socket.AF_INET, socket.SOCK_DGRAM))
    probe.host = next((ip for ip in sorted(local) if not ip.startswith('127.')
                       and ipaddress.IPv4Address(ip).is_private and ip != '0.0.0.0'), '127.0.0.1')
    with (_StunServer((probe.host, 0), Stun) as udp, _TurnServer((probe.host, 0), Turn) as tcp):
        udp.local_ips = tcp.local_ips = local
        probe.udp_port, probe.tcp_port = udp.server_address[1], tcp.server_address[1]
        with _serve(udp), _serve(tcp):
            server.rtc = probe
            try:
                yield probe
            finally:
                server.rtc = None


@contextlib.contextmanager
def origin() -> Iterator[_Canary]:
    server = _OriginServer(("127.0.0.1", 0), _OriginHandler)
    server.canary = _Canary(server.server_address[1])
    with _serve(server):
        yield server.canary

@contextlib.contextmanager
def dead_proxy() -> Iterator[str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        yield f"socks5://127.0.0.1:{sock.getsockname()[1]}"
    finally:
        sock.close()
