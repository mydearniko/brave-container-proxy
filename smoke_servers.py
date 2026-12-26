"""Loopback-only SOCKS5 marker proxy, HTTP canary origin, and dead proxy fixtures."""

import base64
import contextlib
import hashlib
import html
import http.server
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
        if self.path.split("?", 1)[0] == "/probe":
            canary: _Canary = self.server.canary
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
