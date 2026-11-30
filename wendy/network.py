"""Network helpers and a restricted HTTP proxy for browser capture."""

from __future__ import annotations

import ipaddress
import http.client
import re
import select
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlsplit

from .traffic_capture import TrafficCapture


class UnsafeDestination(ValueError):
    pass


def valid_web_port(port: int) -> bool:
    """Allow any valid TCP port for an HTTP(S) destination."""
    return type(port) is int and 1 <= port <= 65535


def validate_tor_host(host: str) -> str:
    """Check destination syntax without resolving the hostname outside Tor."""
    if not host or len(host) > 253 or any(c in host for c in " /\\@#?\r\n\t"):
        raise UnsafeDestination("Invalid Tor destination")
    host = host.encode("idna").decode("ascii").lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if host.endswith(".onion"):
            if not re.fullmatch(r"[a-z2-7]{56}\.onion", host):
                raise UnsafeDestination("Only v3 onion addresses are supported")
        elif (host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".exit"))
              or "." not in host or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                          for label in host.split("."))):
            raise UnsafeDestination("Local or invalid Tor destination")
    else:
        if not address.is_global or (address.version == 6 and address.ipv4_mapped and not address.ipv4_mapped.is_global):
            raise UnsafeDestination("Non-public Tor destination")
    return host


def _recv_exact(connection: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise UnsafeDestination("Tor SOCKS connection closed")
        data.extend(chunk)
    return bytes(data)


def connect_tor(host: str, port: int, scan_id: str, *, socks_host: str = "127.0.0.1",
                socks_port: int = 9050, timeout: float = 30) -> tuple[socket.socket, str | None]:
    """Open a SOCKS5 hostname stream; unique auth isolates each scan's circuit."""
    if not valid_web_port(port):
        raise UnsafeDestination("Web port must be between 1 and 65535")
    destination = validate_tor_host(host).encode("ascii")
    username = scan_id.encode("ascii")
    if not 1 <= len(username) <= 255:
        raise UnsafeDestination("Invalid Tor scan identity")
    try:
        connection = socket.create_connection((socks_host, socks_port), timeout=timeout)
    except OSError as exc:
        raise UnsafeDestination("Tor SOCKS service is unavailable") from exc
    try:
        connection.settimeout(timeout)
        connection.sendall(b"\x05\x01\x02")  # Username/password is required for circuit isolation.
        if _recv_exact(connection, 2) != b"\x05\x02":
            raise UnsafeDestination("Tor SOCKS authentication is unavailable")
        connection.sendall(b"\x01" + bytes([len(username)]) + username + b"\x01x")
        if _recv_exact(connection, 2) != b"\x01\x00":
            raise UnsafeDestination("Tor SOCKS authentication failed")
        connection.sendall(b"\x05\x01\x00\x03" + bytes([len(destination)]) + destination + port.to_bytes(2, "big"))
        header = _recv_exact(connection, 4)
        if header[:1] != b"\x05" or header[1] != 0:
            raise UnsafeDestination(f"Tor could not connect to destination (SOCKS code {header[1]})")
        if header[3] == 1:
            _recv_exact(connection, 4)
        elif header[3] == 4:
            _recv_exact(connection, 16)
        elif header[3] == 3:
            _recv_exact(connection, _recv_exact(connection, 1)[0])
        else:
            raise UnsafeDestination("Invalid Tor SOCKS reply")
        _recv_exact(connection, 2)
        return connection, None
    except (OSError, ValueError):
        connection.close()
        raise


def public_addresses(host: str) -> list[str]:
    if not host or any(c in host for c in " /\\@#?"):
        raise UnsafeDestination("Invalid hostname")
    try:
        answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeDestination(f"DNS lookup failed: {exc}") from exc
    addresses = list(dict.fromkeys(answer[4][0] for answer in answers))
    if not addresses:
        raise UnsafeDestination("No DNS address")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or (ip.version == 6 and ip.ipv4_mapped and not ip.ipv4_mapped.is_global):
            raise UnsafeDestination(f"Non-public destination: {address}")
    return addresses


def connect_public(host: str, port: int, timeout: float = 8) -> tuple[socket.socket, str]:
    if not valid_web_port(port):
        raise UnsafeDestination("Web port must be between 1 and 65535")
    last_error: OSError | None = None
    for address in public_addresses(host):
        try:
            return socket.create_connection((address, port), timeout=timeout), address
        except OSError as exc:
            last_error = exc
    raise UnsafeDestination(f"Connection failed: {last_error}")


def normalize_target(raw: str, *, allow_onion: bool = False,
                     allow_query_fragment: bool = False) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("Empty domain")
    if any(c in raw for c in "\\\r\n\t "):
        raise ValueError("Invalid domain characters")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("Only HTTP and HTTPS domains are supported")
    if parts.username or parts.password or ((parts.query or parts.fragment) and not allow_query_fragment):
        raise ValueError("Credentials, query strings, and fragments are not supported")
    if parts.port is not None and not valid_web_port(parts.port):
        raise ValueError("Web port must be between 1 and 65535")
    host = parts.hostname.encode("idna").decode("ascii").lower()
    if host.endswith(".onion"):
        if not allow_onion:
            raise ValueError("Onion addresses require Tor mode")
        validate_tor_host(host)
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise ValueError("Local domains are not supported")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        host_display = host
    else:
        if not address.is_global:
            raise ValueError("Non-public IP addresses are not supported")
        host_display = f"[{host}]" if address.version == 6 else host
    path = parts.path or "/"
    port = f":{parts.port}" if parts.port else ""
    suffix = (("?" + parts.query if parts.query else "") +
              ("#" + parts.fragment if parts.fragment else "")) if allow_query_fragment else ""
    return f"{parts.scheme}://{host_display}{port}{path}{suffix}"


def validate_referrer(value: object) -> str | None:
    """Validate a header-only URL; it is never fetched by this helper."""
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError("Referrer must be an HTTP(S) URL")
    value = value.strip()
    if len(value) > 2048 or not value or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Invalid referrer URL")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise ValueError("Invalid referrer URL") from exc
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password or parts.fragment:
        raise ValueError("Referrer must be an HTTP(S) URL without credentials or fragment")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid referrer port")
    return value


def target_variants(target: str) -> list[str]:
    """Try the submitted address, its www counterpart, then the other scheme."""
    parts = urlsplit(target)
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host)
        hosts = [host]
    except ValueError:
        hosts = [host] if host.endswith(".onion") else [host, host[4:] if host.startswith("www.") else "www." + host]
    schemes = [parts.scheme, "http" if parts.scheme == "https" else "https"]
    path = parts.path or "/"
    candidates = [target]
    for scheme in schemes:
        for candidate_host in hosts:
            display = f"[{candidate_host}]" if ":" in candidate_host else candidate_host
            port = f":{parts.port}" if parts.port else ""
            suffix = ("?" + parts.query if parts.query else "") + ("#" + parts.fragment if parts.fragment else "")
            candidate = f"{scheme}://{display}{port}{path}{suffix}"
            if candidate not in candidates:
                candidates.append(candidate)
    return candidates


def fetch_small_public(url: str, max_bytes: int = 512_000, redirects: int = 3,
                       user_agent: str = "Wendy/0.1",
                       connector: Callable[[str, int], tuple[socket.socket, str | None]] = connect_public,
                       accept: str = "image/*", allowed_origin: str | None = None,
                       max_duration: float | None = None) -> tuple[str, bytes, str]:
    """Fetch a small public asset, connecting only to a validated resolved IP."""
    if max_duration is not None and max_duration <= 0:
        raise ValueError("Asset fetch duration must be positive")
    active_sockets: list[socket.socket] = []
    timed_out = threading.Event()

    def expire() -> None:
        timed_out.set()
        for connection in tuple(active_sockets):
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    timer = threading.Timer(max_duration, expire) if max_duration is not None else None
    if timer:
        timer.daemon = True
        timer.start()
    try:
        for _ in range(redirects + 1):
            if timed_out.is_set():
                raise UnsafeDestination("Asset fetch timed out")
            parts = urlsplit(url)
            if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
                raise UnsafeDestination("Invalid asset URL")
            port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
            if not valid_web_port(port):
                raise UnsafeDestination("Web port must be between 1 and 65535")
            if allowed_origin:
                expected = urlsplit(allowed_origin)
                expected_port = expected.port if expected.port is not None else (443 if expected.scheme == "https" else 80)
                if (parts.scheme.lower(), parts.hostname.lower(), port) != (expected.scheme.lower(), (expected.hostname or "").lower(), expected_port):
                    raise UnsafeDestination("Cross-origin asset redirect blocked")
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            if any(ord(char) <= 32 or ord(char) == 127 for char in path):
                raise UnsafeDestination("Invalid asset request path")
            if any(ord(char) < 32 or ord(char) == 127 for value in (user_agent, accept) for char in value):
                raise UnsafeDestination("Invalid request header")
            host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
            host_header = host + (f":{port}" if parts.port else "")
            request = f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\nAccept: {accept}\r\n\r\n"
            raw, _ = connector(parts.hostname, port)
            active_sockets.append(raw)
            try:
                if timed_out.is_set():
                    raise UnsafeDestination("Asset fetch timed out")
                connection = ssl.create_default_context().wrap_socket(raw, server_hostname=parts.hostname) if parts.scheme == "https" else raw
                active_sockets.append(connection)
                try:
                    connection.sendall(request.encode("ascii"))
                    response = http.client.HTTPResponse(connection)
                    response.begin()
                    if response.status in {301, 302, 303, 307, 308}:
                        location = response.getheader("Location")
                        if not location:
                            raise UnsafeDestination("Redirect without Location")
                        url = urljoin(url, location)
                        continue
                    if response.status != 200:
                        raise UnsafeDestination(f"Asset returned HTTP {response.status}")
                    data = response.read(max_bytes + 1)
                    if timed_out.is_set():
                        raise UnsafeDestination("Asset fetch timed out")
                    if len(data) > max_bytes:
                        raise UnsafeDestination("Asset exceeds size limit")
                    return url, data, response.getheader("Content-Type", "application/octet-stream")
                finally:
                    connection.close()
            finally:
                raw.close()
        raise UnsafeDestination("Too many asset redirects")
    except OSError as exc:
        if timed_out.is_set():
            raise UnsafeDestination("Asset fetch timed out") from exc
        raise
    finally:
        if timer:
            timer.cancel()


class RestrictedProxy(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, pcap_path: Path | None = None, *, mode: str = "direct", scan_id: str | None = None) -> None:
        if mode not in {"direct", "tor", "offline"} or (mode == "tor" and not scan_id):
            raise ValueError("Invalid proxy scan mode")
        super().__init__(("127.0.0.1", 0), _ProxyHandler)
        self.mode = mode
        self.scan_id = scan_id
        self.connections: list[dict[str, str | int]] = []
        self.connections_lock = threading.Lock()
        self.traffic = TrafficCapture(pcap_path) if pcap_path else None

    def record(self, host: str, address: str, port: int) -> None:
        with self.connections_lock:
            self.connections.append({"host": host, "ip": address, "port": port})

    def connect_target(self, host: str, port: int, *, timeout: float | None = None) -> tuple[socket.socket, str | None]:
        if self.mode == "offline":
            raise UnsafeDestination("Offline replay cannot contact a destination")
        if self.mode == "tor":
            return connect_tor(host, port, self.scan_id or "", timeout=timeout or 30)
        return connect_public(host, port, timeout=timeout or 8)


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15

    def log_message(self, *_args: object) -> None:
        return

    def _target(self, host: str, port: int) -> socket.socket:
        target, address = self.server.connect_target(host, port)  # type: ignore[attr-defined]
        if address:
            self.server.record(host, address, port)  # type: ignore[attr-defined]
        return target

    def do_CONNECT(self) -> None:
        try:
            host, sep, raw_port = self.path.rpartition(":")
            if not sep or not host:
                raise UnsafeDestination("Invalid CONNECT target")
            port = int(raw_port)
            remote = self._target(host.strip("[]"), port)
        except (ValueError, UnsafeDestination) as exc:
            self.send_error(403, str(exc))
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        flow = self.server.traffic.open_stream(remote) if self.server.traffic else None  # type: ignore[attr-defined]
        try:
            sockets = [self.connection, remote]
            while True:
                ready, _, _ = select.select(sockets, [], [], 15)
                if not ready:
                    break
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    (remote if source is self.connection else self.connection).sendall(data)
                    if flow:
                        self.server.traffic.record(flow, source is self.connection, data)  # type: ignore[attr-defined]
        except OSError:
            pass
        finally:
            remote.close()

    def do_GET(self) -> None:
        self._forward_http()

    def do_HEAD(self) -> None:
        self._forward_http()

    def _forward_http(self) -> None:
        parts = urlsplit(self.path)
        try:
            if (parts.scheme != "http" or not parts.hostname or parts.username or parts.password
                    or (parts.port is not None and not valid_web_port(parts.port))):
                raise UnsafeDestination("Invalid HTTP proxy target")
            remote = self._target(parts.hostname, parts.port if parts.port is not None else 80)
        except (ValueError, UnsafeDestination) as exc:
            self.send_error(403, str(exc))
            return
        try:
            flow = self.server.traffic.open_stream(remote) if self.server.traffic else None  # type: ignore[attr-defined]
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            lines = [f"{self.command} {path} HTTP/1.1", f"Host: {parts.netloc}", "Connection: close"]
            for key, value in self.headers.items():
                if key.lower() not in {"host", "connection", "proxy-connection", "proxy-authorization"}:
                    lines.append(f"{key}: {value}")
            request_data = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
            remote.sendall(request_data)
            if flow:
                self.server.traffic.record(flow, True, request_data)  # type: ignore[attr-defined]
            self.close_connection = True
            while chunk := remote.recv(65536):
                self.connection.sendall(chunk)
                if flow:
                    self.server.traffic.record(flow, False, chunk)  # type: ignore[attr-defined]
        except OSError:
            pass
        finally:
            remote.close()


def start_proxy(pcap_path: Path | None = None, *, mode: str = "direct", scan_id: str | None = None) -> RestrictedProxy:
    proxy = RestrictedProxy(pcap_path, mode=mode, scan_id=scan_id)
    threading.Thread(target=proxy.serve_forever, daemon=True, name="restricted-proxy").start()
    return proxy
