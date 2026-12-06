# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Host-side Unix-socket HTTP/CONNECT egress proxy for AIOS Boxes.

Paired with a per-box ``--internal`` container network (no direct external or LAN
routing from inside the box), ``BoxEgressProxy`` listens on a per-box ``AF_UNIX``
socket mounted into ``/run/aios/egress.sock``.

Every HTTP request and ``CONNECT`` tunnel is validated against :class:`EgressPolicy`
via :class:`BoxEgressGuard` on both hostname and ALL resolved IP addresses:
- Blocks cloud metadata, loopback, link-local (169.254.0.0/16, fe80::/10), and
  IPv6 transition/mapped private addresses in every mode.
- Blocks RFC1918, CGNAT (100.64.0.0/10), and IPv6 ULA (fc00::/7) when ``allow_lan=False``.
- Enforces domain allowlists when ``network_mode="allowlist"``.
- Defeats DNS rebinding by resolving DNS once on the host, validating every
  returned IP, and connecting directly to the validated IP address.
"""

from __future__ import annotations

import ipaddress
import os
import re
import selectors
import socket
import socketserver
import threading
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from aios.box.backend import validate_box_id
from aios.box.network import (
    BoxEgressGuard,
    EgressPolicy,
    _is_host_in_allowlist,
    _is_non_canonical_ip_literal,
    _normalize_host,
    _parse_ip,
    CLOUD_METADATA_HOSTS,
    LOOPBACK_HOSTS,
)
from aios.core.errors import UsageError

DEFAULT_PROXY_TIMEOUT_SECONDS: float = 30.0
DEFAULT_MAX_CONCURRENT_CONNECTIONS: int = 128
MAX_HEADER_BYTES: int = 64 * 1024
RELAY_CHUNK_BYTES: int = 16384

_RFC_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_DIGITS_RE = re.compile(r"^[0-9]+$")
_VALID_HTTP_VERSIONS: frozenset[str] = frozenset({"HTTP/1.0", "HTTP/1.1"})


class _HeaderTooLargeError(ValueError):
    """Raised when an HTTP request header exceeds MAX_HEADER_BYTES."""


class _MalformedHTTPHeadError(ValueError):
    """Raised when an HTTP request head is incomplete or contains bare CR/LF/NUL."""

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailers",
        "upgrade",
    }
)

ResolverFn = Callable[[str, int], list[tuple[int, str]]]
ConnectorFn = Callable[[int, str, int, float], socket.socket]


def default_dns_resolver(host: str, port: int) -> list[tuple[int, str]]:
    """Resolve ``host`` via host ``socket.getaddrinfo`` returning ``(family, ip_str)`` pairs."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    results: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip_str = str(sockaddr[0])
        key = (family, ip_str)
        if key not in seen:
            seen.add(key)
            results.append(key)
    return results


def default_tcp_connector(family: int, ip: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP socket directly to a pre-validated IP address (no DNS re-resolution)."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        return sock
    except Exception:
        sock.close()
        raise


def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    """Parse ``host:port`` or ``[ipv6]:port`` into ``(host, port)``."""
    raw = (authority or "").strip()
    if not raw:
        raise ValueError("Empty authority")
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket == -1:
            raise ValueError(f"Malformed IPv6 authority: {authority!r}")
        host = raw[1:end_bracket]
        rest = raw[end_bracket + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"Malformed IPv6 authority port: {authority!r}")
            port = int(rest[1:])
        else:
            port = default_port
    elif ":" in raw:
        host, port_str = raw.rsplit(":", 1)
        port = int(port_str)
    else:
        host = raw
        port = default_port

    if not host or port < 1 or port > 65535:
        raise ValueError(f"Invalid host/port: {authority!r}")
    return host, port


def _read_http_head(sock: socket.socket, max_bytes: int = MAX_HEADER_BYTES) -> tuple[bytes, bytes]:
    """Read HTTP request head up to ``\\r\\n\\r\\n``, returning ``(head_bytes, leftover_bytes)``."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise _HeaderTooLargeError("HTTP request header exceeds maximum allowed size")
    if not buf:
        return b"", b""
    idx = buf.find(b"\r\n\r\n")
    if idx == -1:
        raise _MalformedHTTPHeadError("Incomplete or malformed HTTP request header.")
    return bytes(buf[:idx]), bytes(buf[idx + 4 :])


def _relay_bidirectional(
    client_sock: socket.socket,
    upstream_sock: socket.socket,
    timeout: float = DEFAULT_PROXY_TIMEOUT_SECONDS,
) -> tuple[int, int]:
    """Bidirectionally relay bytes between ``client_sock`` and ``upstream_sock``.

    Uses ``selectors.DefaultSelector`` to avoid ``FD_SETSIZE`` limits.
    Returns ``(bytes_sent_to_upstream, bytes_recv_from_upstream)``.
    """
    bytes_sent = 0
    bytes_recv = 0

    with selectors.DefaultSelector() as sel:
        sel.register(client_sock, selectors.EVENT_READ, data="client")
        sel.register(upstream_sock, selectors.EVENT_READ, data="upstream")

        while sel.get_map():
            try:
                events = sel.select(timeout=timeout)
            except (OSError, ValueError):
                break
            if not events:
                break
            closed_on_error = False
            for key, _mask in events:
                s = key.fileobj
                assert isinstance(s, socket.socket)
                is_client = key.data == "client"
                peer = upstream_sock if is_client else client_sock
                try:
                    data = s.recv(RELAY_CHUNK_BYTES)
                except OSError:
                    data = b""
                if not data:
                    try:
                        sel.unregister(s)
                    except (KeyError, ValueError):
                        pass
                    try:
                        peer.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                try:
                    peer.sendall(data)
                except OSError:
                    closed_on_error = True
                    break
                if is_client:
                    bytes_sent += len(data)
                else:
                    bytes_recv += len(data)
            if closed_on_error:
                break

    return bytes_sent, bytes_recv


class _ThreadingUnixProxyServer(socketserver.ThreadingUnixStreamServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: str,
        handler_cls: type[socketserver.BaseRequestHandler],
        proxy: "BoxEgressProxy",
        *,
        request_timeout: float = DEFAULT_PROXY_TIMEOUT_SECONDS,
    ) -> None:
        self.proxy = proxy
        self.request_timeout = max(0.5, float(request_timeout))
        self.timeout = self.request_timeout
        super().__init__(server_address, handler_cls)
        self.socket.settimeout(self.request_timeout)


class _EgressProxyHandler(socketserver.BaseRequestHandler):
    @property
    def _proxy(self) -> "BoxEgressProxy":
        return self.server.proxy  # type: ignore[attr-defined]

    def _send_error(
        self,
        status: int,
        reason_phrase: str,
        body_text: str,
        *,
        deny_reason: Optional[str] = None,
    ) -> None:
        body = (body_text.rstrip("\n") + "\n").encode("utf-8", errors="replace")
        headers = [
            f"HTTP/1.1 {status} {reason_phrase}",
            "Content-Type: text/plain; charset=utf-8",
            f"Content-Length: {len(body)}",
            "Connection: close",
        ]
        if deny_reason:
            safe_reason = "".join(ch for ch in deny_reason if 0x20 <= ord(ch) < 0x7F)
            headers.append(f"X-AIOS-Egress-Denied: {safe_reason}")
        payload = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body
        try:
            self.request.sendall(payload)
            try:
                self.request.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            # Drain any already-buffered unread request bytes so close() does not trigger ECONNRESET.
            try:
                self.request.settimeout(0.05)
                while self.request.recv(4096):
                    pass
            except OSError:
                pass
        except OSError:
            pass

    def handle(self) -> None:
        if not self._proxy._conn_semaphore.acquire(blocking=False):
            self._send_error(503, "Service Unavailable", "Too many concurrent proxy connections.")
            return
        try:
            self._handle_connection()
        finally:
            self._proxy._conn_semaphore.release()

    def _handle_connection(self) -> None:
        sock: socket.socket = self.request
        timeout = getattr(self.server, "request_timeout", DEFAULT_PROXY_TIMEOUT_SECONDS)
        sock.settimeout(timeout)
        try:
            head_bytes, leftover = _read_http_head(sock)
        except _HeaderTooLargeError as exc:
            self._send_error(431, "Request Header Fields Too Large", str(exc))
            return
        except _MalformedHTTPHeadError as exc:
            self._send_error(400, "Bad Request", str(exc))
            return
        except OSError:
            return

        if not head_bytes:
            return

        # Reject NUL bytes anywhere in request head.
        if b"\x00" in head_bytes:
            self._send_error(400, "Bad Request", "NUL byte forbidden in HTTP request.")
            return

        lines = head_bytes.split(b"\r\n")
        # Reject any bare CR or bare LF inside any request line or header line.
        for raw_line in lines:
            if b"\r" in raw_line or b"\n" in raw_line or b"\x00" in raw_line:
                self._send_error(400, "Bad Request", "Bare CR/LF or NUL forbidden in HTTP header.")
                return

        try:
            request_line = lines[0].decode("iso-8859-1")
        except Exception:
            self._send_error(400, "Bad Request", "Invalid HTTP request line.")
            return

        parts = request_line.split(" ")
        if len(parts) != 3:
            self._send_error(400, "Bad Request", "Malformed HTTP request line.")
            return
        method, target, http_version = parts[0], parts[1], parts[2]
        if not _RFC_TOKEN_RE.match(method):
            self._send_error(400, "Bad Request", "Invalid HTTP method token.")
            return
        if http_version not in _VALID_HTTP_VERSIONS:
            self._send_error(400, "Bad Request", f"Unsupported HTTP version: {http_version!r}.")
            return
        if not target or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in target):
            self._send_error(400, "Bad Request", "Invalid HTTP request target.")
            return

        raw_headers: list[tuple[str, str]] = []
        headers_multi: dict[str, list[str]] = {}
        for raw_line in lines[1:]:
            if not raw_line:
                self._send_error(400, "Bad Request", "Empty header line in HTTP request.")
                return
            decoded = raw_line.decode("iso-8859-1")
            if ":" not in decoded:
                self._send_error(400, "Bad Request", "Malformed HTTP header line.")
                return
            k, v = decoded.split(":", 1)
            # RFC 9112 §5.1: no whitespace between field-name and colon; name must be a valid token.
            if not _RFC_TOKEN_RE.match(k):
                self._send_error(400, "Bad Request", "Invalid HTTP header name.")
                return
            v_clean = v.strip(" \t")
            if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in v_clean):
                self._send_error(400, "Bad Request", "Control character forbidden in HTTP header value.")
                return
            raw_headers.append((k, v_clean))
            headers_multi.setdefault(k.lower(), []).append(v_clean)

        # Reject duplicate Host headers.
        if len(headers_multi.get("host", [])) > 1:
            self._send_error(400, "Bad Request", "Duplicate Host header.")
            return

        # Anti-smuggling validation for Content-Length and Transfer-Encoding.
        cl_values = headers_multi.get("content-length", [])
        te_values = headers_multi.get("transfer-encoding", [])
        if cl_values and te_values:
            self._send_error(400, "Bad Request", "Conflicting Content-Length and Transfer-Encoding headers.")
            return
        if te_values:
            self._send_error(501, "Not Implemented", "Transfer-Encoding is not supported by egress proxy.")
            return
        content_length: Optional[int] = None
        if len(cl_values) > 1:
            self._send_error(400, "Bad Request", "Duplicate Content-Length header.")
            return
        if len(cl_values) == 1:
            if not _DIGITS_RE.match(cl_values[0]):
                self._send_error(400, "Bad Request", "Invalid Content-Length header.")
                return
            content_length = int(cl_values[0])

        # Collect headers nominated in Connection: so they are stripped before forwarding.
        connection_nominated: set[str] = set()
        for conn_val in headers_multi.get("connection", []):
            for tok in conn_val.split(","):
                cleaned = tok.strip().lower()
                if cleaned:
                    connection_nominated.add(cleaned)

        if method == "CONNECT":
            self._handle_connect(target, leftover, timeout)
            return

        self._handle_http(
            method,
            target,
            http_version,
            raw_headers,
            headers_multi,
            content_length,
            connection_nominated,
            leftover,
            timeout,
        )

    def _handle_connect(self, target: str, leftover: bytes, timeout: float) -> None:
        try:
            host, port = _parse_host_port(target, default_port=443)
        except ValueError as exc:
            self._send_error(400, "Bad Request", f"Invalid CONNECT target: {exc}")
            return

        allowed, reason, targets = self._proxy.resolve_and_validate(host, port, method="CONNECT")
        if not allowed:
            self._send_error(403, "Forbidden", f"Egress denied: {reason}", deny_reason=reason)
            return

        upstream = self._proxy.connect_validated(targets, port, timeout)
        if upstream is None:
            self._send_error(502, "Bad Gateway", f"Failed to connect to {host}:{port}")
            return

        try:
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if leftover:
                upstream.sendall(leftover)
            _relay_bidirectional(self.request, upstream, timeout=timeout)
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _handle_http(
        self,
        method: str,
        target: str,
        http_version: str,
        raw_headers: list[tuple[str, str]],
        headers_multi: dict[str, list[str]],
        content_length: Optional[int],
        connection_nominated: set[str],
        leftover: bytes,
        timeout: float,
    ) -> None:
        parsed = urlsplit(target)
        is_absolute_uri = bool(parsed.scheme)
        if is_absolute_uri:
            scheme = parsed.scheme.lower()
            if scheme != "http":
                self._send_error(
                    400,
                    "Bad Request",
                    f"Unsupported proxy URI scheme '{scheme}'. Use CONNECT for HTTPS.",
                )
                return
            if parsed.username is not None or parsed.password is not None:
                self._send_error(400, "Bad Request", "Userinfo in proxy request URI is forbidden.")
                return
            if not parsed.hostname:
                self._send_error(400, "Bad Request", "Missing host in proxy request URI.")
                return
            host = parsed.hostname
            try:
                port = parsed.port or 80
            except ValueError:
                self._send_error(400, "Bad Request", "Invalid port in proxy request URI.")
                return
            origin_path = parsed.path or "/"
            if parsed.query:
                origin_path = f"{origin_path}?{parsed.query}"
            host_header = parsed.netloc
        else:
            host_hdr = (headers_multi.get("host") or [""])[0]
            if not host_hdr:
                self._send_error(400, "Bad Request", "Missing Host header.")
                return
            try:
                host, port = _parse_host_port(host_hdr, default_port=80)
            except ValueError as exc:
                self._send_error(400, "Bad Request", f"Invalid Host header: {exc}")
                return
            origin_path = target if target.startswith("/") else f"/{target}"
            host_header = host_hdr

        allowed, reason, targets = self._proxy.resolve_and_validate(host, port, method=method)
        if not allowed:
            self._send_error(403, "Forbidden", f"Egress denied: {reason}", deny_reason=reason)
            return

        upstream = self._proxy.connect_validated(targets, port, timeout)
        if upstream is None:
            self._send_error(502, "Bad Gateway", f"Failed to connect to {host}:{port}")
            return

        try:
            out_lines = [f"{method} {origin_path} {http_version}"]
            # Always enforce canonical Host header matching the validated destination
            # (prevents virtual-host allowlist bypass on absolute-URI requests).
            out_lines.append(f"Host: {host_header}")
            for k, v in raw_headers:
                kl = k.lower()
                if kl == "host" or kl in _HOP_BY_HOP_HEADERS or kl in connection_nominated:
                    continue
                out_lines.append(f"{k}: {v}")
            out_lines.append("Connection: close")
            req_head = ("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1")
            upstream.sendall(req_head)

            # Forward request body strictly bounded by validated Content-Length.
            if content_length is not None and content_length > 0:
                sent_from_leftover = leftover[:content_length]
                if sent_from_leftover:
                    upstream.sendall(sent_from_leftover)
                remaining = content_length - len(sent_from_leftover)
                while remaining > 0:
                    chunk = self.request.recv(min(RELAY_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    upstream.sendall(chunk)
                    remaining -= len(chunk)

            # Stream upstream response back to client.
            while True:
                resp_chunk = upstream.recv(RELAY_CHUNK_BYTES)
                if not resp_chunk:
                    break
                self.request.sendall(resp_chunk)
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass


class BoxEgressProxy:
    """Per-box host-side AF_UNIX egress proxy enforcing :class:`EgressPolicy`."""

    def __init__(
        self,
        box_id: str,
        agent_id: str,
        policy: EgressPolicy,
        socket_path: Path | str,
        *,
        guard: Optional[BoxEgressGuard] = None,
        resolver: Optional[ResolverFn] = None,
        connector: Optional[ConnectorFn] = None,
        request_timeout: float = DEFAULT_PROXY_TIMEOUT_SECONDS,
        max_connections: int = DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    ) -> None:
        self.box_id = validate_box_id(box_id)
        self.agent_id = (agent_id or "root").strip() or "root"
        if not isinstance(policy, EgressPolicy):
            raise UsageError("BoxEgressProxy requires an EgressPolicy instance.")
        self.policy = policy
        self.socket_path = Path(socket_path).expanduser()
        self.guard = guard if guard is not None else BoxEgressGuard(None)
        self._resolver: ResolverFn = resolver or default_dns_resolver
        self._connector: ConnectorFn = connector or default_tcp_connector
        self.request_timeout = max(0.5, float(request_timeout))
        self.max_connections = max(1, int(max_connections))
        self._conn_semaphore = threading.BoundedSemaphore(self.max_connections)

        self._lock = threading.RLock()
        self._server: Optional[_ThreadingUnixProxyServer] = None
        self._thread: Optional[threading.Thread] = None

    def resolve_and_validate(
        self,
        host: str,
        port: int,
        *,
        method: str = "CONNECT",
    ) -> tuple[bool, str, list[tuple[int, str]]]:
        """Resolve ``host`` once and validate host + ALL resolved IPs against ``self.policy``.

        Returns ``(allowed, reason, validated_targets)`` where ``validated_targets`` is a
        list of ``(address_family, ip_str)`` tuples safe to connect to directly.
        """
        norm_host = _normalize_host(host)

        # Pre-DNS checks: never leak DNS queries for offline mode, always-blocked
        # hostnames, non-canonical IP literals, or hosts outside an active allowlist.
        if (
            not norm_host
            or self.policy.mode == "offline"
            or _is_non_canonical_ip_literal(norm_host)
            or norm_host in CLOUD_METADATA_HOSTS
            or norm_host in LOOPBACK_HOSTS
            or norm_host.endswith(".localhost")
        ):
            allowed, reason = self.guard.evaluate_egress(
                box_id=self.box_id,
                agent_id=self.agent_id,
                host=host,
                port=port,
                resolved_ips=[],
                network_mode=self.policy.mode,
                allow_lan=self.policy.allow_lan,
                allowlist=self.policy.allowlist,
                allowed_ports=self.policy.allowed_ports,
                protocol="tcp",
                method=method,
            )
            return allowed, reason, []

        if self.policy.mode == "allowlist" and not _is_host_in_allowlist(norm_host, self.policy.allowlist):
            allowed, reason = self.guard.evaluate_egress(
                box_id=self.box_id,
                agent_id=self.agent_id,
                host=host,
                port=port,
                resolved_ips=[],
                network_mode=self.policy.mode,
                allow_lan=self.policy.allow_lan,
                allowlist=self.policy.allowlist,
                allowed_ports=self.policy.allowed_ports,
                protocol="tcp",
                method=method,
            )
            return allowed, reason, []

        literal_ip = _parse_ip(norm_host)
        if literal_ip is not None:
            fam = socket.AF_INET if isinstance(literal_ip, ipaddress.IPv4Address) else socket.AF_INET6
            targets: list[tuple[int, str]] = [(fam, str(literal_ip))]
        else:
            # Avoid leaking DNS queries for disallowed destination ports.
            if self.policy.allowed_ports is not None and port not in self.policy.allowed_ports:
                allowed, reason = self.guard.evaluate_egress(
                    box_id=self.box_id,
                    agent_id=self.agent_id,
                    host=norm_host,
                    port=port,
                    resolved_ips=[],
                    network_mode=self.policy.mode,
                    allow_lan=self.policy.allow_lan,
                    allowlist=self.policy.allowlist,
                    allowed_ports=self.policy.allowed_ports,
                    protocol="tcp",
                    method=method,
                )
                return allowed, reason, []

            try:
                resolved = self._resolver(norm_host, port)
            except OSError:
                self.guard._record_attempt(
                    box_id=self.box_id,
                    agent_id=self.agent_id,
                    destination=norm_host,
                    port=port,
                    protocol="tcp",
                    method=method,
                    bytes_sent=0,
                    bytes_recv=0,
                    allowed=False,
                    reason="dns_resolution_failed",
                )
                return False, "dns_resolution_failed", []

            targets = []
            seen: set[tuple[int, str]] = set()
            for fam, ip_str in resolved or []:
                parsed = _parse_ip(str(ip_str))
                if parsed is None:
                    continue
                canon = str(parsed)
                eff_fam = socket.AF_INET if parsed.version == 4 else socket.AF_INET6
                key = (eff_fam, canon)
                if key not in seen:
                    seen.add(key)
                    targets.append(key)

            if not targets:
                self.guard._record_attempt(
                    box_id=self.box_id,
                    agent_id=self.agent_id,
                    destination=norm_host,
                    port=port,
                    protocol="tcp",
                    method=method,
                    bytes_sent=0,
                    bytes_recv=0,
                    allowed=False,
                    reason="dns_resolution_empty",
                )
                return False, "dns_resolution_empty", []

        resolved_ips = [ip_str for _, ip_str in targets]
        allowed, reason = self.guard.evaluate_egress(
            box_id=self.box_id,
            agent_id=self.agent_id,
            host=norm_host,
            port=port,
            resolved_ips=resolved_ips,
            network_mode=self.policy.mode,
            allow_lan=self.policy.allow_lan,
            allowlist=self.policy.allowlist,
            allowed_ports=self.policy.allowed_ports,
            protocol="tcp",
            method=method,
        )
        if not allowed:
            return False, reason, []
        return True, reason, targets

    def connect_validated(
        self,
        targets: list[tuple[int, str]],
        port: int,
        timeout: Optional[float] = None,
    ) -> Optional[socket.socket]:
        """Connect directly to the first reachable pre-validated ``(family, ip)`` target."""
        eff_timeout = self.request_timeout if timeout is None else max(0.5, float(timeout))
        for fam, ip_str in targets:
            try:
                return self._connector(fam, ip_str, port, eff_timeout)
            except OSError:
                continue
        return None

    @property
    def is_running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def start(self) -> Path:
        """Bind the per-box Unix domain socket and start serving in a background thread."""
        with self._lock:
            if self._server is not None:
                return self.socket_path

            self.socket_path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(self.socket_path.parent, 0o700)
            if self.socket_path.exists() or self.socket_path.is_symlink():
                self.socket_path.unlink()

            server = _ThreadingUnixProxyServer(
                str(self.socket_path),
                _EgressProxyHandler,
                self,
                request_timeout=self.request_timeout,
            )
            os.chmod(self.socket_path, 0o600)
            if os.getuid() == 0:
                try:
                    os.chown(self.socket_path, 1000, 1000)
                except OSError:
                    pass

            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.05},
                name=f"aios-box-egress-{self.box_id}",
                daemon=True,
            )
            self._server = server
            self._thread = thread
            thread.start()
            return self.socket_path

    def stop(self) -> None:
        """Shut down the egress proxy, join its thread, and unlink the Unix socket file."""
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None

        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass

        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)

        try:
            if self.socket_path.exists() or self.socket_path.is_symlink():
                self.socket_path.unlink()
        except OSError:
            pass

    def __enter__(self) -> "BoxEgressProxy":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
