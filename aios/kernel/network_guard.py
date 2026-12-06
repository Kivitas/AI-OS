from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Any, Iterable, Optional
from urllib.parse import urljoin, urlparse

from aios.core.errors import AIOSTimeoutError, PolicyDeniedError, UsageError

_ALLOWED_HTTP_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_LINK_LOCAL_V4 = ipaddress.IPv4Network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.IPv6Network("fe80::/10")
_CGNAT_V4 = ipaddress.IPv4Network("100.64.0.0/10")
_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class ResolvedTarget:
    """Validated and DNS-pinned network target."""

    url: str
    scheme: str
    hostname: str
    port: int
    ip: str
    all_ips: tuple[str, ...]
    path_and_query: str
    host_header: str


def _normalize_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    cleaned = raw_ip.strip().split("%", 1)[0]
    ip_obj = ipaddress.ip_address(cleaned)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_cloud_metadata_or_link_local(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj in _LINK_LOCAL_V4 or ip_obj.is_link_local
    if ip_obj.ipv4_mapped is not None:
        return _is_cloud_metadata_or_link_local(ip_obj.ipv4_mapped)
    return ip_obj in _LINK_LOCAL_V6 or ip_obj.is_link_local


def _is_disallowed_private_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_disallowed_private_ip(ip_obj.ipv4_mapped):
            return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_V4:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _format_host_header(hostname: str, scheme: str, port: int) -> str:
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return host_part
    return f"{host_part}:{port}"


def validate_url_and_resolve(
    policy_engine: Any,
    agent_id: str,
    url: str,
    allow_private: Optional[bool] = None,
    allowed_schemes: Optional[Iterable[str]] = None,
    allow_loopback_only: bool = False,
) -> ResolvedTarget:
    """Validate URL scheme, domain policy, and resolved IP addresses (DNS-pinned)."""
    raw_url = (url or "").strip()
    if not raw_url:
        raise UsageError("URL must not be empty.")

    parsed = urlparse(raw_url)
    scheme = (parsed.scheme or "").strip().lower()
    permitted_schemes = (
        frozenset(s.strip().lower() for s in allowed_schemes)
        if allowed_schemes is not None
        else _ALLOWED_HTTP_SCHEMES
    )

    if scheme not in permitted_schemes:
        raise PolicyDeniedError(
            f"URL scheme '{scheme or '<none>'}' is not permitted.",
            details={"agent_id": agent_id, "url": raw_url, "scheme": scheme},
        )

    # Special non-network browser URLs when explicitly enabled by caller.
    if scheme == "data" or raw_url.lower() == "about:blank":
        return ResolvedTarget(
            url=raw_url,
            scheme=scheme,
            hostname="",
            port=0,
            ip="",
            all_ips=(),
            path_and_query="",
            host_header="",
        )

    if scheme not in _ALLOWED_HTTP_SCHEMES:
        raise PolicyDeniedError(
            f"URL scheme '{scheme}' is not permitted for network access.",
            details={"agent_id": agent_id, "url": raw_url, "scheme": scheme},
        )

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise PolicyDeniedError(
            f"URL '{raw_url}' is missing a valid hostname.",
            details={"agent_id": agent_id, "url": raw_url},
        )

    try:
        port = parsed.port
    except ValueError as exc:
        raise UsageError(f"Invalid port in URL '{raw_url}': {exc}") from exc
    if port is None:
        port = 443 if scheme == "https" else 80

    # Determine effective_allow_private before check_domain; also check explicit domain rules.
    if allow_loopback_only:
        effective_allow_private = False
    elif allow_private is None and policy_engine is not None and hasattr(policy_engine, "get_policy"):
        policy = policy_engine.get_policy(agent_id)
        effective_allow_private = bool(getattr(policy, "allow_private_network", True))
    else:
        effective_allow_private = True if allow_private is None else bool(allow_private)

    if policy_engine is not None and hasattr(policy_engine, "check_domain"):
        policy_engine.check_domain(agent_id, raw_url)

    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PolicyDeniedError(
            f"Failed to resolve host '{hostname}': {exc}",
            details={"agent_id": agent_id, "hostname": hostname, "url": raw_url},
        ) from exc

    resolved_ips: list[str] = []
    seen_ips: set[str] = set()
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = _normalize_ip(raw_ip)
        except ValueError:
            continue

        # ALWAYS block link-local / cloud metadata IPs even when allow_private_network is True.
        if _is_cloud_metadata_or_link_local(ip_obj):
            raise PolicyDeniedError(
                f"Access to link-local/metadata IP '{ip_obj}' is unconditionally blocked.",
                details={
                    "agent_id": agent_id,
                    "hostname": hostname,
                    "ip": str(ip_obj),
                    "url": raw_url,
                },
            )

        if not effective_allow_private and _is_disallowed_private_ip(ip_obj):
            if not (allow_loopback_only and ip_obj.is_loopback):
                raise PolicyDeniedError(
                    f"Access to private/loopback/reserved IP '{ip_obj}' is blocked by policy.",
                    details={
                        "agent_id": agent_id,
                        "hostname": hostname,
                        "ip": str(ip_obj),
                        "allow_private_network": False,
                        "allow_loopback_only": allow_loopback_only,
                        "url": raw_url,
                    },
                )

        ip_str = str(ip_obj)
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise PolicyDeniedError(
            f"No usable IP addresses resolved for host '{hostname}'.",
            details={"agent_id": agent_id, "hostname": hostname, "url": raw_url},
        )

    path = parsed.path or "/"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    return ResolvedTarget(
        url=raw_url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        ip=resolved_ips[0],
        all_ips=tuple(resolved_ips),
        path_and_query=path_and_query,
        host_header=_format_host_header(hostname, scheme, port),
    )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-resolved IP while validating SNI/cert for server_hostname."""

    def __init__(
        self,
        pinned_ip: str,
        server_hostname: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(
            host=server_hostname,
            port=port,
            timeout=timeout,
            context=context,
        )
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port),
            timeout=self.timeout,
            source_address=self.source_address,
        )
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-resolved IP directly without re-resolving DNS."""

    def __init__(
        self,
        pinned_ip: str,
        host: str,
        port: int,
        timeout: float,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port),
            timeout=self.timeout,
            source_address=self.source_address,
        )


def _read_capped_body(response: http.client.HTTPResponse, max_bytes: int) -> bytes:
    limit = max(0, int(max_bytes))
    if limit == 0:
        return b""
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = response.read(min(remaining, 16384))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def safe_http_get(
    policy_engine: Any,
    agent_id: str,
    url: str,
    timeout: float = 10.0,
    max_bytes: int = 65536,
    max_redirects: int = 5,
    headers: Optional[dict[str, str]] = None,
    allow_private: Optional[bool] = None,
) -> dict[str, Any]:
    """Perform an SSRF-hardened, DNS-pinned HTTP/HTTPS GET with per-hop redirect validation."""
    if max_bytes < 0:
        raise UsageError("max_bytes must be non-negative.")
    if max_redirects < 0:
        raise UsageError("max_redirects must be non-negative.")

    req_headers: dict[str, str] = {"User-Agent": "AIOS-NetworkGuard/2.0"}
    if headers:
        for k, v in headers.items():
            req_headers[str(k)] = str(v)

    current_url = url
    redirects_followed = 0
    ssl_ctx = ssl.create_default_context()

    while True:
        target = validate_url_and_resolve(
            policy_engine,
            agent_id=agent_id,
            url=current_url,
            allow_private=allow_private,
        )

        # Ensure Host header matches the validated target host/port (do not leak overridden Host).
        hop_headers = {k: v for k, v in req_headers.items() if k.lower() != "host"}
        hop_headers["Host"] = target.host_header

        conn: http.client.HTTPConnection
        if target.scheme == "https":
            conn = _PinnedHTTPSConnection(
                pinned_ip=target.ip,
                server_hostname=target.hostname,
                port=target.port,
                timeout=timeout,
                context=ssl_ctx,
            )
        else:
            conn = _PinnedHTTPConnection(
                pinned_ip=target.ip,
                host=target.hostname,
                port=target.port,
                timeout=timeout,
            )

        try:
            conn.request("GET", target.path_and_query, headers=hop_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            content_type = resp.getheader("Content-Type", "text/plain")
            location = resp.getheader("Location")

            if status in _REDIRECT_STATUSES and location:
                # Drain/close current connection before validating next hop.
                resp.close()
                if redirects_followed >= max_redirects:
                    raise PolicyDeniedError(
                        f"Exceeded maximum redirects ({max_redirects}) fetching '{url}'.",
                        details={
                            "agent_id": agent_id,
                            "url": url,
                            "last_url": current_url,
                            "max_redirects": max_redirects,
                        },
                    )
                current_url = urljoin(target.url, location.strip())
                redirects_followed += 1
                continue

            body_bytes = _read_capped_body(resp, max_bytes)
            try:
                body = body_bytes.decode("utf-8")
            except UnicodeDecodeError:
                body = body_bytes.hex()

            resp_headers = {str(k).lower(): str(v) for k, v in resp.getheaders()}
            return {
                "url": target.url,
                "status": status,
                "content_type": content_type,
                "headers": resp_headers,
                "resolved_ip": target.ip,
                "redirects": redirects_followed,
                "body": body,
            }
        except socket.timeout as exc:
            raise AIOSTimeoutError(
                f"HTTP request to '{target.url}' timed out after {timeout}s.",
                details={"url": target.url, "timeout": timeout},
            ) from exc
        except (PolicyDeniedError, UsageError, AIOSTimeoutError):
            raise
        except (http.client.HTTPException, ssl.SSLError, OSError) as exc:
            raise UsageError(
                f"HTTP request to '{target.url}' failed: {exc}",
                details={"url": target.url, "resolved_ip": target.ip},
            ) from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass
