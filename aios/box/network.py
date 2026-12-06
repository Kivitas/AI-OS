# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""AIOS Box Network Egress Guard, Firewall Rule Generator, and Taint Integration."""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Sequence, Union

from aios.box.backend import VALID_NETWORK_MODES
from aios.core.errors import UsageError
from aios.core.models import new_id, utc_now_iso
from aios.security.taint import PromptInjectionScanner

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# ---------------------------------------------------------------------------
# Always-blocked networks and hostnames (enforced in EVERY mode, even open
# and even when allow_lan=True).
# ---------------------------------------------------------------------------

CLOUD_METADATA_IPS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud metadata
    ipaddress.ip_network("fd00:ec2::254/128"),
)

CLOUD_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)

LOOPBACK_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
)

LOOPBACK_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "host.docker.internal",
        "host.containers.internal",
    }
)

LINK_LOCAL_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
)

# Blocked whenever allow_lan=False (default).
LAN_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT (RFC 6598)
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

# Always-blocked special/reserved ranges (RFC 2544 benchmarking, RFC 6890 IETF protocol assignments).
SPECIAL_BLOCKED_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("192.0.0.0/24"),
)

# Default allowed egress ports for EgressPolicy (HTTP 80 + HTTPS CONNECT 443).
DEFAULT_ALLOWED_PORTS: frozenset[int] = frozenset({80, 443})

# IPv6 transition prefixes dropped in firewall rules to prevent IPv4 rule bypasses.
_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_TRANSLATED_PREFIX = ipaddress.IPv6Network("::ffff:0:0:0/96")
_IPV4_COMPAT_PREFIX = ipaddress.IPv6Network("::/96")

IPV6_TRANSITION_DROP_NETWORKS: tuple[tuple[IPNetwork, str], ...] = (
    (ipaddress.ip_network("::ffff:0:0/96"), "aios-block-ipv4-mapped-ipv6"),
    (_IPV4_TRANSLATED_PREFIX, "aios-block-ipv4-translated-ipv6"),
    (_NAT64_WELL_KNOWN_PREFIX, "aios-block-nat64"),
    (_NAT64_LOCAL_PREFIX, "aios-block-nat64-local"),
)

_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_EGRESS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS box_egress_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT,
    box_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL,
    destination TEXT,
    port INTEGER,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    bytes_sent INTEGER NOT NULL DEFAULT 0,
    bytes_recv INTEGER NOT NULL DEFAULT 0,
    action TEXT NOT NULL,
    allowed INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_box_egress_box ON box_egress_log(box_id, created_at);
"""

_EXTRA_EGRESS_COLUMNS: tuple[tuple[str, str], ...] = (
    ("log_id", "TEXT"),
    ("destination", "TEXT"),
    ("protocol", "TEXT NOT NULL DEFAULT 'tcp'"),
    ("bytes_sent", "INTEGER NOT NULL DEFAULT 0"),
    ("bytes_recv", "INTEGER NOT NULL DEFAULT 0"),
    ("allowed", "INTEGER NOT NULL DEFAULT 0"),
)


def _get_connection(conn_or_store: Any) -> sqlite3.Connection:
    if isinstance(conn_or_store, sqlite3.Connection):
        return conn_or_store
    # SQLiteStore exposes _conn / transaction
    inner = getattr(conn_or_store, "_conn", None)
    if isinstance(inner, sqlite3.Connection):
        return inner
    raise UsageError(
        "Expected a sqlite3.Connection or SQLiteStore instance for egress persistence."
    )


def ensure_egress_schema(conn_or_store: Any) -> None:
    """Idempotently ensure ``box_egress_log`` exists and has all egress audit columns.

    Compatible with the ``box_egress_log`` table created by ``aios.box.manager.ensure_box_schema``.
    """
    conn = _get_connection(conn_or_store)
    for stmt in _EGRESS_TABLE_SQL.split(";"):
        sql = stmt.strip()
        if sql:
            conn.execute(sql)

    existing_cols = {
        row[1] if not isinstance(row, sqlite3.Row) else row["name"]
        for row in conn.execute("PRAGMA table_info(box_egress_log)").fetchall()
    }
    for col_name, col_def in _EXTRA_EGRESS_COLUMNS:
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE box_egress_log ADD COLUMN {col_name} {col_def}")


def _normalize_host(raw_host: str) -> str:
    host = (raw_host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1].strip()
    # Strip trailing DNS root dot
    while host.endswith("."):
        host = host[:-1]
    return host


def _parse_ip(raw: str) -> Optional[IPAddress]:
    text = (raw or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    # Strip IPv6 zone identifier (e.g. fe80::1%eth0)
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _is_non_canonical_ip_literal(raw_host: str) -> bool:
    """Return True if ``raw_host`` is a non-canonical numeric/hex/octal/shorthand IPv4 literal."""
    host = _normalize_host(raw_host)
    if not host:
        return False
    if _parse_ip(host) is not None:
        return False
    parts = host.split(".")
    if 1 <= len(parts) <= 4 and all(_NUMERIC_LABEL_RE.match(p) for p in parts):
        return True
    return False


def _validate_allowlist_entry(raw_entry: str) -> str:
    """Strictly validate an allowlist entry as a canonical IP literal or DNS hostname/wildcard.

    Rejects quotes, whitespace, newlines, control characters, and non-canonical IP literals.
    """
    if not isinstance(raw_entry, str) or not raw_entry:
        raise UsageError(
            f"Invalid allowlist entry: {raw_entry!r}. Entry must be a non-empty string.",
            details={"entry": raw_entry},
        )
    if any(
        ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch in ('"', "'")
        for ch in raw_entry
    ):
        raise UsageError(
            f"Invalid allowlist entry {raw_entry!r}: quotes, whitespace, and control characters are forbidden.",
            details={"entry": raw_entry},
        )

    norm = _normalize_host(raw_entry)
    if not norm:
        raise UsageError(
            f"Invalid allowlist entry: {raw_entry!r}.",
            details={"entry": raw_entry},
        )

    if _is_non_canonical_ip_literal(norm):
        raise UsageError(
            f"Invalid allowlist entry {raw_entry!r}: non-canonical IP literals are forbidden.",
            details={"entry": raw_entry},
        )

    # Canonical IP literal (no zone identifier permitted in allowlist)
    if "%" not in norm:
        parsed_ip = _parse_ip(norm)
        if parsed_ip is not None:
            return str(parsed_ip)

    # Hostname or wildcard hostname (*.example.com)
    candidate = norm
    if candidate.startswith("*."):
        candidate = candidate[2:]
    if not candidate or len(candidate) > 253:
        raise UsageError(
            f"Invalid allowlist hostname: {raw_entry!r}.",
            details={"entry": raw_entry},
        )
    labels = candidate.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise UsageError(
            f"Invalid allowlist hostname: {raw_entry!r}.",
            details={"entry": raw_entry},
        )
    if labels[-1].isdigit():
        raise UsageError(
            f"Invalid allowlist hostname {raw_entry!r}: numeric TLD is not permitted.",
            details={"entry": raw_entry},
        )
    return norm


def _unwrap_ip(ip: IPAddress) -> tuple[IPAddress, ...]:
    """Return the IP and any embedded IPv4 addresses from IPv6 transition mechanisms.

    Unwraps:
    - IPv4-mapped IPv6 (``::ffff:0:0/96``)
    - IPv4-translated IPv6 (``::ffff:0:0:0/96``)
    - 6to4 (``2002::/16``)
    - Teredo (``2001::/32``) server and client addresses
    - NAT64 well-known prefix (``64:ff9b::/96``) and local-use prefix (``64:ff9b:1::/48``)
    - Deprecated IPv4-compatible IPv6 (``::/96``, excluding ``::`` and ``::1``)
    """
    if not isinstance(ip, ipaddress.IPv6Address):
        return (ip,)

    candidates: list[IPAddress] = [ip]

    def _add(addr: Optional[IPAddress]) -> None:
        if addr is not None and addr not in candidates:
            candidates.append(addr)

    if ip.ipv4_mapped is not None:
        _add(ip.ipv4_mapped)
    if ip in _IPV4_TRANSLATED_PREFIX:
        _add(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip.sixtofour is not None:
        _add(ip.sixtofour)
    if ip.teredo is not None:
        server_v4, client_v4 = ip.teredo
        _add(client_v4)
        _add(server_v4)
    if ip in _NAT64_WELL_KNOWN_PREFIX or ip in _NAT64_LOCAL_PREFIX:
        _add(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip in _IPV4_COMPAT_PREFIX and int(ip) not in (0, 1):
        _add(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))

    return tuple(candidates)


def _ip_in_networks(ip: IPAddress, networks: Sequence[IPNetwork]) -> bool:
    for candidate in _unwrap_ip(ip):
        for net in networks:
            if candidate.version == net.version and candidate in net:
                return True
    return False


def _domain_matches_pattern(host: str, pattern: str) -> bool:
    pat = _normalize_host(pattern)
    if not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[2:]
        return bool(suffix) and (host == suffix or host.endswith("." + suffix))
    if pat.startswith("."):
        suffix = pat[1:]
        return bool(suffix) and (host == suffix or host.endswith("." + suffix))
    return host == pat


def _is_host_in_allowlist(host: str, allowlist: Optional[Sequence[str]]) -> bool:
    if not allowlist:
        return False
    for entry in allowlist:
        if _domain_matches_pattern(host, str(entry)):
            return True
    return False


def _validate_network_mode(network_mode: str) -> str:
    mode = (network_mode or "").strip().lower()
    if mode not in VALID_NETWORK_MODES:
        raise UsageError(
            f"Invalid network_mode '{network_mode}'. Must be one of: {', '.join(VALID_NETWORK_MODES)}.",
            details={"network_mode": network_mode},
        )
    return mode


def _validate_allowed_ports(ports: Optional[Iterable[int]]) -> Optional[frozenset[int]]:
    if ports is None:
        return None
    clean: set[int] = set()
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int) or p < 1 or p > 65535:
            raise UsageError(
                f"Invalid allowed port {p!r}: must be an integer between 1 and 65535.",
                details={"port": p},
            )
        clean.add(p)
    return frozenset(clean)


@dataclass
class BoxNetworkPolicy:
    """Per-box network egress policy configuration."""

    mode: str = "open"
    allow_lan: bool = False
    allowlist: list[str] = field(default_factory=list)
    allowed_ports: Optional[frozenset[int]] = field(default_factory=lambda: DEFAULT_ALLOWED_PORTS)

    def __post_init__(self) -> None:
        self.mode = _validate_network_mode(self.mode)
        self.allow_lan = bool(self.allow_lan)
        self.allowlist = [_validate_allowlist_entry(str(d)) for d in (self.allowlist or [])]
        self.allowed_ports = _validate_allowed_ports(self.allowed_ports)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "allow_lan": self.allow_lan,
            "allowlist": list(self.allowlist),
            "allowed_ports": sorted(self.allowed_ports) if self.allowed_ports is not None else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BoxNetworkPolicy":
        raw_ports = data["allowed_ports"] if "allowed_ports" in data else DEFAULT_ALLOWED_PORTS
        return cls(
            mode=str(data.get("mode", data.get("network_mode", "open"))),
            allow_lan=bool(data.get("allow_lan", False)),
            allowlist=list(data.get("allowlist", data.get("allowlist_domains", [])) or []),
            allowed_ports=raw_ports,
        )


# Public alias used by BoxEgressProxy and Phase P1 isolation APIs.
EgressPolicy = BoxNetworkPolicy


class BoxEgressGuard:
    """Evaluates, logs, and generates firewall rules for box outbound network egress."""

    def __init__(self, conn_or_store: Optional[Any] = None) -> None:
        self._conn_or_store = conn_or_store
        if conn_or_store is not None:
            ensure_egress_schema(conn_or_store)

    def _record_attempt(
        self,
        *,
        box_id: str,
        agent_id: str,
        destination: str,
        port: Optional[int],
        protocol: str,
        method: str,
        bytes_sent: int,
        bytes_recv: int,
        allowed: bool,
        reason: str,
        conn_or_store: Optional[Any] = None,
    ) -> str:
        target = conn_or_store if conn_or_store is not None else self._conn_or_store
        log_id = new_id("egr")
        if target is None:
            return log_id

        ensure_egress_schema(target)
        now = utc_now_iso()
        action = "allow" if allowed else "deny"
        allowed_int = 1 if allowed else 0

        def _insert(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO box_egress_log (
                    log_id, box_id, agent_id, method, host, destination,
                    port, protocol, bytes_sent, bytes_recv, action, allowed, reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    log_id,
                    box_id,
                    agent_id,
                    method,
                    destination,
                    destination,
                    port,
                    protocol,
                    max(0, int(bytes_sent)),
                    max(0, int(bytes_recv)),
                    action,
                    allowed_int,
                    reason,
                    now,
                ),
            )

        tx = getattr(target, "transaction", None)
        if callable(tx):
            with tx(immediate=True) as conn:
                _insert(conn)
        else:
            conn = _get_connection(target)
            _insert(conn)
            if not conn.in_transaction:
                pass
            else:
                conn.commit()
        return log_id

    def evaluate_egress(
        self,
        box_id: str,
        agent_id: str,
        host: str,
        port: Optional[int],
        resolved_ips: Optional[Iterable[str]],
        network_mode: str = "open",
        allow_lan: bool = False,
        allowlist: Optional[Sequence[str]] = None,
        *,
        protocol: str = "tcp",
        method: str = "",
        bytes_sent: int = 0,
        bytes_recv: int = 0,
        allowed_ports: Optional[Iterable[int]] = None,
        conn: Optional[Any] = None,
    ) -> tuple[bool, str]:
        """Evaluate whether a box egress attempt is allowed and persist it to ``box_egress_log``.

        Always blocks loopback, link-local, cloud metadata, multicast, unspecified,
        and reserved/special-use targets in every mode (even ``open`` and even when
        ``allow_lan=True``). Blocks RFC1918/ULA LAN ranges whenever ``allow_lan=False``.
        When ``allowed_ports`` is provided, restricts destination ports to that set.
        """
        mode = _validate_network_mode(network_mode)
        eff_allowed_ports = _validate_allowed_ports(allowed_ports)
        norm_host = _normalize_host(host)
        allowed = False
        reason = "denied"

        if not norm_host:
            allowed, reason = False, "invalid_empty_host"
        elif _is_non_canonical_ip_literal(norm_host):
            allowed, reason = False, "non_canonical_ip_blocked"
        elif mode == "offline":
            allowed, reason = False, "network_mode_offline"
        elif norm_host in CLOUD_METADATA_HOSTS:
            allowed, reason = False, "cloud_metadata_blocked"
        elif norm_host in LOOPBACK_HOSTS or norm_host.endswith(".localhost"):
            allowed, reason = False, "loopback_blocked"
        elif any(_is_non_canonical_ip_literal(str(raw_ip)) for raw_ip in (resolved_ips or ())):
            allowed, reason = False, "non_canonical_ip_blocked"
        else:
            # Collect all candidate IP addresses (literal host IP + any resolved IPs)
            candidate_ips: list[IPAddress] = []
            literal_ip = _parse_ip(norm_host)
            if literal_ip is not None:
                candidate_ips.append(literal_ip)
            for raw_ip in resolved_ips or ():
                parsed = _parse_ip(str(raw_ip))
                if parsed is not None:
                    candidate_ips.append(parsed)

            # Check always-blocked IP ranges first (cloud metadata, loopback, link-local,
            # multicast, unspecified, reserved, and special-use ranges).
            ip_denial: Optional[str] = None
            for ip in candidate_ips:
                if _ip_in_networks(ip, CLOUD_METADATA_IPS):
                    ip_denial = "cloud_metadata_blocked"
                    break
                if _ip_in_networks(ip, LOOPBACK_NETWORKS):
                    ip_denial = "loopback_blocked"
                    break
                if _ip_in_networks(ip, LINK_LOCAL_NETWORKS):
                    ip_denial = "link_local_blocked"
                    break
                if _ip_in_networks(ip, SPECIAL_BLOCKED_NETWORKS):
                    ip_denial = "reserved_ip_blocked"
                    break
                for unwrapped in _unwrap_ip(ip):
                    if unwrapped.is_multicast:
                        ip_denial = "multicast_blocked"
                        break
                    if unwrapped.is_unspecified:
                        ip_denial = "unspecified_ip_blocked"
                        break
                    if unwrapped.is_reserved:
                        ip_denial = "reserved_ip_blocked"
                        break
                if ip_denial is not None:
                    break

            if ip_denial is not None:
                allowed, reason = False, ip_denial
            elif not allow_lan and any(_ip_in_networks(ip, LAN_NETWORKS) for ip in candidate_ips):
                allowed, reason = False, "lan_blocked"
            elif eff_allowed_ports is not None and (port is None or int(port) not in eff_allowed_ports):
                allowed, reason = False, "port_not_allowed"
            elif mode == "allowlist":
                if _is_host_in_allowlist(norm_host, allowlist):
                    allowed, reason = True, "allowed_by_allowlist"
                else:
                    allowed, reason = False, "not_in_allowlist"
            elif mode == "logged":
                allowed, reason = True, "allowed_logged"
            elif mode == "egress_only":
                allowed, reason = True, "allowed_egress_only"
            else:
                # mode == "open"
                allowed, reason = True, "allowed_open"

        self._record_attempt(
            box_id=box_id,
            agent_id=agent_id,
            destination=norm_host or str(host),
            port=port,
            protocol=protocol,
            method=method,
            bytes_sent=bytes_sent,
            bytes_recv=bytes_recv,
            allowed=allowed,
            reason=reason,
            conn_or_store=conn,
        )
        return allowed, reason


def list_egress_logs(
    conn: Any,
    box_id: Optional[str] = None,
    agent_id: Optional[str] = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Query recorded egress attempts from ``box_egress_log``."""
    ensure_egress_schema(conn)
    db_conn = _get_connection(conn)
    db_conn.row_factory = sqlite3.Row

    clauses: list[str] = []
    params: list[Any] = []
    if box_id is not None:
        clauses.append("box_id = ?")
        params.append(box_id)
    if agent_id is not None:
        clauses.append("agent_id = ?")
        params.append(agent_id)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    eff_limit = max(1, int(limit))
    params.append(eff_limit)

    rows = db_conn.execute(
        f"SELECT * FROM box_egress_log {where_sql} ORDER BY id DESC LIMIT ?",
        params,
    ).fetchall()

    results: list[dict[str, Any]] = []
    for r in rows:
        keys = set(r.keys())
        dest = (r["destination"] if "destination" in keys and r["destination"] else None) or r["host"]
        action = str(r["action"])
        allowed_val = bool(r["allowed"]) if "allowed" in keys and r["allowed"] is not None else (action == "allow")
        results.append(
            {
                "id": int(r["id"]),
                "log_id": r["log_id"] if "log_id" in keys and r["log_id"] else f"egr_{r['id']}",
                "box_id": str(r["box_id"]),
                "agent_id": str(r["agent_id"]),
                "destination": str(dest),
                "host": str(r["host"]),
                "port": r["port"],
                "protocol": str(r["protocol"]) if "protocol" in keys and r["protocol"] else "tcp",
                "method": str(r["method"]) if "method" in keys else "",
                "bytes_sent": int(r["bytes_sent"]) if "bytes_sent" in keys and r["bytes_sent"] is not None else 0,
                "bytes_recv": int(r["bytes_recv"]) if "bytes_recv" in keys and r["bytes_recv"] is not None else 0,
                "allowed": allowed_val,
                "action": action,
                "reason": str(r["reason"]),
                "created_at": str(r["created_at"]),
            }
        )
    return results


def generate_firewall_rules(
    network_mode: str = "open",
    allow_lan: bool = False,
    allowlist: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Generate structured iptables and nftables egress enforcement rules for a box.

    Always emits DROP rules for cloud metadata, loopback, and link-local ranges.
    Emits DROP rules for RFC1918/ULA LAN ranges whenever ``allow_lan=False``.
    """
    mode = _validate_network_mode(network_mode)
    clean_allowlist = [_validate_allowlist_entry(str(d)) for d in (allowlist or [])]

    iptables_rules: list[dict[str, Any]] = []
    nftables_rules: list[dict[str, Any]] = []

    def _add_drop(cidr: str, family: str, comment: str) -> None:
        tool = "iptables" if family == "ipv4" else "ip6tables"
        iptables_rules.append(
            {
                "tool": tool,
                "family": family,
                "chain": "OUTPUT",
                "destination": cidr,
                "action": "DROP",
                "comment": comment,
                "args": [tool, "-A", "OUTPUT", "-d", cidr, "-j", "DROP", "-m", "comment", "--comment", comment],
            }
        )
        nft_proto = "ip" if family == "ipv4" else "ip6"
        nftables_rules.append(
            {
                "family": family,
                "chain": "output",
                "destination": cidr,
                "action": "drop",
                "comment": comment,
                "statement": f"{nft_proto} daddr {cidr} drop comment \"{comment}\"",
            }
        )

    # 1. Always-blocked: cloud metadata endpoints
    for net in CLOUD_METADATA_IPS:
        fam = "ipv4" if net.version == 4 else "ipv6"
        _add_drop(str(net), fam, "aios-block-cloud-metadata")

    # 2. Always-blocked: loopback ranges (prevents container-to-host loopback egress)
    for net in LOOPBACK_NETWORKS:
        fam = "ipv4" if net.version == 4 else "ipv6"
        _add_drop(str(net), fam, "aios-block-loopback")

    # 3. Always-blocked: link-local ranges
    for net in LINK_LOCAL_NETWORKS:
        fam = "ipv4" if net.version == 4 else "ipv6"
        _add_drop(str(net), fam, "aios-block-link-local")

    # 3b. Always-blocked: IPv4-mapped IPv6 and NAT64 transition ranges
    for net, comment in IPV6_TRANSITION_DROP_NETWORKS:
        _add_drop(str(net), "ipv6", comment)

    # 3c. Always-blocked: special-use / benchmarking ranges
    for net in SPECIAL_BLOCKED_NETWORKS:
        fam = "ipv4" if net.version == 4 else "ipv6"
        _add_drop(str(net), fam, "aios-block-special")

    # 4. Private LAN ranges when allow_lan is False
    if not allow_lan:
        for net in LAN_NETWORKS:
            fam = "ipv4" if net.version == 4 else "ipv6"
            _add_drop(str(net), fam, "aios-block-lan")

    # 5. Mode-specific egress policy
    if mode == "offline":
        default_policy = "DROP"
        _add_drop("0.0.0.0/0", "ipv4", "aios-offline-drop-all")
        _add_drop("::/0", "ipv6", "aios-offline-drop-all")
    elif mode == "allowlist":
        default_policy = "DROP"
        allowlist_domains: list[str] = []
        for entry in clean_allowlist:
            parsed_ip = _parse_ip(entry)
            if parsed_ip is not None:
                fam = "ipv4" if parsed_ip.version == 4 else "ipv6"
                tool = "iptables" if fam == "ipv4" else "ip6tables"
                nft_proto = "ip" if fam == "ipv4" else "ip6"
                ip_str = str(parsed_ip)
                comment = f"aios-allowlist:{ip_str}"
                iptables_rules.append(
                    {
                        "tool": tool,
                        "family": fam,
                        "chain": "OUTPUT",
                        "destination": ip_str,
                        "action": "ACCEPT",
                        "comment": comment,
                        "args": [tool, "-A", "OUTPUT", "-d", ip_str, "-j", "ACCEPT", "-m", "comment", "--comment", comment],
                    }
                )
                nftables_rules.append(
                    {
                        "family": fam,
                        "chain": "output",
                        "destination": ip_str,
                        "action": "accept",
                        "comment": comment,
                        "statement": f"{nft_proto} daddr {ip_str} accept comment \"{comment}\"",
                    }
                )
            else:
                allowlist_domains.append(entry)

        if allowlist_domains:
            domains_comment = "aios-allowlist-domains"
            for tool, fam, nft_proto, set_name in (
                ("iptables", "ipv4", "ip", "aios_allowlist_v4"),
                ("ip6tables", "ipv6", "ip6", "aios_allowlist_v6"),
            ):
                iptables_rules.append(
                    {
                        "tool": tool,
                        "family": fam,
                        "chain": "OUTPUT",
                        "destination": f"@{set_name}",
                        "set": set_name,
                        "domains": list(allowlist_domains),
                        "action": "ACCEPT",
                        "comment": domains_comment,
                        "args": [
                            tool,
                            "-A",
                            "OUTPUT",
                            "-m",
                            "set",
                            "--match-set",
                            set_name,
                            "dst",
                            "-j",
                            "ACCEPT",
                            "-m",
                            "comment",
                            "--comment",
                            domains_comment,
                        ],
                    }
                )
                nftables_rules.append(
                    {
                        "family": fam,
                        "chain": "output",
                        "destination": f"@{set_name}",
                        "set": set_name,
                        "domains": list(allowlist_domains),
                        "action": "accept",
                        "comment": domains_comment,
                        "statement": f"{nft_proto} daddr @{set_name} accept comment \"{domains_comment}\"",
                    }
                )

        _add_drop("0.0.0.0/0", "ipv4", "aios-allowlist-default-drop")
        _add_drop("::/0", "ipv6", "aios-allowlist-default-drop")
    elif mode == "logged":
        default_policy = "ACCEPT"
        for tool, fam, nft_proto in (("iptables", "ipv4", "ip"), ("ip6tables", "ipv6", "ip6")):
            iptables_rules.append(
                {
                    "tool": tool,
                    "family": fam,
                    "chain": "OUTPUT",
                    "destination": "0.0.0.0/0" if fam == "ipv4" else "::/0",
                    "action": "LOG",
                    "comment": "aios-logged-egress",
                    "args": [tool, "-A", "OUTPUT", "-j", "LOG", "--log-prefix", "AIOS_BOX_EGRESS: "],
                }
            )
            nftables_rules.append(
                {
                    "family": fam,
                    "chain": "output",
                    "destination": "0.0.0.0/0" if fam == "ipv4" else "::/0",
                    "action": "log",
                    "comment": "aios-logged-egress",
                    "statement": f"{nft_proto} daddr != {{}} log prefix \"AIOS_BOX_EGRESS: \" accept",
                }
            )
    elif mode == "egress_only":
        # Public internet egress allowed; loopback/metadata/link-local/(LAN when allow_lan=False) dropped above.
        default_policy = "ACCEPT"
    else:
        # open
        default_policy = "ACCEPT"

    return {
        "network_mode": mode,
        "allow_lan": bool(allow_lan),
        "allowlist": clean_allowlist,
        "default_policy": default_policy,
        "always_blocked_hosts": sorted(CLOUD_METADATA_HOSTS | LOOPBACK_HOSTS),
        "iptables": iptables_rules,
        "nftables": nftables_rules,
    }


def mark_egress_content_tainted(
    taint_tracker: Any,
    run_id: Optional[str],
    source_url: str,
    content: Any,
    *,
    agent_id: str = "root",
) -> dict[str, Any]:
    """Mark internet-fetched egress content as untrusted in ``aios.security.taint``.

    Accepts either a ``TaintTracker`` or a ``SecurityManager`` instance so that
    subsequent host-crossing sensitive sinks (e.g., ``wallet.send``, ``sh.run``,
    outside-workspace ``fs.write``) require explicit human approval.
    """
    tracker = getattr(taint_tracker, "taint", taint_tracker)
    scanner = getattr(taint_tracker, "scanner", None) or getattr(tracker, "_scanner", None) or PromptInjectionScanner()

    if isinstance(content, bytes):
        text = content.decode("utf-8", errors="replace")
    elif isinstance(content, str):
        text = content
    else:
        text = str(content)

    scan_res = scanner.scan(text)
    warnings = list(scan_res.get("warnings") or [])
    source = f"box.egress:{source_url}" if source_url else "box.egress"

    status = tracker.mark_tainted(
        agent_id=agent_id,
        run_id=run_id,
        source=source,
        warnings=warnings,
    )
    return {
        "tainted": bool(status.get("tainted", True)),
        "agent_id": status.get("agent_id", agent_id),
        "run_id": status.get("run_id", run_id),
        "source": source,
        "warnings": warnings,
        "findings": list(scan_res.get("findings") or []),
        "severity": str(scan_res.get("severity", "none")),
    }
