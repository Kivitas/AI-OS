from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import socket
import sqlite3
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field, model_validator

from aios.core.errors import NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import AuditEntry, utc_now_iso
from aios.kernel.fs_sandbox import safe_resolve_within
from aios.store.sqlite_store import SQLiteStore

DEFAULT_AGENT_CAPABILITIES: list[str] = [
    "memory.*",
    "bus.*",
    "browser.read",
    "browser.interact",
    "wallet.read",
    "wallet.sign",
    "wallet.send",
    "plugin.*",
    "llm.chat",
]

DEFAULT_DENIED_DOMAINS: list[str] = [
    "169.254.169.254",
    "metadata.google.internal",
]


class WalletPolicy(BaseModel):
    allowed_chains: list[str] = Field(default_factory=lambda: ["sim-eth", "sim-sol"])
    allowed_recipients: list[str] = Field(default_factory=lambda: ["*"])
    denied_recipients: list[str] = Field(default_factory=list)
    autonomous_tx_limit: dict[str, str] = Field(
        default_factory=lambda: {"sim-eth": "1.0", "sim-sol": "10.0"}
    )
    hard_tx_limit: dict[str, str] = Field(
        default_factory=lambda: {"sim-eth": "5.0", "sim-sol": "50.0"}
    )
    daily_limit: dict[str, str] = Field(
        default_factory=lambda: {"sim-eth": "10.0", "sim-sol": "100.0"}
    )


class AgentPolicy(BaseModel):
    agent_id: str
    capabilities: list[str] = Field(default_factory=lambda: ["*"])
    allowed_domains: list[str] = Field(default_factory=lambda: ["*"])
    denied_domains: list[str] = Field(
        default_factory=lambda: list(DEFAULT_DENIED_DOMAINS)
    )
    allowed_memory_namespaces: list[str] = Field(default_factory=lambda: ["*"])
    allowed_bus_topics: list[str] = Field(default_factory=lambda: ["*"])
    allow_private_network: bool = True
    workspace_dir: Optional[str] = None
    wallet: WalletPolicy = Field(default_factory=WalletPolicy)

    @model_validator(mode="before")
    @classmethod
    def _default_capabilities_by_agent(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        values = dict(data)
        if "capabilities" not in values or values["capabilities"] is None:
            agent_id = values.get("agent_id")
            if agent_id == "root":
                values["capabilities"] = ["*"]
            else:
                values["capabilities"] = list(DEFAULT_AGENT_CAPABILITIES)
        return values


def _match_recipient(address: str, pattern: str) -> bool:
    if address.startswith(("0x", "0X")) and pattern.startswith(("0x", "0X")):
        return fnmatch.fnmatchcase(address.lower(), pattern.lower())
    return fnmatch.fnmatchcase(address, pattern)


def _extract_host(url_or_host: str) -> str:
    raw = url_or_host.strip()
    if not raw:
        return ""
    if "://" in raw or raw.startswith("//"):
        parsed = urlparse(raw)
    else:
        parsed = urlparse(f"//{raw}")
    return (parsed.hostname or "").strip().lower()


def _is_private_or_loopback_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def _host_resolves_private(host: str) -> bool:
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return False
    if clean in {"localhost", "ip6-localhost", "ip6-loopback"} or clean.endswith(".localhost"):
        return True
    if _is_private_or_loopback_ip(clean):
        return True
    try:
        infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                ip_part = str(sockaddr[0]).split("%", 1)[0]
                if _is_private_or_loopback_ip(ip_part):
                    return True
    except OSError:
        # DNS resolution failure should not falsely classify public names as private
        pass
    return False


def _parse_decimal(value: str, field_name: str) -> Decimal:
    try:
        dec = Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise UsageError(
            f"Invalid decimal value for {field_name}: '{value}'",
            details={"field": field_name, "value": str(value)},
        ) from exc
    if not dec.is_finite() or dec < Decimal("0"):
        raise UsageError(
            f"{field_name} must be a non-negative finite number",
            details={"field": field_name, "value": str(value)},
        )
    return dec


def compute_audit_entry_hash(
    prev_hash: str,
    trace_id: str,
    agent_id: str,
    command: str,
    args_json: str,
    exit_code: int,
    timestamp: str,
) -> str:
    material = f"{prev_hash}|{trace_id}|{agent_id}|{command}|{args_json}|{exit_code}|{timestamp}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class PolicyEngine:
    """Evaluates capabilities, network/filesystem sandboxes, wallet spend tiers, and audit logs."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def _get_explicit_policy_row(self, agent_id: str) -> Optional[AgentPolicy]:
        row = self.store.fetchone(
            "SELECT policy_json FROM policies WHERE agent_id = ?",
            (agent_id,),
        )
        if row is None:
            return None
        data = json.loads(row["policy_json"])
        data["agent_id"] = agent_id
        return AgentPolicy.model_validate(data)

    def get_policy(self, agent_id: str) -> AgentPolicy:
        explicit = self._get_explicit_policy_row(agent_id)
        if explicit is not None:
            return explicit
        return AgentPolicy(agent_id=agent_id)

    def set_policy(self, policy: AgentPolicy) -> AgentPolicy:
        now = utc_now_iso()
        payload = policy.model_dump(mode="json")
        payload_json = json.dumps(payload)
        try:
            with self.store.transaction(immediate=True) as conn:
                agent_row = conn.execute(
                    "SELECT 1 FROM agents WHERE agent_id = ?",
                    (policy.agent_id,),
                ).fetchone()
                if agent_row is None:
                    raise NotFoundError(
                        f"Agent '{policy.agent_id}' not found",
                        details={"agent_id": policy.agent_id},
                    )
                conn.execute(
                    """
                    INSERT INTO policies (agent_id, policy_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(agent_id) DO UPDATE SET
                        policy_json = excluded.policy_json,
                        updated_at = excluded.updated_at
                    """,
                    (policy.agent_id, payload_json, now),
                )
        except sqlite3.IntegrityError as exc:
            raise NotFoundError(
                f"Agent '{policy.agent_id}' not found",
                details={"agent_id": policy.agent_id},
            ) from exc
        return self.get_policy(policy.agent_id)

    def has_capability(self, agent_id: str, capability: Optional[str]) -> bool:
        if capability is None or capability == "":
            return True
        policy = self.get_policy(agent_id)
        return any(
            fnmatch.fnmatchcase(capability, pattern)
            for pattern in policy.capabilities
        )

    def authorize(
        self,
        agent_id: str,
        capability: Optional[str],
        resource: Optional[str] = None,
    ) -> None:
        if not self.has_capability(agent_id, capability):
            raise PolicyDeniedError(
                f"Agent '{agent_id}' is not authorized for capability '{capability}'",
                details={
                    "agent_id": agent_id,
                    "capability": capability,
                    "resource": resource,
                },
            )

    def check_domain(self, agent_id: str, url_or_host: str) -> None:
        host = _extract_host(url_or_host)
        if not host:
            raise PolicyDeniedError(
                f"Invalid domain or URL '{url_or_host}'",
                details={"agent_id": agent_id, "target": url_or_host},
            )

        policy = self.get_policy(agent_id)
        for denied_pattern in policy.denied_domains:
            if fnmatch.fnmatchcase(host, denied_pattern.strip().lower()):
                raise PolicyDeniedError(
                    f"Domain '{host}' is denied by policy for agent '{agent_id}'",
                    details={
                        "agent_id": agent_id,
                        "host": host,
                        "matched_rule": denied_pattern,
                    },
                )

        if not policy.allow_private_network and _host_resolves_private(host):
            raise PolicyDeniedError(
                f"Private or loopback network host '{host}' is blocked by policy for agent '{agent_id}'",
                details={
                    "agent_id": agent_id,
                    "host": host,
                    "allow_private_network": False,
                },
            )

        if any(
            fnmatch.fnmatchcase(host, allowed_pattern.strip().lower())
            for allowed_pattern in policy.allowed_domains
        ):
            return

        raise PolicyDeniedError(
            f"Domain '{host}' is not in allowed_domains for agent '{agent_id}'",
            details={"agent_id": agent_id, "host": host},
        )

    def check_path(self, agent_id: str, path: str | Path) -> Path:
        policy = self.get_policy(agent_id)
        if not policy.workspace_dir:
            return Path(path).expanduser().resolve()

        return safe_resolve_within(Path(policy.workspace_dir), Path(path))

    def check_memory_namespace(self, agent_id: str, namespace: str) -> None:
        if agent_id == "root":
            return
        policy = self.get_policy(agent_id)
        for pattern in policy.allowed_memory_namespaces:
            expanded = pattern.replace("{agent_id}", agent_id)
            if fnmatch.fnmatchcase(namespace, expanded):
                return
        raise PolicyDeniedError(
            f"Agent '{agent_id}' is not authorized to access memory namespace '{namespace}'",
            details={"agent_id": agent_id, "namespace": namespace},
        )

    def check_bus_topic(self, agent_id: str, topic: str) -> None:
        if agent_id == "root":
            return
        policy = self.get_policy(agent_id)
        for pattern in policy.allowed_bus_topics:
            expanded = pattern.replace("{agent_id}", agent_id)
            if fnmatch.fnmatchcase(topic, expanded):
                return
        raise PolicyDeniedError(
            f"Agent '{agent_id}' is not authorized to access bus topic '{topic}'",
            details={"agent_id": agent_id, "topic": topic},
        )

    def evaluate_wallet_spend(
        self,
        agent_id: str,
        chain: str,
        to_addr: str,
        amount_human: str,
        rolling_24h_human: str,
    ) -> str:
        amount = _parse_decimal(amount_human, "amount_human")
        rolling_24h = _parse_decimal(rolling_24h_human, "rolling_24h_human")

        explicit = self._get_explicit_policy_row(agent_id)
        if agent_id == "root" and explicit is None:
            return "allow"

        policy = explicit if explicit is not None else AgentPolicy(agent_id=agent_id)
        wallet = policy.wallet

        if not any(fnmatch.fnmatchcase(chain, pat) for pat in wallet.allowed_chains):
            raise PolicyDeniedError(
                f"Chain '{chain}' is not allowed for agent '{agent_id}'",
                details={"agent_id": agent_id, "chain": chain},
            )

        for denied_pat in wallet.denied_recipients:
            if _match_recipient(to_addr, denied_pat):
                raise PolicyDeniedError(
                    f"Recipient '{to_addr}' is denied by policy for agent '{agent_id}'",
                    details={
                        "agent_id": agent_id,
                        "chain": chain,
                        "to_addr": to_addr,
                        "matched_rule": denied_pat,
                    },
                )

        if not any(
            _match_recipient(to_addr, allowed_pat)
            for allowed_pat in wallet.allowed_recipients
        ):
            raise PolicyDeniedError(
                f"Recipient '{to_addr}' is not in allowed_recipients for agent '{agent_id}'",
                details={
                    "agent_id": agent_id,
                    "chain": chain,
                    "to_addr": to_addr,
                },
            )

        hard_limit_raw = wallet.hard_tx_limit.get(chain)
        if hard_limit_raw is not None:
            hard_limit = _parse_decimal(hard_limit_raw, f"hard_tx_limit.{chain}")
            if amount > hard_limit:
                raise PolicyDeniedError(
                    f"Transaction amount {amount} exceeds hard_tx_limit {hard_limit} on '{chain}'",
                    details={
                        "agent_id": agent_id,
                        "chain": chain,
                        "amount": str(amount),
                        "hard_tx_limit": str(hard_limit),
                    },
                )

        daily_limit_raw = wallet.daily_limit.get(chain)
        if daily_limit_raw is not None:
            daily_limit = _parse_decimal(daily_limit_raw, f"daily_limit.{chain}")
            if (rolling_24h + amount) > daily_limit:
                raise PolicyDeniedError(
                    f"Rolling 24h spend {rolling_24h + amount} exceeds daily_limit {daily_limit} on '{chain}'",
                    details={
                        "agent_id": agent_id,
                        "chain": chain,
                        "amount": str(amount),
                        "rolling_24h": str(rolling_24h),
                        "daily_limit": str(daily_limit),
                    },
                )

        auto_limit_raw = wallet.autonomous_tx_limit.get(chain)
        if auto_limit_raw is not None:
            auto_limit = _parse_decimal(auto_limit_raw, f"autonomous_tx_limit.{chain}")
            if amount > auto_limit:
                return "require_approval"

        return "allow"

    def record_audit(self, entry: AuditEntry) -> None:
        with self.store.transaction(immediate=True) as conn:
            prev_row = conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = (
                str(prev_row["entry_hash"])
                if prev_row is not None and prev_row["entry_hash"]
                else "GENESIS"
            )
            entry_hash = compute_audit_entry_hash(
                prev_hash=prev_hash,
                trace_id=entry.trace_id,
                agent_id=entry.agent_id,
                command=entry.command,
                args_json=entry.args_json,
                exit_code=entry.exit_code,
                timestamp=entry.timestamp,
            )
            conn.execute(
                """
                INSERT INTO audit_log (
                    trace_id, agent_id, command, args_json, ok, exit_code, duration_ms, error_code, prev_hash, entry_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.trace_id,
                    entry.agent_id,
                    entry.command,
                    entry.args_json,
                    1 if entry.ok else 0,
                    entry.exit_code,
                    entry.duration_ms,
                    entry.error_code,
                    prev_hash,
                    entry_hash,
                    entry.timestamp,
                ),
            )

    def verify_audit_chain(self) -> dict[str, Any]:
        rows = self.store.fetchall(
            """
            SELECT id, trace_id, agent_id, command, args_json, exit_code, prev_hash, entry_hash, created_at
            FROM audit_log
            ORDER BY id ASC
            """
        )
        expected_prev = "GENESIS"
        checked = 0
        for row in rows:
            checked += 1
            row_id = row["id"]
            stored_prev = row["prev_hash"]
            stored_hash = row["entry_hash"]
            if stored_prev is None or stored_hash is None:
                return {"valid": False, "checked": checked, "broken_at_id": row_id}
            if stored_prev != expected_prev:
                return {"valid": False, "checked": checked, "broken_at_id": row_id}
            recomputed = compute_audit_entry_hash(
                prev_hash=stored_prev,
                trace_id=row["trace_id"],
                agent_id=row["agent_id"],
                command=row["command"],
                args_json=row["args_json"],
                exit_code=int(row["exit_code"]),
                timestamp=row["created_at"],
            )
            if stored_hash != recomputed:
                return {"valid": False, "checked": checked, "broken_at_id": row_id}
            expected_prev = stored_hash
        return {"valid": True, "checked": checked, "broken_at_id": None}

    def list_audit(
        self,
        agent_id: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        if agent_id is not None:
            rows = self.store.fetchall(
                """
                SELECT id, trace_id, agent_id, command, args_json, ok, exit_code, duration_ms, error_code, prev_hash, entry_hash, created_at
                FROM audit_log
                WHERE agent_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (agent_id, safe_limit),
            )
        else:
            rows = self.store.fetchall(
                """
                SELECT id, trace_id, agent_id, command, args_json, ok, exit_code, duration_ms, error_code, prev_hash, entry_hash, created_at
                FROM audit_log
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            )
        return [
            {
                "id": row["id"],
                "trace_id": row["trace_id"],
                "agent_id": row["agent_id"],
                "command": row["command"],
                "args_json": row["args_json"],
                "ok": bool(row["ok"]),
                "exit_code": row["exit_code"],
                "duration_ms": row["duration_ms"],
                "error_code": row["error_code"],
                "prev_hash": row["prev_hash"],
                "entry_hash": row["entry_hash"],
                "timestamp": row["created_at"],
            }
            for row in rows
        ]
