# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import sqlite3
from enum import Enum
from typing import Any, Optional, TYPE_CHECKING

from pydantic import BaseModel, Field

from aios.core.errors import (
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import AuditEntry, new_id, utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.security.taint import SENSITIVE_SINK_COMMANDS
from aios.store.sqlite_store import SQLiteStore

if TYPE_CHECKING:
    from aios.kernel.policy import PolicyEngine


class AccessProfile(str, Enum):
    """Layered access profiles separating in-box autonomy from host boundary gates."""

    OBSERVER = "observer"
    OPERATOR = "operator"
    AUTONOMOUS = "autonomous"
    ROOT = "root"


DEFAULT_ACCESS_PROFILE: AccessProfile = AccessProfile.AUTONOMOUS
VALID_ACCESS_PROFILES: frozenset[str] = frozenset(p.value for p in AccessProfile)
VALID_SCOPES: frozenset[str] = frozenset({"in_box", "boundary"})
VALID_INBOX_SOURCES: frozenset[str] = frozenset({"boundary", "task", "wallet"})

_PROFILE_RANK: dict[str, int] = {
    AccessProfile.OBSERVER.value: 0,
    AccessProfile.OPERATOR.value: 1,
    AccessProfile.AUTONOMOUS.value: 2,
    AccessProfile.ROOT.value: 3,
}

PROFILE_DESCRIPTIONS: dict[str, dict[str, Any]] = {
    AccessProfile.OBSERVER.value: {
        "name": AccessProfile.OBSERVER.value,
        "summary": "Read-only inside box; all mutating and host-crossing actions denied.",
        "in_box_write": False,
        "app_install": False,
        "host_boundary": "deny",
        "host_mounts": "deny",
    },
    AccessProfile.OPERATOR.value: {
        "name": AccessProfile.OPERATOR.value,
        "summary": "Full work inside box except app installation; asks approval for every host-crossing action.",
        "in_box_write": True,
        "app_install": False,
        "host_boundary": "ask",
        "host_mounts": "ask",
    },
    AccessProfile.AUTONOMOUS.value: {
        "name": AccessProfile.AUTONOMOUS.value,
        "summary": "Default profile: full access inside box (including app.install, sh.run, internet); asks approval only when crossing box boundary or hitting tainted sinks.",
        "in_box_write": True,
        "app_install": True,
        "host_boundary": "ask",
        "host_mounts": "ask",
    },
    AccessProfile.ROOT.value: {
        "name": AccessProfile.ROOT.value,
        "summary": "Full access including host mounts; asks approval only for wallet spend limits.",
        "in_box_write": True,
        "app_install": True,
        "host_boundary": "allow",
        "host_mounts": "allow",
    },
}

# Actions that install/modify installed apps (blocked for operator, allowed for autonomous/root)
APP_INSTALL_ACTIONS: frozenset[str] = frozenset(
    {
        "app.install",
        "app.uninstall",
        "app.upgrade",
        "pkg.install",
        "plugin.install",
    }
)

# Actions that spend funds (wallet spend limits apply even for root)
WALLET_SPEND_ACTIONS: frozenset[str] = frozenset(
    {
        "wallet.send",
        "wallet.spend",
        "wallet.erc20.transfer",
        "wallet.erc20.approve",
        "wallet.x402.pay",
    }
)

# Actions that inherently cross the box -> host boundary regardless of declared scope
BOUNDARY_ACTIONS: frozenset[str] = frozenset(
    WALLET_SPEND_ACTIONS
    | {
        "wallet.sign_message",
        "wallet.sign_typed",
        "wallet.sign",
        "wallet.export",
        "provider.add",
        "provider.set",
        "provider.rotate",
        "provider.rm",
        "provider.key.set",
        "host.mount",
        "box.mount",
        "security.backup",
        "security.restore",
        "security.taint.clear",
    }
)

# Read-only action suffixes/names allowed for observer inside a box
_READ_ONLY_ACTIONS: frozenset[str] = frozenset(
    {
        "fs.read",
        "fs.ls",
        "fs.stat",
        "fs.glob",
        "fs.grep",
        "fs.tree",
        "git.status",
        "git.diff",
        "git.log",
        "git.show",
        "box.ls",
        "box.inspect",
        "box.logs",
        "box.stats",
        "box.snapshots",
        "box.backends",
        "brain.ls",
        "brain.read",
        "brain.search",
        "brain.query",
        "brain.status",
        "browser.snapshot",
        "browser.extract",
        "browser.text",
        "browser.links",
        "browser.tables",
        "browser.article",
        "memory.get",
        "memory.list",
        "memory.search",
        "profile.ls",
        "profile.show",
        "profile.evaluate",
        "approval.inbox",
        "task.list",
        "task.show",
        "task.tree",
        "security.taint.status",
        "security.scan",
        "app.ls",
        "app.list",
        "app.status",
        "app.inspect",
    }
)

_READ_ONLY_SUFFIXES: tuple[str, ...] = (
    ".read",
    ".ls",
    ".list",
    ".show",
    ".inspect",
    ".status",
    ".search",
    ".logs",
    ".stats",
    ".snapshots",
    ".diff",
    ".log",
    ".stat",
    ".glob",
    ".grep",
    ".tree",
)

# Risky in-box mutating/execution actions that warrant a pre-action snapshot
_RISKY_IN_BOX_ACTIONS: frozenset[str] = frozenset(
    APP_INSTALL_ACTIONS
    | {
        "sh.run",
        "sh.spawn",
        "box.exec",
        "box.rm",
        "fs.rm",
        "fs.delete",
        "fs.move",
        "fs.write",
        "git.reset",
        "git.checkout",
        "git.clean",
        "git.rebase",
    }
)

PROFILE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS agent_profiles (
    agent_id TEXT PRIMARY KEY,
    profile TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS boundary_approvals (
    approval_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    tainted INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    decided_by TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_boundary_approvals_status
    ON boundary_approvals(status, created_at);

CREATE INDEX IF NOT EXISTS idx_boundary_approvals_agent
    ON boundary_approvals(agent_id, status);
"""


def ensure_profile_schema(conn: sqlite3.Connection) -> None:
    """Idempotently create access profile and boundary approval tables."""
    for stmt in PROFILE_SCHEMA_SQL.split(";"):
        sql = stmt.strip()
        if sql:
            conn.execute(sql)


def _normalize_profile(profile: str | AccessProfile) -> str:
    raw = profile.value if isinstance(profile, AccessProfile) else str(profile or "").strip().lower()
    if raw not in VALID_ACCESS_PROFILES:
        raise UsageError(
            f"Invalid access profile '{profile}'. Expected one of: {', '.join(sorted(VALID_ACCESS_PROFILES))}",
            details={"profile": str(profile), "valid_profiles": sorted(VALID_ACCESS_PROFILES)},
        )
    return raw


def _is_read_only_action(action: str) -> bool:
    clean = (action or "").strip().lower()
    if not clean:
        return False
    if clean in _READ_ONLY_ACTIONS:
        return True
    return any(clean.endswith(sfx) for sfx in _READ_ONLY_SUFFIXES)


def _is_boundary_action(action: str) -> bool:
    clean = (action or "").strip().lower()
    if clean in BOUNDARY_ACTIONS:
        return True
    if clean.startswith(("wallet.send", "wallet.sign", "wallet.erc20.", "wallet.x402.", "host.")):
        return True
    return False


def _is_wallet_spend_action(action: str) -> bool:
    clean = (action or "").strip().lower()
    return clean in WALLET_SPEND_ACTIONS or clean.startswith("wallet.spend")


def _is_app_install_action(action: str) -> bool:
    clean = (action or "").strip().lower()
    return clean in APP_INSTALL_ACTIONS


def _is_risky_action(action: str, scope: str, tainted: bool, has_host_mount: bool) -> bool:
    if scope == "boundary" or tainted or has_host_mount:
        return True
    clean = (action or "").strip().lower()
    if clean in _RISKY_IN_BOX_ACTIONS:
        return True
    return not _is_read_only_action(clean)


def _emit_bus_event(bus: Any, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
    if bus is None:
        return
    pub = getattr(bus, "publish", None)
    if callable(pub):
        try:
            pub(topic=topic, agent_id=agent_id, payload=payload)
        except Exception:
            pass


def _record_audit(
    policy: Any,
    command: str,
    agent_id: str,
    args: dict[str, Any],
    *,
    ok: bool = True,
    exit_code: int = 0,
    error_code: Optional[str] = None,
) -> None:
    if policy is None:
        return
    recorder = getattr(policy, "record_audit", None)
    if not callable(recorder):
        return
    try:
        entry = AuditEntry(
            trace_id=new_id("tr"),
            agent_id=agent_id,
            command=command,
            args_json=json.dumps(args, sort_keys=True, default=str),
            ok=ok,
            exit_code=exit_code,
            duration_ms=0.0,
            error_code=error_code,
            timestamp=utc_now_iso(),
        )
        recorder(entry)
    except Exception:
        pass


class ProfileManager:
    """Manages agent access profiles, boundary gate evaluation, and pre-risk box snapshots."""

    def __init__(
        self,
        store: SQLiteStore,
        policy: Optional[PolicyEngine] = None,
        bus: Any = None,
    ) -> None:
        self.store = store
        self.policy = policy
        self.bus = bus
        with self.store.transaction(immediate=True) as conn:
            ensure_profile_schema(conn)

    def get_profile(self, agent_id: str) -> str:
        """Return effective access profile for agent_id ('root' for root, 'autonomous' default)."""
        clean_agent = (agent_id or "").strip()
        if not clean_agent:
            raise UsageError("agent_id must be a non-empty string")
        row = self.store.fetchone(
            "SELECT profile FROM agent_profiles WHERE agent_id = ?",
            (clean_agent,),
        )
        if row is not None and str(row["profile"]) in VALID_ACCESS_PROFILES:
            return str(row["profile"])
        if clean_agent == "root":
            return AccessProfile.ROOT.value
        return DEFAULT_ACCESS_PROFILE.value

    def get_profile_record(self, agent_id: str) -> dict[str, Any]:
        """Return detailed profile record including default status and metadata."""
        clean_agent = (agent_id or "").strip()
        if not clean_agent:
            raise UsageError("agent_id must be a non-empty string")
        row = self.store.fetchone(
            "SELECT agent_id, profile, updated_by, updated_at FROM agent_profiles WHERE agent_id = ?",
            (clean_agent,),
        )
        if row is not None and str(row["profile"]) in VALID_ACCESS_PROFILES:
            prof = str(row["profile"])
            return {
                "agent_id": clean_agent,
                "profile": prof,
                "is_default": False,
                "updated_by": str(row["updated_by"]),
                "updated_at": str(row["updated_at"]),
                "spec": dict(PROFILE_DESCRIPTIONS[prof]),
            }
        default_prof = AccessProfile.ROOT.value if clean_agent == "root" else DEFAULT_ACCESS_PROFILE.value
        return {
            "agent_id": clean_agent,
            "profile": default_prof,
            "is_default": True,
            "updated_by": "system",
            "updated_at": None,
            "spec": dict(PROFILE_DESCRIPTIONS[default_prof]),
        }

    def list_profiles(
        self,
        caller_agent: str = "root",
        agent_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """List profile definitions and persisted agent profile assignments (tenant-scoped)."""
        clean_caller = (caller_agent or "root").strip() or "root"
        if clean_caller != "root":
            if agent_id is not None and agent_id.strip() != clean_caller:
                raise PolicyDeniedError(
                    f"Non-root agent '{clean_caller}' cannot inspect profile assignments for '{agent_id}'.",
                    details={"caller": clean_caller, "agent_id": agent_id},
                )
            rows = self.store.fetchall(
                "SELECT agent_id, profile, updated_by, updated_at FROM agent_profiles WHERE agent_id = ? ORDER BY agent_id ASC",
                (clean_caller,),
            )
        elif agent_id is not None and agent_id.strip():
            rows = self.store.fetchall(
                "SELECT agent_id, profile, updated_by, updated_at FROM agent_profiles WHERE agent_id = ? ORDER BY agent_id ASC",
                (agent_id.strip(),),
            )
        else:
            rows = self.store.fetchall(
                "SELECT agent_id, profile, updated_by, updated_at FROM agent_profiles ORDER BY agent_id ASC"
            )

        assignments = [
            {
                "agent_id": str(r["agent_id"]),
                "profile": str(r["profile"]),
                "updated_by": str(r["updated_by"]),
                "updated_at": str(r["updated_at"]),
            }
            for r in rows
        ]
        return {
            "default_profile": DEFAULT_ACCESS_PROFILE.value,
            "profiles": [dict(PROFILE_DESCRIPTIONS[p.value]) for p in AccessProfile],
            "assignments": assignments,
            "count": len(assignments),
        }

    def set_profile(
        self,
        caller_agent: str,
        target_agent: str,
        profile: str | AccessProfile,
    ) -> dict[str, Any]:
        """Assign an access profile to target_agent.

        Only root may escalate any agent to 'root', escalate above an agent's current
        profile, or modify another agent's profile.
        """
        clean_caller = (caller_agent or "").strip()
        clean_target = (target_agent or "").strip()
        if not clean_caller:
            raise UsageError("caller_agent must be a non-empty string")
        if not clean_target:
            raise UsageError("target_agent must be a non-empty string")
        norm_profile = _normalize_profile(profile)

        if clean_caller != "root":
            if clean_target != clean_caller:
                raise PolicyDeniedError(
                    f"Non-root agent '{clean_caller}' cannot change access profile for '{clean_target}'.",
                    details={
                        "caller": clean_caller,
                        "target_agent": clean_target,
                        "profile": norm_profile,
                    },
                )
            if norm_profile == AccessProfile.ROOT.value:
                raise PolicyDeniedError(
                    f"Non-root agent '{clean_caller}' cannot escalate to 'root' access profile.",
                    details={
                        "caller": clean_caller,
                        "target_agent": clean_target,
                        "profile": norm_profile,
                    },
                )
            current = self.get_profile(clean_target)
            if _PROFILE_RANK[norm_profile] > _PROFILE_RANK[current]:
                raise PolicyDeniedError(
                    f"Non-root agent '{clean_caller}' cannot self-escalate from '{current}' to '{norm_profile}'.",
                    details={
                        "caller": clean_caller,
                        "current_profile": current,
                        "requested_profile": norm_profile,
                    },
                )

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO agent_profiles (agent_id, profile, updated_by, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    profile = excluded.profile,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (clean_target, norm_profile, clean_caller, now),
            )

        record = self.get_profile_record(clean_target)
        _record_audit(
            self.policy,
            "profile.set",
            clean_caller,
            {"target_agent": clean_target, "profile": norm_profile},
        )
        _emit_bus_event(
            self.bus,
            "security.profile.updated",
            clean_caller,
            {
                "agent_id": clean_target,
                "profile": norm_profile,
                "updated_by": clean_caller,
                "updated_at": now,
            },
        )
        return record

    def evaluate_action(
        self,
        agent_id: str,
        action: str,
        scope: str = "in_box",
        tainted: bool = False,
        has_host_mount: bool = False,
    ) -> dict[str, Any]:
        """Evaluate whether an action is allowed, requires approval, or is denied."""
        clean_agent = (agent_id or "").strip()
        clean_action = (action or "").strip()
        if not clean_agent:
            raise UsageError("agent_id must be a non-empty string")
        if not clean_action:
            raise UsageError("action must be a non-empty string")
        clean_scope = (scope or "in_box").strip().lower()
        if clean_scope not in VALID_SCOPES:
            raise UsageError(
                f"Invalid scope '{scope}'. Expected 'in_box' or 'boundary'.",
                details={"scope": scope},
            )

        profile = self.get_profile(clean_agent)
        crosses_boundary = (
            clean_scope == "boundary"
            or bool(has_host_mount)
            or _is_boundary_action(clean_action)
        )
        effective_scope = "boundary" if crosses_boundary else "in_box"
        is_tainted = bool(tainted)
        is_sensitive_sink = (
            clean_action.lower() in SENSITIVE_SINK_COMMANDS
            or crosses_boundary
        )

        decision: str
        reason: str
        requires_snapshot = False

        if profile == AccessProfile.OBSERVER.value:
            if crosses_boundary or has_host_mount:
                decision = "deny"
                reason = "Observer profile denies all host-crossing and boundary actions."
            elif _is_read_only_action(clean_action):
                decision = "allow"
                reason = "Observer profile allows read-only actions inside the box."
            else:
                decision = "deny"
                reason = f"Observer profile is read-only inside the box; '{clean_action}' is denied."

        elif profile == AccessProfile.OPERATOR.value:
            if has_host_mount:
                decision = "ask"
                reason = "Operator profile requires approval for host mounts."
                requires_snapshot = True
            elif crosses_boundary:
                decision = "ask"
                reason = f"Operator profile requires approval for host-crossing action '{clean_action}'."
                requires_snapshot = True
            elif _is_app_install_action(clean_action):
                decision = "deny"
                reason = f"Operator profile does not permit app installation ('{clean_action}')."
            elif is_tainted and is_sensitive_sink:
                decision = "ask"
                reason = f"Tainted session requires approval before executing sensitive sink '{clean_action}'."
                requires_snapshot = True
            else:
                decision = "allow"
                reason = f"Operator profile allows in-box action '{clean_action}'."
                requires_snapshot = _is_risky_action(clean_action, effective_scope, is_tainted, has_host_mount)

        elif profile == AccessProfile.AUTONOMOUS.value:
            if has_host_mount:
                decision = "ask"
                reason = "Autonomous profile requires approval before mounting host paths."
                requires_snapshot = True
            elif crosses_boundary:
                decision = "ask"
                reason = f"Autonomous profile requires approval when crossing the box boundary ('{clean_action}')."
                requires_snapshot = True
            elif is_tainted and is_sensitive_sink:
                decision = "ask"
                reason = f"Tainted session requires approval before invoking sensitive sink '{clean_action}'."
                requires_snapshot = True
            else:
                decision = "allow"
                reason = f"Autonomous profile allows full in-box access for '{clean_action}'."
                requires_snapshot = _is_risky_action(clean_action, effective_scope, is_tainted, has_host_mount)

        else:  # AccessProfile.ROOT
            if _is_wallet_spend_action(clean_action):
                decision = "ask"
                reason = f"Root profile enforces wallet spend limit approval for '{clean_action}'."
                requires_snapshot = True
            else:
                decision = "allow"
                reason = f"Root profile allows '{clean_action}'."
                requires_snapshot = _is_risky_action(clean_action, effective_scope, is_tainted, has_host_mount)

        return {
            "decision": decision,
            "profile": profile,
            "agent_id": clean_agent,
            "action": clean_action,
            "scope": effective_scope,
            "tainted": is_tainted,
            "has_host_mount": bool(has_host_mount),
            "reason": reason,
            "requires_snapshot": bool(requires_snapshot),
        }

    def snapshot_before_risk(
        self,
        ctx: Any,
        agent_id: str,
        box_id: str,
        reason: str,
    ) -> dict[str, Any]:
        """Capture a pre-action box snapshot before a risky operation for one-click recovery."""
        clean_agent = (agent_id or "").strip()
        clean_box = (box_id or "").strip()
        clean_reason = (reason or "").strip() or "pre-risk operation"
        if not clean_agent:
            raise UsageError("agent_id must be a non-empty string")
        if not clean_box:
            raise UsageError("box_id must be a non-empty string")

        boxes = getattr(ctx, "boxes", None)
        if boxes is None or not callable(getattr(boxes, "snapshot_box", None)):
            raise UsageError(
                "BoxManager is not available on kernel context to capture a pre-risk snapshot.",
                details={"box_id": clean_box},
            )

        label = f"pre-risk: {clean_reason}"[:120]
        snap_info = boxes.snapshot_box(
            clean_box,
            label=label,
            caller_agent=clean_agent,
        )
        bus = self.bus if self.bus is not None else getattr(ctx, "bus", None)
        _emit_bus_event(
            bus,
            "security.snapshot_before_risk",
            clean_agent,
            {
                "box_id": clean_box,
                "snap_id": snap_info.get("snap_id"),
                "label": label,
                "reason": clean_reason,
            },
        )
        return {
            "snap_id": snap_info.get("snap_id"),
            "box_id": clean_box,
            "agent_id": clean_agent,
            "label": label,
            "reason": clean_reason,
            "recoverable": True,
            "snapshot": snap_info,
        }


class ApprovalInbox:
    """Unified approval inbox aggregating boundary, task delegation, and wallet approvals."""

    def __init__(
        self,
        store: SQLiteStore,
        *,
        delegation: Any = None,
        wallet: Any = None,
        bus: Any = None,
        policy: Optional[PolicyEngine] = None,
    ) -> None:
        self.store = store
        self.delegation = delegation
        self.wallet = wallet
        self.bus = bus
        self.policy = policy
        with self.store.transaction(immediate=True) as conn:
            ensure_profile_schema(conn)

    def _safe_fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        try:
            return self.store.fetchall(sql, params)
        except sqlite3.OperationalError:
            return []

    def _safe_fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> Optional[sqlite3.Row]:
        try:
            return self.store.fetchone(sql, params)
        except sqlite3.OperationalError:
            return None

    def request_boundary_approval(
        self,
        agent_id: str,
        action: str,
        target: str = "",
        reason: str = "",
        tainted: bool = False,
    ) -> dict[str, Any]:
        """Create a pending boundary approval request in the unified inbox."""
        clean_agent = (agent_id or "").strip()
        clean_action = (action or "").strip()
        if not clean_agent:
            raise UsageError("agent_id must be a non-empty string")
        if not clean_action:
            raise UsageError("action must be a non-empty string")

        approval_id = new_id("bap")
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO boundary_approvals (
                    approval_id, agent_id, action, target, reason, tainted,
                    status, decided_by, created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL, ?, NULL)
                """,
                (
                    approval_id,
                    clean_agent,
                    clean_action,
                    (target or "").strip(),
                    (reason or "").strip(),
                    1 if tainted else 0,
                    now,
                ),
            )

        record = {
            "approval_id": approval_id,
            "item_id": approval_id,
            "source": "boundary",
            "agent_id": clean_agent,
            "action": clean_action,
            "target": (target or "").strip(),
            "reason": (reason or "").strip(),
            "tainted": bool(tainted),
            "status": "pending",
            "decided_by": None,
            "created_at": now,
            "decided_at": None,
        }
        _emit_bus_event(self.bus, "security.approval.requested", clean_agent, record)
        return record

    def list_pending(
        self,
        caller_agent: str = "root",
        *,
        source: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """List all pending approvals across boundary, task delegation, and wallet subsystems."""
        clean_caller = (caller_agent or "root").strip() or "root"
        clean_source = source.strip().lower() if isinstance(source, str) and source.strip() else None
        if clean_source is not None and clean_source not in VALID_INBOX_SOURCES:
            raise UsageError(
                f"Invalid inbox source '{source}'. Expected one of: {', '.join(sorted(VALID_INBOX_SOURCES))}",
                details={"source": source},
            )

        filter_agent = agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None
        if clean_caller != "root":
            if filter_agent is not None and filter_agent != clean_caller:
                raise PolicyDeniedError(
                    f"Non-root agent '{clean_caller}' cannot view approval inbox items for '{filter_agent}'.",
                    details={"caller": clean_caller, "agent_id": filter_agent},
                )
            filter_agent = clean_caller

        items: list[dict[str, Any]] = []

        # (a) Boundary approvals
        if clean_source in (None, "boundary"):
            if filter_agent is not None:
                b_rows = self._safe_fetchall(
                    """
                    SELECT approval_id, agent_id, action, target, reason, tainted,
                           status, decided_by, created_at, decided_at
                    FROM boundary_approvals
                    WHERE status = 'pending' AND agent_id = ?
                    ORDER BY created_at DESC
                    """,
                    (filter_agent,),
                )
            else:
                b_rows = self._safe_fetchall(
                    """
                    SELECT approval_id, agent_id, action, target, reason, tainted,
                           status, decided_by, created_at, decided_at
                    FROM boundary_approvals
                    WHERE status = 'pending'
                    ORDER BY created_at DESC
                    """
                )
            for r in b_rows:
                items.append(
                    {
                        "item_id": str(r["approval_id"]),
                        "source": "boundary",
                        "agent_id": str(r["agent_id"]),
                        "action": str(r["action"]),
                        "target": str(r["target"] or ""),
                        "reason": str(r["reason"] or ""),
                        "tainted": bool(r["tainted"]),
                        "status": str(r["status"]),
                        "created_at": str(r["created_at"]),
                        "details": {
                            "approval_id": str(r["approval_id"]),
                            "decided_by": r["decided_by"],
                            "decided_at": r["decided_at"],
                        },
                    }
                )

        # (b) Delegation tasks awaiting approval
        if clean_source in (None, "task"):
            if filter_agent is not None:
                t_rows = self._safe_fetchall(
                    """
                    SELECT task_id, goal, created_by, assignee_agent, status,
                           approval_prompt, budget_usd, spent_usd, created_at, updated_at
                    FROM tasks
                    WHERE status = 'awaiting_approval'
                      AND (created_by = ? OR assignee_agent = ?)
                    ORDER BY updated_at DESC, created_at DESC
                    """,
                    (filter_agent, filter_agent),
                )
            else:
                t_rows = self._safe_fetchall(
                    """
                    SELECT task_id, goal, created_by, assignee_agent, status,
                           approval_prompt, budget_usd, spent_usd, created_at, updated_at
                    FROM tasks
                    WHERE status = 'awaiting_approval'
                    ORDER BY updated_at DESC, created_at DESC
                    """
                )
            for r in t_rows:
                req_agent = str(r["assignee_agent"] or r["created_by"])
                items.append(
                    {
                        "item_id": str(r["task_id"]),
                        "source": "task",
                        "agent_id": req_agent,
                        "action": "task.approval",
                        "target": str(r["goal"] or ""),
                        "reason": str(r["approval_prompt"] or ""),
                        "tainted": False,
                        "status": str(r["status"]),
                        "created_at": str(r["created_at"]),
                        "details": {
                            "task_id": str(r["task_id"]),
                            "created_by": str(r["created_by"]),
                            "assignee_agent": r["assignee_agent"],
                            "budget_usd": r["budget_usd"],
                            "spent_usd": r["spent_usd"],
                            "updated_at": str(r["updated_at"]),
                        },
                    }
                )

        # (c) Wallet pending approval requests
        if clean_source in (None, "wallet"):
            if filter_agent is not None:
                w_rows = self._safe_fetchall(
                    """
                    SELECT approval_id, agent_id, action, chain, from_addr, to_addr,
                           amount_base, payload_json, status, reason, created_at
                    FROM approvals
                    WHERE status = 'pending' AND agent_id = ?
                    ORDER BY created_at DESC
                    """,
                    (filter_agent,),
                )
            else:
                w_rows = self._safe_fetchall(
                    """
                    SELECT approval_id, agent_id, action, chain, from_addr, to_addr,
                           amount_base, payload_json, status, reason, created_at
                    FROM approvals
                    WHERE status = 'pending'
                    ORDER BY created_at DESC
                    """
                )
            for r in w_rows:
                payload = json.loads(r["payload_json"] or "{}") if r["payload_json"] else {}
                amount_str = str(payload.get("amount") or r["amount_base"])
                items.append(
                    {
                        "item_id": str(r["approval_id"]),
                        "source": "wallet",
                        "agent_id": str(r["agent_id"]),
                        "action": f"wallet.{r['action']}",
                        "target": f"{r['to_addr']} ({amount_str} {r['chain']})",
                        "reason": str(r["reason"] or payload.get("memo") or ""),
                        "tainted": False,
                        "status": str(r["status"]),
                        "created_at": str(r["created_at"]),
                        "details": {
                            "approval_id": str(r["approval_id"]),
                            "chain": str(r["chain"]),
                            "from_addr": str(r["from_addr"]),
                            "to_addr": str(r["to_addr"]),
                            "amount": amount_str,
                            "amount_base": str(r["amount_base"]),
                        },
                    }
                )

        items.sort(key=lambda x: str(x.get("created_at") or ""), reverse=True)
        return items

    def decide(
        self,
        caller_agent: str,
        item_id: str,
        decision: str = "approve",
        reason: str = "",
    ) -> dict[str, Any]:
        """Route an approve/reject decision to the owning subsystem with anti-self-approval."""
        clean_caller = (caller_agent or "").strip()
        clean_item = (item_id or "").strip()
        clean_decision = (decision or "").strip().lower()
        clean_reason = (reason or "").strip()

        if not clean_caller:
            raise UsageError("caller_agent must be a non-empty string")
        if not clean_item:
            raise UsageError("item_id must be a non-empty string")
        if clean_decision not in ("approve", "reject"):
            raise UsageError(
                f"Invalid decision '{decision}'. Expected 'approve' or 'reject'.",
                details={"decision": decision},
            )

        # 1. Check boundary_approvals
        b_row = self._safe_fetchone(
            "SELECT * FROM boundary_approvals WHERE approval_id = ?",
            (clean_item,),
        )
        if b_row is not None:
            return self._decide_boundary(b_row, clean_caller, clean_decision, clean_reason)

        # 2. Check delegation tasks
        t_row = self._safe_fetchone(
            "SELECT * FROM tasks WHERE task_id = ?",
            (clean_item,),
        )
        if t_row is not None:
            return self._decide_task(t_row, clean_caller, clean_decision, clean_reason)

        # 3. Check wallet approvals
        w_row = self._safe_fetchone(
            "SELECT * FROM approvals WHERE approval_id = ?",
            (clean_item,),
        )
        if w_row is not None:
            return self._decide_wallet(w_row, clean_caller, clean_decision, clean_reason)

        raise NotFoundError(
            f"Approval item '{clean_item}' not found in boundary, task, or wallet approvals.",
            details={"item_id": clean_item},
        )

    def _decide_boundary(
        self,
        row: sqlite3.Row,
        caller_agent: str,
        decision: str,
        reason: str,
    ) -> dict[str, Any]:
        item_id = str(row["approval_id"])
        requester = str(row["agent_id"])

        if caller_agent != "root":
            if caller_agent == requester:
                raise PolicyDeniedError(
                    f"Agent '{caller_agent}' cannot self-approve boundary request '{item_id}'.",
                    details={"item_id": item_id, "caller": caller_agent, "requester": requester},
                )
            raise PolicyDeniedError(
                f"Only 'root' is authorized to decide boundary approval '{item_id}'.",
                details={"item_id": item_id, "caller": caller_agent, "requester": requester},
            )

        if str(row["status"]) != "pending":
            raise ConflictError(
                f"Boundary approval '{item_id}' is already '{row['status']}'.",
                details={"item_id": item_id, "status": str(row["status"])},
            )

        new_status = "approved" if decision == "approve" else "rejected"
        now = utc_now_iso()
        eff_reason = reason if reason else str(row["reason"] or "")

        with self.store.transaction(immediate=True) as conn:
            cur = conn.execute(
                """
                UPDATE boundary_approvals
                SET status = ?, reason = ?, decided_by = ?, decided_at = ?
                WHERE approval_id = ? AND status = 'pending'
                """,
                (new_status, eff_reason, caller_agent, now, item_id),
            )
            if cur.rowcount != 1:
                raise ConflictError(
                    f"Boundary approval '{item_id}' was already decided.",
                    details={"item_id": item_id},
                )

        result = {
            "item_id": item_id,
            "source": "boundary",
            "decision": decision,
            "status": new_status,
            "decided_by": caller_agent,
            "decided_at": now,
            "reason": eff_reason,
            "agent_id": requester,
            "action": str(row["action"]),
            "target": str(row["target"] or ""),
        }
        _record_audit(self.policy, "approval.decide", caller_agent, {"item_id": item_id, "source": "boundary", "decision": decision})
        _emit_bus_event(self.bus, "security.approval.decided", caller_agent, result)
        return result

    def _decide_task(
        self,
        row: sqlite3.Row,
        caller_agent: str,
        decision: str,
        reason: str,
    ) -> dict[str, Any]:
        task_id = str(row["task_id"])
        created_by = str(row["created_by"])
        assignee = str(row["assignee_agent"]) if row["assignee_agent"] is not None else None
        status = str(row["status"])

        if caller_agent != "root":
            # Block self-approval (assignee approving own task, or creator self-approving unassigned task)
            if assignee is not None and caller_agent == assignee:
                raise PolicyDeniedError(
                    f"Agent '{caller_agent}' cannot self-approve task '{task_id}'.",
                    details={"item_id": task_id, "caller": caller_agent, "assignee_agent": assignee},
                )
            if assignee is None and caller_agent == created_by:
                raise PolicyDeniedError(
                    f"Agent '{caller_agent}' cannot self-approve task '{task_id}'.",
                    details={"item_id": task_id, "caller": caller_agent, "created_by": created_by},
                )
            if caller_agent != created_by:
                raise PolicyDeniedError(
                    f"Agent '{caller_agent}' is not authorized to decide task '{task_id}'.",
                    details={"item_id": task_id, "caller": caller_agent, "created_by": created_by},
                )

        if status not in ("awaiting_approval", "review"):
            raise ConflictError(
                f"Task '{task_id}' is not awaiting approval (status='{status}').",
                details={"item_id": task_id, "status": status},
            )

        if self.delegation is not None and callable(getattr(self.delegation, "approve_task", None)):
            task_result = self.delegation.approve_task(
                task_id=task_id,
                decision=decision,
                note=reason,
                decided_by=caller_agent,
            )
            new_status = str(task_result.get("status", ""))
        else:
            if decision == "approve":
                new_status = "done" if status == "review" else ("assigned" if assignee else "queued")
                error_text = None
            else:
                new_status = "cancelled"
                error_text = reason or "Rejected via approval inbox"
            now = utc_now_iso()
            with self.store.transaction(immediate=True) as conn:
                cur = conn.execute(
                    """
                    UPDATE tasks
                    SET status = ?, approval_prompt = NULL, error_text = ?, updated_at = ?
                    WHERE task_id = ? AND status IN ('awaiting_approval', 'review')
                    """,
                    (new_status, error_text, now, task_id),
                )
                if cur.rowcount != 1:
                    raise ConflictError(
                        f"Task '{task_id}' was already decided.",
                        details={"item_id": task_id},
                    )
            task_result = {
                "task_id": task_id,
                "status": new_status,
                "error_text": error_text,
            }

        result = {
            "item_id": task_id,
            "source": "task",
            "decision": decision,
            "status": new_status,
            "decided_by": caller_agent,
            "reason": reason,
            "result": task_result,
        }
        _record_audit(self.policy, "approval.decide", caller_agent, {"item_id": task_id, "source": "task", "decision": decision})
        _emit_bus_event(self.bus, "security.approval.decided", caller_agent, {"item_id": task_id, "source": "task", "decision": decision, "status": new_status})
        return result

    def _decide_wallet(
        self,
        row: sqlite3.Row,
        caller_agent: str,
        decision: str,
        reason: str,
    ) -> dict[str, Any]:
        approval_id = str(row["approval_id"])
        requester = str(row["agent_id"])

        if caller_agent != "root":
            if caller_agent == requester:
                raise PolicyDeniedError(
                    f"Agent '{caller_agent}' cannot self-approve wallet request '{approval_id}'.",
                    details={"item_id": approval_id, "caller": caller_agent, "requester": requester},
                )
            raise PolicyDeniedError(
                f"Only 'root' is authorized to decide wallet approval '{approval_id}'.",
                details={"item_id": approval_id, "caller": caller_agent, "requester": requester},
            )

        if str(row["status"]) != "pending":
            raise ConflictError(
                f"Wallet approval '{approval_id}' is already '{row['status']}'.",
                details={"item_id": approval_id, "status": str(row["status"])},
            )

        if self.wallet is not None:
            if decision == "approve":
                wallet_res = self.wallet.approve_request(
                    approval_id,
                    approver_agent_id=caller_agent,
                )
                new_status = "approved"
            else:
                rej = self.wallet.reject_request(
                    approval_id,
                    reason=reason,
                    approver_agent_id=caller_agent,
                )
                wallet_res = rej.model_dump(mode="json") if hasattr(rej, "model_dump") else rej
                new_status = "rejected"
        else:
            if decision == "approve":
                raise UsageError(
                    "WalletService is required to execute an approved wallet transaction.",
                    details={"item_id": approval_id},
                )
            now = utc_now_iso()
            with self.store.transaction(immediate=True) as conn:
                cur = conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'rejected', reason = ?, decided_by = ?, decided_at = ?
                    WHERE approval_id = ? AND status IN ('pending')
                    """,
                    (reason or None, caller_agent, now, approval_id),
                )
                if cur.rowcount != 1:
                    raise ConflictError(
                        f"Wallet approval '{approval_id}' was already decided.",
                        details={"item_id": approval_id},
                    )
            new_status = "rejected"
            wallet_res = {
                "approval_id": approval_id,
                "status": "rejected",
                "decided_by": caller_agent,
                "decided_at": now,
            }

        result = {
            "item_id": approval_id,
            "source": "wallet",
            "decision": decision,
            "status": new_status,
            "decided_by": caller_agent,
            "reason": reason,
            "result": wallet_res,
        }
        _record_audit(self.policy, "approval.decide", caller_agent, {"item_id": approval_id, "source": "wallet", "decision": decision})
        _emit_bus_event(self.bus, "security.approval.decided", caller_agent, {"item_id": approval_id, "source": "wallet", "decision": decision, "status": new_status})
        return result


# ---------------------------------------------------------------------------
# Pydantic argument models for kernel commands
# ---------------------------------------------------------------------------


class ProfileListArgs(BaseModel):
    agent_id: Optional[str] = Field(
        default=None,
        description="Optional agent ID filter (root only for other agents).",
    )


class ProfileShowArgs(BaseModel):
    agent_id: Optional[str] = Field(
        default=None,
        description="Agent ID to inspect (defaults to calling agent).",
    )


class ProfileSetArgs(BaseModel):
    agent_id: str = Field(..., min_length=1, description="Target agent ID.")
    profile: str = Field(
        ...,
        min_length=1,
        description="Access profile: observer, operator, autonomous, or root.",
    )


class ProfileEvaluateArgs(BaseModel):
    action: str = Field(..., min_length=1, description="Action or command name to evaluate.")
    agent_id: Optional[str] = Field(
        default=None,
        description="Agent ID to evaluate (defaults to calling agent).",
    )
    scope: str = Field(
        default="in_box",
        description="Execution scope: 'in_box' or 'boundary'.",
    )
    tainted: bool = Field(
        default=False,
        description="Whether the session is currently tainted by untrusted content.",
    )
    has_host_mount: bool = Field(
        default=False,
        description="Whether the action involves a host filesystem mount.",
    )


class ApprovalInboxArgs(BaseModel):
    source: Optional[str] = Field(
        default=None,
        description="Optional source filter: boundary, task, or wallet.",
    )
    agent_id: Optional[str] = Field(
        default=None,
        description="Optional agent ID filter (root only for other agents).",
    )


class ApprovalRequestArgs(BaseModel):
    action: str = Field(..., min_length=1, description="Boundary action requesting approval.")
    target: str = Field(default="", description="Target resource, mount, or endpoint.")
    reason: str = Field(default="", description="Human-readable justification for approval.")
    tainted: bool = Field(default=False, description="Whether the requesting session is tainted.")
    agent_id: Optional[str] = Field(
        default=None,
        description="Requesting agent ID (defaults to caller; non-root cannot impersonate others).",
    )


class ApprovalDecideArgs(BaseModel):
    item_id: str = Field(..., min_length=1, description="Approval or task ID from the unified inbox.")
    decision: str = Field(..., min_length=1, description="Decision: 'approve' or 'reject'.")
    reason: str = Field(default="", description="Optional decision note or rejection reason.")


# ---------------------------------------------------------------------------
# Command registration
# ---------------------------------------------------------------------------


def _get_profile_manager(ctx: Any) -> ProfileManager:
    mgr = getattr(ctx, "profiles", None)
    if isinstance(mgr, ProfileManager):
        return mgr
    store = getattr(ctx, "store", None)
    if store is None:
        raise UsageError("SQLiteStore is not available on kernel context.")
    mgr = ProfileManager(
        store=store,
        policy=getattr(ctx, "policy", None),
        bus=getattr(ctx, "bus", None),
    )
    try:
        setattr(ctx, "profiles", mgr)
    except Exception:
        pass
    return mgr


def _get_approval_inbox(ctx: Any) -> ApprovalInbox:
    inbox = getattr(ctx, "approval_inbox", None)
    if isinstance(inbox, ApprovalInbox):
        return inbox
    store = getattr(ctx, "store", None)
    if store is None:
        raise UsageError("SQLiteStore is not available on kernel context.")
    inbox = ApprovalInbox(
        store=store,
        delegation=getattr(ctx, "delegation", None),
        wallet=getattr(ctx, "wallet", None),
        bus=getattr(ctx, "bus", None),
        policy=getattr(ctx, "policy", None),
    )
    try:
        setattr(ctx, "approval_inbox", inbox)
    except Exception:
        pass
    return inbox


def _caller(ctx: Any) -> str:
    return (getattr(ctx, "agent_id", "root") or "root").strip() or "root"


def _handle_profile_ls(ctx: Any, args: ProfileListArgs) -> dict[str, Any]:
    return _get_profile_manager(ctx).list_profiles(
        caller_agent=_caller(ctx),
        agent_id=args.agent_id,
    )


def _handle_profile_show(ctx: Any, args: ProfileShowArgs) -> dict[str, Any]:
    caller = _caller(ctx)
    target = (args.agent_id or caller).strip() or caller
    if caller != "root" and target != caller:
        raise PolicyDeniedError(
            f"Non-root agent '{caller}' cannot inspect profile for '{target}'.",
            details={"caller": caller, "agent_id": target},
        )
    return _get_profile_manager(ctx).get_profile_record(target)


def _handle_profile_set(ctx: Any, args: ProfileSetArgs) -> dict[str, Any]:
    return _get_profile_manager(ctx).set_profile(
        caller_agent=_caller(ctx),
        target_agent=args.agent_id,
        profile=args.profile,
    )


def _handle_profile_evaluate(ctx: Any, args: ProfileEvaluateArgs) -> dict[str, Any]:
    caller = _caller(ctx)
    target = (args.agent_id or caller).strip() or caller
    if caller != "root" and target != caller:
        raise PolicyDeniedError(
            f"Non-root agent '{caller}' cannot evaluate actions for '{target}'.",
            details={"caller": caller, "agent_id": target},
        )
    return _get_profile_manager(ctx).evaluate_action(
        agent_id=target,
        action=args.action,
        scope=args.scope,
        tainted=args.tainted,
        has_host_mount=args.has_host_mount,
    )


def _handle_approval_inbox(ctx: Any, args: ApprovalInboxArgs) -> dict[str, Any]:
    items = _get_approval_inbox(ctx).list_pending(
        caller_agent=_caller(ctx),
        source=args.source,
        agent_id=args.agent_id,
    )
    return {
        "items": items,
        "count": len(items),
    }


def _handle_approval_request(ctx: Any, args: ApprovalRequestArgs) -> dict[str, Any]:
    caller = _caller(ctx)
    target_agent = (args.agent_id or caller).strip() or caller
    if caller != "root" and target_agent != caller:
        raise PolicyDeniedError(
            f"Non-root agent '{caller}' cannot create approval requests on behalf of '{target_agent}'.",
            details={"caller": caller, "agent_id": target_agent},
        )
    return _get_approval_inbox(ctx).request_boundary_approval(
        agent_id=target_agent,
        action=args.action,
        target=args.target,
        reason=args.reason,
        tainted=args.tainted,
    )


def _handle_approval_decide(ctx: Any, args: ApprovalDecideArgs) -> dict[str, Any]:
    return _get_approval_inbox(ctx).decide(
        caller_agent=_caller(ctx),
        item_id=args.item_id,
        decision=args.decision,
        reason=args.reason,
    )


def register_profile_commands(registry: CommandRegistry) -> None:
    """Register access profile and unified approval inbox commands on registry."""
    specs = [
        CommandSpec(
            name="profile.ls",
            description="List available access profiles and current agent profile assignments.",
            args_model=ProfileListArgs,
            required_capability="profile.read",
            read_only=True,
            handler=_handle_profile_ls,
        ),
        CommandSpec(
            name="profile.show",
            description="Show the effective access profile for an agent.",
            args_model=ProfileShowArgs,
            required_capability="profile.read",
            read_only=True,
            handler=_handle_profile_show,
        ),
        CommandSpec(
            name="profile.set",
            description="Assign an access profile to an agent (root only for escalation or other agents).",
            args_model=ProfileSetArgs,
            required_capability="profile.write",
            handler=_handle_profile_set,
        ),
        CommandSpec(
            name="profile.evaluate",
            description="Evaluate an action against an agent's access profile and boundary gates.",
            args_model=ProfileEvaluateArgs,
            required_capability="profile.read",
            read_only=True,
            handler=_handle_profile_evaluate,
        ),
        CommandSpec(
            name="approval.inbox",
            description="List all pending approvals across boundary gates, delegated tasks, and wallet requests.",
            args_model=ApprovalInboxArgs,
            required_capability="approval.read",
            read_only=True,
            handler=_handle_approval_inbox,
        ),
        CommandSpec(
            name="approval.request",
            description="Submit a boundary approval request to the unified approval inbox.",
            args_model=ApprovalRequestArgs,
            required_capability="approval.write",
            handler=_handle_approval_request,
        ),
        CommandSpec(
            name="approval.decide",
            description="Approve or reject a pending item in the unified approval inbox.",
            args_model=ApprovalDecideArgs,
            required_capability="approval.write",
            handler=_handle_approval_decide,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
