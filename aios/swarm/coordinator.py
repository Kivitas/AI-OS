# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""AIOS Swarm Coordinator: multi-agent shared Brain spaces, parallel boxes, and delegated goals."""

from __future__ import annotations

import json
import math
import re
import sqlite3
from typing import Any, Literal, Optional, Sequence

from pydantic import BaseModel, Field

from aios.box.manager import BoxManager
from aios.brain.manager import BrainManager
from aios.core.errors import (
    BudgetExceededError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import new_id, utc_now_iso
from aios.delegation.engine import DelegationEngine
from aios.kernel.policy import PolicyEngine
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore

VALID_BOX_MODES: tuple[str, ...] = ("per_agent", "shared")

SWARM_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS swarms (
    swarm_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    lead_agent_id TEXT NOT NULL,
    member_agents_json TEXT NOT NULL DEFAULT '[]',
    brain_space TEXT NOT NULL,
    box_mode TEXT NOT NULL DEFAULT 'per_agent',
    box_ids_json TEXT NOT NULL DEFAULT '[]',
    budget_usd REAL,
    status TEXT NOT NULL DEFAULT 'active',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS swarm_runs (
    run_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    goal TEXT NOT NULL,
    task_ids_json TEXT NOT NULL DEFAULT '[]',
    synthesis_node_id TEXT,
    budget_allocated_usd REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'dispatched',
    started_at TEXT NOT NULL,
    finished_at TEXT,
    FOREIGN KEY (swarm_id) REFERENCES swarms(swarm_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_swarms_lead ON swarms(lead_agent_id);
CREATE INDEX IF NOT EXISTS idx_swarms_created_by ON swarms(created_by);
CREATE INDEX IF NOT EXISTS idx_swarms_status ON swarms(status);
CREATE INDEX IF NOT EXISTS idx_swarm_runs_swarm ON swarm_runs(swarm_id, started_at);
"""


def _unwrap_conn(conn_or_store: sqlite3.Connection | SQLiteStore) -> sqlite3.Connection:
    if isinstance(conn_or_store, sqlite3.Connection):
        return conn_or_store
    raw = getattr(conn_or_store, "_conn", None)
    if isinstance(raw, sqlite3.Connection):
        return raw
    raise TypeError(f"Expected sqlite3.Connection or SQLiteStore, got {type(conn_or_store)!r}")


def ensure_swarm_schema(conn: sqlite3.Connection | SQLiteStore) -> None:
    """Idempotently create Swarm tables (``swarms`` and ``swarm_runs``) and indexes."""
    raw_conn = _unwrap_conn(conn)
    lock = getattr(conn, "_write_lock", None)
    if lock is not None:
        lock.acquire()
    try:
        for stmt in SWARM_SCHEMA_SQL.split(";"):
            sql = stmt.strip()
            if sql:
                raw_conn.execute(sql)
        run_cols = {row[1] for row in raw_conn.execute("PRAGMA table_info(swarm_runs)").fetchall()}
        if "budget_allocated_usd" not in run_cols:
            raw_conn.execute(
                "ALTER TABLE swarm_runs ADD COLUMN budget_allocated_usd REAL NOT NULL DEFAULT 0.0"
            )
    finally:
        if lock is not None:
            lock.release()


_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _validate_agent_id(raw_id: Any, *, field: str = "agent_id") -> str:
    if not isinstance(raw_id, str):
        raise UsageError(f"{field} must be a valid non-empty agent ID string.", details={field: raw_id})
    clean = raw_id.strip()
    if not clean or clean == "*" or "*" in clean or ".." in clean or not _AGENT_ID_RE.match(clean):
        raise UsageError(
            f"Invalid agent ID '{clean}' in {field}. Wildcards and special characters are not allowed.",
            details={field: raw_id},
        )
    return clean


def _validate_budget_usd(value: Any, *, label: str = "budget_usd") -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool):
        raise UsageError(f"{label} must be a finite non-negative number.", details={label: value})
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise UsageError(f"{label} must be a finite non-negative number.", details={label: value}) from exc
    if not math.isfinite(num) or num < 0.0:
        raise UsageError(f"{label} must be a finite non-negative number.", details={label: value})
    return num


def _dedupe_agents(agents: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in agents:
        clean = str(item or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            result.append(clean)
    return result


def _all_participants(lead_agent_id: str, member_agents: Sequence[str]) -> list[str]:
    return _dedupe_agents([lead_agent_id, *member_agents])


# ------------------------------------------------------------------
# Pydantic command argument models
# ------------------------------------------------------------------


class SwarmCreateArgs(BaseModel):
    name: str = Field(..., min_length=1, description="Human-readable swarm name.")
    lead_agent_id: str = Field(..., min_length=1, description="Lead agent ID.")
    member_agents: list[str] = Field(default_factory=list, description="Member agent IDs.")
    box_mode: Literal["per_agent", "shared"] = Field(
        default="per_agent",
        description="Box provisioning mode: 'per_agent' or 'shared'.",
    )
    budget_usd: Optional[float] = Field(
        default=None,
        ge=0.0,
        allow_inf_nan=False,
        description="Optional USD budget cap for the swarm.",
    )


class SwarmListArgs(BaseModel):
    status: Optional[str] = Field(default=None, description="Optional status filter (e.g. active, stopped).")


class SwarmIdArgs(BaseModel):
    swarm_id: str = Field(..., min_length=1, description="Swarm ID.")


class SwarmRunArgs(BaseModel):
    swarm_id: str = Field(..., min_length=1, description="Swarm ID.")
    goal: str = Field(..., min_length=1, description="Top-level goal for the swarm run.")
    subtasks: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Subtask specs: [{'goal': ..., 'assignee_agent': ..., 'budget_usd': ...}, ...].",
    )
    auto_run: bool = Field(default=False, description="Automatically execute delegated subtasks.")


# ------------------------------------------------------------------
# SwarmCoordinator
# ------------------------------------------------------------------


class SwarmCoordinator:
    """Orchestrates multi-agent swarms with isolated shared Brain spaces, parallel boxes, and delegation."""

    def __init__(
        self,
        store: SQLiteStore,
        brain: BrainManager,
        boxes: BoxManager,
        delegation: Optional[DelegationEngine] = None,
        *,
        policy: Optional[PolicyEngine] = None,
        bus: Any = None,
        agents: Any = None,
    ) -> None:
        self.store = store
        self.brain = brain
        self.boxes = boxes
        self.delegation = delegation
        self.policy = policy
        self.bus = bus
        self.agents = agents

        with self.store.transaction(immediate=True) as conn:
            ensure_swarm_schema(conn)

    # ------------------------------------------------------------------ helpers
    def _emit_event(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    def _fetch_swarm_row(self, swarm_id: str) -> sqlite3.Row:
        clean_id = (swarm_id or "").strip()
        if not clean_id:
            raise UsageError("swarm_id must be a non-empty string.")
        row = self.store.fetchone("SELECT * FROM swarms WHERE swarm_id = ?", (clean_id,))
        if row is None:
            raise NotFoundError(f"Swarm '{clean_id}' not found.", details={"swarm_id": clean_id})
        return row

    @staticmethod
    def _parse_json_list(raw: Any) -> list[str]:
        if not raw:
            return []
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(x) for x in parsed]
        except (TypeError, json.JSONDecodeError):
            pass
        return []

    @classmethod
    def _swarm_members_set(cls, row: sqlite3.Row) -> set[str]:
        members = cls._parse_json_list(row["member_agents_json"])
        return {str(row["lead_agent_id"]), str(row["created_by"]), *members}

    @classmethod
    def _can_access_swarm(cls, row: sqlite3.Row, caller_agent: str) -> bool:
        caller = (caller_agent or "root").strip() or "root"
        if caller == "root":
            return True
        return caller in cls._swarm_members_set(row)

    @classmethod
    def _assert_swarm_access(cls, row: sqlite3.Row, caller_agent: str) -> None:
        if not cls._can_access_swarm(row, caller_agent):
            raise PolicyDeniedError(
                f"Agent '{caller_agent}' is not a member of swarm '{row['swarm_id']}'.",
                details={"caller": caller_agent, "swarm_id": str(row["swarm_id"])},
            )

    @classmethod
    def _can_manage_swarm(cls, row: sqlite3.Row, caller_agent: str) -> bool:
        caller = (caller_agent or "root").strip() or "root"
        if caller == "root":
            return True
        return caller in {str(row["lead_agent_id"]), str(row["created_by"])}

    @classmethod
    def _assert_swarm_manager(cls, row: sqlite3.Row, caller_agent: str) -> None:
        if not cls._can_manage_swarm(row, caller_agent):
            raise PolicyDeniedError(
                f"Agent '{caller_agent}' is not authorized to manage swarm '{row['swarm_id']}'.",
                details={
                    "caller": caller_agent,
                    "swarm_id": str(row["swarm_id"]),
                    "lead_agent_id": str(row["lead_agent_id"]),
                    "created_by": str(row["created_by"]),
                },
            )

    @classmethod
    def _row_to_swarm_dict(cls, row: sqlite3.Row) -> dict[str, Any]:
        member_agents = cls._parse_json_list(row["member_agents_json"])
        box_ids = cls._parse_json_list(row["box_ids_json"])
        return {
            "swarm_id": str(row["swarm_id"]),
            "name": str(row["name"]),
            "lead_agent_id": str(row["lead_agent_id"]),
            "member_agents": member_agents,
            "brain_space": str(row["brain_space"]),
            "box_mode": str(row["box_mode"]),
            "box_ids": box_ids,
            "budget_usd": float(row["budget_usd"]) if row["budget_usd"] is not None else None,
            "status": str(row["status"]),
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @classmethod
    def _row_to_run_dict(cls, row: sqlite3.Row) -> dict[str, Any]:
        row_keys = set(row.keys()) if hasattr(row, "keys") else set()
        alloc = float(row["budget_allocated_usd"]) if "budget_allocated_usd" in row_keys and row["budget_allocated_usd"] is not None else 0.0
        return {
            "run_id": str(row["run_id"]),
            "swarm_id": str(row["swarm_id"]),
            "goal": str(row["goal"]),
            "task_ids": cls._parse_json_list(row["task_ids_json"]),
            "synthesis_node_id": str(row["synthesis_node_id"]) if row["synthesis_node_id"] is not None else None,
            "budget_allocated_usd": alloc,
            "status": str(row["status"]),
            "started_at": str(row["started_at"]),
            "finished_at": str(row["finished_at"]) if row["finished_at"] is not None else None,
        }

    # ------------------------------------------------------------------ core operations
    def create_swarm(
        self,
        caller_agent: str,
        name: str,
        lead_agent_id: str,
        member_agents: Sequence[str],
        box_mode: str = "per_agent",
        budget_usd: Optional[float] = None,
        *,
        backend: Optional[str] = None,
        network_mode: str = "open",
        start_boxes: bool = False,
    ) -> dict[str, Any]:
        """Create a swarm with a fail-closed ``project-<swarm_id>`` Brain space and sandboxed boxes."""
        caller = (caller_agent or "root").strip() or "root"
        clean_name = (name or "").strip()
        if not clean_name:
            raise UsageError("Swarm name must be a non-empty string.")

        lead = _validate_agent_id(lead_agent_id, field="lead_agent_id")

        mode = (box_mode or "per_agent").strip().lower()
        if mode not in VALID_BOX_MODES:
            raise UsageError(
                f"box_mode must be one of {VALID_BOX_MODES}.",
                details={"box_mode": box_mode},
            )

        eff_budget = _validate_budget_usd(budget_usd, label="budget_usd")

        validated_members = [_validate_agent_id(m, field="member_agents") for m in (member_agents or [])]
        members = _dedupe_agents(validated_members)
        participants = _all_participants(lead, members)

        if caller != "root" and caller != lead:
            raise PolicyDeniedError(
                f"Non-root agent '{caller}' cannot create a swarm led by '{lead}'.",
                details={"caller": caller, "lead_agent_id": lead},
            )

        box_owners = [lead] if mode == "shared" else participants
        if caller != "root" and any(owner != caller for owner in box_owners):
            other_owners = [owner for owner in box_owners if owner != caller]
            raise PolicyDeniedError(
                f"Non-root agent '{caller}' cannot provision boxes for other agents: {other_owners}.",
                details={"caller": caller, "box_mode": mode, "other_agents": other_owners},
            )

        swarm_id = new_id("swm")
        brain_space = f"project-{swarm_id}"

        # 1. Provision fail-closed project-<swarm_id> Brain space ACLs ONLY for lead + members
        # 2. Provision sandboxed boxes with allow_lan=False
        granted_acl_agents: list[str] = []
        created_box_ids: list[str] = []
        try:
            for agent_id in participants:
                self.brain.set_acl(brain_space, agent_id, "write", caller="root")
                granted_acl_agents.append(agent_id)

            if mode == "shared":
                box = self.boxes.create_box(
                    name=f"{clean_name}-shared",
                    agent_id=lead,
                    backend=backend,
                    network_mode=network_mode,
                    allow_lan=False,
                    start=start_boxes,
                    caller_agent=caller,
                )
                created_box_ids.append(str(box["box_id"]))
            else:
                for agent_id in participants:
                    box = self.boxes.create_box(
                        name=f"{clean_name}-{agent_id}",
                        agent_id=agent_id,
                        backend=backend,
                        network_mode=network_mode,
                        allow_lan=False,
                        start=start_boxes,
                        caller_agent=caller,
                    )
                    created_box_ids.append(str(box["box_id"]))
        except Exception:
            for bid in created_box_ids:
                try:
                    self.boxes.remove_box(bid, force=True, caller_agent="root")
                except Exception:
                    pass
            if granted_acl_agents:
                try:
                    brain_store = getattr(self.brain, "store", None) or self.store
                    with brain_store.transaction(immediate=True) as conn:
                        conn.execute("DELETE FROM brain_acl WHERE space = ?", (brain_space,))
                except Exception:
                    pass
            raise

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO swarms (
                    swarm_id, name, lead_agent_id, member_agents_json, brain_space,
                    box_mode, box_ids_json, budget_usd, status, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
                """,
                (
                    swarm_id,
                    clean_name,
                    lead,
                    json.dumps(members),
                    brain_space,
                    mode,
                    json.dumps(created_box_ids),
                    eff_budget,
                    caller,
                    now,
                    now,
                ),
            )

        self._emit_event(
            "swarm.created",
            caller,
            {
                "swarm_id": swarm_id,
                "name": clean_name,
                "lead_agent_id": lead,
                "member_agents": members,
                "brain_space": brain_space,
                "box_mode": mode,
                "box_ids": created_box_ids,
                "budget_usd": eff_budget,
            },
        )
        return self._row_to_swarm_dict(self._fetch_swarm_row(swarm_id))

    def list_swarms(
        self,
        caller_agent: str,
        *,
        status: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """List swarms visible to ``caller_agent`` (strict tenant/membership scoping)."""
        if status is not None and status.strip():
            rows = self.store.fetchall(
                "SELECT * FROM swarms WHERE status = ? ORDER BY created_at DESC, swarm_id DESC",
                (status.strip(),),
            )
        else:
            rows = self.store.fetchall("SELECT * FROM swarms ORDER BY created_at DESC, swarm_id DESC")

        return [
            self._row_to_swarm_dict(row)
            for row in rows
            if self._can_access_swarm(row, caller_agent)
        ]

    def inspect_swarm(self, caller_agent: str, swarm_id: str) -> dict[str, Any]:
        """Inspect a swarm including its runs, boxes, and Brain space ACLs (membership-scoped)."""
        row = self._fetch_swarm_row(swarm_id)
        self._assert_swarm_access(row, caller_agent)

        data = self._row_to_swarm_dict(row)
        run_rows = self.store.fetchall(
            "SELECT * FROM swarm_runs WHERE swarm_id = ? ORDER BY started_at DESC, run_id DESC",
            (data["swarm_id"],),
        )
        data["runs"] = [self._row_to_run_dict(r) for r in run_rows]

        boxes_info: list[dict[str, Any]] = []
        for bid in data["box_ids"]:
            try:
                boxes_info.append(self.boxes.inspect_box(bid, caller_agent="root"))
            except Exception:
                boxes_info.append({"box_id": bid, "status": "unknown"})
        data["boxes"] = boxes_info

        try:
            data["brain_acl"] = self.brain.list_acl(space=data["brain_space"], caller="root")
        except Exception:
            data["brain_acl"] = []

        return data

    def dispatch_swarm_goal(
        self,
        caller_agent: str,
        swarm_id: str,
        goal: str,
        subtasks: Optional[Sequence[dict[str, Any]]] = None,
        *,
        auto_run: bool = False,
    ) -> dict[str, Any]:
        """Dispatch a swarm goal via DelegationEngine, record a Brain goal note, and persist a swarm run."""
        caller = (caller_agent or "root").strip() or "root"
        row = self._fetch_swarm_row(swarm_id)
        self._assert_swarm_manager(row, caller)

        if str(row["status"]) == "stopped":
            raise ConflictError(
                f"Swarm '{swarm_id}' is stopped and cannot dispatch new goals.",
                details={"swarm_id": swarm_id, "status": "stopped"},
            )

        clean_goal = (goal or "").strip()
        if not clean_goal:
            raise UsageError("Swarm goal must be a non-empty string.")

        if self.delegation is None:
            raise UsageError("DelegationEngine is not configured on SwarmCoordinator.")

        swarm = self._row_to_swarm_dict(row)
        lead = swarm["lead_agent_id"]
        members = swarm["member_agents"]
        participants = _all_participants(lead, members)
        participant_set = set(participants)
        swarm_budget: Optional[float] = swarm["budget_usd"]
        brain_space = swarm["brain_space"]

        # Normalize and validate subtasks
        normalized_subtasks: list[dict[str, Any]] = []
        raw_subtasks = list(subtasks or [])
        rr_pool = members if members else [lead]
        for idx, raw_sub in enumerate(raw_subtasks):
            if not isinstance(raw_sub, dict):
                raise UsageError(f"Subtask at index {idx} must be a dict.")
            sub_goal = str(raw_sub.get("goal") or "").strip()
            if not sub_goal:
                raise UsageError(f"Subtask at index {idx} must have a non-empty 'goal'.")
            raw_assignee = raw_sub.get("assignee_agent") or raw_sub.get("agent_id")
            if raw_assignee is not None and str(raw_assignee).strip():
                assignee = str(raw_assignee).strip()
                if assignee not in participant_set:
                    raise PolicyDeniedError(
                        f"Subtask assignee '{assignee}' is not a member of swarm '{swarm_id}'.",
                        details={"swarm_id": swarm_id, "assignee_agent": assignee},
                    )
            else:
                assignee = rr_pool[idx % len(rr_pool)]

            raw_budget = raw_sub.get("budget_usd")
            sub_budget = _validate_budget_usd(raw_budget, label=f"subtasks[{idx}].budget_usd")

            normalized_subtasks.append(
                {
                    "goal": sub_goal,
                    "assignee_agent": assignee,
                    "budget_usd": sub_budget,
                    "harness_id": raw_sub.get("harness_id"),
                    "model_spec": raw_sub.get("model_spec"),
                    "tier": raw_sub.get("tier"),
                    "max_steps": int(raw_sub.get("max_steps") or 15),
                }
            )

        # Enforce cumulative swarm budget_usd cap across prior runs + current subtasks
        alloc_row = self.store.fetchone(
            "SELECT COALESCE(SUM(budget_allocated_usd), 0.0) AS total_allocated FROM swarm_runs WHERE swarm_id = ?",
            (swarm["swarm_id"],),
        )
        prior_allocated = float(alloc_row["total_allocated"] or 0.0) if alloc_row is not None else 0.0

        run_budget: float = 0.0
        parent_task_budget: Optional[float] = swarm_budget
        if swarm_budget is not None:
            remaining_swarm_budget = max(0.0, swarm_budget - prior_allocated)
            explicit_sum = sum(s["budget_usd"] for s in normalized_subtasks if s["budget_usd"] is not None)
            if prior_allocated + explicit_sum > swarm_budget + 1e-9:
                raise BudgetExceededError(
                    f"Cumulative swarm budget ({prior_allocated + explicit_sum:.4f}) exceeds swarm budget cap ({swarm_budget:.4f}).",
                    details={
                        "swarm_id": swarm_id,
                        "swarm_budget_usd": swarm_budget,
                        "prior_allocated_usd": round(prior_allocated, 8),
                        "remaining_budget_usd": round(remaining_swarm_budget, 8),
                        "requested_total_usd": round(explicit_sum, 8),
                    },
                )
            unspecified = [s for s in normalized_subtasks if s["budget_usd"] is None]
            if unspecified:
                remaining = max(0.0, swarm_budget - prior_allocated - explicit_sum)
                # Split remaining evenly so DelegationEngine does not assign 100% to the first child
                per_child = round(remaining / len(unspecified), 6)
                allocated = 0.0
                for i, sub in enumerate(unspecified):
                    if i == len(unspecified) - 1:
                        sub["budget_usd"] = round(max(0.0, remaining - allocated), 6)
                    else:
                        sub["budget_usd"] = per_child
                        allocated += per_child

            run_budget = round(sum(float(s["budget_usd"] or 0.0) for s in normalized_subtasks), 8)
            if prior_allocated + run_budget > swarm_budget + 1e-9:
                raise BudgetExceededError(
                    f"Cumulative swarm budget ({prior_allocated + run_budget:.4f}) exceeds swarm budget cap ({swarm_budget:.4f}).",
                    details={
                        "swarm_id": swarm_id,
                        "swarm_budget_usd": swarm_budget,
                        "prior_allocated_usd": round(prior_allocated, 8),
                        "run_budget_usd": run_budget,
                    },
                )
            parent_task_budget = run_budget if normalized_subtasks else remaining_swarm_budget
        else:
            run_budget = round(sum(float(s["budget_usd"] or 0.0) for s in normalized_subtasks), 8)

        # Verify caller still holds write ACL on the swarm Brain space before creating delegated tasks
        self.brain.assert_access(brain_space, caller, required="write")

        # Create parent task + delegated subtasks via DelegationEngine
        parent_task = self.delegation.create_task(
            goal=clean_goal,
            created_by=caller,
            assignee_agent=lead,
            budget_usd=parent_task_budget,
            auto_run=False,
        )
        parent_task_id = str(parent_task["task_id"])

        child_tasks: list[dict[str, Any]] = []
        for sub in normalized_subtasks:
            child = self.delegation.delegate_task(
                parent_task_id=parent_task_id,
                goal=sub["goal"],
                assignee_agent=sub["assignee_agent"],
                harness_id=sub["harness_id"],
                model_spec=sub["model_spec"],
                tier=sub["tier"],
                budget_usd=sub["budget_usd"],
                max_steps=sub["max_steps"],
                caller_agent=caller,
                auto_run=auto_run,
            )
            child_tasks.append(child)

        task_ids = [parent_task_id] + [str(c["task_id"]) for c in child_tasks]

        # Write goal note into project-<swarm_id> Brain space
        run_id = new_id("srun")
        started_at = utc_now_iso()
        subtask_lines = [
            f"- `{c['task_id']}` -> `{c.get('assignee_agent') or 'unassigned'}`: {c['goal']}"
            + (f" (budget: ${c['budget_usd']:.4f})" if c.get("budget_usd") is not None else "")
            for c in child_tasks
        ]
        body_lines = [
            f"# Swarm Goal: {clean_goal}",
            "",
            f"- **Swarm**: `{swarm['name']}` (`{swarm_id}`)",
            f"- **Run ID**: `{run_id}`",
            f"- **Lead Agent**: `{lead}`",
            f"- **Members**: {', '.join(f'`{m}`' for m in members) if members else '_none_'}",
            f"- **Parent Task**: `{parent_task_id}`",
        ]
        if swarm_budget is not None:
            body_lines.append(f"- **Budget Cap**: `${swarm_budget:.4f}`")
        if subtask_lines:
            body_lines.extend(["", "## Delegated Subtasks", "", *subtask_lines])

        goal_note = self.brain.write_note(
            title=f"Swarm Goal {run_id}: {clean_goal[:64]}",
            body="\n".join(body_lines),
            space=brain_space,
            kind="swarm_goal",
            slug=f"run-{run_id}",
            tags=["swarm", swarm_id, run_id],
            props={
                "swarm_id": swarm_id,
                "run_id": run_id,
                "parent_task_id": parent_task_id,
                "task_ids": task_ids,
            },
            agent_id=caller,
        )
        synthesis_node_id = str(goal_note["node_id"])

        run_status = "dispatched"
        finished_at: Optional[str] = None
        if auto_run and child_tasks:
            statuses = {str(c.get("status") or "") for c in child_tasks}
            if statuses == {"done"}:
                run_status = "completed"
                finished_at = utc_now_iso()
            elif "failed" in statuses:
                run_status = "failed"
                finished_at = utc_now_iso()

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO swarm_runs (
                    run_id, swarm_id, goal, task_ids_json, synthesis_node_id,
                    budget_allocated_usd, status, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    swarm_id,
                    clean_goal,
                    json.dumps(task_ids),
                    synthesis_node_id,
                    run_budget,
                    run_status,
                    started_at,
                    finished_at,
                ),
            )

        self._emit_event(
            "swarm.goal_dispatched",
            caller,
            {
                "run_id": run_id,
                "swarm_id": swarm_id,
                "parent_task_id": parent_task_id,
                "task_ids": task_ids,
                "synthesis_node_id": synthesis_node_id,
                "budget_allocated_usd": run_budget,
                "status": run_status,
            },
        )

        return {
            "run_id": run_id,
            "swarm_id": swarm_id,
            "goal": clean_goal,
            "brain_space": brain_space,
            "synthesis_node_id": synthesis_node_id,
            "parent_task": parent_task,
            "subtasks": child_tasks,
            "task_ids": task_ids,
            "budget_allocated_usd": run_budget,
            "status": run_status,
            "started_at": started_at,
            "finished_at": finished_at,
        }

    def stop_swarm(self, caller_agent: str, swarm_id: str) -> dict[str, Any]:
        """Stop all boxes belonging to the swarm and mark the swarm as ``stopped``."""
        caller = (caller_agent or "root").strip() or "root"
        row = self._fetch_swarm_row(swarm_id)
        self._assert_swarm_manager(row, caller)

        box_ids = self._parse_json_list(row["box_ids_json"])
        stopped_box_ids: list[str] = []
        stop_errors: list[dict[str, str]] = []

        for bid in box_ids:
            try:
                self.boxes.stop_box(bid, caller_agent="root")
                stopped_box_ids.append(bid)
            except NotFoundError:
                continue
            except Exception as exc:
                stop_errors.append({"box_id": bid, "error": str(exc)})

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE swarms SET status = 'stopped', updated_at = ? WHERE swarm_id = ?",
                (now, str(row["swarm_id"])),
            )
            conn.execute(
                """
                UPDATE swarm_runs
                SET status = 'stopped', finished_at = COALESCE(finished_at, ?)
                WHERE swarm_id = ? AND status NOT IN ('completed', 'failed', 'stopped')
                """,
                (now, str(row["swarm_id"])),
            )

        self._emit_event(
            "swarm.stopped",
            caller,
            {
                "swarm_id": str(row["swarm_id"]),
                "stopped_box_ids": stopped_box_ids,
                "errors": stop_errors,
            },
        )

        result = self._row_to_swarm_dict(self._fetch_swarm_row(str(row["swarm_id"])))
        result["stopped_box_ids"] = stopped_box_ids
        if stop_errors:
            result["stop_errors"] = stop_errors
        return result


# ------------------------------------------------------------------
# CommandRegistry wiring
# ------------------------------------------------------------------


def _caller(ctx: Any) -> str:
    return (getattr(ctx, "agent_id", None) or "root").strip() or "root"


def _resolve_swarm_coordinator(ctx: Any, bound: Optional[SwarmCoordinator] = None) -> SwarmCoordinator:
    if bound is not None:
        return bound
    coord = getattr(ctx, "swarm", None) or getattr(ctx, "swarms", None)
    if coord is not None:
        return coord
    store = getattr(ctx, "store", None)
    brain = getattr(ctx, "brain", None)
    boxes = getattr(ctx, "boxes", None)
    if store is not None and brain is not None and boxes is not None:
        coord = SwarmCoordinator(
            store=store,
            brain=brain,
            boxes=boxes,
            delegation=getattr(ctx, "delegation", None),
            policy=getattr(ctx, "policy", None),
            bus=getattr(ctx, "bus", None),
            agents=getattr(ctx, "agents", None),
        )
        try:
            ctx.swarm = coord
        except Exception:
            pass
        return coord
    raise UsageError("SwarmCoordinator is not initialized in KernelContext.")


def register_swarm_commands(
    registry: CommandRegistry,
    coordinator: Optional[SwarmCoordinator] = None,
) -> None:
    """Register ``swarm.create``, ``swarm.ls``, ``swarm.inspect``, ``swarm.run``, and ``swarm.stop``."""

    def _coord(ctx: Any) -> SwarmCoordinator:
        return _resolve_swarm_coordinator(ctx, bound=coordinator)

    def _handle_create(ctx: Any, args: SwarmCreateArgs) -> dict[str, Any]:
        return _coord(ctx).create_swarm(
            caller_agent=_caller(ctx),
            name=args.name,
            lead_agent_id=args.lead_agent_id,
            member_agents=args.member_agents,
            box_mode=args.box_mode,
            budget_usd=args.budget_usd,
        )

    def _handle_ls(ctx: Any, args: SwarmListArgs) -> dict[str, Any]:
        swarms = _coord(ctx).list_swarms(caller_agent=_caller(ctx), status=args.status)
        return {"swarms": swarms, "count": len(swarms)}

    def _handle_inspect(ctx: Any, args: SwarmIdArgs) -> dict[str, Any]:
        return _coord(ctx).inspect_swarm(caller_agent=_caller(ctx), swarm_id=args.swarm_id)

    def _handle_run(ctx: Any, args: SwarmRunArgs) -> dict[str, Any]:
        return _coord(ctx).dispatch_swarm_goal(
            caller_agent=_caller(ctx),
            swarm_id=args.swarm_id,
            goal=args.goal,
            subtasks=args.subtasks,
            auto_run=args.auto_run,
        )

    def _handle_stop(ctx: Any, args: SwarmIdArgs) -> dict[str, Any]:
        return _coord(ctx).stop_swarm(caller_agent=_caller(ctx), swarm_id=args.swarm_id)

    specs = [
        CommandSpec(
            name="swarm.create",
            description="Create a multi-agent swarm with a dedicated Brain space and sandboxed boxes.",
            args_model=SwarmCreateArgs,
            required_capability="swarm.write",
            handler=_handle_create,
        ),
        CommandSpec(
            name="swarm.ls",
            description="List swarms visible to the calling agent.",
            args_model=SwarmListArgs,
            required_capability="swarm.read",
            read_only=True,
            handler=_handle_ls,
        ),
        CommandSpec(
            name="swarm.inspect",
            description="Inspect a swarm's configuration, runs, boxes, and Brain space ACLs.",
            args_model=SwarmIdArgs,
            required_capability="swarm.read",
            read_only=True,
            handler=_handle_inspect,
        ),
        CommandSpec(
            name="swarm.run",
            description="Dispatch a goal and delegated subtasks to a swarm and record a Brain goal note.",
            args_model=SwarmRunArgs,
            required_capability="swarm.write",
            handler=_handle_run,
        ),
        CommandSpec(
            name="swarm.stop",
            description="Stop all boxes belonging to a swarm and mark it stopped.",
            args_model=SwarmIdArgs,
            required_capability="swarm.write",
            handler=_handle_stop,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
