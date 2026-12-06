from __future__ import annotations

import fnmatch
import json
from typing import Any, Optional

from pydantic import BaseModel, Field

from aios.core.errors import (
    BudgetExceededError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import new_id, utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore

VALID_TASK_STATUSES: frozenset[str] = frozenset(
    {
        "queued",
        "planning",
        "assigned",
        "running",
        "awaiting_approval",
        "review",
        "done",
        "failed",
        "cancelled",
    }
)

MAX_DELEGATION_DEPTH: int = 4
MAX_CHILDREN_PER_TASK: int = 10


def _capabilities_are_subset(child_caps: list[str], parent_caps: list[str]) -> bool:
    """Return True iff every capability pattern in child_caps is covered by parent_caps."""
    parent_clean = [p.strip() for p in parent_caps if p and p.strip()]
    if "*" in parent_clean:
        return True
    for c_pat in child_caps:
        c = c_pat.strip()
        if not c:
            continue
        if c == "*":
            return False
        has_wildcard = any(ch in c for ch in ("*", "?", "["))
        if has_wildcard:
            covered = False
            for p in parent_clean:
                if p == c:
                    covered = True
                    break
                if (
                    p.endswith("*")
                    and "*" not in p[:-1]
                    and "?" not in p[:-1]
                    and "[" not in p[:-1]
                    and c.startswith(p[:-1])
                ):
                    covered = True
                    break
            if not covered:
                return False
        else:
            covered = any(
                (p == c) or fnmatch.fnmatchcase(c, p)
                for p in parent_clean
            )
            if not covered:
                return False
    return True


class DelegationEngine:
    """Persistent task board and multi-agent delegation engine with depth, budget, and policy enforcement."""

    def __init__(
        self,
        ctx: Any,
        store: SQLiteStore,
        agents: Any,
        auth: Any,
        policy: Any,
        budgets: Any,
        runtime: Any,
        harnesses: Any,
        bus: Any = None,
    ) -> None:
        self.ctx = ctx
        self.store = store
        self.agents = agents
        self.auth = auth
        self.policy = policy
        self.budgets = budgets
        self.runtime = runtime
        self.harnesses = harnesses
        self.bus = bus if bus is not None else getattr(ctx, "bus", None)

    def _emit_event(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    def _record_task_event(
        self,
        task_id: str,
        agent_id: str,
        kind: str,
        detail: Optional[dict[str, Any]] = None,
    ) -> None:
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO task_events (task_id, agent_id, kind, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    agent_id,
                    kind,
                    json.dumps(detail or {}, default=str, separators=(",", ":")),
                    now,
                ),
            )

    def _add_artifact(
        self,
        *,
        task_id: str,
        name: str,
        kind: str,
        content_text: Optional[str],
        uri: Optional[str],
        created_by: str,
    ) -> dict[str, Any]:
        artifact_id = new_id("art")
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO task_artifacts (
                    artifact_id, task_id, name, kind, content_text, uri, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (artifact_id, task_id, name, kind, content_text, uri, created_by, now),
            )
        return {
            "artifact_id": artifact_id,
            "task_id": task_id,
            "name": name,
            "kind": kind,
            "content_text": content_text,
            "uri": uri,
            "created_by": created_by,
            "created_at": now,
        }

    def _fetch_task_row(self, task_id: str) -> Any:
        row = self.store.fetchone("SELECT * FROM tasks WHERE task_id = ?", (task_id,))
        if row is None:
            raise NotFoundError(f"Task '{task_id}' not found", details={"task_id": task_id})
        return row

    @staticmethod
    def _assert_task_access(row: Any, caller_agent: str) -> None:
        if caller_agent == "root":
            return
        created_by = str(row["created_by"])
        assignee = str(row["assignee_agent"]) if row["assignee_agent"] is not None else None
        if caller_agent != created_by and caller_agent != assignee:
            raise PolicyDeniedError(
                f"Agent '{caller_agent}' is not authorized to access task '{row['task_id']}'",
                details={
                    "caller": caller_agent,
                    "task_id": str(row["task_id"]),
                },
            )

    def _assert_capability_subset(self, caller_agent: str, target_agent: Optional[str]) -> None:
        if caller_agent == "root" or not target_agent or target_agent == caller_agent:
            return
        caller_policy = self.policy.get_policy(caller_agent)
        target_policy = self.policy.get_policy(target_agent)
        if not _capabilities_are_subset(target_policy.capabilities, caller_policy.capabilities):
            raise PolicyDeniedError(
                f"Agent '{caller_agent}' cannot delegate to '{target_agent}': target capabilities are not a subset of caller capabilities",
                details={
                    "caller": caller_agent,
                    "target_agent": target_agent,
                    "caller_capabilities": caller_policy.capabilities,
                    "target_capabilities": target_policy.capabilities,
                },
            )

    def _assert_harness_delegatable(self, caller_agent: str, harness_id: Optional[str]) -> None:
        if not harness_id or str(harness_id) == "native":
            return
        clean_hid = str(harness_id).strip()
        h_row = self.store.fetchone(
            "SELECT * FROM harnesses WHERE harness_id = ?",
            (clean_hid,),
        )
        if h_row is None:
            raise NotFoundError(
                f"Harness '{clean_hid}' not found",
                details={"harness_id": clean_hid},
            )
        if caller_agent == "root":
            return
        h_meta = json.loads(h_row["meta_json"]) if h_row["meta_json"] else {}
        h_agent = str(h_row["agent_id"])
        if h_agent != caller_agent and str(h_meta.get("created_by") or "") != caller_agent:
            raise PolicyDeniedError(
                f"Agent '{caller_agent}' does not own harness '{clean_hid}'",
                details={"caller": caller_agent, "harness_id": clean_hid},
            )
        self._assert_capability_subset(caller_agent, h_agent)

    def _row_to_dict(
        self,
        row: Any,
        *,
        include_events: bool = False,
        include_artifacts: bool = False,
        include_deps: bool = True,
    ) -> dict[str, Any]:
        task_id = str(row["task_id"])
        result_json = json.loads(row["result_json"]) if row["result_json"] else {}
        out: dict[str, Any] = {
            "task_id": task_id,
            "parent_id": row["parent_id"],
            "root_task_id": str(row["root_task_id"]),
            "depth": int(row["depth"]),
            "goal": str(row["goal"]),
            "created_by": str(row["created_by"]),
            "assignee_agent": row["assignee_agent"],
            "harness_id": row["harness_id"],
            "model_spec": row["model_spec"],
            "tier": row["tier"],
            "status": str(row["status"]),
            "priority": int(row["priority"]),
            "budget_usd": float(row["budget_usd"]) if row["budget_usd"] is not None else None,
            "spent_usd": round(float(row["spent_usd"] or 0.0), 8),
            "max_steps": int(row["max_steps"]),
            "result_text": row["result_text"],
            "result_json": result_json,
            "error_text": row["error_text"],
            "approval_prompt": row["approval_prompt"],
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }
        if include_deps:
            dep_rows = self.store.fetchall(
                "SELECT depends_on FROM task_deps WHERE task_id = ? ORDER BY depends_on ASC",
                (task_id,),
            )
            out["depends_on"] = [str(r["depends_on"]) for r in dep_rows]
        if include_events:
            ev_rows = self.store.fetchall(
                "SELECT id, task_id, agent_id, kind, detail_json, created_at FROM task_events WHERE task_id = ? ORDER BY id ASC",
                (task_id,),
            )
            out["events"] = [
                {
                    "id": int(r["id"]),
                    "task_id": str(r["task_id"]),
                    "agent_id": str(r["agent_id"]),
                    "kind": str(r["kind"]),
                    "detail": json.loads(r["detail_json"]) if r["detail_json"] else {},
                    "created_at": str(r["created_at"]),
                }
                for r in ev_rows
            ]
        if include_artifacts:
            art_rows = self.store.fetchall(
                "SELECT * FROM task_artifacts WHERE task_id = ? ORDER BY created_at ASC, artifact_id ASC",
                (task_id,),
            )
            out["artifacts"] = [
                {
                    "artifact_id": str(r["artifact_id"]),
                    "task_id": str(r["task_id"]),
                    "name": str(r["name"]),
                    "kind": str(r["kind"]),
                    "content_text": r["content_text"],
                    "uri": r["uri"],
                    "created_by": str(r["created_by"]),
                    "created_at": str(r["created_at"]),
                }
                for r in art_rows
            ]
        return out

    def _rollup_spend(self, parent_id: Optional[str], delta_usd: float) -> None:
        if not parent_id or delta_usd <= 0.0:
            return
        cur_parent = parent_id
        visited: set[str] = set()
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            while cur_parent and cur_parent not in visited:
                visited.add(cur_parent)
                row = conn.execute(
                    "SELECT parent_id, spent_usd FROM tasks WHERE task_id = ?",
                    (cur_parent,),
                ).fetchone()
                if row is None:
                    break
                new_spent = float(row["spent_usd"] or 0.0) + float(delta_usd)
                conn.execute(
                    "UPDATE tasks SET spent_usd = ?, updated_at = ? WHERE task_id = ?",
                    (new_spent, now, cur_parent),
                )
                cur_parent = row["parent_id"]

    def create_task(
        self,
        goal: str,
        created_by: str = "root",
        assignee_agent: Optional[str] = None,
        harness_id: Optional[str] = None,
        model_spec: Optional[str] = None,
        tier: Optional[str] = None,
        budget_usd: Optional[float] = None,
        max_steps: int = 15,
        priority: int = 0,
        depends_on: Optional[list[str]] = None,
        auto_run: bool = False,
    ) -> dict[str, Any]:
        clean_goal = (goal or "").strip()
        if not clean_goal:
            raise UsageError("goal must be a non-empty string")
        if budget_usd is not None and budget_usd < 0:
            raise UsageError("budget_usd must be non-negative", details={"budget_usd": budget_usd})
        eff_max_steps = max(1, int(max_steps or 15))
        eff_creator = (created_by or "root").strip() or "root"
        eff_assignee = assignee_agent.strip() if isinstance(assignee_agent, str) and assignee_agent.strip() else None
        eff_harness = harness_id.strip() if isinstance(harness_id, str) and harness_id.strip() else None

        self._assert_capability_subset(eff_creator, eff_assignee)
        self._assert_harness_delegatable(eff_creator, eff_harness)
        if eff_creator != "root" and self.budgets is not None:
            self.budgets.check_budget(agent_id=eff_creator)

        deps = [d.strip() for d in (depends_on or []) if isinstance(d, str) and d.strip()]
        for dep_id in deps:
            dep_row = self._fetch_task_row(dep_id)
            self._assert_task_access(dep_row, eff_creator)

        task_id = new_id("tsk")
        now = utc_now_iso()
        initial_status = "assigned" if (eff_assignee or eff_harness) else "queued"

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO tasks (
                    task_id, parent_id, root_task_id, depth, goal, created_by,
                    assignee_agent, harness_id, model_spec, tier, status, priority,
                    budget_usd, spent_usd, max_steps, result_text, result_json,
                    error_text, approval_prompt, created_at, updated_at
                ) VALUES (?, NULL, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0.0, ?, NULL, '{}', NULL, NULL, ?, ?)
                """,
                (
                    task_id,
                    task_id,
                    clean_goal,
                    eff_creator,
                    eff_assignee,
                    eff_harness,
                    model_spec,
                    tier,
                    initial_status,
                    int(priority or 0),
                    float(budget_usd) if budget_usd is not None else None,
                    eff_max_steps,
                    now,
                    now,
                ),
            )
            for dep_id in deps:
                conn.execute(
                    "INSERT OR IGNORE INTO task_deps (task_id, depends_on) VALUES (?, ?)",
                    (task_id, dep_id),
                )

        self._record_task_event(
            task_id,
            eff_creator,
            "created",
            {"assignee_agent": eff_assignee, "harness_id": eff_harness, "depends_on": deps},
        )
        self._emit_event(
            "task.created",
            eff_creator,
            {"task_id": task_id, "goal": clean_goal, "assignee_agent": eff_assignee, "status": initial_status},
        )

        if auto_run:
            return self.execute_task(task_id, caller_agent=eff_creator)
        return self.get_task(task_id, caller_agent=eff_creator)

    def delegate_task(
        self,
        parent_task_id: str,
        goal: str,
        assignee_agent: Optional[str] = None,
        harness_id: Optional[str] = None,
        model_spec: Optional[str] = None,
        tier: Optional[str] = None,
        budget_usd: Optional[float] = None,
        max_steps: int = 15,
        caller_agent: str = "root",
        auto_run: bool = False,
    ) -> dict[str, Any]:
        clean_goal = (goal or "").strip()
        if not clean_goal:
            raise UsageError("goal must be a non-empty string")
        if budget_usd is not None and budget_usd < 0:
            raise UsageError("budget_usd must be non-negative", details={"budget_usd": budget_usd})

        parent = self._fetch_task_row(parent_task_id)
        self._assert_task_access(parent, caller_agent)

        parent_depth = int(parent["depth"])
        child_depth = parent_depth + 1
        if child_depth >= MAX_DELEGATION_DEPTH:
            raise PolicyDeniedError(
                f"Delegation depth limit exceeded: child depth {child_depth} >= {MAX_DELEGATION_DEPTH}",
                details={
                    "parent_task_id": parent_task_id,
                    "parent_depth": parent_depth,
                    "max_depth": MAX_DELEGATION_DEPTH,
                },
            )

        eff_assignee = assignee_agent.strip() if isinstance(assignee_agent, str) and assignee_agent.strip() else None
        eff_harness = harness_id.strip() if isinstance(harness_id, str) and harness_id.strip() else None
        self._assert_capability_subset(caller_agent, eff_assignee)
        self._assert_harness_delegatable(caller_agent, eff_harness)

        task_id = new_id("tsk")
        now = utc_now_iso()
        root_task_id = str(parent["root_task_id"])
        eff_max_steps = max(1, int(max_steps or 15))
        initial_status = "assigned" if (eff_assignee or eff_harness) else "queued"
        eff_budget_usd: Optional[float] = float(budget_usd) if budget_usd is not None else None

        with self.store.transaction(immediate=True) as conn:
            parent_tx = conn.execute(
                "SELECT * FROM tasks WHERE task_id = ?",
                (parent_task_id,),
            ).fetchone()
            if parent_tx is None:
                raise NotFoundError(f"Task '{parent_task_id}' not found", details={"task_id": parent_task_id})

            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM tasks WHERE parent_id = ?",
                (parent_task_id,),
            ).fetchone()
            children_count = int(count_row["cnt"]) if count_row is not None else 0
            if children_count >= MAX_CHILDREN_PER_TASK:
                raise PolicyDeniedError(
                    f"Task '{parent_task_id}' exceeded max children limit ({MAX_CHILDREN_PER_TASK})",
                    details={
                        "parent_task_id": parent_task_id,
                        "children_count": children_count,
                        "max_children": MAX_CHILDREN_PER_TASK,
                    },
                )

            parent_budget = float(parent_tx["budget_usd"]) if parent_tx["budget_usd"] is not None else None
            if parent_budget is not None:
                child_rows = conn.execute(
                    "SELECT budget_usd, spent_usd, status FROM tasks WHERE parent_id = ?",
                    (parent_task_id,),
                ).fetchall()
                child_spent_total = sum(float(r["spent_usd"] or 0.0) for r in child_rows)
                committed_children = sum(
                    max(float(r["budget_usd"] or 0.0), float(r["spent_usd"] or 0.0))
                    if str(r["status"]) not in ("cancelled", "failed")
                    else float(r["spent_usd"] or 0.0)
                    for r in child_rows
                )
                parent_own_spent = max(0.0, float(parent_tx["spent_usd"] or 0.0) - child_spent_total)
                committed_total = parent_own_spent + committed_children
                if budget_usd is None:
                    remaining = parent_budget - committed_total
                    if remaining < -1e-9:
                        raise BudgetExceededError(
                            f"Parent task '{parent_task_id}' has no remaining budget (parent={parent_budget:.4f}, committed={committed_total:.4f})",
                            details={
                                "parent_task_id": parent_task_id,
                                "parent_budget_usd": parent_budget,
                                "committed_usd": round(committed_total, 8),
                            },
                        )
                    eff_budget_usd = round(max(0.0, remaining), 8)
                else:
                    requested = float(budget_usd)
                    if (committed_total + requested) > (parent_budget + 1e-9):
                        raise BudgetExceededError(
                            f"Child budget {requested:.4f} exceeds remaining parent task budget (parent={parent_budget:.4f}, committed={committed_total:.4f})",
                            details={
                                "parent_task_id": parent_task_id,
                                "parent_budget_usd": parent_budget,
                                "committed_usd": round(committed_total, 8),
                                "requested_budget_usd": requested,
                            },
                        )
                    eff_budget_usd = requested

            conn.execute(
                """
                INSERT INTO tasks (
                    task_id, parent_id, root_task_id, depth, goal, created_by,
                    assignee_agent, harness_id, model_spec, tier, status, priority,
                    budget_usd, spent_usd, max_steps, result_text, result_json,
                    error_text, approval_prompt, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0.0, ?, NULL, '{}', NULL, NULL, ?, ?)
                """,
                (
                    task_id,
                    parent_task_id,
                    root_task_id,
                    child_depth,
                    clean_goal,
                    caller_agent,
                    eff_assignee,
                    eff_harness,
                    model_spec if model_spec is not None else parent_tx["model_spec"],
                    tier if tier is not None else parent_tx["tier"],
                    initial_status,
                    int(parent_tx["priority"] or 0),
                    eff_budget_usd,
                    eff_max_steps,
                    now,
                    now,
                ),
            )

        self._record_task_event(
            task_id,
            caller_agent,
            "created",
            {"parent_id": parent_task_id, "depth": child_depth, "assignee_agent": eff_assignee, "harness_id": eff_harness},
        )
        self._record_task_event(
            parent_task_id,
            caller_agent,
            "delegated",
            {"child_task_id": task_id, "assignee_agent": eff_assignee, "harness_id": eff_harness, "budget_usd": eff_budget_usd},
        )
        self._emit_event(
            "task.delegated",
            caller_agent,
            {
                "task_id": task_id,
                "parent_id": parent_task_id,
                "root_task_id": root_task_id,
                "depth": child_depth,
                "assignee_agent": eff_assignee,
                "harness_id": eff_harness,
                "budget_usd": eff_budget_usd,
            },
        )

        if auto_run:
            return self.execute_task(task_id, caller_agent=caller_agent)
        return self.get_task(task_id, caller_agent=caller_agent)

    def execute_task(
        self,
        task_id: str,
        caller_agent: str = "root",
        timeout_s: Optional[float] = None,
    ) -> dict[str, Any]:
        row = self._fetch_task_row(task_id)
        self._assert_task_access(row, caller_agent)

        cur_status = str(row["status"])
        if cur_status in ("done", "cancelled"):
            raise ConflictError(
                f"Task '{task_id}' is already '{cur_status}' and cannot be executed",
                details={"task_id": task_id, "status": cur_status},
            )
        if cur_status == "awaiting_approval":
            raise ConflictError(
                f"Task '{task_id}' is awaiting human approval",
                details={"task_id": task_id, "status": cur_status, "approval_prompt": row["approval_prompt"]},
            )

        # Check dependencies
        dep_rows = self.store.fetchall(
            """
            SELECT d.depends_on, t.status
            FROM task_deps d
            LEFT JOIN tasks t ON t.task_id = d.depends_on
            WHERE d.task_id = ?
            """,
            (task_id,),
        )
        unmet = [
            {"task_id": str(r["depends_on"]), "status": str(r["status"]) if r["status"] else "missing"}
            for r in dep_rows
            if str(r["status"]) != "done"
        ]
        if unmet:
            raise ConflictError(
                f"Task '{task_id}' has unmet dependencies",
                details={"task_id": task_id, "unmet_dependencies": unmet},
            )

        harness_id = row["harness_id"]
        assignee = str(row["assignee_agent"] or caller_agent or "root")
        if harness_id and str(harness_id) != "native":
            if self.harnesses is None:
                raise UsageError("HarnessManager is not initialized")
            self._assert_harness_delegatable(caller_agent, str(harness_id))
        else:
            if self.runtime is None:
                raise UsageError("AgentRuntime is not initialized")
            assignee_rec = self.agents.get(assignee)
            if assignee_rec.status != "active":
                raise PolicyDeniedError(
                    f"Assignee agent '{assignee}' is not active (status='{assignee_rec.status}')",
                    details={"agent_id": assignee, "status": assignee_rec.status},
                )
            if not (
                self.policy.has_capability(assignee, "runtime.execute")
                or self.policy.has_capability(assignee, "llm.chat")
            ):
                raise PolicyDeniedError(
                    f"Assignee agent '{assignee}' lacks 'runtime.execute' or 'llm.chat' capability",
                    details={"agent_id": assignee},
                )

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE tasks SET status = 'running', error_text = NULL, updated_at = ? WHERE task_id = ?",
                (now, task_id),
            )
        self._record_task_event(task_id, caller_agent, "started", {"harness_id": row["harness_id"]})
        self._emit_event("task.started", caller_agent, {"task_id": task_id, "harness_id": row["harness_id"]})

        if harness_id and str(harness_id) != "native":
            launch_res = self.harnesses.start_harness(
                str(harness_id),
                task_prompt=str(row["goal"]),
                timeout_s=timeout_s,
                caller_agent=caller_agent,
            )
            exit_code = launch_res.get("exit_code")
            new_status = "running"
            error_text = None
            if exit_code is not None:
                new_status = "done" if exit_code == 0 else "failed"
                if exit_code != 0:
                    error_text = f"Harness '{harness_id}' exited with code {exit_code}"
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE tasks SET status = ?, result_json = ?, error_text = ?, updated_at = ? WHERE task_id = ?",
                    (
                        new_status,
                        json.dumps({"harness": launch_res}, default=str),
                        error_text,
                        utc_now_iso(),
                        task_id,
                    ),
                )
            self._record_task_event(
                task_id,
                caller_agent,
                "harness_started",
                {"harness_id": str(harness_id), "pid": launch_res.get("pid"), "exit_code": exit_code},
            )
            return self.get_task(task_id, caller_agent=caller_agent)

        # Native AgentRuntime execution
        try:
            run_res = self.runtime.run(
                goal=str(row["goal"]),
                agent_id=assignee,
                model=row["model_spec"],
                tier=row["tier"],
                budget_usd=float(row["budget_usd"]) if row["budget_usd"] is not None else None,
                max_steps=int(row["max_steps"] or 15),
            )
        except Exception as exc:
            err_msg = getattr(exc, "message", None) or str(exc) or exc.__class__.__name__
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE tasks SET status = 'failed', error_text = ?, updated_at = ? WHERE task_id = ?",
                    (err_msg, utc_now_iso(), task_id),
                )
            self._record_task_event(task_id, assignee, "failed", {"error": err_msg})
            self._emit_event("task.failed", assignee, {"task_id": task_id, "error": err_msg})
            return self.get_task(task_id, caller_agent=caller_agent)

        run_status = str(run_res.get("status") or "failed")
        run_cost = float(run_res.get("cost_usd") or 0.0)
        final_answer = run_res.get("final_answer")
        error_text = run_res.get("error_text")
        task_status = "done" if run_status == "completed" else "failed"
        if task_status == "failed" and not error_text:
            error_text = f"Runtime ended with status '{run_status}'"

        new_spent = float(row["spent_usd"] or 0.0) + run_cost
        result_meta = {
            "run_id": run_res.get("run_id"),
            "run_status": run_status,
            "step_count": run_res.get("step_count", 0),
            "tokens_in": run_res.get("tokens_in", 0),
            "tokens_out": run_res.get("tokens_out", 0),
            "cost_usd": round(run_cost, 8),
        }

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                UPDATE tasks
                SET status = ?, spent_usd = ?, result_text = ?, result_json = ?,
                    error_text = ?, updated_at = ?
                WHERE task_id = ?
                """,
                (
                    task_status,
                    new_spent,
                    final_answer,
                    json.dumps(result_meta, default=str),
                    error_text,
                    utc_now_iso(),
                    task_id,
                ),
            )

        if final_answer:
            self._add_artifact(
                task_id=task_id,
                name=f"{task_id}_result.txt",
                kind="result",
                content_text=str(final_answer),
                uri=None,
                created_by=assignee,
            )

        if run_cost > 0.0 and row["parent_id"]:
            self._rollup_spend(str(row["parent_id"]), run_cost)

        ev_kind = "completed" if task_status == "done" else "failed"
        self._record_task_event(task_id, assignee, ev_kind, result_meta)
        self._emit_event(
            f"task.{ev_kind}",
            assignee,
            {"task_id": task_id, "status": task_status, "cost_usd": round(run_cost, 8)},
        )
        return self.get_task(task_id, caller_agent=caller_agent)

    def handoff_task(
        self,
        task_id: str,
        to_agent: str,
        harness_id: Optional[str] = None,
        model_spec: Optional[str] = None,
        note: str = "",
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_task_row(task_id)
        self._assert_task_access(row, caller_agent)
        clean_to = (to_agent or "").strip()
        if not clean_to:
            raise UsageError("to_agent must not be empty")
        self._assert_capability_subset(caller_agent, clean_to)

        eff_harness = harness_id if harness_id is not None else row["harness_id"]
        self._assert_harness_delegatable(caller_agent, str(eff_harness) if eff_harness is not None else None)
        eff_model = model_spec if model_spec is not None else row["model_spec"]
        new_status = "assigned" if str(row["status"]) == "queued" else str(row["status"])

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                UPDATE tasks
                SET assignee_agent = ?, harness_id = ?, model_spec = ?, status = ?, updated_at = ?
                WHERE task_id = ?
                """,
                (clean_to, eff_harness, eff_model, new_status, utc_now_iso(), task_id),
            )

        detail = {
            "from_agent": row["assignee_agent"],
            "to_agent": clean_to,
            "harness_id": eff_harness,
            "model_spec": eff_model,
            "note": note,
        }
        self._record_task_event(task_id, caller_agent, "handoff", detail)
        self._emit_event("task.handoff", caller_agent, {"task_id": task_id, **detail})
        return self.get_task(task_id, caller_agent=caller_agent)

    def ask_human(
        self,
        task_id: str,
        prompt: str,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_task_row(task_id)
        self._assert_task_access(row, caller_agent)
        clean_prompt = (prompt or "").strip()
        if not clean_prompt:
            raise UsageError("prompt must not be empty")

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE tasks SET status = 'awaiting_approval', approval_prompt = ?, updated_at = ? WHERE task_id = ?",
                (clean_prompt, utc_now_iso(), task_id),
            )

        self._record_task_event(task_id, caller_agent, "ask_human", {"prompt": clean_prompt})
        self._emit_event(
            "task.approval_required",
            caller_agent,
            {"task_id": task_id, "prompt": clean_prompt},
        )
        return self.get_task(task_id, caller_agent=caller_agent)

    def approve_task(
        self,
        task_id: str,
        decision: str = "approve",
        note: str = "",
        decided_by: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_task_row(task_id)
        self._assert_task_access(row, decided_by)
        if decided_by != "root":
            if decided_by != str(row["created_by"]) or decided_by == str(row["assignee_agent"] or ""):
                raise PolicyDeniedError(
                    f"Agent '{decided_by}' is not allowed to approve/reject task '{task_id}' (self-approval and non-creator approval are forbidden)",
                    details={
                        "decided_by": decided_by,
                        "task_id": task_id,
                        "created_by": str(row["created_by"]),
                        "assignee_agent": row["assignee_agent"],
                    },
                )
        clean_decision = (decision or "").strip().lower()
        if clean_decision not in ("approve", "reject"):
            raise UsageError(
                f"Invalid decision '{decision}'. Expected 'approve' or 'reject'.",
                details={"decision": decision},
            )

        cur_status = str(row["status"])
        if clean_decision == "approve":
            if cur_status == "review":
                new_status = "done"
            else:
                new_status = "assigned" if row["assignee_agent"] else "queued"
            error_text = None
            ev_kind = "approved"
        else:
            new_status = "cancelled"
            error_text = note or "Rejected by human"
            ev_kind = "rejected"

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                UPDATE tasks
                SET status = ?, approval_prompt = NULL, error_text = ?, updated_at = ?
                WHERE task_id = ?
                """,
                (new_status, error_text, utc_now_iso(), task_id),
            )

        detail = {"decision": clean_decision, "note": note, "decided_by": decided_by, "new_status": new_status}
        self._record_task_event(task_id, decided_by, ev_kind, detail)
        self._emit_event(f"task.{ev_kind}", decided_by, {"task_id": task_id, **detail})
        return self.get_task(task_id, caller_agent=decided_by)

    def review_task(
        self,
        task_id: str,
        verdict: str = "approve",
        feedback: str = "",
        reviewer: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_task_row(task_id)
        self._assert_task_access(row, reviewer)
        if reviewer != "root":
            if reviewer != str(row["created_by"]) or reviewer == str(row["assignee_agent"] or ""):
                raise PolicyDeniedError(
                    f"Agent '{reviewer}' is not allowed to review task '{task_id}' (self-review and non-creator review are forbidden)",
                    details={
                        "reviewer": reviewer,
                        "task_id": task_id,
                        "created_by": str(row["created_by"]),
                        "assignee_agent": row["assignee_agent"],
                    },
                )
        clean_verdict = (verdict or "").strip().lower()
        if clean_verdict not in ("approve", "changes_requested"):
            raise UsageError(
                f"Invalid review verdict '{verdict}'. Expected 'approve' or 'changes_requested'.",
                details={"verdict": verdict},
            )

        new_status = "done" if clean_verdict == "approve" else "queued"
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE tasks SET status = ?, updated_at = ? WHERE task_id = ?",
                (new_status, utc_now_iso(), task_id),
            )

        detail = {"verdict": clean_verdict, "feedback": feedback, "reviewer": reviewer, "new_status": new_status}
        self._record_task_event(task_id, reviewer, "reviewed", detail)
        self._emit_event("task.reviewed", reviewer, {"task_id": task_id, **detail})
        return self.get_task(task_id, caller_agent=reviewer)

    def synthesize_task(
        self,
        parent_task_id: str,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        parent = self._fetch_task_row(parent_task_id)
        self._assert_task_access(parent, caller_agent)

        all_child_rows = self.store.fetchall(
            "SELECT * FROM tasks WHERE parent_id = ? ORDER BY created_at ASC, task_id ASC",
            (parent_task_id,),
        )
        if caller_agent != "root":
            child_rows = [
                c
                for c in all_child_rows
                if str(c["created_by"]) == caller_agent or str(c["assignee_agent"] or "") == caller_agent
            ]
        else:
            child_rows = all_child_rows
        children_summary: list[dict[str, Any]] = []
        collected_artifacts: list[dict[str, Any]] = []
        text_sections: list[str] = []
        total_child_spent = 0.0

        for child in child_rows:
            cid = str(child["task_id"])
            c_spent = float(child["spent_usd"] or 0.0)
            total_child_spent += c_spent
            c_arts = self.store.fetchall(
                "SELECT * FROM task_artifacts WHERE task_id = ? ORDER BY created_at ASC",
                (cid,),
            )
            art_list = [
                {
                    "artifact_id": str(a["artifact_id"]),
                    "task_id": cid,
                    "name": str(a["name"]),
                    "kind": str(a["kind"]),
                    "content_text": a["content_text"],
                    "uri": a["uri"],
                }
                for a in c_arts
            ]
            collected_artifacts.extend(art_list)
            children_summary.append(
                {
                    "task_id": cid,
                    "goal": str(child["goal"]),
                    "assignee_agent": child["assignee_agent"],
                    "status": str(child["status"]),
                    "spent_usd": round(c_spent, 8),
                    "result_text": child["result_text"],
                    "error_text": child["error_text"],
                }
            )
            header = f"### Subtask {cid} [{child['status']}] ({child['goal']})"
            body = str(child["result_text"] or child["error_text"] or "(no output)")
            text_sections.append(f"{header}\n{body}")

        synthesized_text = "\n\n".join(text_sections) if text_sections else (parent["result_text"] or "Completed with no subtasks.")
        all_done = all(str(c["status"]) == "done" for c in all_child_rows) if all_child_rows else True
        new_status = "done" if all_done else str(parent["status"])

        # Ensure parent spent_usd is at least total_child_spent (without double-counting rolled-up spend)
        cur_parent_spent = float(parent["spent_usd"] or 0.0)
        eff_spent = max(cur_parent_spent, total_child_spent)

        synth_json = {
            "synthesized": True,
            "child_count": len(children_summary),
            "all_children_done": all_done,
            "total_child_spent_usd": round(total_child_spent, 8),
            "children": children_summary,
            "artifacts": collected_artifacts,
        }

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                UPDATE tasks
                SET status = ?, spent_usd = ?, result_text = ?, result_json = ?, updated_at = ?
                WHERE task_id = ?
                """,
                (
                    new_status,
                    eff_spent,
                    synthesized_text,
                    json.dumps(synth_json, default=str),
                    utc_now_iso(),
                    parent_task_id,
                ),
            )

        self._add_artifact(
            task_id=parent_task_id,
            name=f"{parent_task_id}_synthesis.md",
            kind="synthesis",
            content_text=synthesized_text,
            uri=None,
            created_by=caller_agent,
        )
        self._record_task_event(
            parent_task_id,
            caller_agent,
            "synthesized",
            {"child_count": len(children_summary), "all_children_done": all_done, "spent_usd": round(eff_spent, 8)},
        )
        self._emit_event(
            "task.synthesized",
            caller_agent,
            {"task_id": parent_task_id, "status": new_status, "child_count": len(children_summary)},
        )
        return self.get_task(parent_task_id, caller_agent=caller_agent)

    def pause_task(self, task_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_task_row(task_id)
        self._assert_task_access(row, caller_agent)
        if row["harness_id"] and str(row["harness_id"]) != "native" and self.harnesses is not None:
            try:
                self.harnesses.stop_harness(str(row["harness_id"]), caller_agent=caller_agent)
            except Exception:
                pass
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE tasks SET status = 'queued', updated_at = ? WHERE task_id = ?",
                (utc_now_iso(), task_id),
            )
        self._record_task_event(task_id, caller_agent, "paused", {})
        self._emit_event("task.paused", caller_agent, {"task_id": task_id})
        return self.get_task(task_id, caller_agent=caller_agent)

    def kill_task(self, task_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_task_row(task_id)
        self._assert_task_access(row, caller_agent)
        if row["harness_id"] and str(row["harness_id"]) != "native" and self.harnesses is not None:
            try:
                self.harnesses.stop_harness(str(row["harness_id"]), caller_agent=caller_agent)
            except Exception:
                pass
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE tasks SET status = 'cancelled', updated_at = ? WHERE task_id = ?",
                (utc_now_iso(), task_id),
            )
        self._record_task_event(task_id, caller_agent, "killed", {})
        self._emit_event("task.killed", caller_agent, {"task_id": task_id})
        return self.get_task(task_id, caller_agent=caller_agent)

    def get_task(
        self,
        task_id: str,
        caller_agent: str = "root",
        include_events: bool = True,
        include_artifacts: bool = True,
    ) -> dict[str, Any]:
        row = self._fetch_task_row(task_id)
        self._assert_task_access(row, caller_agent)
        return self._row_to_dict(
            row,
            include_events=include_events,
            include_artifacts=include_artifacts,
            include_deps=True,
        )

    def list_tasks(
        self,
        *,
        status: Optional[str] = None,
        assignee_agent: Optional[str] = None,
        created_by: Optional[str] = None,
        parent_id: Optional[str] = None,
        caller_agent: str = "root",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if status is not None and status.strip():
            clean_status = status.strip()
            if clean_status not in VALID_TASK_STATUSES:
                raise UsageError(
                    f"Invalid task status '{status}'. Expected one of: {sorted(VALID_TASK_STATUSES)}",
                    details={"status": status},
                )
            clauses.append("status = ?")
            params.append(clean_status)

        if assignee_agent is not None and assignee_agent.strip():
            clauses.append("assignee_agent = ?")
            params.append(assignee_agent.strip())

        if created_by is not None and created_by.strip():
            clauses.append("created_by = ?")
            params.append(created_by.strip())

        if parent_id is not None and parent_id.strip():
            clauses.append("parent_id = ?")
            params.append(parent_id.strip())

        if caller_agent != "root":
            clauses.append("(created_by = ? OR assignee_agent = ?)")
            params.extend([caller_agent, caller_agent])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(int(limit), 1000))
        params.append(safe_limit)

        rows = self.store.fetchall(
            f"SELECT * FROM tasks {where_sql} ORDER BY priority DESC, created_at DESC LIMIT ?",
            tuple(params),
        )
        return [self._row_to_dict(r, include_events=False, include_artifacts=False) for r in rows]

    def get_task_tree(self, root_task_id: str, caller_agent: str = "root") -> dict[str, Any]:
        root_row = self._fetch_task_row(root_task_id)
        self._assert_task_access(root_row, caller_agent)
        actual_root_id = str(root_row["root_task_id"])

        rows = self.store.fetchall(
            "SELECT * FROM tasks WHERE root_task_id = ? ORDER BY depth ASC, created_at ASC",
            (actual_root_id,),
        )
        nodes: dict[str, dict[str, Any]] = {}
        for r in rows:
            if caller_agent != "root":
                if str(r["created_by"]) != caller_agent and str(r["assignee_agent"] or "") != caller_agent:
                    continue
            d = self._row_to_dict(r, include_events=False, include_artifacts=False)
            d["children"] = []
            nodes[d["task_id"]] = d

        for tid, node in nodes.items():
            pid = node.get("parent_id")
            if pid and pid in nodes and pid != tid:
                nodes[pid]["children"].append(node)

        root_node = nodes.get(root_task_id) or nodes.get(actual_root_id)
        return {"root_task_id": actual_root_id, "tree": root_node}


# ---------------------------------------------------------------------------
# Command Registry Integration
# ---------------------------------------------------------------------------

class TaskCreateArgs(BaseModel):
    goal: str = Field(..., min_length=1, description="Task goal description.")
    assignee_agent: Optional[str] = Field(default=None, description="Agent ID assigned to execute the task.")
    harness_id: Optional[str] = Field(default=None, description="Optional harness ID to run the task.")
    model_spec: Optional[str] = Field(default=None, description="Optional model spec (provider:model).")
    tier: Optional[str] = Field(default=None, description="Optional routing tier.")
    budget_usd: Optional[float] = Field(default=None, ge=0, description="Maximum USD budget for this task.")
    max_steps: int = Field(default=15, ge=1, le=200, description="Maximum agent loop steps.")
    priority: int = Field(default=0, description="Task priority (higher runs first).")
    depends_on: list[str] = Field(default_factory=list, description="Task IDs that must complete first.")
    auto_run: bool = Field(default=False, description="Execute immediately after creation.")


class TaskListArgs(BaseModel):
    status: Optional[str] = Field(default=None, description="Filter by task status.")
    assignee_agent: Optional[str] = Field(default=None, description="Filter by assignee agent.")
    created_by: Optional[str] = Field(default=None, description="Filter by creator agent.")
    parent_id: Optional[str] = Field(default=None, description="Filter by parent task ID.")
    limit: int = Field(default=100, ge=1, le=1000, description="Maximum tasks to return.")


class TaskShowArgs(BaseModel):
    task_id: str = Field(..., min_length=1, description="Task ID.")
    include_events: bool = Field(default=True, description="Include task event log.")
    include_artifacts: bool = Field(default=True, description="Include task artifacts.")


class TaskTreeArgs(BaseModel):
    task_id: str = Field(..., min_length=1, description="Root or target task ID.")


class TaskDelegateArgs(BaseModel):
    parent_task_id: str = Field(..., min_length=1, description="Parent task ID.")
    goal: str = Field(..., min_length=1, description="Subtask goal description.")
    assignee_agent: Optional[str] = Field(default=None, description="Assignee agent ID.")
    harness_id: Optional[str] = Field(default=None, description="Optional harness ID.")
    model_spec: Optional[str] = Field(default=None, description="Optional model spec.")
    tier: Optional[str] = Field(default=None, description="Optional routing tier.")
    budget_usd: Optional[float] = Field(default=None, ge=0, description="USD budget slice from parent.")
    max_steps: int = Field(default=15, ge=1, le=200, description="Maximum steps.")
    auto_run: bool = Field(default=False, description="Execute immediately after delegating.")


class TaskRunArgs(BaseModel):
    task_id: str = Field(..., min_length=1, description="Task ID to execute.")
    timeout_s: Optional[float] = Field(default=None, gt=0, description="Optional timeout for harness execution.")


class TaskHandoffArgs(BaseModel):
    task_id: str = Field(..., min_length=1, description="Task ID to hand off.")
    to_agent: str = Field(..., min_length=1, description="Target agent ID.")
    harness_id: Optional[str] = Field(default=None, description="Optional updated harness ID.")
    model_spec: Optional[str] = Field(default=None, description="Optional updated model spec.")
    note: str = Field(default="", description="Handoff context note.")


class TaskAskHumanArgs(BaseModel):
    task_id: str = Field(..., min_length=1, description="Task ID.")
    prompt: str = Field(..., min_length=1, description="Question or approval prompt for the human operator.")


class TaskApproveArgs(BaseModel):
    task_id: str = Field(..., min_length=1, description="Task ID.")
    decision: str = Field(default="approve", description="Decision: approve or reject.")
    note: str = Field(default="", description="Optional operator note.")


class TaskReviewArgs(BaseModel):
    task_id: str = Field(..., min_length=1, description="Task ID.")
    verdict: str = Field(default="approve", description="Verdict: approve or changes_requested.")
    feedback: str = Field(default="", description="Review feedback.")


class TaskIdOnlyArgs(BaseModel):
    task_id: str = Field(..., min_length=1, description="Task ID.")


def _resolve_delegation(ctx: Any) -> DelegationEngine:
    eng = getattr(ctx, "delegation", None)
    if eng is not None:
        return eng
    return DelegationEngine(
        ctx=ctx,
        store=ctx.store,
        agents=ctx.agents,
        auth=ctx.auth,
        policy=ctx.policy,
        budgets=getattr(ctx, "budgets", None),
        runtime=getattr(ctx, "runtime", None),
        harnesses=getattr(ctx, "harnesses", None),
        bus=getattr(ctx, "bus", None),
    )


def register_delegation_commands(registry: CommandRegistry) -> None:
    def _caller(ctx: Any) -> str:
        return str(getattr(ctx, "agent_id", "root") or "root")

    def _handle_create(ctx: Any, args: TaskCreateArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).create_task(
            goal=args.goal,
            created_by=_caller(ctx),
            assignee_agent=args.assignee_agent,
            harness_id=args.harness_id,
            model_spec=args.model_spec,
            tier=args.tier,
            budget_usd=args.budget_usd,
            max_steps=args.max_steps,
            priority=args.priority,
            depends_on=args.depends_on,
            auto_run=args.auto_run,
        )

    def _handle_list(ctx: Any, args: TaskListArgs) -> dict[str, Any]:
        tasks = _resolve_delegation(ctx).list_tasks(
            status=args.status,
            assignee_agent=args.assignee_agent,
            created_by=args.created_by,
            parent_id=args.parent_id,
            caller_agent=_caller(ctx),
            limit=args.limit,
        )
        return {"tasks": tasks}

    def _handle_show(ctx: Any, args: TaskShowArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).get_task(
            args.task_id,
            caller_agent=_caller(ctx),
            include_events=args.include_events,
            include_artifacts=args.include_artifacts,
        )

    def _handle_tree(ctx: Any, args: TaskTreeArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).get_task_tree(args.task_id, caller_agent=_caller(ctx))

    def _handle_delegate(ctx: Any, args: TaskDelegateArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).delegate_task(
            parent_task_id=args.parent_task_id,
            goal=args.goal,
            assignee_agent=args.assignee_agent,
            harness_id=args.harness_id,
            model_spec=args.model_spec,
            tier=args.tier,
            budget_usd=args.budget_usd,
            max_steps=args.max_steps,
            caller_agent=_caller(ctx),
            auto_run=args.auto_run,
        )

    def _handle_run(ctx: Any, args: TaskRunArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).execute_task(
            args.task_id,
            caller_agent=_caller(ctx),
            timeout_s=args.timeout_s,
        )

    def _handle_handoff(ctx: Any, args: TaskHandoffArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).handoff_task(
            task_id=args.task_id,
            to_agent=args.to_agent,
            harness_id=args.harness_id,
            model_spec=args.model_spec,
            note=args.note,
            caller_agent=_caller(ctx),
        )

    def _handle_ask_human(ctx: Any, args: TaskAskHumanArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).ask_human(
            task_id=args.task_id,
            prompt=args.prompt,
            caller_agent=_caller(ctx),
        )

    def _handle_approve(ctx: Any, args: TaskApproveArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).approve_task(
            task_id=args.task_id,
            decision=args.decision,
            note=args.note,
            decided_by=_caller(ctx),
        )

    def _handle_review(ctx: Any, args: TaskReviewArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).review_task(
            task_id=args.task_id,
            verdict=args.verdict,
            feedback=args.feedback,
            reviewer=_caller(ctx),
        )

    def _handle_synthesize(ctx: Any, args: TaskIdOnlyArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).synthesize_task(
            parent_task_id=args.task_id,
            caller_agent=_caller(ctx),
        )

    def _handle_pause(ctx: Any, args: TaskIdOnlyArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).pause_task(args.task_id, caller_agent=_caller(ctx))

    def _handle_kill(ctx: Any, args: TaskIdOnlyArgs) -> dict[str, Any]:
        return _resolve_delegation(ctx).kill_task(args.task_id, caller_agent=_caller(ctx))

    specs = [
        CommandSpec(
            name="task.create",
            description="Create a new top-level task on the AIOS task board.",
            args_model=TaskCreateArgs,
            required_capability="task.write",
            handler=_handle_create,
        ),
        CommandSpec(
            name="task.list",
            description="List tasks visible to the calling agent.",
            args_model=TaskListArgs,
            required_capability="task.read",
            read_only=True,
            handler=_handle_list,
        ),
        CommandSpec(
            name="task.show",
            description="Show full task details, dependencies, events, and artifacts.",
            args_model=TaskShowArgs,
            required_capability="task.read",
            read_only=True,
            handler=_handle_show,
        ),
        CommandSpec(
            name="task.tree",
            description="Return the hierarchical subtask tree rooted at a task.",
            args_model=TaskTreeArgs,
            required_capability="task.read",
            read_only=True,
            handler=_handle_tree,
        ),
        CommandSpec(
            name="task.delegate",
            description="Delegate a child subtask under a parent task with depth, policy, and budget enforcement.",
            args_model=TaskDelegateArgs,
            required_capability="task.write",
            handler=_handle_delegate,
        ),
        CommandSpec(
            name="task.run",
            description="Execute a task via native AgentRuntime or an assigned external harness.",
            args_model=TaskRunArgs,
            required_capability="task.write",
            handler=_handle_run,
        ),
        CommandSpec(
            name="task.handoff",
            description="Reassign a task to another agent or harness with a handoff note.",
            args_model=TaskHandoffArgs,
            required_capability="task.write",
            handler=_handle_handoff,
        ),
        CommandSpec(
            name="task.ask_human",
            description="Pause a task in awaiting_approval state and request human input.",
            args_model=TaskAskHumanArgs,
            required_capability="task.write",
            handler=_handle_ask_human,
        ),
        CommandSpec(
            name="task.approve",
            description="Approve or reject a task awaiting human decision.",
            args_model=TaskApproveArgs,
            required_capability="task.write",
            handler=_handle_approve,
        ),
        CommandSpec(
            name="task.review",
            description="Submit a review verdict (approve or changes_requested) for a task.",
            args_model=TaskReviewArgs,
            required_capability="task.write",
            handler=_handle_review,
        ),
        CommandSpec(
            name="task.synthesize",
            description="Aggregate child task results and artifacts into the parent task.",
            args_model=TaskIdOnlyArgs,
            required_capability="task.write",
            handler=_handle_synthesize,
        ),
        CommandSpec(
            name="task.pause",
            description="Pause a task and return it to queued status.",
            args_model=TaskIdOnlyArgs,
            required_capability="task.write",
            handler=_handle_pause,
        ),
        CommandSpec(
            name="task.kill",
            description="Cancel a task and stop any associated harness process.",
            args_model=TaskIdOnlyArgs,
            required_capability="task.write",
            handler=_handle_kill,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
