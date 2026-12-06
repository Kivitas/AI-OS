from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from aios.core.errors import BudgetExceededError, UsageError
from aios.core.models import utc_now_iso
from aios.store.sqlite_store import SQLiteStore

VALID_SCOPE_TYPES: frozenset[str] = frozenset({"global", "agent", "provider", "task"})
WARNING_THRESHOLD: float = 0.80


def _today_utc_prefix() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class BudgetManager:
    """Tracks and enforces USD and token spending budgets across global, agent, provider, and task scopes."""

    def __init__(self, store: SQLiteStore, bus: Any = None) -> None:
        self.store = store
        self.bus = bus

    def _emit_event(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    @staticmethod
    def _validate_scope(scope_type: str, scope_id: Optional[str]) -> tuple[str, str]:
        stype = (scope_type or "").strip().lower()
        if stype not in VALID_SCOPE_TYPES:
            raise UsageError(
                f"Invalid budget scope_type '{scope_type}'. Expected one of: {', '.join(sorted(VALID_SCOPE_TYPES))}.",
                details={"scope_type": scope_type},
            )
        sid = (scope_id or "").strip()
        if stype == "global":
            sid = sid or "*"
        elif not sid:
            raise UsageError(
                f"scope_id is required for budget scope_type '{stype}'.",
                details={"scope_type": stype},
            )
        return stype, sid

    def _query_spend(self, scope_type: str, scope_id: str) -> dict[str, Any]:
        today_prefix = _today_utc_prefix()
        like_pattern = f"{today_prefix}%"

        if scope_type == "global":
            where_total = ""
            params_total: tuple[Any, ...] = ()
            where_day = "WHERE ts LIKE ?"
            params_day: tuple[Any, ...] = (like_pattern,)
        elif scope_type == "agent":
            where_total = "WHERE agent_id = ?"
            params_total = (scope_id,)
            where_day = "WHERE agent_id = ? AND ts LIKE ?"
            params_day = (scope_id, like_pattern)
        elif scope_type == "provider":
            where_total = "WHERE provider_id = ?"
            params_total = (scope_id,)
            where_day = "WHERE provider_id = ? AND ts LIKE ?"
            params_day = (scope_id, like_pattern)
        elif scope_type == "task":
            where_total = "WHERE task_id = ?"
            params_total = (scope_id,)
            where_day = "WHERE task_id = ? AND ts LIKE ?"
            params_day = (scope_id, like_pattern)
        else:
            return {
                "usd_day": 0.0,
                "usd_total": 0.0,
                "tokens_day": 0,
                "tokens_total": 0,
            }

        day_row = self.store.fetchone(
            f"""
            SELECT
                COALESCE(SUM(cost_usd), 0.0) AS usd,
                COALESCE(SUM(tokens_in + tokens_out), 0) AS tokens
            FROM llm_usage
            {where_day}
            """,
            params_day,
        )
        total_row = self.store.fetchone(
            f"""
            SELECT
                COALESCE(SUM(cost_usd), 0.0) AS usd,
                COALESCE(SUM(tokens_in + tokens_out), 0) AS tokens
            FROM llm_usage
            {where_total}
            """,
            params_total,
        )
        return {
            "usd_day": float(day_row["usd"] or 0.0) if day_row else 0.0,
            "usd_total": float(total_row["usd"] or 0.0) if total_row else 0.0,
            "tokens_day": int(day_row["tokens"] or 0) if day_row else 0,
            "tokens_total": int(total_row["tokens"] or 0) if total_row else 0,
        }

    def _row_to_dict(self, row: Any, include_spend: bool = True) -> dict[str, Any]:
        stype = str(row["scope_type"])
        sid = str(row["scope_id"])
        out: dict[str, Any] = {
            "scope_type": stype,
            "scope_id": sid,
            "max_usd_day": float(row["max_usd_day"]) if row["max_usd_day"] is not None else None,
            "max_usd_total": float(row["max_usd_total"]) if row["max_usd_total"] is not None else None,
            "max_tokens_day": int(row["max_tokens_day"]) if row["max_tokens_day"] is not None else None,
            "max_tokens_total": int(row["max_tokens_total"]) if row["max_tokens_total"] is not None else None,
            "hard_stop": bool(row["hard_stop"]),
            "updated_at": str(row["updated_at"]),
        }
        if include_spend:
            spend = self._query_spend(stype, sid)
            out["spend"] = {
                "usd_day": round(spend["usd_day"], 8),
                "usd_total": round(spend["usd_total"], 8),
                "tokens_day": spend["tokens_day"],
                "tokens_total": spend["tokens_total"],
            }
        return out

    def set_budget(
        self,
        scope_type: str,
        scope_id: str,
        max_usd_day: Optional[float] = None,
        max_usd_total: Optional[float] = None,
        max_tokens_day: Optional[int] = None,
        max_tokens_total: Optional[int] = None,
        hard_stop: bool = True,
    ) -> dict[str, Any]:
        stype, sid = self._validate_scope(scope_type, scope_id)
        for name, val in (
            ("max_usd_day", max_usd_day),
            ("max_usd_total", max_usd_total),
            ("max_tokens_day", max_tokens_day),
            ("max_tokens_total", max_tokens_total),
        ):
            if val is not None and val < 0:
                raise UsageError(f"{name} must be non-negative.", details={name: val})

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO budgets (
                    scope_type, scope_id, max_usd_day, max_usd_total,
                    max_tokens_day, max_tokens_total, hard_stop, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope_type, scope_id) DO UPDATE SET
                    max_usd_day = excluded.max_usd_day,
                    max_usd_total = excluded.max_usd_total,
                    max_tokens_day = excluded.max_tokens_day,
                    max_tokens_total = excluded.max_tokens_total,
                    hard_stop = excluded.hard_stop,
                    updated_at = excluded.updated_at
                """,
                (
                    stype,
                    sid,
                    float(max_usd_day) if max_usd_day is not None else None,
                    float(max_usd_total) if max_usd_total is not None else None,
                    int(max_tokens_day) if max_tokens_day is not None else None,
                    int(max_tokens_total) if max_tokens_total is not None else None,
                    1 if hard_stop else 0,
                    now,
                ),
            )
        budget = self.get_budget(stype, sid)
        assert budget is not None
        return budget

    def get_budget(self, scope_type: str, scope_id: str) -> Optional[dict[str, Any]]:
        stype, sid = self._validate_scope(scope_type, scope_id)
        row = self.store.fetchone(
            "SELECT * FROM budgets WHERE scope_type = ? AND scope_id = ?",
            (stype, sid),
        )
        if row is None:
            return None
        return self._row_to_dict(row, include_spend=True)

    def list_budgets(
        self,
        scope_type: Optional[str] = None,
        scope_id: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if scope_type is not None:
            stype = scope_type.strip().lower()
            if stype not in VALID_SCOPE_TYPES:
                raise UsageError(
                    f"Invalid budget scope_type '{scope_type}'.",
                    details={"scope_type": scope_type},
                )
            clauses.append("scope_type = ?")
            params.append(stype)
        if scope_id is not None:
            clauses.append("scope_id = ?")
            params.append(scope_id.strip())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.store.fetchall(
            f"SELECT * FROM budgets {where_sql} ORDER BY scope_type ASC, scope_id ASC",
            tuple(params),
        )
        return [self._row_to_dict(r, include_spend=True) for r in rows]

    def reset_budget(self, scope_type: str, scope_id: str) -> dict[str, Any]:
        stype, sid = self._validate_scope(scope_type, scope_id)
        with self.store.transaction(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM budgets WHERE scope_type = ? AND scope_id = ?",
                (stype, sid),
            )
            deleted = cur.rowcount > 0
        return {
            "reset": True,
            "deleted": deleted,
            "scope_type": stype,
            "scope_id": sid,
        }

    def check_budget(
        self,
        agent_id: str,
        provider_id: Optional[str] = None,
        task_id: Optional[str] = None,
        run_budget_usd: Optional[float] = None,
        current_run_usd: float = 0.0,
    ) -> dict[str, Any]:
        """Verify all applicable budgets; emit warnings at >=80% and raise BudgetExceededError on hard stop."""
        warnings: list[dict[str, Any]] = []

        # 1. Per-run USD budget check
        if run_budget_usd is not None:
            try:
                limit_val = float(run_budget_usd)
                used_val = float(current_run_usd or 0.0)
            except (TypeError, ValueError) as exc:
                raise UsageError(
                    f"Invalid run budget values (run_budget_usd={run_budget_usd!r}, current_run_usd={current_run_usd!r})."
                ) from exc
            if limit_val < 0:
                raise UsageError(
                    f"run_budget_usd must be non-negative (got {limit_val}).",
                    details={"run_budget_usd": limit_val},
                )
            if used_val >= limit_val:
                payload = {
                    "scope_type": "run",
                    "scope_id": agent_id,
                    "metric": "run_usd",
                    "used": round(used_val, 8),
                    "limit": round(limit_val, 8),
                    "hard_stop": True,
                    "agent_id": agent_id,
                    "provider_id": provider_id,
                    "task_id": task_id,
                }
                self._emit_event("budget.exceeded", agent_id, payload)
                raise BudgetExceededError(
                    f"Run budget exceeded: used ${used_val:.6f} >= limit ${limit_val:.6f}.",
                    details=payload,
                )
            if limit_val > 0 and (used_val / limit_val) >= WARNING_THRESHOLD:
                warn_payload = {
                    "scope_type": "run",
                    "scope_id": agent_id,
                    "metric": "run_usd",
                    "used": round(used_val, 8),
                    "limit": round(limit_val, 8),
                    "ratio": round(used_val / limit_val, 4),
                    "agent_id": agent_id,
                    "provider_id": provider_id,
                    "task_id": task_id,
                }
                warnings.append(warn_payload)
                self._emit_event("budget.warning", agent_id, warn_payload)

        # 2. Persistent scope budgets
        scopes_to_check: list[tuple[str, str]] = [("global", "*")]
        if agent_id:
            scopes_to_check.append(("agent", agent_id))
        if provider_id:
            scopes_to_check.append(("provider", provider_id))
        if task_id:
            scopes_to_check.append(("task", task_id))

        for stype, sid in scopes_to_check:
            row = self.store.fetchone(
                "SELECT * FROM budgets WHERE scope_type = ? AND scope_id = ?",
                (stype, sid),
            )
            if row is None:
                continue

            hard_stop = bool(row["hard_stop"])
            spend = self._query_spend(stype, sid)
            checks: list[tuple[str, float, Optional[float]]] = [
                ("max_usd_day", float(spend["usd_day"]), float(row["max_usd_day"]) if row["max_usd_day"] is not None else None),
                ("max_usd_total", float(spend["usd_total"]), float(row["max_usd_total"]) if row["max_usd_total"] is not None else None),
                ("max_tokens_day", float(spend["tokens_day"]), float(row["max_tokens_day"]) if row["max_tokens_day"] is not None else None),
                ("max_tokens_total", float(spend["tokens_total"]), float(row["max_tokens_total"]) if row["max_tokens_total"] is not None else None),
            ]

            for metric, used_val, limit_val in checks:
                if limit_val is None:
                    continue
                if used_val >= limit_val:
                    payload = {
                        "scope_type": stype,
                        "scope_id": sid,
                        "metric": metric,
                        "used": round(used_val, 8),
                        "limit": round(limit_val, 8),
                        "hard_stop": hard_stop,
                        "agent_id": agent_id,
                        "provider_id": provider_id,
                        "task_id": task_id,
                    }
                    self._emit_event("budget.exceeded", agent_id, payload)
                    if hard_stop:
                        raise BudgetExceededError(
                            f"Budget exceeded for {stype}:{sid} ({metric}: {used_val:.6g} >= {limit_val:.6g}).",
                            details=payload,
                        )
                elif limit_val > 0 and (used_val / limit_val) >= WARNING_THRESHOLD:
                    warn_payload = {
                        "scope_type": stype,
                        "scope_id": sid,
                        "metric": metric,
                        "used": round(used_val, 8),
                        "limit": round(limit_val, 8),
                        "ratio": round(used_val / limit_val, 4),
                        "agent_id": agent_id,
                        "provider_id": provider_id,
                        "task_id": task_id,
                    }
                    warnings.append(warn_payload)
                    self._emit_event("budget.warning", agent_id, warn_payload)

        return {"ok": True, "warnings": warnings}
