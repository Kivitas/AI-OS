# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Real LLM spend, token analytics, and budget utilization engine for AIOS."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from aios.core.errors import UsageError
from aios.kernel.registry import CommandRegistry, CommandSpec

VALID_GROUP_BY: tuple[str, ...] = ("provider", "model", "agent", "day")


def _safe_fetchall(store: Any, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
    if store is None:
        return []
    try:
        return list(store.fetchall(sql, params))
    except sqlite3.OperationalError:
        return []


def _safe_fetchone(store: Any, sql: str, params: tuple[Any, ...] = ()) -> Any:
    if store is None:
        return None
    try:
        return store.fetchone(sql, params)
    except sqlite3.OperationalError:
        return None


def _pct(used: float, limit: float | None) -> float | None:
    if limit is None or limit <= 0:
        return None
    return round((used / float(limit)) * 100.0, 2)


def cost_summary(
    ctx: Any,
    days: int = 30,
    group_by: str = "provider",
    top_n: int = 10,
    agent_id: str | None = None,
) -> dict[str, Any]:
    """Aggregate real LLM spend, tokens, top spenders, and budget utilization from SQLite."""
    if days < 1 or days > 3650:
        raise UsageError(f"days must be between 1 and 3650 (got {days}).", details={"days": days})
    clean_group = (group_by or "provider").strip().lower()
    if clean_group not in VALID_GROUP_BY:
        raise UsageError(
            f"Invalid group_by '{group_by}'. Expected one of: {', '.join(VALID_GROUP_BY)}",
            details={"group_by": group_by, "valid_group_by": list(VALID_GROUP_BY)},
        )

    store = getattr(ctx, "store", None)
    now_utc = datetime.now(timezone.utc)
    cutoff_iso = (now_utc - timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    today_prefix = now_utc.strftime("%Y-%m-%d")

    clean_agent = agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None
    agent_filter_sql = " AND agent_id = ?" if clean_agent is not None else ""
    base_params: tuple[Any, ...] = (cutoff_iso, clean_agent) if clean_agent is not None else (cutoff_iso,)

    group_expr_map = {
        "provider": "provider_id",
        "model": "model_id",
        "agent": "agent_id",
        "day": "substr(ts, 1, 10)",
    }
    group_expr = group_expr_map[clean_group]

    tot_row = _safe_fetchone(
        store,
        f"""
        SELECT
            COUNT(*) AS calls,
            COALESCE(SUM(tokens_in), 0) AS tokens_in,
            COALESCE(SUM(tokens_out), 0) AS tokens_out,
            COALESCE(SUM(cost_usd), 0.0) AS cost_usd
        FROM llm_usage
        WHERE ts >= ?{agent_filter_sql}
        """,
        base_params,
    )
    total_calls = int(tot_row["calls"]) if tot_row else 0
    total_in = int(tot_row["tokens_in"]) if tot_row else 0
    total_out = int(tot_row["tokens_out"]) if tot_row else 0
    total_cost = round(float(tot_row["cost_usd"]), 8) if tot_row else 0.0
    total_tokens = total_in + total_out

    breakdown_rows = _safe_fetchall(
        store,
        f"""
        SELECT
            {group_expr} AS grp_key,
            COUNT(*) AS calls,
            COALESCE(SUM(tokens_in), 0) AS tokens_in,
            COALESCE(SUM(tokens_out), 0) AS tokens_out,
            COALESCE(SUM(cost_usd), 0.0) AS cost_usd
        FROM llm_usage
        WHERE ts >= ?{agent_filter_sql}
        GROUP BY {group_expr}
        ORDER BY cost_usd DESC, (SUM(tokens_in) + SUM(tokens_out)) DESC, grp_key ASC
        """,
        base_params,
    )

    breakdown: list[dict[str, Any]] = []
    for r in breakdown_rows:
        tin = int(r["tokens_in"])
        tout = int(r["tokens_out"])
        cost = round(float(r["cost_usd"]), 8)
        share_pct = round((cost / total_cost) * 100.0, 2) if total_cost > 0 else 0.0
        breakdown.append(
            {
                "key": str(r["grp_key"]),
                "calls": int(r["calls"]),
                "tokens_in": tin,
                "tokens_out": tout,
                "total_tokens": tin + tout,
                "cost_usd": cost,
                "share_pct": share_pct,
            }
        )

    spenders_rows = _safe_fetchall(
        store,
        f"""
        SELECT
            agent_id,
            COUNT(*) AS calls,
            COALESCE(SUM(tokens_in), 0) AS tokens_in,
            COALESCE(SUM(tokens_out), 0) AS tokens_out,
            COALESCE(SUM(cost_usd), 0.0) AS cost_usd
        FROM llm_usage
        WHERE ts >= ?{agent_filter_sql}
        GROUP BY agent_id
        ORDER BY cost_usd DESC, (SUM(tokens_in) + SUM(tokens_out)) DESC, agent_id ASC
        LIMIT ?
        """,
        (*base_params, max(1, min(int(top_n), 100))),
    )
    top_spenders: list[dict[str, Any]] = []
    for r in spenders_rows:
        tin = int(r["tokens_in"])
        tout = int(r["tokens_out"])
        top_spenders.append(
            {
                "agent_id": str(r["agent_id"]),
                "calls": int(r["calls"]),
                "tokens_in": tin,
                "tokens_out": tout,
                "total_tokens": tin + tout,
                "cost_usd": round(float(r["cost_usd"]), 8),
            }
        )

    # Budget utilization across configured budgets
    if clean_agent is not None:
        budget_rows = _safe_fetchall(
            store,
            """
            SELECT scope_type, scope_id, max_usd_day, max_usd_total,
                   max_tokens_day, max_tokens_total, hard_stop
            FROM budgets
            WHERE scope_type = 'agent' AND scope_id = ?
            ORDER BY scope_type ASC, scope_id ASC
            """,
            (clean_agent,),
        )
    else:
        budget_rows = _safe_fetchall(
            store,
            """
            SELECT scope_type, scope_id, max_usd_day, max_usd_total,
                   max_tokens_day, max_tokens_total, hard_stop
            FROM budgets
            ORDER BY scope_type ASC, scope_id ASC
            """,
        )
    budgets_report: list[dict[str, Any]] = []
    for b in budget_rows:
        scope_type = str(b["scope_type"])
        scope_id = str(b["scope_id"])
        if scope_type == "agent":
            where_clause = "agent_id = ?"
            params_all: tuple[Any, ...] = (scope_id,)
            params_day: tuple[Any, ...] = (scope_id, f"{today_prefix}%")
        elif scope_type == "provider":
            where_clause = "provider_id = ?"
            params_all = (scope_id,)
            params_day = (scope_id, f"{today_prefix}%")
        elif scope_type == "task":
            where_clause = "task_id = ?"
            params_all = (scope_id,)
            params_day = (scope_id, f"{today_prefix}%")
        else:
            where_clause = "1 = 1"
            params_all = ()
            params_day = (f"{today_prefix}%",)

        all_row = _safe_fetchone(
            store,
            f"""
            SELECT COALESCE(SUM(cost_usd), 0.0) AS usd,
                   COALESCE(SUM(tokens_in + tokens_out), 0) AS toks
            FROM llm_usage
            WHERE {where_clause}
            """,
            params_all,
        )
        day_row = _safe_fetchone(
            store,
            f"""
            SELECT COALESCE(SUM(cost_usd), 0.0) AS usd,
                   COALESCE(SUM(tokens_in + tokens_out), 0) AS toks
            FROM llm_usage
            WHERE {where_clause} AND ts LIKE ?
            """,
            params_day,
        )
        spent_total = round(float(all_row["usd"]), 8) if all_row else 0.0
        toks_total = int(all_row["toks"]) if all_row else 0
        spent_today = round(float(day_row["usd"]), 8) if day_row else 0.0
        toks_today = int(day_row["toks"]) if day_row else 0

        max_usd_day = float(b["max_usd_day"]) if b["max_usd_day"] is not None else None
        max_usd_total = float(b["max_usd_total"]) if b["max_usd_total"] is not None else None
        max_tokens_day = int(b["max_tokens_day"]) if b["max_tokens_day"] is not None else None
        max_tokens_total = int(b["max_tokens_total"]) if b["max_tokens_total"] is not None else None

        budgets_report.append(
            {
                "scope_type": scope_type,
                "scope_id": scope_id,
                "hard_stop": bool(b["hard_stop"]),
                "max_usd_day": max_usd_day,
                "max_usd_total": max_usd_total,
                "max_tokens_day": max_tokens_day,
                "max_tokens_total": max_tokens_total,
                "spent_usd_today": spent_today,
                "spent_usd_total": spent_total,
                "tokens_today": toks_today,
                "tokens_total": toks_total,
                "usd_day_utilization_pct": _pct(spent_today, max_usd_day),
                "usd_total_utilization_pct": _pct(spent_total, max_usd_total),
                "tokens_day_utilization_pct": _pct(float(toks_today), float(max_tokens_day) if max_tokens_day else None),
                "tokens_total_utilization_pct": _pct(float(toks_total), float(max_tokens_total) if max_tokens_total else None),
            }
        )

    result: dict[str, Any] = {
        "period_days": int(days),
        "since": cutoff_iso,
        "group_by": clean_group,
        "totals": {
            "calls": total_calls,
            "tokens_in": total_in,
            "tokens_out": total_out,
            "total_tokens": total_tokens,
            "cost_usd": total_cost,
        },
        "breakdown": breakdown,
        "top_spenders": top_spenders,
        "budgets": budgets_report,
    }
    if clean_agent is not None:
        result["agent_id"] = clean_agent
    return result


class CostSummaryArgs(BaseModel):
    days: int = Field(default=30, ge=1, le=3650, description="Lookback window in days.")
    group_by: Literal["provider", "model", "agent", "day"] = Field(
        default="provider",
        description="Grouping dimension: provider, model, agent, or day.",
    )
    top_n: int = Field(default=10, ge=1, le=100, description="Maximum top spenders to return.")


def _handle_cost_summary(ctx: Any, args: CostSummaryArgs) -> dict[str, Any]:
    caller = str(getattr(ctx, "agent_id", None) or "root")
    return cost_summary(
        ctx,
        days=args.days,
        group_by=args.group_by,
        top_n=args.top_n,
        agent_id=None if caller == "root" else caller,
    )


def register_cost_commands(registry: CommandRegistry) -> None:
    """Register ``cost.*`` kernel commands (idempotent)."""
    if registry.get("cost.summary") is None:
        registry.register(
            CommandSpec(
                name="cost.summary",
                description="Aggregate LLM spend, token usage, top spenders, and budget utilization.",
                args_model=CostSummaryArgs,
                required_capability="usage.read",
                read_only=True,
                handler=_handle_cost_summary,
            )
        )
