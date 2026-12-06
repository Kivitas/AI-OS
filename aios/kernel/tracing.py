from __future__ import annotations

import json
import os
import sqlite3
import threading
from typing import TYPE_CHECKING, Any, Optional

from pydantic import BaseModel, Field

from aios.core.errors import NotFoundError, UsageError
from aios.core.models import new_id, utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore

if TYPE_CHECKING:
    from aios.kernel.context import KernelContext
    from aios.kernel.dispatcher import CommandDispatcher

_TRACE_SPANS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS trace_spans (
    span_id TEXT PRIMARY KEY,
    trace_id TEXT NOT NULL,
    parent_span_id TEXT,
    agent_id TEXT NOT NULL,
    command TEXT NOT NULL,
    redacted_args_json TEXT NOT NULL,
    result_summary_json TEXT,
    ok INTEGER NOT NULL,
    exit_code INTEGER NOT NULL,
    duration_ms REAL NOT NULL,
    started_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trace_spans_trace_started
    ON trace_spans(trace_id, started_at);
"""

_PROM_HISTOGRAM_BUCKETS_MS: tuple[float, ...] = (1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 5000.0)


def _prom_escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _summarize_result(data: Any, error: Any = None) -> dict[str, Any]:
    if error is not None:
        if hasattr(error, "model_dump"):
            err_dict = error.model_dump(mode="json")
        elif isinstance(error, dict):
            err_dict = dict(error)
        else:
            err_dict = {"message": str(error)}
        return {"type": "error", "error": err_dict}

    if data is None:
        return {"type": "none"}
    if isinstance(data, (str, int, float, bool)):
        text = str(data)
        if len(text) > 512:
            text = text[:509] + "..."
        return {"type": type(data).__name__, "value": text}
    if isinstance(data, list):
        return {"type": "list", "length": len(data)}
    if isinstance(data, dict):
        keys = sorted(str(k) for k in data.keys())[:20]
        return {"type": "dict", "keys": keys, "key_count": len(data)}
    return {"type": type(data).__name__}


def _row_to_span(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "span_id": row["span_id"],
        "trace_id": row["trace_id"],
        "parent_span_id": row["parent_span_id"],
        "agent_id": row["agent_id"],
        "command": row["command"],
        "args": json.loads(row["redacted_args_json"]) if row["redacted_args_json"] else {},
        "result_summary": json.loads(row["result_summary_json"]) if row["result_summary_json"] else None,
        "ok": bool(row["ok"]),
        "exit_code": int(row["exit_code"]),
        "duration_ms": float(row["duration_ms"]),
        "started_at": row["started_at"],
    }


class TraceManager:
    """Manages distributed trace spans, atomic Prometheus metrics, and deterministic trace replay."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store
        self._lock = threading.Lock()
        self._commands_total: dict[tuple[str, int], int] = {}
        self._duration_ms_sum: dict[str, float] = {}
        self._duration_ms_count: dict[str, int] = {}
        self._duration_buckets: dict[str, list[int]] = {}
        self._policy_denials_total: int = 0

        self.store.execute(
            """
            CREATE TABLE IF NOT EXISTS trace_spans (
                span_id TEXT PRIMARY KEY,
                trace_id TEXT NOT NULL,
                parent_span_id TEXT,
                agent_id TEXT NOT NULL,
                command TEXT NOT NULL,
                redacted_args_json TEXT NOT NULL,
                result_summary_json TEXT,
                ok INTEGER NOT NULL,
                exit_code INTEGER NOT NULL,
                duration_ms REAL NOT NULL,
                started_at TEXT NOT NULL
            )
            """
        )
        self.store.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_trace_spans_trace_started
            ON trace_spans(trace_id, started_at)
            """
        )

    def record_metrics(
        self,
        *,
        command: str,
        exit_code: int,
        duration_ms: float,
    ) -> None:
        dur = max(0.0, float(duration_ms))
        with self._lock:
            key = (command, int(exit_code))
            self._commands_total[key] = self._commands_total.get(key, 0) + 1
            self._duration_ms_sum[command] = self._duration_ms_sum.get(command, 0.0) + dur
            self._duration_ms_count[command] = self._duration_ms_count.get(command, 0) + 1
            buckets = self._duration_buckets.setdefault(
                command, [0] * (len(_PROM_HISTOGRAM_BUCKETS_MS) + 1)
            )
            for idx, bound in enumerate(_PROM_HISTOGRAM_BUCKETS_MS):
                if dur <= bound:
                    buckets[idx] += 1
            buckets[-1] += 1  # +Inf
            if int(exit_code) == 4:  # ExitCode.ERR_POLICY_DENIED
                self._policy_denials_total += 1

    def record_span(
        self,
        *,
        trace_id: str,
        agent_id: str,
        command: str,
        redacted_args: dict[str, Any],
        result_data: Any,
        error: Any,
        ok: bool,
        exit_code: int,
        duration_ms: float,
        span_id: Optional[str] = None,
        parent_span_id: Optional[str] = None,
        started_at: Optional[str] = None,
    ) -> dict[str, Any]:
        eff_span_id = span_id or new_id("sp")
        eff_started_at = started_at or utc_now_iso()
        if parent_span_id is None:
            env_parent = os.environ.get("AIOS_TRACE_PARENT")
            if env_parent and env_parent.strip():
                parent_span_id = env_parent.strip()

        args_json = json.dumps(redacted_args or {}, default=str)
        summary_json = json.dumps(_summarize_result(result_data, error=error), default=str)

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO trace_spans (
                    span_id, trace_id, parent_span_id, agent_id, command,
                    redacted_args_json, result_summary_json, ok, exit_code, duration_ms, started_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eff_span_id,
                    trace_id,
                    parent_span_id,
                    agent_id,
                    command,
                    args_json,
                    summary_json,
                    1 if ok else 0,
                    int(exit_code),
                    float(duration_ms),
                    eff_started_at,
                ),
            )
            row = conn.execute(
                "SELECT * FROM trace_spans WHERE span_id = ?",
                (eff_span_id,),
            ).fetchone()

        self.record_metrics(command=command, exit_code=exit_code, duration_ms=duration_ms)
        assert row is not None
        return _row_to_span(row)

    def list_traces(
        self,
        limit: int = 50,
        agent_id: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        if agent_id is not None and agent_id.strip():
            rows = self.store.fetchall(
                """
                SELECT
                    trace_id,
                    MIN(started_at) AS started_at,
                    MAX(started_at) AS last_started_at,
                    COUNT(*) AS span_count,
                    SUM(duration_ms) AS total_duration_ms,
                    MIN(ok) AS all_ok,
                    MIN(agent_id) AS primary_agent_id
                FROM trace_spans
                WHERE agent_id = ?
                GROUP BY trace_id
                ORDER BY started_at DESC, trace_id DESC
                LIMIT ?
                """,
                (agent_id.strip(), safe_limit),
            )
        else:
            rows = self.store.fetchall(
                """
                SELECT
                    trace_id,
                    MIN(started_at) AS started_at,
                    MAX(started_at) AS last_started_at,
                    COUNT(*) AS span_count,
                    SUM(duration_ms) AS total_duration_ms,
                    MIN(ok) AS all_ok,
                    MIN(agent_id) AS primary_agent_id
                FROM trace_spans
                GROUP BY trace_id
                ORDER BY started_at DESC, trace_id DESC
                LIMIT ?
                """,
                (safe_limit,),
            )

        traces: list[dict[str, Any]] = []
        for row in rows:
            root_row = self.store.fetchone(
                """
                SELECT command, agent_id
                FROM trace_spans
                WHERE trace_id = ?
                ORDER BY CASE WHEN parent_span_id IS NULL THEN 0 ELSE 1 END ASC, started_at ASC, rowid ASC
                LIMIT 1
                """,
                (row["trace_id"],),
            )
            traces.append(
                {
                    "trace_id": row["trace_id"],
                    "started_at": row["started_at"],
                    "last_started_at": row["last_started_at"],
                    "span_count": int(row["span_count"]),
                    "total_duration_ms": round(float(row["total_duration_ms"] or 0.0), 3),
                    "ok": bool(row["all_ok"]),
                    "root_command": root_row["command"] if root_row is not None else None,
                    "agent_id": root_row["agent_id"] if root_row is not None else row["primary_agent_id"],
                }
            )
        return traces

    def get_trace_tree(self, trace_id: str) -> dict[str, Any]:
        rows = self.store.fetchall(
            """
            SELECT * FROM trace_spans
            WHERE trace_id = ?
            ORDER BY started_at ASC, rowid ASC
            """,
            (trace_id,),
        )
        if not rows:
            raise NotFoundError(
                f"Trace '{trace_id}' not found",
                details={"trace_id": trace_id},
            )

        nodes_by_id: dict[str, dict[str, Any]] = {}
        ordered_ids: list[str] = []
        total_duration_ms = 0.0
        for row in rows:
            span = _row_to_span(row)
            span["children"] = []
            nodes_by_id[span["span_id"]] = span
            ordered_ids.append(span["span_id"])
            total_duration_ms += float(span["duration_ms"])

        roots: list[dict[str, Any]] = []
        for sid in ordered_ids:
            node = nodes_by_id[sid]
            parent_id = node.get("parent_span_id")
            if parent_id and parent_id in nodes_by_id and parent_id != sid:
                nodes_by_id[parent_id]["children"].append(node)
            else:
                roots.append(node)

        return {
            "trace_id": trace_id,
            "span_count": len(ordered_ids),
            "total_duration_ms": round(total_duration_ms, 3),
            "roots": roots,
        }

    def replay_trace(
        self,
        dispatcher: "CommandDispatcher",
        trace_id: str,
        dry_run: bool = True,
        override_agent: Optional[str] = None,
    ) -> dict[str, Any]:
        rows = self.store.fetchall(
            """
            SELECT * FROM trace_spans
            WHERE trace_id = ?
            ORDER BY started_at ASC, rowid ASC
            """,
            (trace_id,),
        )
        if not rows:
            raise NotFoundError(
                f"Trace '{trace_id}' not found",
                details={"trace_id": trace_id},
            )

        spans = [_row_to_span(r) for r in rows]
        replay_trace_id = new_id("tr_replay")
        steps: list[dict[str, Any]] = []
        all_matched = True

        # Avoid infinitely replaying nested sub-calls already driven by a parent workflow.run
        # if the root span itself is re-executed live; in dry_run mode, every recorded span is checked.
        for span in spans:
            target_agent = override_agent or span["agent_id"]
            replayed = dispatcher.dispatch(
                span["command"],
                span["args"],
                agent_id=target_agent,
                via="trace_replay",
                trace_id=replay_trace_id,
                dry_run=dry_run,
            )
            matched = (replayed.exit_code == span["exit_code"]) and (replayed.ok == span["ok"])
            if not matched:
                all_matched = False
            steps.append(
                {
                    "span_id": span["span_id"],
                    "parent_span_id": span["parent_span_id"],
                    "command": span["command"],
                    "agent_id": target_agent,
                    "original_ok": span["ok"],
                    "original_exit_code": span["exit_code"],
                    "replayed_ok": replayed.ok,
                    "replayed_exit_code": replayed.exit_code,
                    "matched": matched,
                    "error": replayed.error.model_dump(mode="json") if replayed.error else None,
                }
            )

        return {
            "trace_id": trace_id,
            "replay_trace_id": replay_trace_id,
            "dry_run": dry_run,
            "override_agent": override_agent,
            "span_count": len(steps),
            "all_matched": all_matched,
            "steps": steps,
        }

    def persisted_summary(self) -> dict[str, Any]:
        try:
            total_spans_row = self.store.fetchone("SELECT COUNT(*) AS cnt FROM trace_spans")
            total_spans = int(total_spans_row["cnt"]) if total_spans_row is not None else 0

            total_traces_row = self.store.fetchone("SELECT COUNT(DISTINCT trace_id) AS cnt FROM trace_spans")
            total_traces = int(total_traces_row["cnt"]) if total_traces_row is not None else 0

            error_spans_row = self.store.fetchone("SELECT COUNT(*) AS cnt FROM trace_spans WHERE ok = 0")
            error_spans = int(error_spans_row["cnt"]) if error_spans_row is not None else 0

            avg_dur_row = self.store.fetchone("SELECT AVG(duration_ms) AS avg_dur FROM trace_spans")
            avg_duration_ms = float(avg_dur_row["avg_dur"]) if avg_dur_row is not None and avg_dur_row["avg_dur"] is not None else 0.0

            top_rows = self.store.fetchall(
                """
                SELECT command, COUNT(*) AS cnt, AVG(duration_ms) AS avg_ms
                FROM trace_spans
                GROUP BY command
                ORDER BY cnt DESC, avg_ms DESC
                LIMIT 10
                """
            )
            top_commands = [
                {
                    "command": row["command"],
                    "count": int(row["cnt"]),
                    "avg_ms": round(float(row["avg_ms"] or 0.0), 3),
                }
                for row in top_rows
            ]

            return {
                "total_spans": total_spans,
                "total_traces": total_traces,
                "error_spans": error_spans,
                "avg_duration_ms": round(avg_duration_ms, 3),
                "top_commands": top_commands,
            }
        except Exception:
            return {
                "total_spans": 0,
                "total_traces": 0,
                "error_spans": 0,
                "avg_duration_ms": 0.0,
                "top_commands": [],
            }

    def snapshot_metrics(self, ctx: Any = None) -> dict[str, Any]:
        active_agents = 0
        if ctx is not None:
            try:
                active_agents = len(ctx.agents.list_agents(status="active"))
            except Exception:
                active_agents = 0

        with self._lock:
            commands_total = {
                f"{cmd}:{code}": cnt for (cmd, code), cnt in sorted(self._commands_total.items())
            }
            duration_ms_sum = {k: round(v, 3) for k, v in sorted(self._duration_ms_sum.items())}
            duration_ms_count = dict(sorted(self._duration_ms_count.items()))
            policy_denials_total = self._policy_denials_total

        res = {
            "active_agents": active_agents,
            "policy_denials_total": policy_denials_total,
            "commands_total": commands_total,
            "duration_ms_sum": duration_ms_sum,
            "duration_ms_count": duration_ms_count,
        }
        res.update(self.persisted_summary())
        return res

    def render_prometheus_metrics(self, ctx: Optional["KernelContext"] = None) -> str:
        active_agents = 0
        if ctx is not None:
            try:
                active_agents = len(ctx.agents.list_agents(status="active"))
            except Exception:
                active_agents = 0

        with self._lock:
            cmd_totals = dict(self._commands_total)
            dur_sums = dict(self._duration_ms_sum)
            dur_counts = dict(self._duration_ms_count)
            dur_buckets = {k: list(v) for k, v in self._duration_buckets.items()}
            denials = self._policy_denials_total

        lines: list[str] = [
            "# HELP aios_commands_total Total dispatched AIOS commands by command and exit_code.",
            "# TYPE aios_commands_total counter",
        ]
        for (cmd, code), cnt in sorted(cmd_totals.items()):
            esc_cmd = _prom_escape_label(cmd)
            lines.append(f'aios_commands_total{{command="{esc_cmd}",exit_code="{code}"}} {cnt}')

        lines.extend(
            [
                "# HELP aios_command_duration_ms Command execution duration histogram in milliseconds.",
                "# TYPE aios_command_duration_ms histogram",
            ]
        )
        for cmd in sorted(dur_counts.keys()):
            esc_cmd = _prom_escape_label(cmd)
            buckets = dur_buckets.get(cmd, [0] * (len(_PROM_HISTOGRAM_BUCKETS_MS) + 1))
            for idx, bound in enumerate(_PROM_HISTOGRAM_BUCKETS_MS):
                lines.append(
                    f'aios_command_duration_ms_bucket{{command="{esc_cmd}",le="{bound}"}} {buckets[idx]}'
                )
            lines.append(
                f'aios_command_duration_ms_bucket{{command="{esc_cmd}",le="+Inf"}} {buckets[-1]}'
            )
            lines.append(
                f'aios_command_duration_ms_sum{{command="{esc_cmd}"}} {dur_sums.get(cmd, 0.0):.3f}'
            )
            lines.append(
                f'aios_command_duration_ms_count{{command="{esc_cmd}"}} {dur_counts.get(cmd, 0)}'
            )

        lines.extend(
            [
                "# HELP aios_policy_denials_total Total commands denied by policy.",
                "# TYPE aios_policy_denials_total counter",
                f"aios_policy_denials_total {denials}",
                "# HELP aios_active_agents Current number of active AIOS agents.",
                "# TYPE aios_active_agents gauge",
                f"aios_active_agents {active_agents}",
            ]
        )
        return "\n".join(lines) + "\n"


def render_prometheus_metrics(ctx: "KernelContext") -> str:
    """Module-level helper to render Prometheus exposition text from KernelContext."""
    tracer: Optional[TraceManager] = getattr(ctx, "tracer", None)
    if tracer is None:
        tracer = TraceManager(ctx.store)
    return tracer.render_prometheus_metrics(ctx)


class TraceListArgs(BaseModel):
    limit: int = Field(default=50, ge=1, le=1000, description="Maximum traces to list.")
    agent_id: Optional[str] = Field(default=None, description="Optional agent ID filter.")


class TraceTreeArgs(BaseModel):
    trace_id: str = Field(..., min_length=1, description="Trace ID to inspect.")


class TraceReplayArgs(BaseModel):
    trace_id: str = Field(..., min_length=1, description="Trace ID to replay.")
    dry_run: bool = Field(default=True, description="Simulate replay without side effects.")
    override_agent: Optional[str] = Field(default=None, description="Optional agent ID override.")


class _EmptyTraceArgs(BaseModel):
    pass


def _resolve_tracer(ctx: Any) -> TraceManager:
    tracer = getattr(ctx, "tracer", None)
    if tracer is not None:
        return tracer
    return TraceManager(ctx.store)


def register_tracing_commands(registry: CommandRegistry) -> None:
    def _handle_trace_list(ctx: Any, args: TraceListArgs) -> dict[str, Any]:
        traces = _resolve_tracer(ctx).list_traces(limit=args.limit, agent_id=args.agent_id)
        return {"traces": traces}

    def _handle_trace_tree(ctx: Any, args: TraceTreeArgs) -> dict[str, Any]:
        return _resolve_tracer(ctx).get_trace_tree(args.trace_id)

    def _handle_trace_replay(ctx: Any, args: TraceReplayArgs) -> dict[str, Any]:
        from aios.kernel.dispatcher import CommandDispatcher

        tracer = _resolve_tracer(ctx)
        dispatcher = CommandDispatcher(ctx)
        return tracer.replay_trace(
            dispatcher=dispatcher,
            trace_id=args.trace_id,
            dry_run=args.dry_run,
            override_agent=args.override_agent,
        )

    def _handle_system_metrics(ctx: Any, args: _EmptyTraceArgs) -> dict[str, Any]:
        tracer = _resolve_tracer(ctx)
        snap = tracer.snapshot_metrics(ctx)
        snap["prometheus"] = tracer.render_prometheus_metrics(ctx)
        return snap

    specs = [
        CommandSpec(
            name="trace.list",
            description="List recorded execution traces.",
            args_model=TraceListArgs,
            required_capability="policy.read",
            read_only=True,
            handler=_handle_trace_list,
        ),
        CommandSpec(
            name="trace.tree",
            description="Return the hierarchical span tree for a trace ID.",
            args_model=TraceTreeArgs,
            required_capability="policy.read",
            read_only=True,
            handler=_handle_trace_tree,
        ),
        CommandSpec(
            name="trace.replay",
            description="Deterministically replay recorded spans for a trace ID.",
            args_model=TraceReplayArgs,
            required_capability="policy.read",
            handler=_handle_trace_replay,
        ),
        CommandSpec(
            name="system.metrics",
            description="Return current kernel execution counters and Prometheus metrics text.",
            args_model=_EmptyTraceArgs,
            required_capability=None,
            read_only=True,
            handler=_handle_system_metrics,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
