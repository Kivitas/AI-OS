# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Observability & telemetry exporters for AIOS.

Provides:
- ``render_prometheus_metrics(ctx)``: Prometheus text exposition format (0.0.4) backed by real
  SQLite counters and gauges (``audit_log``, ``events``, ``boxes``, ``brain_nodes``, ``llm_usage``).
- ``export_otlp_traces(ctx, limit=100)``: OpenTelemetry OTLP/JSON (``ExportTraceServiceRequest``)
  trace exporter built from real ``trace_spans`` and ``events`` SQLite tables.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Optional

from aios import __version__
from aios.core.errors import PolicyDeniedError


def _escape_prom_label(value: Any) -> str:
    text = str(value if value is not None else "")
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def _safe_fetchall(store: Any, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
    if store is None:
        return []
    try:
        return list(store.fetchall(sql, params))
    except sqlite3.OperationalError:
        return []


def _safe_fetchone(store: Any, sql: str, params: tuple[Any, ...] = ()) -> Optional[Any]:
    if store is None:
        return None
    try:
        return store.fetchone(sql, params)
    except sqlite3.OperationalError:
        return None


def _iso_to_unix_nano(ts: Optional[str]) -> int:
    if not ts:
        return 0
    try:
        raw = str(ts).strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1_000_000_000)
    except ValueError:
        return 0


def _to_hex_id(raw: Optional[str], length: int) -> str:
    text = (raw or "").strip()
    if len(text) == length:
        try:
            int(text, 16)
            return text.lower()
        except ValueError:
            pass
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return digest[:length]


def _otlp_attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


def render_prometheus_metrics(ctx: Any) -> str:
    """Render AIOS runtime and SQLite metrics in Prometheus text exposition format."""
    store = getattr(ctx, "store", None)
    lines: list[str] = []

    # 1. aios_commands_total (from audit_log)
    lines.append("# HELP aios_commands_total Total AIOS kernel commands executed.")
    lines.append("# TYPE aios_commands_total counter")
    cmd_rows = _safe_fetchall(
        store,
        """
        SELECT command, ok, COUNT(*) AS cnt
        FROM audit_log
        GROUP BY command, ok
        ORDER BY command ASC, ok DESC
        """,
    )
    if cmd_rows:
        for r in cmd_rows:
            cmd = _escape_prom_label(r["command"])
            status = "ok" if int(r["ok"]) else "error"
            lines.append(f'aios_commands_total{{command="{cmd}",status="{status}"}} {int(r["cnt"])}')
    else:
        lines.append('aios_commands_total{command="none",status="ok"} 0')

    # 2. aios_events_total (from events)
    lines.append("# HELP aios_events_total Total AIOS event bus messages recorded.")
    lines.append("# TYPE aios_events_total counter")
    ev_rows = _safe_fetchall(
        store,
        """
        SELECT topic, COUNT(*) AS cnt
        FROM events
        GROUP BY topic
        ORDER BY topic ASC
        """,
    )
    if ev_rows:
        for r in ev_rows:
            topic = _escape_prom_label(r["topic"])
            lines.append(f'aios_events_total{{topic="{topic}"}} {int(r["cnt"])}')
    else:
        lines.append('aios_events_total{topic="none"} 0')

    # 3. aios_boxes_active (from boxes)
    lines.append("# HELP aios_boxes_active Number of currently running AIOS sandbox boxes.")
    lines.append("# TYPE aios_boxes_active gauge")
    box_row = _safe_fetchone(
        store,
        "SELECT COUNT(*) AS cnt FROM boxes WHERE status = 'running'",
    )
    active_boxes = int(box_row["cnt"]) if box_row is not None else 0
    lines.append(f"aios_boxes_active {active_boxes}")

    # 4. aios_brain_notes_total (from brain_nodes)
    lines.append("# HELP aios_brain_notes_total Total notes indexed in the AIOS Brain vault.")
    lines.append("# TYPE aios_brain_notes_total gauge")
    brain_row = _safe_fetchone(
        store,
        "SELECT COUNT(*) AS cnt FROM brain_nodes",
    )
    brain_notes = int(brain_row["cnt"]) if brain_row is not None else 0
    lines.append(f"aios_brain_notes_total {brain_notes}")

    # 5. aios_provider_spend_usd_total (from llm_usage)
    lines.append("# HELP aios_provider_spend_usd_total Cumulative LLM provider spend in USD.")
    lines.append("# TYPE aios_provider_spend_usd_total counter")
    spend_rows = _safe_fetchall(
        store,
        """
        SELECT provider_id, COALESCE(SUM(cost_usd), 0.0) AS spend_usd
        FROM llm_usage
        GROUP BY provider_id
        ORDER BY provider_id ASC
        """,
    )
    if spend_rows:
        for r in spend_rows:
            prov = _escape_prom_label(r["provider_id"])
            lines.append(f'aios_provider_spend_usd_total{{provider="{prov}"}} {float(r["spend_usd"]):.8f}')
    else:
        lines.append('aios_provider_spend_usd_total{provider="none"} 0.00000000')

    # 6. aios_provider_tokens_total (from llm_usage)
    lines.append("# HELP aios_provider_tokens_total Cumulative LLM provider tokens consumed by direction.")
    lines.append("# TYPE aios_provider_tokens_total counter")
    tok_rows = _safe_fetchall(
        store,
        """
        SELECT
            provider_id,
            COALESCE(SUM(tokens_in), 0) AS tin,
            COALESCE(SUM(tokens_out), 0) AS tout
        FROM llm_usage
        GROUP BY provider_id
        ORDER BY provider_id ASC
        """,
    )
    if tok_rows:
        for r in tok_rows:
            prov = _escape_prom_label(r["provider_id"])
            lines.append(f'aios_provider_tokens_total{{provider="{prov}",direction="in"}} {int(r["tin"])}')
            lines.append(f'aios_provider_tokens_total{{provider="{prov}",direction="out"}} {int(r["tout"])}')
    else:
        lines.append('aios_provider_tokens_total{provider="none",direction="in"} 0')
        lines.append('aios_provider_tokens_total{provider="none",direction="out"} 0')

    return "\n".join(lines) + "\n"


def export_otlp_traces(
    ctx: Any,
    limit: int = 100,
    agent_id: Optional[str] = None,
    include_host_paths: bool = True,
) -> dict[str, Any]:
    """Export AIOS trace spans and bus events in OpenTelemetry OTLP/JSON format.

    Produces a valid OTLP ``ExportTraceServiceRequest`` payload containing ``resourceSpans``
    built from the real ``trace_spans`` and ``events`` SQLite tables.

    When ``agent_id`` is non-None (non-root caller), spans and events are strictly filtered
    to that ``agent_id``, bus events are filtered through ``ctx.policy.check_bus_topic`` when
    available, and host filesystem paths (``aios.home_dir``) are omitted.
    """
    store = getattr(ctx, "store", None)
    capped_limit = max(1, min(int(limit), 5000))
    clean_agent = agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None

    home_dir = ""
    cfg = getattr(ctx, "config", None)
    if cfg is not None and getattr(cfg, "home_dir", None) is not None:
        home_dir = str(cfg.home_dir)

    if clean_agent is not None:
        span_rows = _safe_fetchall(
            store,
            """
            SELECT span_id, trace_id, parent_span_id, agent_id, command,
                   ok, exit_code, duration_ms, started_at
            FROM trace_spans
            WHERE agent_id = ?
            ORDER BY started_at DESC
            LIMIT ?
            """,
            (clean_agent, capped_limit),
        )
    else:
        span_rows = _safe_fetchall(
            store,
            """
            SELECT span_id, trace_id, parent_span_id, agent_id, command,
                   ok, exit_code, duration_ms, started_at
            FROM trace_spans
            ORDER BY started_at DESC
            LIMIT ?
            """,
            (capped_limit,),
        )

    otlp_spans: list[dict[str, Any]] = []
    for r in span_rows:
        start_ns = _iso_to_unix_nano(r["started_at"])
        duration_ns = max(0, int(float(r["duration_ms"]) * 1_000_000))
        end_ns = start_ns + duration_ns
        ok = bool(r["ok"])
        span_obj: dict[str, Any] = {
            "traceId": _to_hex_id(r["trace_id"], 32),
            "spanId": _to_hex_id(r["span_id"], 16),
            "name": str(r["command"]),
            "kind": 1,  # SPAN_KIND_INTERNAL
            "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(end_ns),
            "attributes": [
                _otlp_attr("aios.agent_id", str(r["agent_id"])),
                _otlp_attr("aios.command", str(r["command"])),
                _otlp_attr("aios.exit_code", int(r["exit_code"])),
                _otlp_attr("aios.duration_ms", float(r["duration_ms"])),
                _otlp_attr("aios.raw_trace_id", str(r["trace_id"])),
            ],
            "status": {
                "code": 1 if ok else 2,  # STATUS_CODE_OK = 1, STATUS_CODE_ERROR = 2
                "message": "" if ok else f"exit_code={int(r['exit_code'])}",
            },
        }
        if r["parent_span_id"]:
            span_obj["parentSpanId"] = _to_hex_id(r["parent_span_id"], 16)
        otlp_spans.append(span_obj)

    if clean_agent is not None:
        event_rows = _safe_fetchall(
            store,
            """
            SELECT id, topic, agent_id, payload_json, created_at
            FROM events
            WHERE agent_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (clean_agent, capped_limit),
        )
    else:
        event_rows = _safe_fetchall(
            store,
            """
            SELECT id, topic, agent_id, payload_json, created_at
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (capped_limit,),
        )

    policy = getattr(ctx, "policy", None)
    check_bus_topic = getattr(policy, "check_bus_topic", None) if policy is not None else None

    event_spans: list[dict[str, Any]] = []
    for r in event_rows:
        topic = str(r["topic"])
        if clean_agent is not None and callable(check_bus_topic):
            try:
                check_bus_topic(clean_agent, topic)
            except PolicyDeniedError:
                continue
        ts_ns = _iso_to_unix_nano(r["created_at"])
        ev_id = int(r["id"])
        payload_str = str(r["payload_json"] or "{}")
        if len(payload_str) > 1024:
            payload_str = payload_str[:1021] + "..."
        event_spans.append(
            {
                "traceId": _to_hex_id(f"event:{ev_id}:{topic}", 32),
                "spanId": _to_hex_id(f"event_span:{ev_id}", 16),
                "name": f"event:{topic}",
                "kind": 4,  # SPAN_KIND_PRODUCER
                "startTimeUnixNano": str(ts_ns),
                "endTimeUnixNano": str(ts_ns),
                "attributes": [
                    _otlp_attr("aios.event.id", ev_id),
                    _otlp_attr("aios.event.topic", topic),
                    _otlp_attr("aios.agent_id", str(r["agent_id"])),
                    _otlp_attr("aios.event.payload", payload_str),
                ],
                "status": {"code": 1, "message": ""},
            }
        )

    scope_spans: list[dict[str, Any]] = [
        {
            "scope": {
                "name": "aios.kernel.tracing",
                "version": __version__,
            },
            "spans": otlp_spans,
        }
    ]
    if event_spans:
        scope_spans.append(
            {
                "scope": {
                    "name": "aios.kernel.bus",
                    "version": __version__,
                },
                "spans": event_spans,
            }
        )

    resource_attrs: list[dict[str, Any]] = [
        _otlp_attr("service.name", "aios"),
        _otlp_attr("service.version", __version__),
    ]
    if include_host_paths and clean_agent is None:
        resource_attrs.append(_otlp_attr("aios.home_dir", home_dir))

    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": resource_attrs,
                },
                "scopeSpans": scope_spans,
            }
        ]
    }
