"""Human formatters for providers, models, usage, routing, runtime, harnesses, tasks, channels, and triggers."""

from __future__ import annotations

import re
from typing import Any

from aios.core.formatters.primitives import (
    _A11Y_REF_RE,
    _ANSI_RE,
    _amber,
    _blue,
    _bold,
    _bool_badge,
    _compact_kv,
    _cyan,
    _dim,
    _extract_list,
    _format_bytes,
    _format_human_dict,
    _format_interval,
    _format_list_of_dicts,
    _format_scalar,
    _green,
    _red,
    _short_hash,
    _short_time,
    _status_color,
    _strip_ansi,
    _style,
    _supports_color,
    _truncate,
    _visible_len,
    format_json,
    format_ndjson,
    format_table,
)

def _format_provider_presets(data: Any) -> str:
    items = _extract_list(data, "presets", "providers")
    rows = []
    for p in items:
        rows.append([
            _cyan(p.get("provider_id") or p.get("preset_id") or p.get("id") or "-"),
            str(p.get("kind", "-")),
            _bool_badge(p.get("local", False), "yes", "no"),
            _bool_badge(p.get("requires_key", True), "yes", "no"),
            _truncate(p.get("base_url") or "-", 44),
        ])
    return format_table(["ID", "KIND", "LOCAL", "REQUIRES KEY", "BASE URL"], rows)


def _format_provider_list(data: Any) -> str:
    items = _extract_list(data, "providers")
    rows = []
    for p in items:
        rows.append([
            _cyan(p.get("provider_id") or p.get("id") or "-"),
            _truncate(p.get("name", "-"), 20),
            str(p.get("kind", "-")),
            _bool_badge(p.get("enabled", True), "yes", "no"),
            _truncate(p.get("key_hint") or p.get("api_key_hint") or "-", 16),
            _short_time(p.get("last_ok_at") or p.get("last_ok")),
        ])
    return format_table(["ID", "NAME", "KIND", "ENABLED", "KEY HINT", "LAST OK"], rows)


def _format_model_list(data: Any) -> str:
    items = _extract_list(data, "models")
    rows = []
    for m in items:
        ctx = m.get("context_window") or m.get("context")
        ctx_str = f"{int(ctx):,}" if ctx is not None else "-"
        in_p = m.get("price_in_per_m") or m.get("price_in") or m.get("input_price_per_m")
        out_p = m.get("price_out_per_m") or m.get("price_out") or m.get("output_price_per_m")
        price_str = f"${float(in_p):.2f}/${float(out_p):.2f}" if in_p is not None and out_p is not None else "-"
        tools_sup = m.get("tools_supported") if m.get("tools_supported") is not None else m.get("tools", False)
        vision_sup = m.get("vision_supported") if m.get("vision_supported") is not None else m.get("vision", False)
        rows.append([
            str(m.get("provider_id") or m.get("provider") or "-"),
            _cyan(m.get("model_spec") or m.get("model_id") or m.get("id") or "-"),
            ctx_str,
            _bool_badge(tools_sup, "yes", "no"),
            _bool_badge(vision_sup, "yes", "no"),
            price_str,
        ])
    return format_table(["PROVIDER", "MODEL", "CONTEXT", "TOOLS", "VISION", "PRICE IN/OUT"], rows)


def _format_usage_summary(data: Any) -> str:
    items = _extract_list(data, "groups", "usage", "items", "rows")
    rows = []
    for u in items:
        cost = u.get("cost_usd") or u.get("cost")
        cost_str = f"${float(cost):.4f}" if cost is not None else "$0.0000"
        lat = u.get("avg_latency_ms") or u.get("latency_ms")
        lat_str = f"{float(lat):.1f}ms" if lat is not None else "-"
        key_val = u.get("key") or u.get("group") or u.get("dimension") or u.get("model") or u.get("agent_id") or "-"
        rows.append([
            _cyan(str(key_val)),
            str(u.get("calls", u.get("request_count", "-"))),
            f"{int(u.get('tokens_in', u.get('prompt_tokens', 0))):,}",
            f"{int(u.get('tokens_out', u.get('completion_tokens', 0))):,}",
            cost_str,
            lat_str,
        ])
    return format_table(["GROUP", "CALLS", "TOKENS IN", "TOKENS OUT", "COST USD", "AVG LATENCY"], rows)


def _format_budget_show(data: Any) -> str:
    if isinstance(data, dict) and "budgets" in data:
        items = _extract_list(data, "budgets")
    elif isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = [data]
    else:
        items = []

    rows = []
    for b in items:
        max_usd_day = b.get("max_usd_day") or b.get("daily_usd")
        max_usd_total = b.get("max_usd_total") or b.get("limit_usd") or b.get("total_usd")
        max_tok_day = b.get("max_tokens_day") or b.get("max_tok_day") or b.get("daily_tokens")
        hard_stop = bool(b.get("hard_stop", True))
        scope_val = b.get("scope_id") or b.get("scope") or b.get("agent_id") or b.get("name")
        if scope_val and b.get("scope_type") and b.get("scope_type") != "global":
            scope_str = f"{b.get('scope_type')}:{scope_val}"
        else:
            scope_str = str(scope_val or "global")
        rows.append([
            _cyan(scope_str),
            f"${float(max_usd_day):.2f}" if max_usd_day is not None else "-",
            f"${float(max_usd_total):.2f}" if max_usd_total is not None else "-",
            f"{int(max_tok_day):,}" if max_tok_day is not None else "-",
            _green("yes") if hard_stop else _dim("no"),
        ])
    return format_table(["SCOPE", "MAX USD/DAY", "MAX USD/TOTAL", "MAX TOK/DAY", "HARD STOP"], rows)


def _format_route_show(data: Any) -> str:
    if isinstance(data, dict) and "routes" in data:
        items = _extract_list(data, "routes")
    elif isinstance(data, dict) and "profiles" in data:
        items = _extract_list(data, "profiles")
    elif isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = [data]
    else:
        items = []

    rows = []
    for r in items:
        tiers = r.get("tiers") or {}
        tiers_str = _compact_kv(tiers, max_len=28) if isinstance(tiers, dict) else str(tiers)
        fallbacks = r.get("fallback") or r.get("fallback_chain") or r.get("fallbacks") or []
        fallbacks_str = ", ".join(str(f) for f in fallbacks) if isinstance(fallbacks, list) else str(fallbacks)
        rows.append([
            _cyan(str(r.get("agent_id") or r.get("agent") or "-")),
            str(r.get("default_model") or r.get("model") or "-"),
            _bool_badge(r.get("local_only", False), "yes", "no"),
            _truncate(tiers_str, 32),
            _truncate(fallbacks_str or "-", 36),
        ])
    return format_table(["AGENT", "DEFAULT MODEL", "LOCAL ONLY", "TIERS", "FALLBACK CHAIN"], rows)


def _format_runtime_runs_list(data: Any) -> str:
    items = _extract_list(data, "runs")
    rows = []
    for run in items:
        cost = run.get("cost_usd") or run.get("cost")
        cost_str = f"${float(cost):.4f}" if cost is not None else "$0.0000"
        tokens = run.get("tokens_in", 0) + run.get("tokens_out", 0)
        if not tokens:
            tokens = run.get("tokens") or run.get("total_tokens", 0)
        rows.append([
            _short_hash(run.get("run_id") or run.get("id"), head=10, tail=4),
            run.get("agent_id", "-"),
            _status_color(run.get("status", "-")),
            str(run.get("steps", run.get("step_count", "-"))),
            f"{int(tokens):,}",
            cost_str,
            _truncate(run.get("goal") or run.get("prompt") or "-", 44),
        ])
    return format_table(["RUN ID", "AGENT", "STATUS", "STEPS", "TOKENS", "COST USD", "GOAL"], rows)


def _format_runtime_boxed_summary(data: dict[str, Any], title: str = "Execution Summary") -> str:
    status = _status_color(data.get("status", "completed"))
    model = str(data.get("model_spec") or data.get("model") or data.get("model_id") or "-")
    steps = str(data.get("steps") or data.get("step_count") or "-")
    tokens = data.get("tokens") or data.get("total_tokens") or (data.get("tokens_in", 0) + data.get("tokens_out", 0)) or 0
    tokens_str = f"{int(tokens):,}" if isinstance(tokens, (int, float)) else str(tokens)
    cost = data.get("cost_usd") or data.get("cost") or 0.0
    cost_str = f"${float(cost):.4f}"
    duration = data.get("duration_ms") or data.get("duration")
    dur_str = f"{float(duration):.1f}ms" if duration is not None else "-"

    answer = data.get("answer") or data.get("final_answer") or data.get("result") or data.get("output") or ""
    
    border = _dim("┌" + "─" * 68 + "┐")
    bottom_border = _dim("└" + "─" * 68 + "┘")
    sep_line = _dim("├" + "─" * 68 + "┤")
    
    lines = [
        border,
        _dim("│ ") + _bold(f"{title}") + _dim(" " * max(0, 66 - len(title))) + _dim(" │"),
        sep_line,
        _dim("│ ") + f"Status:  {status}" + _dim(" " * max(0, 58 - _visible_len(f"Status:  {status}"))) + _dim(" │"),
        _dim("│ ") + f"Model:   {_cyan(model)}" + _dim(" " * max(0, 58 - _visible_len(f"Model:   {model}"))) + _dim(" │"),
        _dim("│ ") + f"Steps:   {steps}    Tokens: {tokens_str}    Cost: {cost_str}    Time: {dur_str}" + _dim(" " * max(0, 58 - len(f"Steps:   {steps}    Tokens: {tokens_str}    Cost: {cost_str}    Time: {dur_str}"))) + _dim(" │"),
    ]
    if answer:
        lines.append(sep_line)
        lines.append(_dim("│ ") + _bold("Answer:") + _dim(" " * 61) + _dim(" │"))
        for ans_line in str(answer).splitlines():
            wrapped = _truncate(ans_line, 64)
            lines.append(_dim("│   ") + wrapped + _dim(" " * max(0, 64 - len(wrapped))) + _dim(" │"))
    lines.append(bottom_border)
    return "\n".join(lines)


def _format_harness_detect(data: Any) -> str:
    items = _extract_list(data, "harnesses", "detect")
    if not items and isinstance(data, list):
        items = data
    elif not items and isinstance(data, dict):
        if "kind" in data or "installed" in data:
            items = [data]
        else:
            items = _extract_list(data, "harnesses") or [{"harness_id": k, **v} for k, v in data.items() if isinstance(v, dict)]
    rows = []
    for h in items:
        installed = bool(h.get("installed", False))
        inst_badge = _green("yes") if installed else _dim("no")
        rows.append([
            _cyan(h.get("kind") or h.get("harness_id") or "-"),
            inst_badge,
            _truncate(h.get("binary") or h.get("path") or "-", 24),
            _truncate(h.get("default_config_path") or h.get("config_path") or "-", 28),
            _truncate(h.get("install_instructions") or h.get("install_command") or h.get("install") or "-", 32),
        ])
    return format_table(["KIND", "INSTALLED", "BINARY", "DEFAULT CONFIG PATH", "INSTALL INSTRUCTIONS"], rows)


def _format_harness_list(data: Any) -> str:
    items = _extract_list(data, "harnesses", "list")
    if not items and isinstance(data, list):
        items = data
    elif not items and isinstance(data, dict):
        items = [data] if "harness_id" in data else [{"harness_id": k, **v} for k, v in data.items() if isinstance(v, dict)]
    rows = []
    for h in items:
        pid = h.get("pid")
        rows.append([
            _cyan(h.get("harness_id", "-")),
            str(h.get("kind", "-")),
            str(h.get("agent_id") or h.get("agent") or "-"),
            _status_color(h.get("status", "idle")),
            str(h.get("model_spec") or h.get("model", "-")),
            str(pid) if pid is not None else "-",
        ])
    return format_table(["HARNESS ID", "KIND", "AGENT", "STATUS", "MODEL SPEC", "PID"], rows)


def _format_harness_logs(data: Any) -> str:
    if isinstance(data, dict):
        lines = data.get("lines")
        if isinstance(lines, list):
            if not lines:
                log_path = data.get("log_path", "")
                return f"(no log entries in {log_path})" if log_path else "(no log entries)"
            return "\n".join(str(line) for line in lines)
        text = data.get("text")
        if isinstance(text, str):
            return text
        return "\n".join(_format_human_dict(data))
    if isinstance(data, list):
        return "\n".join(str(item) for item in data)
    return str(data)


def _format_task_list(data: Any) -> str:
    items = _extract_list(data, "tasks", "list")
    if not items and isinstance(data, list):
        items = data
    elif not items and isinstance(data, dict):
        items = [data] if "task_id" in data else []
    rows = []
    for t in items:
        spent = t.get("spent_usd") or t.get("spent") or 0.0
        budget = t.get("budget_usd") or t.get("budget")
        budget_str = f"${float(spent):.2f}/${float(budget):.2f}" if budget is not None else f"${float(spent):.2f}/-"
        rows.append([
            _short_hash(t.get("task_id") or t.get("id"), head=8, tail=4),
            _status_color(t.get("status", "pending")),
            str(t.get("assignee_agent") or t.get("assignee") or t.get("agent_id") or "-"),
            str(t.get("harness_id") or t.get("harness", "-")),
            str(t.get("model_spec") or t.get("model", "-")),
            budget_str,
            _truncate(t.get("goal", "-"), 36),
        ])
    return format_table(["TASK ID", "STATUS", "ASSIGNEE AGENT", "HARNESS ID", "MODEL SPEC", "SPENT/BUDGET", "GOAL"], rows)


def _format_task_show(data: Any) -> str:
    if not isinstance(data, dict):
        return str(data)
    lines: list[str] = []
    task_id = data.get("task_id") or data.get("id") or "-"
    status = _status_color(data.get("status", "pending"))
    goal = data.get("goal", "-")
    assignee = data.get("assignee_agent") or data.get("assignee") or data.get("agent_id") or "-"
    harness = data.get("harness_id") or data.get("harness") or "-"
    model = data.get("model_spec") or data.get("model") or "-"
    spent = data.get("spent_usd") or data.get("spent") or 0.0
    budget = data.get("budget_usd") or data.get("budget")
    budget_str = f"${float(spent):.2f}" + (f" / ${float(budget):.2f}" if budget is not None else " / -")

    lines.append(f"{_bold('Task Details')}: {_cyan(task_id)}")
    lines.append(f"  Status:         {status}")
    lines.append(f"  Goal:           {goal}")
    lines.append(f"  Assignee Agent: {assignee}")
    lines.append(f"  Harness ID:     {harness}")
    lines.append(f"  Model Spec:     {model}")
    lines.append(f"  Spent / Budget: {budget_str}")

    depends_on = data.get("depends_on")
    if isinstance(depends_on, list) and depends_on:
        lines.append(f"  Depends On:     {', '.join(str(d) for d in depends_on)}")

    approval_prompt = data.get("approval_prompt")
    if approval_prompt:
        lines.append(f"  Approval Prompt: {approval_prompt}")

    result_text = data.get("result_text") or data.get("result")
    if result_text:
        lines.append(f"  Result Text:    {_truncate(result_text, 120)}")

    error_text = data.get("error_text") or data.get("error")
    if error_text:
        lines.append(f"  Error Text:     {_red(error_text)}")

    events = data.get("events")
    if isinstance(events, list) and events:
        lines.append("  Events:")
        for ev in events[-5:]:
            lines.append(f"    - {_compact_kv(ev, max_len=80)}")

    artifacts = data.get("artifacts")
    if isinstance(artifacts, list) and artifacts:
        lines.append("  Artifacts:")
        for art in artifacts:
            lines.append(f"    - {_compact_kv(art, max_len=80)}")

    return "\n".join(lines)


def _format_task_tree(data: Any) -> str:
    if isinstance(data, dict):
        tree_val = data.get("tree")
        if isinstance(tree_val, dict):
            roots = [tree_val]
        elif isinstance(tree_val, list):
            roots = tree_val
        elif "task_id" in data or "id" in data:
            roots = [data]
        else:
            roots = []
    elif isinstance(data, list):
        roots = data
    else:
        roots = []

    if not roots:
        return _dim("(no tasks)")

    lines: list[str] = []

    def _walk(nodes: list[dict[str, Any]], prefix: str = "") -> None:
        for idx, node in enumerate(nodes):
            is_last = idx == len(nodes) - 1
            branch = "└── " if is_last else "├── "
            task_id = _cyan(_short_hash(node.get("task_id") or node.get("id"), head=8, tail=4))
            status = _status_color(node.get("status", "pending"))
            assignee = node.get("assignee_agent") or node.get("assignee") or node.get("agent_id") or "-"
            model = node.get("model_spec") or node.get("model") or "-"
            cost = node.get("spent_usd") or node.get("cost") or 0.0
            cost_str = f"${float(cost):.2f}"
            goal = _truncate(node.get("goal", "-"), 32)
            meta = f"status={status}  assignee={assignee}  model={model}  cost={cost_str}  goal={goal}"
            lines.append(f"{prefix}{branch}{task_id}  {meta}")
            children = node.get("children") or node.get("subtasks") or []
            if isinstance(children, list) and children:
                next_prefix = prefix + ("    " if is_last else "│   ")
                _walk([c for c in children if isinstance(c, dict)], next_prefix)

    _walk([r for r in roots if isinstance(r, dict)])
    return "\n".join(lines)


def _format_channel_list(data: Any) -> str:
    channels = _extract_list(data, "channels", "items")
    if not channels and isinstance(data, dict):
        if "channel_id" in data or "kind" in data:
            channels = [data]
        else:
            for v in data.values():
                if isinstance(v, list):
                    channels = [x for x in v if isinstance(x, dict)]
                    break
    if not channels:
        return _dim("(no channels)")

    headers = ["CHANNEL ID", "KIND", "NAME", "AGENT", "STATUS"]
    rows: list[list[str]] = []
    for ch in channels:
        cid = _cyan(str(ch.get("channel_id") or ch.get("id") or "-"))
        kind = str(ch.get("kind") or "-")
        name = _truncate(str(ch.get("name") or "-"), 24)
        agent = str(ch.get("agent_id") or ch.get("agent") or "-")
        status_val = ch.get("status") or ("active" if ch.get("enabled", True) else "disabled")
        status = _green("active") if status_val in ("active", "enabled", True) else _dim(str(status_val))
        rows.append([cid, kind, name, agent, status])
    return format_table(headers, rows)


def _format_channel_messages(data: Any) -> str:
    messages = _extract_list(data, "messages", "items", "history")
    if not messages and isinstance(data, dict):
        for v in data.values():
            if isinstance(v, list):
                messages = [x for x in v if isinstance(x, dict)]
                break
    if not messages:
        return _dim("(no messages)")

    headers = ["TIMESTAMP", "SENDER", "RECIPIENT", "TEXT"]
    rows: list[list[str]] = []
    for m in messages:
        ts = str(m.get("timestamp") or m.get("created_at") or "-")
        sender = str(m.get("sender_id") or m.get("sender") or m.get("from") or "-")
        recipient = str((m.get("meta") or {}).get("recipient") or m.get("recipient") or m.get("to") or "-")
        text = _truncate(str(m.get("text") or m.get("message") or m.get("content") or "-"), 64)
        rows.append([ts, sender, recipient, text])
    return format_table(headers, rows)


def _format_trigger_list(data: Any) -> str:
    triggers = _extract_list(data, "triggers", "items")
    if not triggers and isinstance(data, dict):
        if "trigger_id" in data or "kind" in data:
            triggers = [data]
        else:
            for v in data.values():
                if isinstance(v, list):
                    triggers = [x for x in v if isinstance(x, dict)]
                    break
    if not triggers:
        return _dim("(no triggers)")

    headers = ["TRIGGER ID", "KIND", "NAME", "AGENT", "STATUS"]
    rows: list[list[str]] = []
    for t in triggers:
        tid = _cyan(str(t.get("trigger_id") or t.get("id") or "-"))
        kind = str(t.get("kind") or "-")
        name = _truncate(str(t.get("name") or "-"), 24)
        agent = str(t.get("agent_id") or t.get("agent") or "-")
        status_val = t.get("status") or ("active" if t.get("enabled", True) else "disabled")
        status = _green("active") if status_val in ("active", "enabled", True) else _dim(str(status_val))
        rows.append([tid, kind, name, agent, status])
    return format_table(headers, rows)

