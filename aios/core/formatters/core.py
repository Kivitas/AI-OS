"""Human formatters for system, daemon, agent, policy, memory, bus, and plugin commands."""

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

def _format_system_status(data: dict[str, Any]) -> str:
    lines: list[str] = []
    version = data.get("version", "-")
    lines.append(f"{_bold('AIOS')} {_cyan(f'v{version}')}")
    if "home_dir" in data:
        lines.append(f"  Home:      {data['home_dir']}")
    if "db_path" in data:
        lines.append(f"  Database:  {data['db_path']}")
    if "agents_total" in data or "agents_active" in data:
        active = data.get("agents_active", 0)
        total = data.get("agents_total", active)
        lines.append(f"  Agents:    {active} active / {total} total")
    if "commands_registered" in data:
        lines.append(f"  Commands:  {data['commands_registered']} registered")
    subsystems = data.get("subsystems")
    if isinstance(subsystems, dict) and subsystems:
        pills: list[str] = []
        for name, enabled in subsystems.items():
            pill = _green("[ok]") if enabled else _dim("[off]")
            pills.append(f"{name} {pill}")
        lines.append(f"  Subsystems: {'  '.join(pills)}")
    # Include any extra scalar fields cleanly
    handled = {
        "version",
        "home_dir",
        "db_path",
        "agents_total",
        "agents_active",
        "commands_registered",
        "subsystems",
    }
    for k, v in data.items():
        if k not in handled:
            lines.append(f"  {k}: {_compact_kv(v, max_len=72)}")
    return "\n".join(lines)


def _format_doctor(data: dict[str, Any]) -> str:
    lines: list[str] = []
    checks = data.get("checks", [])
    if isinstance(checks, list):
        for check in checks:
            if not isinstance(check, dict):
                lines.append(f"  - {_format_scalar(check)}")
                continue
            ok = bool(check.get("ok"))
            tag = _green("[PASS]") if ok else _red("[FAIL]")
            name = check.get("name", "check")
            detail = check.get("detail", "")
            lines.append(f"{tag} {name}: {detail}" if detail else f"{tag} {name}")
    overall_ok = bool(data.get("ok"))
    overall = _green("OK") if overall_ok else _red("FAILED")
    lines.append(f"Overall: {overall}")
    return "\n".join(lines)


def _format_daemon_logs(data: dict[str, Any]) -> str:
    lines = data.get("lines")
    if isinstance(lines, list):
        if not lines:
            log_path = data.get("log_path", "")
            return f"(no log entries in {log_path})" if log_path else "(no log entries)"
        return "\n".join(str(line) for line in lines)
    return "\n".join(_format_human_dict(data))


def _format_agents(data: Any) -> str:
    if isinstance(data, dict) and "agent_id" in data and "agents" not in data:
        items = [data]
    else:
        items = _extract_list(data, "agents")
    rows = []
    for a in items:
        pid = a.get("pid")
        rows.append([
            _cyan(a.get("agent_id", "-")),
            _truncate(a.get("name", "-"), 24),
            a.get("role", "-"),
            _status_color(a.get("status", "-")),
            str(pid) if pid is not None else "-",
            _short_time(a.get("last_heartbeat")),
        ])
    return format_table(["AGENT ID", "NAME", "ROLE", "STATUS", "PID", "HEARTBEAT"], rows)


def _format_agent_tree(data: Any) -> str:
    if isinstance(data, dict) and "tree" in data:
        roots = data.get("tree") or []
    elif isinstance(data, list):
        roots = data
    elif isinstance(data, dict) and "agent_id" in data:
        roots = [data]
    else:
        roots = []

    if not roots:
        return _dim("(no agents)")

    lines: list[str] = []

    def _walk(nodes: list[dict[str, Any]], prefix: str = "") -> None:
        for idx, node in enumerate(nodes):
            is_last = idx == len(nodes) - 1
            branch = "└── " if is_last else "├── "
            agent_id = _cyan(node.get("agent_id", "-"))
            role = node.get("role", "-")
            status = _status_color(node.get("status", "-"))
            pid = node.get("pid")
            alive = node.get("process_alive", node.get("alive"))
            meta_parts = [f"role={role}", f"status={status}"]
            if pid is not None:
                meta_parts.append(f"pid={pid}")
            if alive is not None:
                alive_str = _green("alive") if alive else _dim("dead")
                meta_parts.append(f"alive={alive_str}")
            lines.append(f"{prefix}{branch}{agent_id}  {'  '.join(meta_parts)}")
            children = node.get("children") or []
            if isinstance(children, list) and children:
                next_prefix = prefix + ("    " if is_last else "│   ")
                _walk([c for c in children if isinstance(c, dict)], next_prefix)

    _walk([r for r in roots if isinstance(r, dict)])
    return "\n".join(lines)


def _format_agent_tokens(data: Any) -> str:
    items = _extract_list(data, "tokens")
    rows = []
    for t in items:
        scopes = t.get("scopes") or []
        scopes_str = ", ".join(str(s) for s in scopes) if isinstance(scopes, list) else str(scopes)
        if t.get("revoked_at"):
            status = "revoked"
        else:
            status = str(t.get("status") or "active")
        expires = _short_time(t.get("expires_at")) if t.get("expires_at") else "never"
        rows.append([
            _short_hash(t.get("token_id", "-"), head=10, tail=4),
            t.get("agent_id", "-"),
            _truncate(scopes_str or "-", 32),
            expires,
            _status_color(status),
        ])
    return format_table(["TOKEN ID", "AGENT", "SCOPES", "EXPIRES", "STATUS"], rows)


def _format_policy_get(data: dict[str, Any]) -> str:
    lines: list[str] = []
    agent_id = data.get("agent_id", "-")
    lines.append(f"{_bold('Policy')} for {_cyan(agent_id)}")

    caps = data.get("capabilities") or []
    lines.append(_bold("Capabilities"))
    lines.append(f"  {', '.join(str(c) for c in caps) if caps else '(none)'}")

    lines.append(_bold("Domains"))
    allowed_dom = data.get("allowed_domains") or []
    denied_dom = data.get("denied_domains") or []
    lines.append(f"  Allowed: {', '.join(str(d) for d in allowed_dom) if allowed_dom else '(none)'}")
    lines.append(f"  Denied:  {', '.join(str(d) for d in denied_dom) if denied_dom else '(none)'}")
    if "allow_private_network" in data:
        lines.append(f"  Private Network: {_bool_badge(data.get('allow_private_network'))}")

    lines.append(_bold("Memory/Bus ACLs"))
    mem_ns = data.get("allowed_memory_namespaces") or []
    bus_topics = data.get("allowed_bus_topics") or []
    lines.append(f"  Memory Namespaces: {', '.join(str(n) for n in mem_ns) if mem_ns else '(none)'}")
    lines.append(f"  Bus Topics:        {', '.join(str(t) for t in bus_topics) if bus_topics else '(none)'}")
    if data.get("workspace_dir"):
        lines.append(f"  Workspace Dir:     {data['workspace_dir']}")

    wallet = data.get("wallet")
    if isinstance(wallet, dict):
        lines.append(_bold("Wallet Limits"))
        for k, v in wallet.items():
            label = k.replace("_", " ").title()
            val_str = ", ".join(str(x) for x in v) if isinstance(v, list) else _format_scalar(v)
            lines.append(f"  {label}: {val_str if val_str else '(none)'}")

    return "\n".join(lines)


def _format_policy_audit(data: Any) -> str:
    items = _extract_list(data, "entries")
    rows = []
    for e in items:
        exit_code = e.get("exit_code", 0)
        exit_str = _green(str(exit_code)) if exit_code == 0 else _red(str(exit_code))
        dur = e.get("duration_ms")
        ms_str = f"{float(dur):.1f}" if dur is not None else "-"
        rows.append([
            str(e.get("id", "-")),
            _short_time(e.get("timestamp")),
            e.get("agent_id", "-"),
            _truncate(e.get("command", "-"), 28),
            exit_str,
            ms_str,
            _short_hash(e.get("entry_hash")),
        ])
    return format_table(["ID", "TIME", "AGENT", "COMMAND", "EXIT", "MS", "HASH"], rows)


def _format_policy_audit_verify(data: dict[str, Any]) -> str:
    valid = bool(data.get("valid"))
    checked = data.get("checked", data.get("count", 0))
    if valid:
        return f"{_green('[VALID]')} {checked} entries verified (chain intact)"
    broken_at = data.get("broken_at_id", data.get("broken_at"))
    reason = data.get("reason") or data.get("error") or ""
    detail = f"broken at entry {broken_at}" if broken_at is not None else "hash chain mismatch"
    if reason:
        detail = f"{detail} ({reason})"
    return f"{_red('[BROKEN]')} {checked} entries checked; {detail}"


def _format_memory_list(data: Any) -> str:
    items = _extract_list(data, "items", "entries", "memories")
    rows = []
    for m in items:
        rows.append([
            _cyan(m.get("namespace", "default")),
            _truncate(m.get("key", "-"), 28),
            _compact_kv(m.get("value"), max_len=44),
            m.get("agent_id", "-"),
            _short_time(m.get("updated_at") or m.get("created_at")),
        ])
    return format_table(["NAMESPACE", "KEY", "VALUE", "AGENT", "UPDATED"], rows)


def _format_memory_episodes(data: Any) -> str:
    items = _extract_list(data, "episodes", "items")
    rows = []
    for ep in items:
        tags = ep.get("tags") or []
        tags_str = ", ".join(str(t) for t in tags) if isinstance(tags, list) else str(tags)
        rows.append([
            str(ep.get("id", "-")),
            _blue(ep.get("kind", "-")),
            ep.get("agent_id", "-"),
            _truncate(tags_str or "-", 24),
            _truncate(ep.get("summary", "-"), 48),
            _short_time(ep.get("created_at")),
        ])
    return format_table(["ID", "KIND", "AGENT", "TAGS", "SUMMARY", "CREATED"], rows)


def _format_memory_recall(data: Any) -> str:
    if isinstance(data, dict):
        results = data.get("results") or []
        query = data.get("query")
    elif isinstance(data, list):
        results = data
        query = None
    else:
        results = []
        query = None

    if not results:
        return _dim(f"(no results for '{query}')" if query else "(no results)")

    lines: list[str] = []
    if query:
        lines.append(f"{_bold('Recall')}: {query} ({len(results)} matches)")
    for idx, hit in enumerate(results, start=1):
        if not isinstance(hit, dict):
            lines.append(f"#{idx}  {_format_scalar(hit)}")
            continue
        score = hit.get("score")
        score_str = f"score={float(score):.4f}" if score is not None else "score=-"
        kind = hit.get("type", "item")
        meta_bits: list[str] = []
        if hit.get("bm25_rank") is not None:
            meta_bits.append(f"bm25=#{hit['bm25_rank']}")
        if hit.get("vector_rank") is not None:
            meta_bits.append(f"vec=#{hit['vector_rank']}")
        if hit.get("vector_similarity") is not None:
            meta_bits.append(f"sim={float(hit['vector_similarity']):.2f}")
        meta = f"  {_dim(' '.join(meta_bits))}" if meta_bits else ""
        lines.append(f"{_bold(f'#{idx}')}  {_cyan(score_str)}  [{_blue(kind)}]{meta}")

        item = hit.get("item") if isinstance(hit.get("item"), dict) else hit
        if kind == "episode" or "summary" in item:
            summary = _truncate(item.get("summary", ""), 96)
            tags = item.get("tags") or []
            tag_suffix = f"  tags={','.join(str(t) for t in tags)}" if tags else ""
            lines.append(f"    {summary}{_dim(tag_suffix)}")
        elif "key" in item:
            ns = item.get("namespace", "default")
            val = _compact_kv(item.get("value"), max_len=72)
            lines.append(f"    {ns}/{item.get('key')} = {val}")
        else:
            lines.append(f"    {_compact_kv(item, max_len=96)}")
    return "\n".join(lines)


def _format_bus_history(data: Any) -> str:
    items = _extract_list(data, "events", "history")
    rows = []
    for ev in items:
        rows.append([
            str(ev.get("id", "-")),
            _cyan(ev.get("topic", "-")),
            ev.get("agent_id", "-"),
            _compact_kv(ev.get("payload"), max_len=52),
            _short_time(ev.get("timestamp")),
        ])
    return format_table(["ID", "TOPIC", "AGENT", "PAYLOAD", "TIME"], rows)


def _format_plugin_list(data: Any) -> str:
    items = _extract_list(data, "plugins")
    rows = []
    for p in items:
        if p.get("mode"):
            mode = str(p["mode"])
        elif p.get("sandboxed"):
            mode = "sandbox"
        elif p.get("builtin"):
            mode = "builtin"
        else:
            mode = str(p.get("source") or "in-process")
        rows.append([
            _cyan(p.get("name", "-")),
            str(p.get("version", "-")),
            mode,
            _bool_badge(p.get("enabled", True), "enabled", "disabled"),
            _truncate(p.get("description", "-"), 52),
        ])
    return format_table(["NAME", "VERSION", "MODE", "ENABLED", "DESCRIPTION"], rows)

