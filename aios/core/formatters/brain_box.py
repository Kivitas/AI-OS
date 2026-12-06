"""Human formatters for box, brain, app, profile, approval, desktop, swarm, and eval commands."""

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

def _format_box_ls(data: Any) -> str:
    items = _extract_list(data, "boxes", "items")
    if not items and isinstance(data, dict) and "box_id" in data:
        items = [data]
    if not items:
        return _dim("(no boxes)")
    rows: list[list[str]] = []
    for b in items:
        cpu = b.get("cpu")
        mem = b.get("mem_mb")
        limits = "-"
        if cpu is not None or mem is not None:
            cpu_str = f"{float(cpu):g}c" if cpu is not None else "-"
            mem_str = f"{int(mem)}M" if mem is not None else "-"
            limits = f"{cpu_str}/{mem_str}"
        rows.append([
            _cyan(str(b.get("box_id") or "-")),
            _truncate(b.get("name") or "-", 24),
            str(b.get("agent_id") or "-"),
            str(b.get("backend") or "-"),
            _status_color(b.get("status") or "-"),
            str(b.get("network_mode") or "-"),
            limits,
            _short_time(b.get("created_at")),
        ])
    return format_table(
        ["BOX ID", "NAME", "AGENT", "BACKEND", "STATUS", "NET", "LIMITS", "CREATED"],
        rows,
    )


def _format_box_backends(data: Any) -> str:
    items = _extract_list(data, "backends", "items")
    if not items:
        return _dim("(no backends)")
    rows: list[list[str]] = []
    for b in items:
        rows.append([
            _cyan(str(b.get("key") or "-")),
            str(b.get("name") or "-"),
            str(b.get("isolation_level") or "-"),
            _bool_badge(b.get("available"), "available", "unavailable"),
        ])
    return format_table(["KEY", "NAME", "ISOLATION", "AVAILABLE"], rows)


def _format_box_snapshots(data: Any) -> str:
    items = _extract_list(data, "snapshots", "items")
    if not items:
        return _dim("(no snapshots)")
    rows: list[list[str]] = []
    for s in items:
        rows.append([
            _cyan(str(s.get("snap_id") or "-")),
            str(s.get("box_id") or "-"),
            _truncate(s.get("label") or "-", 28),
            _format_bytes(s.get("size_bytes")),
            str(s.get("created_by") or "-"),
            _short_time(s.get("created_at")),
        ])
    return format_table(["SNAP ID", "BOX ID", "LABEL", "SIZE", "CREATED BY", "CREATED"], rows)


def _format_brain_search(data: Any) -> str:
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
        return _dim(f"(no matches for '{query}')" if query else "(no matches)")

    lines: list[str] = []
    if query:
        lines.append(f"{_bold('Brain Search')}: {query} ({len(results)} matches)")
    for idx, hit in enumerate(results, start=1):
        if not isinstance(hit, dict):
            lines.append(f"#{idx}  {_format_scalar(hit)}")
            continue
        score = hit.get("score")
        score_str = f"score={float(score):.4f}" if score is not None else "score=-"
        space = hit.get("space") or "shared"
        kind = hit.get("kind") or "note"
        title = _bold(hit.get("title") or hit.get("node_id") or "-")
        pin_tag = f" {_amber('[pinned]')}" if hit.get("pinned") else ""
        prov = hit.get("provenance") if isinstance(hit.get("provenance"), dict) else {}
        prov_bits: list[str] = []
        if prov.get("bm25_rank") is not None:
            prov_bits.append(f"bm25=#{prov['bm25_rank']}")
        if prov.get("vector_rank") is not None:
            prov_bits.append(f"vec=#{prov['vector_rank']}")
        if prov.get("graph_rank") is not None:
            prov_bits.append(f"graph=#{prov['graph_rank']}")
        prov_str = f"  {_dim(' '.join(prov_bits))}" if prov_bits else ""
        lines.append(
            f"{_bold(f'#{idx}')}  {_cyan(score_str)}  [{_blue(f'{space}/{kind}')}]  {title}{pin_tag}{prov_str}"
        )
        snippet = _truncate(hit.get("snippet") or "", 100)
        tags = hit.get("tags") or []
        tag_suffix = f"  tags={','.join(str(t) for t in tags)}" if tags else ""
        if snippet or tag_suffix:
            lines.append(f"    {snippet}{_dim(tag_suffix)}")
    return "\n".join(lines)


def _format_brain_recent(data: Any) -> str:
    items = _extract_list(data, "notes", "items")
    if not items:
        return _dim("(no notes)")
    rows: list[list[str]] = []
    for n in items:
        rows.append([
            _cyan(_short_hash(n.get("node_id"), head=10, tail=4)),
            str(n.get("space") or "-"),
            _blue(str(n.get("kind") or "-")),
            _truncate(n.get("title") or "-", 36),
            _amber("yes") if n.get("pinned") else _dim("-"),
            _short_time(n.get("updated_at") or n.get("created_at")),
        ])
    return format_table(["NODE ID", "SPACE", "KIND", "TITLE", "PIN", "UPDATED"], rows)


def _format_brain_obsidian_status(data: Any) -> str:
    if not isinstance(data, dict):
        return _format_scalar(data)
    connected = bool(data.get("connected"))
    status_badge = _green("connected") if connected else _dim("disconnected")
    lines = [f"{_bold('Obsidian Bridge')}: {status_badge}"]
    if data.get("vault_path"):
        exists_badge = _green("ok") if data.get("vault_exists") else _red("missing")
        lines.append(f"  Vault Path:   {data['vault_path']} ({exists_badge})")
    if data.get("mode"):
        lines.append(f"  Mode:         {data['mode']}")
    if data.get("mcp_server_id") or data.get("mcp_url"):
        mcp_target = data.get("mcp_server_id") or data.get("mcp_url")
        transport = data.get("mcp_transport") or "-"
        lines.append(f"  MCP Server:   {mcp_target} (transport={transport})")
    if data.get("api_key_configured"):
        hint = data.get("api_key_hint") or "configured"
        lines.append(f"  API Key:      {_green('configured')} ({hint})")
    else:
        lines.append(f"  API Key:      {_dim('not configured')}")
    if data.get("last_sync_at"):
        lines.append(f"  Last Sync:    {_short_time(data['last_sync_at'])}")
    if data.get("local_vault_root"):
        lines.append(f"  Local Root:   {data['local_vault_root']}")
    if data.get("active_vault_root"):
        lines.append(f"  Active Root:  {data['active_vault_root']}")
    return "\n".join(lines)


def _format_app_catalog(data: Any) -> str:
    items = _extract_list(data, "apps", "catalog", "items")
    if not items:
        return _dim("(no catalog apps)")
    rows: list[list[str]] = []
    for app in items:
        tools = app.get("tools") or []
        tools_str = ", ".join(str(t) for t in tools[:4]) if isinstance(tools, list) else str(tools)
        if isinstance(tools, list) and len(tools) > 4:
            tools_str += f" (+{len(tools) - 4})"
        rows.append([
            _cyan(str(app.get("name") or "-")),
            str(app.get("version") or "-"),
            str(app.get("installer") or "-"),
            _truncate(tools_str or "-", 36),
            _truncate(app.get("description") or "-", 48),
        ])
    return format_table(["NAME", "VERSION", "INSTALLER", "TOOLS", "DESCRIPTION"], rows)


def _format_app_ls(data: Any) -> str:
    items = _extract_list(data, "apps", "items")
    if not items:
        return _dim("(no installed apps)")
    rows: list[list[str]] = []
    for app in items:
        tools = app.get("tools") or []
        tools_str = ", ".join(str(t) for t in tools[:4]) if isinstance(tools, list) else str(tools)
        if isinstance(tools, list) and len(tools) > 4:
            tools_str += f" (+{len(tools) - 4})"
        rows.append([
            _cyan(str(app.get("name") or "-")),
            str(app.get("box_id") or "-"),
            str(app.get("version") or "-"),
            str(app.get("installer") or "-"),
            _status_color(app.get("status") or "-"),
            _truncate(tools_str or "-", 32),
            _short_time(app.get("created_at")),
        ])
    return format_table(
        ["NAME", "BOX ID", "VERSION", "INSTALLER", "STATUS", "TOOLS", "INSTALLED"],
        rows,
    )


def _format_profile_ls(data: Any) -> str:
    if not isinstance(data, dict):
        return _format_scalar(data)
    lines: list[str] = []
    default_prof = str(data.get("default_profile") or "autonomous")
    lines.append(f"{_bold('Access Profiles')} (default: {_cyan(default_prof)})")

    profiles = data.get("profiles") or []
    if isinstance(profiles, list) and profiles:
        prof_rows: list[list[str]] = []
        for p in profiles:
            if not isinstance(p, dict):
                continue
            prof_rows.append([
                _cyan(str(p.get("name") or "-")),
                _bool_badge(p.get("in_box_write"), "yes", "no"),
                _bool_badge(p.get("app_install"), "yes", "no"),
                _status_color(p.get("host_boundary") or "-"),
                _truncate(p.get("summary") or "-", 56),
            ])
        lines.append(
            format_table(["PROFILE", "IN-BOX WRITE", "APP INSTALL", "BOUNDARY", "SUMMARY"], prof_rows)
        )

    assignments = data.get("assignments") or []
    lines.append("")
    lines.append(_bold("Agent Assignments"))
    if isinstance(assignments, list) and assignments:
        assign_rows: list[list[str]] = []
        for a in assignments:
            if not isinstance(a, dict):
                continue
            assign_rows.append([
                _cyan(str(a.get("agent_id") or "-")),
                str(a.get("profile") or "-"),
                str(a.get("updated_by") or "-"),
                _short_time(a.get("updated_at")),
            ])
        lines.append(format_table(["AGENT ID", "PROFILE", "UPDATED BY", "UPDATED AT"], assign_rows))
    else:
        lines.append(_dim(f"(no explicit assignments; agents default to '{default_prof}')"))

    return "\n".join(lines)


def _format_approval_inbox(data: Any) -> str:
    items = _extract_list(data, "items", "approvals")
    if not items:
        return _dim("(no pending approvals)")
    rows: list[list[str]] = []
    for it in items:
        tainted_str = _red("yes") if it.get("tainted") else _dim("no")
        rows.append([
            _cyan(_short_hash(it.get("item_id"), head=10, tail=4)),
            _blue(str(it.get("source") or "-")),
            str(it.get("agent_id") or "-"),
            _truncate(it.get("action") or "-", 24),
            _truncate(it.get("target") or "-", 28),
            tainted_str,
            _status_color(it.get("status") or "-"),
            _short_time(it.get("created_at")),
        ])
    return format_table(
        ["ITEM ID", "SOURCE", "AGENT", "ACTION", "TARGET", "TAINTED", "STATUS", "CREATED"],
        rows,
    )


def _format_desktop_status(data: Any) -> str:
    if not isinstance(data, dict):
        return _format_scalar(data)
    box_id = str(data.get("box_id") or "-")
    status = _status_color(data.get("status") or "stopped")
    mode = str(data.get("mode") or "-")
    width = data.get("width") or 0
    height = data.get("height") or 0
    res_str = f"{width}x{height}" if width and height else "-"
    lines = [
        f"{_bold('Virtual Desktop')}  {_cyan(box_id)}  [{status}]",
        f"  Mode:        {mode}",
        f"  Display:     {data.get('display') or '-'}  ({res_str})",
        f"  Bind Host:   {data.get('bind_host') or '127.0.0.1'}",
    ]
    if data.get("novnc_url"):
        lines.append(f"  noVNC URL:   {_cyan(data['novnc_url'])}")
    elif data.get("novnc_port"):
        lines.append(f"  noVNC Port:  {data['novnc_port']}")
    if data.get("vnc_url"):
        lines.append(f"  VNC URL:     {data['vnc_url']}")
    elif data.get("vnc_port"):
        lines.append(f"  VNC Port:    {data['vnc_port']}")
    if data.get("pid") is not None:
        lines.append(f"  PID:         {data['pid']}")
    if data.get("agent_id"):
        lines.append(f"  Agent:       {data['agent_id']}")
    if data.get("started_at"):
        lines.append(f"  Started:     {_short_time(data['started_at'])}")
    return "\n".join(lines)


def _format_harness_box_prepare(data: Any) -> str:
    if not isinstance(data, dict):
        return _format_scalar(data)
    harness_id = str(data.get("harness_id") or "-")
    kind = str(data.get("kind") or "-")
    box_id = str(data.get("box_id") or "-")
    lines = [
        f"{_bold('Harness Box Prepared')}  {_cyan(harness_id)}  ({_blue(kind)})",
        f"  Box ID:      {box_id}",
        f"  Agent:       {data.get('agent_id') or '-'}",
        f"  Model:       {data.get('model_spec') or 'default'}",
        f"  Gateway URL: {data.get('gateway_url') or '-'}",
        f"  Socket:      {data.get('gateway_socket_path') or '-'}",
        f"  Config:      {data.get('box_config_path') or data.get('config_path') or '-'}",
        f"  Env File:    {data.get('box_env_path') or data.get('env_path') or '-'}",
    ]
    box_files = data.get("box_files") or data.get("files") or []
    if isinstance(box_files, list) and box_files:
        lines.append(f"  Files ({len(box_files)}):   {', '.join(str(p) for p in box_files[:5])}")
    return "\n".join(lines)


def _format_swarm_ls(data: Any) -> str:
    items = _extract_list(data, "swarms", "items")
    if not items:
        return _dim("(no swarms)")
    rows: list[list[str]] = []
    for sw in items:
        members = sw.get("member_agents") or []
        members_str = (
            ", ".join(str(m) for m in members[:3])
            + (f" (+{len(members) - 3})" if len(members) > 3 else "")
            if isinstance(members, list) and members
            else "-"
        )
        box_ids = sw.get("box_ids") or []
        boxes_count = str(len(box_ids)) if isinstance(box_ids, list) else "-"
        rows.append([
            _cyan(str(sw.get("swarm_id") or "-")),
            _truncate(sw.get("name") or "-", 28),
            str(sw.get("lead_agent_id") or "-"),
            _truncate(members_str, 28),
            str(sw.get("box_mode") or "-"),
            boxes_count,
            _status_color(sw.get("status") or "-"),
            _short_time(sw.get("created_at")),
        ])
    return format_table(
        ["SWARM ID", "NAME", "LEAD", "MEMBERS", "BOX MODE", "BOXES", "STATUS", "CREATED"],
        rows,
    )


def _format_eval_run(data: Any) -> str:
    if not isinstance(data, dict):
        return _format_scalar(data)
    all_passed = bool(data.get("all_passed"))
    passed = int(data.get("passed", 0))
    total = int(data.get("total", 0))
    total_ms = data.get("total_latency_ms")
    ms_str = f", {float(total_ms):.1f}ms" if total_ms is not None else ""
    badge = _green("PASS") if all_passed else _red("FAIL")
    lines = [f"{_bold('AIOS Eval Harness')}  [{badge}]  ({passed}/{total} passed{ms_str})"]
    checks = data.get("checks") or []
    if isinstance(checks, list):
        for chk in checks:
            if not isinstance(chk, dict):
                lines.append(f"  - {_format_scalar(chk)}")
                continue
            ok = bool(chk.get("passed"))
            tag = _green("[PASS]") if ok else _red("[FAIL]")
            name = str(chk.get("name") or "check")
            lat = chk.get("latency_ms")
            lat_str = f" ({float(lat):.1f}ms)" if lat is not None else ""
            err = chk.get("error")
            suffix = f"  {_red(str(err))}" if err else ""
            lines.append(f"  {tag} {name}{_dim(lat_str)}{suffix}")
    return "\n".join(lines)


def _format_brain_git_status(data: Any) -> str:
    if not isinstance(data, dict):
        return _format_scalar(data)
    initialized = bool(data.get("initialized"))
    init_badge = _green("initialized") if initialized else _dim("not initialized")
    lines = [f"{_bold('Brain Git Status')}: {init_badge}"]
    if not initialized:
        return "\n".join(lines)
    dirty = bool(data.get("dirty"))
    changed = data.get("changed_files") or []
    state_badge = _amber("dirty") if dirty else _green("clean")
    count = len(changed) if isinstance(changed, list) else 0
    lines.append(f"  Working Tree: {state_badge} ({count} changed)")
    if isinstance(changed, list) and changed:
        for path in changed[:20]:
            lines.append(f"    - {path}")
        if len(changed) > 20:
            lines.append(_dim(f"    ... (+{len(changed) - 20} more)"))
    return "\n".join(lines)

