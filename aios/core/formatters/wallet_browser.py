"""Human formatters for wallet, job, timer, workflow, trace, and browser commands."""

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

def _format_wallet_accounts(data: Any) -> str:
    items = _extract_list(data, "accounts")
    rows = []
    for acc in items:
        rows.append([
            _cyan(acc.get("name", "-")),
            str(acc.get("chain_type") or acc.get("chain") or "-"),
            _short_hash(acc.get("address"), head=10, tail=6),
            acc.get("owner_agent", "-"),
            acc.get("derivation_path") or "-",
        ])
    return format_table(["NAME", "CHAIN", "ADDRESS", "OWNER", "HD PATH"], rows)


def _format_wallet_balance(data: dict[str, Any]) -> str:
    amount = data.get("balance_human") or data.get("balance_base") or "0"
    symbol = data.get("symbol") or data.get("chain") or ""
    nonce = data.get("nonce", 0)
    addr = _short_hash(data.get("address"), head=10, tail=6)
    return f"{_bold(f'{amount} {symbol}'.strip())}  nonce={nonce}  {_cyan(addr)}"


def _format_wallet_history(data: Any) -> str:
    items = _extract_list(data, "transactions", "history")
    rows = []
    for tx in items:
        frm = _short_hash(tx.get("from_addr") or tx.get("from"), head=8, tail=4)
        to = _short_hash(tx.get("to_addr") or tx.get("to"), head=8, tail=4)
        amount = tx.get("amount_human") or tx.get("amount_base") or "-"
        rows.append([
            _short_hash(tx.get("tx_hash"), head=10, tail=4),
            str(tx.get("chain", "-")),
            f"{frm} -> {to}",
            str(amount),
            _status_color(tx.get("status", "-")),
            _truncate(tx.get("memo") or "-", 24),
            _short_time(tx.get("created_at")),
        ])
    return format_table(["TX", "CHAIN", "FROM -> TO", "AMOUNT", "STATUS", "MEMO", "TIME"], rows)


def _format_wallet_approvals(data: Any) -> str:
    items = _extract_list(data, "approvals")
    rows = []
    for ap in items:
        amount = ap.get("amount_human") or ap.get("amount_base") or "-"
        rows.append([
            _short_hash(ap.get("approval_id"), head=10, tail=4),
            ap.get("agent_id", "-"),
            str(ap.get("chain", "-")),
            str(amount),
            _short_hash(ap.get("to_addr") or ap.get("to"), head=8, tail=4),
            _status_color(ap.get("status", "-")),
            ap.get("decided_by") or "-",
        ])
    return format_table(
        ["APPROVAL ID", "AGENT", "CHAIN", "AMOUNT", "TO", "STATUS", "DECIDED BY"],
        rows,
    )


def _format_wallet_escrows(data: Any) -> str:
    items = _extract_list(data, "escrows")
    rows = []
    for es in items:
        amount = es.get("amount_human") or es.get("amount_base") or "-"
        dep = _short_hash(es.get("depositor"), head=8, tail=4)
        ben = _short_hash(es.get("beneficiary"), head=8, tail=4)
        rows.append([
            _short_hash(es.get("escrow_id"), head=10, tail=4),
            str(es.get("chain", "-")),
            str(amount),
            _status_color(es.get("status", "-")),
            f"{dep} -> {ben}",
        ])
    return format_table(
        ["ESCROW ID", "CHAIN", "AMOUNT", "STATUS", "DEPOSITOR -> BENEFICIARY"],
        rows,
    )


def _format_job_list(data: Any) -> str:
    items = _extract_list(data, "jobs")
    rows = []
    for job in items:
        attempt = job.get("attempt", 0)
        max_att = job.get("max_attempts", 1)
        rows.append([
            _short_hash(job.get("job_id"), head=10, tail=4),
            _truncate(job.get("command", "-"), 28),
            job.get("agent_id", "-"),
            _status_color(job.get("status", "-")),
            f"{attempt}/{max_att}",
            str(job.get("priority", 0)),
            _short_time(job.get("updated_at") or job.get("created_at")),
        ])
    return format_table(
        ["JOB ID", "COMMAND", "AGENT", "STATUS", "ATTEMPT", "PRIORITY", "UPDATED"],
        rows,
    )


def _format_timer_list(data: Any) -> str:
    items = _extract_list(data, "timers")
    rows = []
    for tm in items:
        rows.append([
            _short_hash(tm.get("timer_id"), head=10, tail=4),
            _truncate(tm.get("name", "-"), 24),
            _format_interval(tm.get("interval_s")),
            _truncate(tm.get("command", "-"), 28),
            _bool_badge(tm.get("enabled", True), "enabled", "disabled"),
            _short_time(tm.get("last_run_at")),
        ])
    return format_table(
        ["TIMER ID", "NAME", "EVERY", "COMMAND", "ENABLED", "LAST RUN"],
        rows,
    )


def _format_workflow_list(data: Any) -> str:
    items = _extract_list(data, "workflows")
    rows = []
    for wf in items:
        dag = wf.get("dag") if isinstance(wf.get("dag"), dict) else {}
        steps = dag.get("steps") if isinstance(dag.get("steps"), list) else []
        results = wf.get("results") if isinstance(wf.get("results"), dict) else {}
        step_count = len(steps) or len(results)
        rows.append([
            _short_hash(wf.get("run_id"), head=10, tail=4),
            _truncate(wf.get("name", "-"), 24),
            wf.get("agent_id", "-"),
            _status_color(wf.get("status", "-")),
            str(step_count),
            _short_time(wf.get("updated_at") or wf.get("created_at")),
        ])
    return format_table(["RUN ID", "NAME", "AGENT", "STATUS", "STEPS", "UPDATED"], rows)


def _format_workflow_detail(data: dict[str, Any]) -> str:
    run_id = data.get("run_id", "-")
    name = data.get("name", "-")
    status = _status_color(data.get("status", "-"))
    agent_id = data.get("agent_id", "-")
    lines = [f"{_bold('Workflow')}: {name} ({_cyan(run_id)})  status={status}  agent={agent_id}"]

    dag = data.get("dag") if isinstance(data.get("dag"), dict) else {}
    dag_steps = dag.get("steps") if isinstance(dag.get("steps"), list) else []
    results = data.get("results") if isinstance(data.get("results"), dict) else {}

    step_rows: list[list[str]] = []
    seen_ids: set[str] = set()
    for step in dag_steps:
        if not isinstance(step, dict):
            continue
        sid = str(step.get("id", "-"))
        seen_ids.add(sid)
        cmd = str(step.get("command", "-"))
        res = results.get(sid)
        if isinstance(res, dict):
            ok = res.get("ok")
            st = "ok" if ok is True else ("failed" if ok is False else str(res.get("status", "-")))
            detail = _compact_kv(res.get("error") or res.get("data"), max_len=44)
        else:
            st = "pending" if res is None else "ok"
            detail = "-" if res is None else _compact_kv(res, max_len=44)
        step_rows.append([sid, _truncate(cmd, 28), _status_color(st), detail])

    for sid, res in results.items():
        if sid in seen_ids:
            continue
        if isinstance(res, dict):
            ok = res.get("ok")
            st = "ok" if ok is True else ("failed" if ok is False else str(res.get("status", "-")))
            cmd = str(res.get("command", "-"))
            detail = _compact_kv(res.get("error") or res.get("data"), max_len=44)
        else:
            st = "ok"
            cmd = "-"
            detail = _compact_kv(res, max_len=44)
        step_rows.append([str(sid), _truncate(cmd, 28), _status_color(st), detail])

    if step_rows:
        lines.append(format_table(["STEP", "COMMAND", "STATUS", "DETAIL"], step_rows))
    return "\n".join(lines)


def _format_trace_list(data: Any) -> str:
    items = _extract_list(data, "traces")
    rows = []
    for tr in items:
        ok = tr.get("ok")
        status = "ok" if ok is True else ("failed" if ok is False else str(tr.get("status", "-")))
        dur = tr.get("total_duration_ms")
        ms_str = f"{float(dur):.1f}" if dur is not None else "-"
        rows.append([
            _short_hash(tr.get("trace_id"), head=10, tail=4),
            _truncate(tr.get("root_command", "-"), 28),
            tr.get("agent_id", "-"),
            str(tr.get("span_count", "-")),
            ms_str,
            _status_color(status),
            _short_time(tr.get("started_at")),
        ])
    return format_table(
        ["TRACE ID", "ROOT COMMAND", "AGENT", "SPANS", "TOTAL MS", "STATUS", "STARTED"],
        rows,
    )


def _latency_bar(duration_ms: float, max_ms: float, width: int = 8) -> str:
    ratio = 0.0 if max_ms <= 0 else min(1.0, max(0.0, duration_ms / max_ms))
    filled = int(round(ratio * width))
    if duration_ms > 0 and filled == 0:
        filled = 1
    bar = "█" * filled + "░" * (width - filled)
    return f"[{_cyan(bar)}] {duration_ms:.1f}ms"


def _format_trace_tree(data: dict[str, Any]) -> str:
    trace_id = data.get("trace_id", "-")
    span_count = data.get("span_count", 0)
    total_ms = float(data.get("total_duration_ms") or 0.0)
    roots = data.get("roots") or []
    lines = [
        f"{_bold('Trace')}: {_cyan(trace_id)}  spans={span_count}  total={total_ms:.1f}ms"
    ]
    if not roots:
        lines.append(_dim("(no spans)"))
        return "\n".join(lines)

    # Determine max duration for proportional bars
    max_ms = total_ms
    if max_ms <= 0:
        def _find_max(nodes: list[dict[str, Any]]) -> float:
            m = 0.0
            for n in nodes:
                m = max(m, float(n.get("duration_ms") or 0.0))
                ch = n.get("children") or []
                if isinstance(ch, list):
                    m = max(m, _find_max([c for c in ch if isinstance(c, dict)]))
            return m
        max_ms = _find_max([r for r in roots if isinstance(r, dict)]) or 1.0

    def _walk(nodes: list[dict[str, Any]], prefix: str = "") -> None:
        for idx, node in enumerate(nodes):
            is_last = idx == len(nodes) - 1
            branch = "└── " if is_last else "├── "
            cmd = _bold(node.get("command", "-"))
            agent = _dim(f"({node.get('agent_id', '-')})")
            dur = float(node.get("duration_ms") or 0.0)
            bar = _latency_bar(dur, max_ms)
            exit_code = node.get("exit_code", 0 if node.get("ok", True) else 1)
            exit_tag = _green(f"exit={exit_code}") if exit_code == 0 else _red(f"exit={exit_code}")
            lines.append(f"{prefix}{branch}{cmd} {agent}  {bar}  {exit_tag}")
            children = node.get("children") or []
            if isinstance(children, list) and children:
                next_prefix = prefix + ("    " if is_last else "│   ")
                _walk([c for c in children if isinstance(c, dict)], next_prefix)

    _walk([r for r in roots if isinstance(r, dict)])
    return "\n".join(lines)


def _format_trace_replay(data: dict[str, Any]) -> str:
    trace_id = data.get("trace_id", "-")
    replay_id = data.get("replay_trace_id", "-")
    dry_run = bool(data.get("dry_run"))
    all_matched = bool(data.get("all_matched"))
    match_label = _green("ALL MATCHED") if all_matched else _red("MISMATCH")
    header = (
        f"{_bold('Replay')}: {_cyan(trace_id)} -> {_cyan(replay_id)}  "
        f"dry_run={_format_scalar(dry_run)}  status={match_label}"
    )
    steps = data.get("steps") or []
    rows = []
    for st in steps:
        if not isinstance(st, dict):
            continue
        orig_ec = st.get("original_exit_code", 0)
        rep_ec = st.get("replayed_exit_code", 0)
        matched = bool(st.get("matched"))
        rows.append([
            _short_hash(st.get("span_id"), head=8, tail=4),
            _truncate(st.get("command", "-"), 28),
            f"exit={orig_ec}",
            f"exit={rep_ec}",
            _green("match") if matched else _red("diff"),
        ])
    return f"{header}\n{format_table(['SPAN', 'COMMAND', 'ORIG', 'REPLAY', 'MATCH'], rows)}"


def _format_browser_a11y(data: dict[str, Any]) -> str:
    text = data.get("diff_text") or data.get("tree_text") or ""
    if not text:
        return _dim("(empty accessibility tree)")
    if not _supports_color():
        return str(text)
    out_lines: list[str] = []
    for line in str(text).splitlines():
        stripped = line.lstrip()
        colored = _A11Y_REF_RE.sub(lambda m: _cyan(m.group(1)), line)
        if stripped.startswith("+ "):
            out_lines.append(_green(line))
        elif stripped.startswith("- "):
            out_lines.append(_red(line))
        elif stripped.startswith("~ "):
            out_lines.append(_amber(line))
        else:
            out_lines.append(colored)
    return "\n".join(out_lines)


def _format_browser_console(data: Any) -> str:
    items = _extract_list(data, "entries", "logs")
    rows = []
    for entry in items:
        etype = str(entry.get("type", "log"))
        if etype in ("error", "pageerror"):
            etype_styled = _red(etype)
        elif etype == "warning":
            etype_styled = _amber(etype)
        else:
            etype_styled = _cyan(etype)
        rows.append([
            etype_styled,
            _short_time(entry.get("timestamp")),
            _truncate(entry.get("text") or entry.get("message") or "-", 72),
        ])
    return format_table(["TYPE", "TIME", "MESSAGE"], rows)


def _format_browser_network(data: Any) -> str:
    items = _extract_list(data, "entries", "requests")
    rows = []
    for req in items:
        status = req.get("status")
        if status is None:
            status_str = _red("ERR") if req.get("error") or req.get("blocked") else "-"
        elif int(status) >= 400:
            status_str = _red(str(status))
        elif int(status) >= 300:
            status_str = _amber(str(status))
        else:
            status_str = _green(str(status))
        notes: list[str] = []
        if req.get("blocked"):
            notes.append(_red("blocked"))
        if req.get("failure_text"):
            notes.append(_truncate(req["failure_text"], 28))
        elif req.get("error"):
            notes.append(_truncate(req["error"], 28))
        rows.append([
            _bold(str(req.get("method", "GET"))),
            status_str,
            str(req.get("resource_type") or req.get("type") or "-"),
            _truncate(req.get("url", "-"), 56),
            " ".join(notes) if notes else "-",
        ])
    return format_table(["METHOD", "STATUS", "TYPE", "URL", "NOTE"], rows)


def _format_browser_sessions(data: Any) -> str:
    items = _extract_list(data, "sessions")
    rows = []
    for sess in items:
        tabs = sess.get("tabs") or []
        tab_count = len(tabs) if isinstance(tabs, list) else int(tabs or 0)
        rows.append([
            _cyan(sess.get("session_id", "-")),
            str(tab_count),
            str(sess.get("active_tab_id") or "-"),
        ])
    return format_table(["SESSION ID", "TABS", "ACTIVE TAB"], rows)


def _format_browser_tabs(data: Any) -> str:
    items = _extract_list(data, "tabs")
    rows = []
    for tab in items:
        rows.append([
            _cyan(tab.get("tab_id", "-")),
            _green("*") if tab.get("active") else "-",
            _truncate(tab.get("title") or "-", 36),
            _truncate(tab.get("url") or "-", 52),
        ])
    return format_table(["TAB ID", "ACTIVE", "TITLE", "URL"], rows)


def _format_browser_downloads(data: Any) -> str:
    items = _extract_list(data, "downloads", "entries")
    rows = []
    for dl in items:
        rows.append([
            _short_hash(dl.get("download_id"), head=10, tail=4),
            _truncate(dl.get("suggested_filename") or dl.get("filename") or "-", 28),
            _format_bytes(dl.get("size_bytes")),
            _short_hash(dl.get("sha256"), head=8, tail=4),
            _truncate(dl.get("saved_path") or "-", 36),
            _short_time(dl.get("timestamp")),
        ])
    return format_table(["DOWNLOAD ID", "FILENAME", "SIZE", "SHA256", "PATH", "TIME"], rows)

