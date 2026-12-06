"""AIOS CLI output formatter dispatcher and backward-compatible re-exports."""

from __future__ import annotations

import json
from typing import Any, Callable

from aios.core.formatters import (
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
    _format_agent_tokens,
    _format_agent_tree,
    _format_agents,
    _format_app_catalog,
    _format_app_ls,
    _format_approval_inbox,
    _format_box_backends,
    _format_box_ls,
    _format_box_snapshots,
    _format_brain_git_status,
    _format_brain_obsidian_status,
    _format_brain_recent,
    _format_brain_search,
    _format_browser_a11y,
    _format_browser_console,
    _format_browser_downloads,
    _format_browser_network,
    _format_browser_sessions,
    _format_browser_tabs,
    _format_budget_show,
    _format_bus_history,
    _format_bytes,
    _format_channel_list,
    _format_channel_messages,
    _format_daemon_logs,
    _format_desktop_status,
    _format_doctor,
    _format_eval_run,
    _format_harness_box_prepare,
    _format_harness_detect,
    _format_harness_list,
    _format_harness_logs,
    _format_human_dict,
    _format_interval,
    _format_job_list,
    _format_list_of_dicts,
    _format_memory_episodes,
    _format_memory_list,
    _format_memory_recall,
    _format_model_list,
    _format_plugin_list,
    _format_policy_audit,
    _format_policy_audit_verify,
    _format_policy_get,
    _format_profile_ls,
    _format_provider_list,
    _format_provider_presets,
    _format_route_show,
    _format_runtime_boxed_summary,
    _format_runtime_runs_list,
    _format_scalar,
    _format_swarm_ls,
    _format_system_status,
    _format_task_list,
    _format_task_show,
    _format_task_tree,
    _format_timer_list,
    _format_trace_list,
    _format_trace_replay,
    _format_trace_tree,
    _format_trigger_list,
    _format_usage_summary,
    _format_wallet_accounts,
    _format_wallet_approvals,
    _format_wallet_balance,
    _format_wallet_escrows,
    _format_wallet_history,
    _format_workflow_detail,
    _format_workflow_list,
    _green,
    _latency_bar,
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
from aios.core.models import CommandResult

# Command -> dedicated human formatter dispatch table
_COMMAND_FORMATTERS: dict[str, Callable[[Any], str]] = {
    "system.status": _format_system_status,
    "system.doctor": _format_doctor,
    "daemon.logs": _format_daemon_logs,
    "agent.list": _format_agents,
    "agent.get": _format_agents,
    "agent.tree": _format_agent_tree,
    "agent.token.list": _format_agent_tokens,
    "policy.get": _format_policy_get,
    "policy.audit": _format_policy_audit,
    "policy.audit.verify": _format_policy_audit_verify,
    "memory.list": _format_memory_list,
    "memory.episode.list": _format_memory_episodes,
    "memory.recall": _format_memory_recall,
    "bus.history": _format_bus_history,
    "plugin.list": _format_plugin_list,
    "wallet.account.list": _format_wallet_accounts,
    "wallet.balance": _format_wallet_balance,
    "wallet.history": _format_wallet_history,
    "wallet.approval.list": _format_wallet_approvals,
    "wallet.escrow.list": _format_wallet_escrows,
    "job.list": _format_job_list,
    "timer.list": _format_timer_list,
    "workflow.list": _format_workflow_list,
    "workflow.get": _format_workflow_detail,
    "workflow.run": _format_workflow_detail,
    "trace.list": _format_trace_list,
    "trace.tree": _format_trace_tree,
    "trace.replay": _format_trace_replay,
    "browser.a11y": _format_browser_a11y,
    "browser.console": _format_browser_console,
    "browser.network": _format_browser_network,
    "browser.sessions": _format_browser_sessions,
    "browser.tabs": _format_browser_tabs,
    "browser.downloads": _format_browser_downloads,
    "provider.presets": _format_provider_presets,
    "provider.list": _format_provider_list,
    "model.list": _format_model_list,
    "usage.get": _format_usage_summary,
    "usage.summary": _format_usage_summary,
    "budget.show": _format_budget_show,
    "route.show": _format_route_show,
    "runtime.runs.list": _format_runtime_runs_list,
    "runtime.run": lambda d: _format_runtime_boxed_summary(d, "Run Summary"),
    "runtime.chat": lambda d: _format_runtime_boxed_summary(d, "Chat Turn"),
    "harness.detect": _format_harness_detect,
    "harness.list": _format_harness_list,
    "harness.logs": _format_harness_logs,
    "task.list": _format_task_list,
    "task.show": _format_task_show,
    "task.tree": _format_task_tree,
    "channel.list": _format_channel_list,
    "channel.messages": _format_channel_messages,
    "trigger.list": _format_trigger_list,
    "box.ls": _format_box_ls,
    "box.backends": _format_box_backends,
    "box.snapshots": _format_box_snapshots,
    "brain.search": _format_brain_search,
    "brain.recent": _format_brain_recent,
    "brain.obsidian.status": _format_brain_obsidian_status,
    "app.catalog": _format_app_catalog,
    "app.ls": _format_app_ls,
    "profile.ls": _format_profile_ls,
    "approval.inbox": _format_approval_inbox,
    "desktop.status": _format_desktop_status,
    "harness.box.prepare": _format_harness_box_prepare,
    "swarm.ls": _format_swarm_ls,
    "eval.run": _format_eval_run,
    "brain.git.status": _format_brain_git_status,
}


# ---------------------------------------------------------------------------
# Main CommandResult formatter
# ---------------------------------------------------------------------------


def format_result(
    result: CommandResult,
    as_json: bool = False,
    quiet: bool = False,
) -> str:
    """Format a CommandResult for JSON, quiet, or human-readable CLI output."""
    if as_json:
        return json.dumps(result.model_dump(mode="json"), indent=2, default=str)

    if not result.ok:
        err = result.error
        if err is None:
            return _red(f"Error: command '{result.command}' failed (exit_code={result.exit_code})")
        msg = _red(f"Error [{err.code}]: {err.message}")
        if not quiet and err.details:
            details_str = _compact_kv(err.details, max_len=200)
            msg = f"{msg}\nDetails: {details_str}"
        return msg

    data = result.data
    if quiet:
        if data is None:
            return ""
        if isinstance(data, str):
            return data
        if isinstance(data, (int, float, bool)):
            return _format_scalar(data)
        if result.command == "daemon.logs" and isinstance(data, dict) and isinstance(data.get("lines"), list):
            return "\n".join(str(line) for line in data["lines"])
        if result.command == "system.version" and isinstance(data, dict) and "version" in data:
            return str(data["version"])
        if result.command == "browser.a11y" and isinstance(data, dict) and "tree_text" in data:
            return str(data["tree_text"])
        if (
            result.command == "browser.extract"
            and isinstance(data, dict)
            and data.get("mode") in ("text", "markdown")
            and "content" in data
        ):
            return str(data["content"])
        return json.dumps(data, default=str)

    if data is None:
        return _green("OK")
    if isinstance(data, str):
        return data
    if isinstance(data, (int, float, bool)):
        return _format_scalar(data)

    if (
        result.command == "browser.extract"
        and isinstance(data, dict)
        and data.get("mode") in ("text", "markdown")
        and "content" in data
    ):
        return str(data["content"])

    formatter = _COMMAND_FORMATTERS.get(result.command)
    if formatter is not None:
        try:
            return formatter(data)
        except (AttributeError, TypeError, KeyError, ValueError):
            pass

    if isinstance(data, dict):
        return "\n".join(_format_human_dict(data))
    if isinstance(data, list):
        if not data:
            return _dim("(empty)")
        if all(isinstance(item, dict) for item in data):
            return _format_list_of_dicts(data)
        return "\n".join(_compact_kv(item, max_len=96) for item in data)
    return str(data)
