from __future__ import annotations

from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command, parse_json_arg


@click.group()
@global_options
def agent() -> None:
    """Manage agents."""
    pass


@agent.command("register")
@click.argument("agent_id")
@click.option("--name", required=True, help="Agent name.")
@click.option("--role", default="agent", help="Agent role.")
@click.option("--meta", help="Metadata JSON string.")
@global_options
def agent_register(
    agent_id: str,
    name: str,
    role: str,
    meta: Optional[str],
) -> None:
    """Register a new agent."""
    metadata = parse_json_arg(meta) if meta else {}
    invoke_command(
        click.get_current_context(),
        "agent.register",
        {"agent_id": agent_id, "name": name, "role": role, "metadata": metadata},
    )


@agent.command("get")
@click.argument("agent_id")
@global_options
def agent_get(agent_id: str) -> None:
    """Get agent details."""
    invoke_command(
        click.get_current_context(),
        "agent.get",
        {"agent_id": agent_id},
    )


@agent.command("list")
@click.option("--status", help="Filter by agent status.")
@global_options
def agent_list(status: Optional[str]) -> None:
    """List agents."""
    args = {"status": status} if status else {}
    invoke_command(
        click.get_current_context(),
        "agent.list",
        args,
    )


@agent.command("heartbeat")
@click.argument("agent_id")
@click.option("--meta", help="Heartbeat metadata JSON string.")
@global_options
def agent_heartbeat(
    agent_id: str,
    meta: Optional[str],
) -> None:
    """Send heartbeat for an agent."""
    metadata = parse_json_arg(meta) if meta else {}
    invoke_command(
        click.get_current_context(),
        "agent.heartbeat",
        {"agent_id": agent_id, "metadata": metadata},
    )


@agent.command("pause")
@click.argument("agent_id")
@global_options
def agent_pause(agent_id: str) -> None:
    """Pause an agent."""
    invoke_command(
        click.get_current_context(),
        "agent.status",
        {"agent_id": agent_id, "status": "paused"},
    )


@agent.command("resume")
@click.argument("agent_id")
@global_options
def agent_resume(agent_id: str) -> None:
    """Resume an agent."""
    invoke_command(
        click.get_current_context(),
        "agent.status",
        {"agent_id": agent_id, "status": "active"},
    )


@agent.command("terminate")
@click.argument("agent_id")
@global_options
def agent_terminate(agent_id: str) -> None:
    """Terminate an agent."""
    invoke_command(
        click.get_current_context(),
        "agent.status",
        {"agent_id": agent_id, "status": "terminated"},
    )


@agent.command("delete")
@click.argument("agent_id")
@global_options
def agent_delete(agent_id: str) -> None:
    """Delete an agent."""
    invoke_command(
        click.get_current_context(),
        "agent.delete",
        {"agent_id": agent_id},
    )


@agent.command("token-issue")
@click.argument("agent_id")
@click.option("--ttl", type=float, help="Token time-to-live in seconds.")
@click.option("--scope", multiple=True, help="Token scopes (can be specified multiple times).")
@global_options
def agent_token_issue(
    agent_id: str,
    ttl: Optional[float],
    scope: tuple[str, ...],
) -> None:
    """Issue a token for an agent."""
    args: dict[str, Any] = {"agent_id": agent_id}
    if ttl is not None:
        args["ttl"] = ttl
    if scope:
        args["scopes"] = list(scope)
    invoke_command(
        click.get_current_context(),
        "agent.token.issue",
        args,
    )


@agent.command("token-list")
@click.option("--agent-id", "filter_agent_id", help="Filter tokens by agent ID.")
@global_options
def agent_token_list(filter_agent_id: Optional[str]) -> None:
    """List issued agent tokens."""
    args: dict[str, Any] = {}
    if filter_agent_id:
        args["agent_id"] = filter_agent_id
    invoke_command(
        click.get_current_context(),
        "agent.token.list",
        args,
    )


@agent.command("token-revoke")
@click.argument("token_id")
@global_options
def agent_token_revoke(token_id: str) -> None:
    """Revoke an agent token."""
    invoke_command(
        click.get_current_context(),
        "agent.token.revoke",
        {"token_id": token_id},
    )


@agent.command("spawn")
@click.argument("agent_id")
@click.option("--name", required=True, help="Human-readable agent name.")
@click.option("--role", default="worker", help="Agent role.")
@click.option("--heartbeat-ttl", default=60.0, type=float, help="Heartbeat TTL in seconds.")
@click.option("--parent", "parent_agent_id", help="Parent agent ID.")
@click.option("--scope", "scopes", multiple=True, help="Token scope for spawned agent (repeatable).")
@click.option("--meta", help="Metadata JSON string.")
@click.argument("cmd", nargs=-1, required=True)
@global_options
def agent_spawn(
    agent_id: str,
    name: str,
    role: str,
    heartbeat_ttl: float,
    parent_agent_id: Optional[str],
    scopes: tuple[str, ...],
    meta: Optional[str],
    cmd: tuple[str, ...],
) -> None:
    """Spawn a supervised background agent subprocess."""
    metadata = parse_json_arg(meta) if meta else {}
    args: dict[str, Any] = {
        "agent_id": agent_id,
        "name": name,
        "cmd": list(cmd),
        "role": role,
        "heartbeat_ttl_s": heartbeat_ttl,
        "metadata": metadata,
    }
    if parent_agent_id:
        args["parent_agent_id"] = parent_agent_id
    if scopes:
        args["scopes"] = list(scopes)
    invoke_command(
        click.get_current_context(),
        "agent.spawn",
        args,
        requires_daemon=True,
    )


@agent.command("kill")
@click.argument("agent_id")
@global_options
def agent_kill(agent_id: str) -> None:
    """Terminate a supervised agent subprocess and mark it terminated."""
    invoke_command(
        click.get_current_context(),
        "agent.kill",
        {"agent_id": agent_id},
        requires_daemon=True,
    )


@agent.command("tree")
@global_options
def agent_tree() -> None:
    """Display the hierarchical parent-child agent supervision tree."""
    invoke_command(
        click.get_current_context(),
        "agent.tree",
        {},
    )


@agent.command("watchdog-sweep")
@click.option("--default-ttl", default=300.0, type=float, help="Default heartbeat TTL in seconds.")
@global_options
def agent_watchdog_sweep(default_ttl: float) -> None:
    """Pause supervised agents whose heartbeats have exceeded their TTL."""
    invoke_command(
        click.get_current_context(),
        "agent.watchdog.sweep",
        {"default_ttl_s": default_ttl},
    )


