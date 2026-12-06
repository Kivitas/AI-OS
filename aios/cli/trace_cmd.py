from __future__ import annotations

from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command


@click.group()
@global_options
def trace() -> None:
    """Inspect and replay execution traces and system metrics."""
    pass


@trace.command("list")
@click.option("--agent-id", help="Filter traces by agent ID.")
@click.option("--limit", default=50, type=int, help="Maximum number of traces to list.")
@global_options
def trace_list(agent_id: Optional[str], limit: int) -> None:
    """List execution traces."""
    args: dict[str, Any] = {"limit": limit}
    if agent_id:
        args["agent_id"] = agent_id

    invoke_command(
        click.get_current_context(),
        "trace.list",
        args,
    )


@trace.command("tree")
@click.argument("trace_id")
@global_options
def trace_tree(trace_id: str) -> None:
    """Display execution trace tree for a given trace ID."""
    invoke_command(
        click.get_current_context(),
        "trace.tree",
        {"trace_id": trace_id},
    )


@trace.command("replay")
@click.argument("trace_id")
@click.option("--live", is_flag=True, help="Execute live replay instead of dry run.")
@click.option("--override-agent", help="Override agent ID during replay.")
@global_options
def trace_replay(trace_id: str, live: bool, override_agent: Optional[str]) -> None:
    """Replay an execution trace."""
    args: dict[str, Any] = {
        "trace_id": trace_id,
        "dry_run": not live,
    }
    if override_agent:
        args["override_agent"] = override_agent

    invoke_command(
        click.get_current_context(),
        "trace.replay",
        args,
    )


@trace.command("metrics")
@global_options
def trace_metrics() -> None:
    """View system and trace metrics."""
    invoke_command(
        click.get_current_context(),
        "system.metrics",
        {},
    )
