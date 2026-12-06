# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command
from aios.swarm.coordinator import VALID_BOX_MODES


def _parse_subtask_item(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    if not text:
        raise click.UsageError("Subtask specification must be non-empty.")
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise click.UsageError(f"Invalid --subtask JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise click.UsageError("--subtask JSON must be an object.")
        return parsed
    if ":" in text:
        assignee, goal = text.split(":", 1)
        if assignee.strip() and goal.strip():
            return {"assignee_agent": assignee.strip(), "goal": goal.strip()}
    return {"goal": text}


@click.group("swarm")
@global_options
def swarm_group() -> None:
    """Manage multi-agent swarms with shared Brain spaces and sandboxed boxes."""
    pass


@swarm_group.command("create")
@click.option("--name", required=True, help="Human-readable swarm name.")
@click.option(
    "--lead",
    "--lead-agent-id",
    "lead_agent_id",
    required=True,
    help="Lead agent ID.",
)
@click.option(
    "--member",
    "--member-agent",
    "member_agents",
    multiple=True,
    help="Member agent ID (repeatable).",
)
@click.option(
    "--box-mode",
    type=click.Choice(list(VALID_BOX_MODES)),
    default="per_agent",
    show_default=True,
    help="Box provisioning mode: per_agent or shared.",
)
@click.option(
    "--budget",
    "--budget-usd",
    "budget_usd",
    type=float,
    default=None,
    help="Optional USD budget cap for the swarm.",
)
@global_options
def swarm_create(
    name: str,
    lead_agent_id: str,
    member_agents: tuple[str, ...],
    box_mode: str,
    budget_usd: Optional[float],
) -> None:
    """Create a new multi-agent swarm."""
    payload: dict[str, Any] = {
        "name": name,
        "lead_agent_id": lead_agent_id,
        "member_agents": list(member_agents),
        "box_mode": box_mode,
    }
    if budget_usd is not None:
        payload["budget_usd"] = budget_usd
    invoke_command(click.get_current_context(), "swarm.create", payload)


@swarm_group.command("ls")
@click.option("--status", default=None, help="Filter swarms by status (e.g. active, stopped).")
@global_options
def swarm_ls(status: Optional[str]) -> None:
    """List swarms visible to the calling agent."""
    payload: dict[str, Any] = {}
    if status is not None:
        payload["status"] = status
    invoke_command(click.get_current_context(), "swarm.ls", payload)


@swarm_group.command("inspect")
@click.argument("swarm_id")
@global_options
def swarm_inspect(swarm_id: str) -> None:
    """Inspect a swarm's configuration, boxes, Brain ACLs, and runs."""
    invoke_command(click.get_current_context(), "swarm.inspect", {"swarm_id": swarm_id})


@swarm_group.command("run")
@click.argument("swarm_id")
@click.argument("goal")
@click.option(
    "--subtask",
    "subtasks_raw",
    multiple=True,
    help="Subtask spec as JSON object, 'agent_id:goal', or plain 'goal' (repeatable).",
)
@click.option(
    "--subtasks-json",
    default=None,
    help="JSON array of subtask objects.",
)
@click.option(
    "--auto-run",
    is_flag=True,
    default=False,
    help="Automatically execute delegated subtasks.",
)
@global_options
def swarm_run(
    swarm_id: str,
    goal: str,
    subtasks_raw: tuple[str, ...],
    subtasks_json: Optional[str],
    auto_run: bool,
) -> None:
    """Dispatch a goal and delegated subtasks to a swarm."""
    subtasks: list[dict[str, Any]] = []
    if subtasks_json:
        try:
            parsed = json.loads(subtasks_json)
        except json.JSONDecodeError as exc:
            raise click.UsageError(f"Invalid --subtasks-json: {exc}") from exc
        if not isinstance(parsed, list):
            raise click.UsageError("--subtasks-json must be a JSON array.")
        subtasks.extend(parsed)
    for item in subtasks_raw:
        subtasks.append(_parse_subtask_item(item))

    invoke_command(
        click.get_current_context(),
        "swarm.run",
        {
            "swarm_id": swarm_id,
            "goal": goal,
            "subtasks": subtasks,
            "auto_run": auto_run,
        },
    )


@swarm_group.command("stop")
@click.argument("swarm_id")
@global_options
def swarm_stop(swarm_id: str) -> None:
    """Stop all boxes belonging to a swarm and mark it stopped."""
    invoke_command(click.get_current_context(), "swarm.stop", {"swarm_id": swarm_id})
