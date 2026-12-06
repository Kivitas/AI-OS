# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command
from aios.security.profiles import (
    VALID_ACCESS_PROFILES,
    VALID_INBOX_SOURCES,
    VALID_SCOPES,
)


@click.group("profile")
@global_options
def profile_group() -> None:
    """Manage agent access profiles and boundary gates."""
    pass


@profile_group.command("ls")
@click.option("--agent-id", default=None, help="Filter profile assignments by agent ID.")
@global_options
def profile_ls(agent_id: Optional[str]) -> None:
    """List available access profiles and current assignments."""
    payload: dict[str, Any] = {}
    if agent_id is not None:
        payload["agent_id"] = agent_id
    invoke_command(click.get_current_context(), "profile.ls", payload)


@profile_group.command("show")
@click.argument("agent_id", required=False, default=None)
@global_options
def profile_show(agent_id: Optional[str]) -> None:
    """Show the effective access profile for an agent."""
    payload: dict[str, Any] = {}
    if agent_id is not None:
        payload["agent_id"] = agent_id
    invoke_command(click.get_current_context(), "profile.show", payload)


@profile_group.command("set")
@click.argument("agent_id")
@click.argument("profile", type=click.Choice(sorted(VALID_ACCESS_PROFILES)))
@global_options
def profile_set(agent_id: str, profile: str) -> None:
    """Set the access profile for an agent."""
    invoke_command(
        click.get_current_context(),
        "profile.set",
        {"agent_id": agent_id, "profile": profile},
    )


@profile_group.command("evaluate")
@click.argument("action")
@click.option("--agent-id", default=None, help="Agent ID to evaluate (defaults to caller).")
@click.option(
    "--scope",
    type=click.Choice(sorted(VALID_SCOPES)),
    default="in_box",
    show_default=True,
    help="Execution scope: in_box or boundary.",
)
@click.option("--tainted", is_flag=True, default=False, help="Simulate a tainted session.")
@click.option(
    "--has-host-mount",
    is_flag=True,
    default=False,
    help="Simulate an action involving a host mount.",
)
@global_options
def profile_evaluate(
    action: str,
    agent_id: Optional[str],
    scope: str,
    tainted: bool,
    has_host_mount: bool,
) -> None:
    """Evaluate an action against an agent's access profile."""
    payload: dict[str, Any] = {
        "action": action,
        "scope": scope,
        "tainted": tainted,
        "has_host_mount": has_host_mount,
    }
    if agent_id is not None:
        payload["agent_id"] = agent_id
    invoke_command(click.get_current_context(), "profile.evaluate", payload)


@click.group("inbox")
@global_options
def inbox_group() -> None:
    """Unified approval inbox for boundary gates, tasks, and wallet requests."""
    pass


@inbox_group.command("ls")
@click.option(
    "--source",
    type=click.Choice(sorted(VALID_INBOX_SOURCES)),
    default=None,
    help="Filter pending items by source (boundary, task, wallet).",
)
@click.option("--agent-id", default=None, help="Filter pending items by agent ID.")
@global_options
def inbox_ls(source: Optional[str], agent_id: Optional[str]) -> None:
    """List pending approvals in the unified inbox."""
    payload: dict[str, Any] = {}
    if source is not None:
        payload["source"] = source
    if agent_id is not None:
        payload["agent_id"] = agent_id
    invoke_command(click.get_current_context(), "approval.inbox", payload)


@inbox_group.command("approve")
@click.argument("item_id")
@click.option("--reason", default="", help="Optional approval note.")
@global_options
def inbox_approve(item_id: str, reason: str) -> None:
    """Approve a pending item from the unified inbox."""
    invoke_command(
        click.get_current_context(),
        "approval.decide",
        {"item_id": item_id, "decision": "approve", "reason": reason},
    )


@inbox_group.command("reject")
@click.argument("item_id")
@click.option("--reason", default="", help="Optional rejection reason.")
@global_options
def inbox_reject(item_id: str, reason: str) -> None:
    """Reject a pending item from the unified inbox."""
    invoke_command(
        click.get_current_context(),
        "approval.decide",
        {"item_id": item_id, "decision": "reject", "reason": reason},
    )


@inbox_group.command("request")
@click.option("--action", required=True, help="Boundary action requesting approval.")
@click.option("--target", default="", help="Target resource, mount, or endpoint.")
@click.option("--reason", default="", help="Human-readable justification for approval.")
@click.option("--tainted", is_flag=True, default=False, help="Mark the requesting session as tainted.")
@click.option("--agent-id", default=None, help="Requesting agent ID (defaults to caller).")
@global_options
def inbox_request(
    action: str,
    target: str,
    reason: str,
    tainted: bool,
    agent_id: Optional[str],
) -> None:
    """Submit a boundary approval request to the unified inbox."""
    payload: dict[str, Any] = {
        "action": action,
        "target": target,
        "reason": reason,
        "tainted": tainted,
    }
    if agent_id is not None:
        payload["agent_id"] = agent_id
    invoke_command(click.get_current_context(), "approval.request", payload)

