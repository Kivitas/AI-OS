from __future__ import annotations

from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command, parse_json_arg


@click.group()
@global_options
def policy() -> None:
    """Manage agent policies."""
    pass


@policy.command("get")
@click.argument("agent_id")
@global_options
def policy_get(agent_id: str) -> None:
    """Get policy for an agent."""
    invoke_command(
        click.get_current_context(),
        "policy.get",
        {"agent_id": agent_id},
    )


@policy.command("set")
@click.argument("agent_id")
@click.option("--policy", "policy_json", help="Policy JSON string.")
@click.option("--stdin", is_flag=True, help="Read policy JSON from stdin.")
@global_options
def policy_set(
    agent_id: str,
    policy_json: Optional[str],
    stdin: bool,
) -> None:
    """Set policy for an agent."""
    if not policy_json and not stdin:
        raise click.UsageError("Missing policy JSON (pass --policy or --stdin).")
    data = parse_json_arg(policy_json, use_stdin=stdin)
    args: dict[str, Any] = {**data, "agent_id": agent_id}
    invoke_command(
        click.get_current_context(),
        "policy.set",
        args,
    )


@policy.command("check")
@click.argument("agent_id")
@click.option("--capability", help="Capability to check.")
@click.option("--resource", help="Optional resource associated with capability check.")
@click.option("--domain", help="Domain or URL to check.")
@click.option("--path", help="Path to check.")
@global_options
def policy_check(
    agent_id: str,
    capability: Optional[str],
    resource: Optional[str],
    domain: Optional[str],
    path: Optional[str],
) -> None:
    """Check agent capability/permission."""
    args: dict[str, Any] = {"agent_id": agent_id}
    if capability:
        args["capability"] = capability
    if resource:
        args["resource"] = resource
    if domain:
        args["url_or_host"] = domain
    if path:
        args["path"] = path

    invoke_command(
        click.get_current_context(),
        "policy.check",
        args,
    )


@policy.command("audit")
@click.option("--agent-id", help="Filter audit logs by agent ID.")
@click.option("--limit", default=50, type=int, help="Limit number of audit entries.")
@global_options
def policy_audit(
    agent_id: Optional[str],
    limit: int,
) -> None:
    """Audit policy access logs."""
    args: dict[str, Any] = {"limit": limit}
    if agent_id:
        args["agent_id"] = agent_id

    invoke_command(
        click.get_current_context(),
        "policy.audit",
        args,
    )


@policy.command("audit-verify")
@global_options
def policy_audit_verify() -> None:
    """Verify policy audit log integrity."""
    invoke_command(
        click.get_current_context(),
        "policy.audit.verify",
        {},
    )

