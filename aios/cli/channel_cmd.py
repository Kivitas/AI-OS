from __future__ import annotations

import json
from typing import Any, Optional

import click

from aios.cli.common import (
    global_options,
    invoke_command,
    parse_json_arg,
)


@click.group()
@global_options
def channel() -> None:
    """Manage communication channels (telegram, slack, discord, webhook, etc.)."""
    pass


@channel.command("add")
@click.argument("channel_id")
@click.option("--kind", required=True, help="Channel kind (e.g. telegram, slack, webhook).")
@click.option("--name", help="Human-readable channel name.")
@click.option("--bind-agent", "agent_id", help="Assigned agent ID.")
@click.option("--allowed-sender", "allowed_senders", multiple=True, help="Allowed sender (can be specified multiple times).")
@click.option("--config", help="Channel configuration as JSON string.")
@click.option("--config-stdin", is_flag=True, help="Read channel configuration JSON from stdin.")
@click.option("--secret", "secrets", multiple=True, help="Secret in key=value format (can be specified multiple times).")
@global_options
def channel_add(
    channel_id: str,
    kind: str,
    name: Optional[str],
    agent_id: Optional[str],
    allowed_senders: tuple[str, ...],
    config: Optional[str],
    config_stdin: bool,
    secrets: tuple[str, ...],
) -> None:
    """Add or configure a new communication channel."""
    config_dict = parse_json_arg(config, use_stdin=config_stdin)
    payload: dict[str, Any] = {
        "channel_id": channel_id,
        "kind": kind,
    }
    if name is not None:
        payload["name"] = name
    if agent_id is not None:
        payload["agent_id"] = agent_id
    if allowed_senders:
        payload["allowed_senders"] = list(allowed_senders)
    if config_dict:
        payload["config"] = config_dict

    if secrets:
        secrets_dict: dict[str, str] = {}
        for s in secrets:
            if "=" in s:
                k, v = s.split("=", 1)
                secrets_dict[k.strip()] = v.strip()
            else:
                secrets_dict[s.strip()] = ""
        payload["secrets"] = secrets_dict

    invoke_command(click.get_current_context(), "channel.add", payload)


@channel.command("list")
@global_options
def channel_list() -> None:
    """List configured communication channels."""
    invoke_command(click.get_current_context(), "channel.list", {})


@channel.command("test")
@click.argument("channel_id")
@global_options
def channel_test(channel_id: str) -> None:
    """Test connectivity or status of a channel."""
    invoke_command(click.get_current_context(), "channel.test", {"channel_id": channel_id})


@channel.command("send")
@click.argument("channel_id")
@click.argument("recipient")
@click.argument("text")
@global_options
def channel_send(channel_id: str, recipient: str, text: str) -> None:
    """Send a message through a channel."""
    payload: dict[str, Any] = {
        "channel_id": channel_id,
        "recipient": recipient,
        "text": text,
    }
    invoke_command(click.get_current_context(), "channel.send", payload)


@channel.command("messages")
@click.argument("channel_id")
@click.option("--limit", type=int, help="Limit number of messages returned.")
@global_options
def channel_messages(channel_id: str, limit: Optional[int]) -> None:
    """Retrieve message history for a channel."""
    payload: dict[str, Any] = {"channel_id": channel_id}
    if limit is not None:
        payload["limit"] = limit
    invoke_command(click.get_current_context(), "channel.messages", payload)


@channel.command("rm")
@click.argument("channel_id")
@global_options
def channel_rm(channel_id: str) -> None:
    """Remove a communication channel."""
    invoke_command(click.get_current_context(), "channel.rm", {"channel_id": channel_id})


@click.group()
@global_options
def trigger() -> None:
    """Manage event triggers and automated actions."""
    pass


@trigger.command("add")
@click.argument("trigger_id")
@click.option("--name", help="Human-readable trigger name.")
@click.option("--kind", required=True, help="Trigger kind (e.g. cron, webhook, event).")
@click.option("--bind-agent", "agent_id", help="Assigned agent ID.")
@click.option("--condition", help="Trigger condition spec/expression.")
@click.option("--action", help="Action payload or command specification.")
@global_options
def trigger_add(
    trigger_id: str,
    name: Optional[str],
    kind: str,
    agent_id: Optional[str],
    condition: Optional[str],
    action: Optional[str],
) -> None:
    """Add a new event trigger."""
    payload: dict[str, Any] = {
        "trigger_id": trigger_id,
        "kind": kind,
    }
    if name is not None:
        payload["name"] = name
    if agent_id is not None:
        payload["agent_id"] = agent_id
    if condition is not None:
        try:
            payload["condition"] = json.loads(condition)
        except Exception:
            payload["condition"] = condition
    if action is not None:
        try:
            payload["action"] = json.loads(action)
        except Exception:
            payload["action"] = action
    invoke_command(click.get_current_context(), "trigger.add", payload)


@trigger.command("list")
@global_options
def trigger_list() -> None:
    """List configured event triggers."""
    invoke_command(click.get_current_context(), "trigger.list", {})


@trigger.command("fire")
@click.argument("trigger_id")
@global_options
def trigger_fire(trigger_id: str) -> None:
    """Manually fire/test a trigger."""
    invoke_command(click.get_current_context(), "trigger.fire", {"trigger_id": trigger_id})


@trigger.command("enable")
@click.argument("trigger_id")
@global_options
def trigger_enable(trigger_id: str) -> None:
    """Enable a trigger."""
    invoke_command(click.get_current_context(), "trigger.enable", {"trigger_id": trigger_id})


@trigger.command("disable")
@click.argument("trigger_id")
@global_options
def trigger_disable(trigger_id: str) -> None:
    """Disable a trigger."""
    invoke_command(click.get_current_context(), "trigger.disable", {"trigger_id": trigger_id})


@trigger.command("rm")
@click.argument("trigger_id")
@global_options
def trigger_rm(trigger_id: str) -> None:
    """Remove a trigger."""
    invoke_command(click.get_current_context(), "trigger.rm", {"trigger_id": trigger_id})
