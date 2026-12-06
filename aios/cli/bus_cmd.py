from __future__ import annotations

from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command, parse_json_arg


@click.group()
@global_options
def bus() -> None:
    """Manage event bus."""
    pass


@bus.command()
@click.argument("topic")
@click.option("--payload", help="Event payload JSON string.")
@click.option("--stdin", is_flag=True, help="Read payload JSON from stdin.")
@global_options
def publish(
    topic: str,
    payload: Optional[str],
    stdin: bool,
) -> None:
    """Publish an event to a topic."""
    data = parse_json_arg(payload, use_stdin=stdin)
    args: dict[str, Any] = {"topic": topic, "payload": data}
    invoke_command(
        click.get_current_context(),
        "bus.publish",
        args,
    )


@bus.command()
@click.option("--topic", help="Filter by topic pattern.")
@click.option("--since-id", type=int, help="Fetch events since ID.")
@click.option("--limit", default=50, type=int, help="Result limit.")
@global_options
def history(
    topic: Optional[str],
    since_id: Optional[int],
    limit: int,
) -> None:
    """Get event bus history."""
    args: dict[str, Any] = {"limit": limit}
    if topic:
        args["topic"] = topic
    if since_id is not None:
        args["since_id"] = since_id

    invoke_command(
        click.get_current_context(),
        "bus.history",
        args,
    )
