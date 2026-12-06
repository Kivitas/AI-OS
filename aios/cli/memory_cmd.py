from __future__ import annotations

import json
from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command, parse_json_arg, read_text_arg


@click.group()
@global_options
def memory() -> None:
    """Manage KV and episodic memory."""
    pass


@memory.command("set")
@click.argument("namespace")
@click.argument("key")
@click.argument("value", required=False)
@click.option("--stdin", is_flag=True, help="Read value from stdin.")
@click.option("--ttl", type=float, help="Time to live in seconds.")
@global_options
def memory_set(
    namespace: str,
    key: str,
    value: Optional[str],
    stdin: bool,
    ttl: Optional[float],
) -> None:
    """Set a KV memory entry."""
    raw = read_text_arg(value, use_stdin=stdin, required=True)
    val: Any = raw
    if raw is not None:
        try:
            val = json.loads(raw)
        except json.JSONDecodeError:
            val = raw

    args: dict[str, Any] = {"namespace": namespace, "key": key, "value": val}
    if ttl is not None:
        args["ttl_seconds"] = ttl

    invoke_command(
        click.get_current_context(),
        "memory.set",
        args,
    )


@memory.command("get")
@click.argument("namespace")
@click.argument("key")
@global_options
def memory_get(namespace: str, key: str) -> None:
    """Get a KV memory entry."""
    invoke_command(
        click.get_current_context(),
        "memory.get",
        {"namespace": namespace, "key": key},
    )


@memory.command("delete")
@click.argument("namespace")
@click.argument("key")
@global_options
def memory_delete(namespace: str, key: str) -> None:
    """Delete a KV memory entry."""
    invoke_command(
        click.get_current_context(),
        "memory.delete",
        {"namespace": namespace, "key": key},
    )


@memory.command("list")
@click.option("--namespace", help="Filter by namespace.")
@click.option("--prefix", help="Filter by key prefix.")
@click.option("--search", help="Search query string.")
@click.option("--limit", default=100, type=int, help="Result limit.")
@global_options
def memory_list(
    namespace: Optional[str],
    prefix: Optional[str],
    search: Optional[str],
    limit: int,
) -> None:
    """List KV memory entries."""
    args: dict[str, Any] = {"limit": limit}
    if namespace:
        args["namespace"] = namespace
    if prefix:
        args["prefix"] = prefix
    if search:
        args["search"] = search

    invoke_command(
        click.get_current_context(),
        "memory.list",
        args,
    )


@memory.command("recall")
@click.argument("query")
@click.option("--namespace", help="Filter by namespace.")
@click.option("--scope", type=click.Choice(["all", "episodes", "kv"]), default="all", help="Recall scope.")
@click.option("--limit", default=10, type=int, help="Result limit.")
@global_options
def memory_recall(
    query: str,
    namespace: Optional[str],
    scope: str,
    limit: int,
) -> None:
    """Recall relevant memory entries (hybrid FTS5/Vector search)."""
    args: dict[str, Any] = {"query": query, "scope": scope, "limit": limit}
    if namespace:
        args["namespace"] = namespace

    invoke_command(
        click.get_current_context(),
        "memory.recall",
        args,
    )


@memory.command("compact")
@click.option("--kind", help="Episode kind to compact.")
@click.option("--keep-recent", default=5, type=int, help="Number of recent episodes to keep.")
@click.option("--max-batch", default=50, type=int, help="Maximum batch size for compaction.")
@global_options
def memory_compact(
    kind: Optional[str],
    keep_recent: int,
    max_batch: int,
) -> None:
    """Compact memory stores and episodic logs."""
    args: dict[str, Any] = {"keep_recent": keep_recent, "max_batch": max_batch}
    if kind:
        args["kind"] = kind

    invoke_command(
        click.get_current_context(),
        "memory.compact",
        args,
    )


@memory.command("episode-add")
@click.option("--kind", required=True, help="Episode kind.")
@click.option("--summary", required=True, help="Episode summary.")
@click.option("--tag", "tags", multiple=True, help="Episode tag (multiple allowed).")
@click.option("--data", help="Episode data JSON string.")
@global_options
def memory_episode_add(
    kind: str,
    summary: str,
    tags: tuple[str, ...],
    data: Optional[str],
) -> None:
    """Add an episodic memory."""
    payload = parse_json_arg(data) if data else {}
    args: dict[str, Any] = {
        "kind": kind,
        "summary": summary,
        "tags": list(tags),
        "data": payload,
    }
    invoke_command(
        click.get_current_context(),
        "memory.episode.add",
        args,
    )


@memory.command("episode-list")
@click.option("--agent-id", help="Filter by agent ID.")
@click.option("--kind", help="Filter by episode kind.")
@click.option("--tag", help="Filter by tag.")
@click.option("--search", help="Search query.")
@click.option("--since", type=str, help="Since ISO timestamp lower bound.")
@click.option("--limit", default=50, type=int, help="Result limit.")
@global_options
def memory_episode_list(
    agent_id: Optional[str],
    kind: Optional[str],
    tag: Optional[str],
    search: Optional[str],
    since: Optional[str],
    limit: int,
) -> None:
    """List episodic memories."""
    args: dict[str, Any] = {"limit": limit}
    if agent_id:
        args["agent_id"] = agent_id
    if kind:
        args["kind"] = kind
    if tag:
        args["tag"] = tag
    if search:
        args["search"] = search
    if since is not None:
        args["since"] = since

    invoke_command(
        click.get_current_context(),
        "memory.episode.list",
        args,
    )
