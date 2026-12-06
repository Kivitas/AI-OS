# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Click CLI command group for AIOS Brain (``aios brain ...``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import click

from aios.brain.bench import run_brain_bench
from aios.cli.common import get_state, global_options, invoke_command, parse_json_arg, read_text_arg
from aios.core.config import AIOSConfig


@click.group(name="brain")
@global_options
def brain_group() -> None:
    """Manage the AIOS Brain Markdown knowledge graph and Obsidian bridge."""
    pass


@brain_group.command("search")
@click.argument("query")
@click.option("--space", default=None, help="Restrict search to a specific space.")
@click.option("--kind", default=None, help="Filter by note kind.")
@click.option("--tag", default=None, help="Filter by tag.")
@click.option("--limit", default=10, type=int, show_default=True, help="Maximum results.")
@global_options
def brain_search(
    query: str,
    space: Optional[str],
    kind: Optional[str],
    tag: Optional[str],
    limit: int,
) -> None:
    """Hybrid search across Brain notes (BM25 + vector + graph)."""
    invoke_command(
        click.get_current_context(),
        "brain.search",
        {
            "query": query,
            "space": space,
            "kind": kind,
            "tag": tag,
            "limit": limit,
        },
    )


@brain_group.command("read")
@click.argument("node_id")
@click.option("--space", default=None, help="Optional space disambiguator.")
@global_options
def brain_read(node_id: str, space: Optional[str]) -> None:
    """Read a Brain note with body, wikilinks, and backlinks."""
    invoke_command(
        click.get_current_context(),
        "brain.read",
        {"node_id": node_id, "space": space},
    )


@brain_group.command("write")
@click.argument("title")
@click.argument("body", required=False, default=None)
@click.option("--stdin", "use_stdin", is_flag=True, default=False, help="Read note body from stdin.")
@click.option("--space", default="shared", show_default=True, help="Target space (e.g. shared, agent-a).")
@click.option("--kind", default="note", show_default=True, help="Note kind.")
@click.option("--slug", default=None, help="Explicit filename slug.")
@click.option("--tag", "tags", multiple=True, help="Tag to attach (repeatable).")
@click.option("--props", "props_raw", default=None, help="JSON object of additional front matter props.")
@click.option("--pinned", is_flag=True, default=False, help="Pin this note.")
@click.option("--valid-from", default=None, help="Optional ISO validity start timestamp.")
@click.option("--valid-to", default=None, help="Optional ISO validity end timestamp.")
@global_options
def brain_write(
    title: str,
    body: Optional[str],
    use_stdin: bool,
    space: str,
    kind: str,
    slug: Optional[str],
    tags: tuple[str, ...],
    props_raw: Optional[str],
    pinned: bool,
    valid_from: Optional[str],
    valid_to: Optional[str],
) -> None:
    """Write an Obsidian-compatible Markdown note into the Brain."""
    body_text = read_text_arg(body, use_stdin=use_stdin, required=True)
    props = parse_json_arg(props_raw) if props_raw else {}
    invoke_command(
        click.get_current_context(),
        "brain.write",
        {
            "title": title,
            "body": body_text or "",
            "space": space,
            "kind": kind,
            "slug": slug,
            "tags": list(tags),
            "props": props,
            "pinned": pinned,
            "valid_from": valid_from,
            "valid_to": valid_to,
        },
    )


@brain_group.command("link")
@click.argument("src")
@click.argument("dst")
@click.option("--rel", default="relates_to", show_default=True, help="Edge relation type.")
@click.option("--weight", default=1.0, type=float, show_default=True, help="Edge weight.")
@click.option("--valid-from", default=None, help="Optional ISO validity start.")
@click.option("--valid-to", default=None, help="Optional ISO validity end.")
@global_options
def brain_link(
    src: str,
    dst: str,
    rel: str,
    weight: float,
    valid_from: Optional[str],
    valid_to: Optional[str],
) -> None:
    """Create a typed directed link between two Brain nodes."""
    invoke_command(
        click.get_current_context(),
        "brain.link",
        {
            "src": src,
            "dst": dst,
            "rel": rel,
            "weight": weight,
            "valid_from": valid_from,
            "valid_to": valid_to,
        },
    )


@brain_group.command("backlinks")
@click.argument("node_id")
@click.option("--space", default=None, help="Optional space disambiguator.")
@global_options
def brain_backlinks(node_id: str, space: Optional[str]) -> None:
    """List incoming backlinks to a Brain node."""
    invoke_command(
        click.get_current_context(),
        "brain.backlinks",
        {"node_id": node_id, "space": space},
    )


@brain_group.command("neighbors")
@click.argument("node_id")
@click.option("--space", default=None, help="Optional space disambiguator.")
@click.option("--depth", default=1, type=int, show_default=True, help="Traversal depth (1..3).")
@global_options
def brain_neighbors(node_id: str, space: Optional[str], depth: int) -> None:
    """Walk graph neighbors around a Brain node."""
    invoke_command(
        click.get_current_context(),
        "brain.neighbors",
        {"node_id": node_id, "space": space, "depth": depth},
    )


@brain_group.command("timeline")
@click.option("--space", default=None, help="Filter by space.")
@click.option("--kind", default=None, help="Filter by event kind.")
@click.option("--since", default=None, help="ISO timestamp lower bound.")
@click.option("--until", default=None, help="ISO timestamp upper bound.")
@click.option("--limit", default=50, type=int, show_default=True, help="Maximum events.")
@global_options
def brain_timeline(
    space: Optional[str],
    kind: Optional[str],
    since: Optional[str],
    until: Optional[str],
    limit: int,
) -> None:
    """Show chronological append-only Brain events."""
    invoke_command(
        click.get_current_context(),
        "brain.timeline",
        {
            "space": space,
            "kind": kind,
            "since": since,
            "until": until,
            "limit": limit,
        },
    )


@brain_group.command("query")
@click.option("--query", "query_text", default=None, help="Optional search query.")
@click.option("--space", default=None, help="Filter by space.")
@click.option("--kind", default=None, help="Filter by node kind.")
@click.option("--tag", default=None, help="Filter by tag.")
@click.option("--rel", default=None, help="Filter related edges by relation.")
@click.option("--limit", default=20, type=int, show_default=True, help="Maximum results.")
@global_options
def brain_query(
    query_text: Optional[str],
    space: Optional[str],
    kind: Optional[str],
    tag: Optional[str],
    rel: Optional[str],
    limit: int,
) -> None:
    """Run a structured graph + hybrid query."""
    invoke_command(
        click.get_current_context(),
        "brain.query",
        {
            "query": query_text,
            "space": space,
            "kind": kind,
            "tag": tag,
            "rel": rel,
            "limit": limit,
        },
    )


@brain_group.command("recent")
@click.option("--space", default=None, help="Filter by space.")
@click.option("--kind", default=None, help="Filter by note kind.")
@click.option("--limit", default=20, type=int, show_default=True, help="Maximum notes.")
@click.option("--pinned-first/--no-pinned-first", default=True, show_default=True)
@global_options
def brain_recent(
    space: Optional[str],
    kind: Optional[str],
    limit: int,
    pinned_first: bool,
) -> None:
    """List recently updated Brain notes."""
    invoke_command(
        click.get_current_context(),
        "brain.recent",
        {
            "space": space,
            "kind": kind,
            "limit": limit,
            "pinned_first": pinned_first,
        },
    )


@brain_group.command("pin")
@click.argument("node_id")
@click.option("--unpin", is_flag=True, default=False, help="Unpin instead of pinning.")
@click.option("--space", default=None, help="Optional space disambiguator.")
@global_options
def brain_pin(node_id: str, unpin: bool, space: Optional[str]) -> None:
    """Pin or unpin a Brain note."""
    invoke_command(
        click.get_current_context(),
        "brain.pin",
        {"node_id": node_id, "pinned": not unpin, "space": space},
    )


@brain_group.command("rebuild")
@global_options
def brain_rebuild() -> None:
    """Deterministically rebuild Brain SQLite index from Markdown files on disk."""
    invoke_command(click.get_current_context(), "brain.rebuild", {})


@brain_group.command("bench")
@click.option("--notes", default=5000, type=int, show_default=True, help="Number of synthetic notes to generate.")
@click.option("--planted", default=50, type=int, show_default=True, help="Number of planted-fact notes for recall@k.")
@click.option("--queries", default=200, type=int, show_default=True, help="Total search queries to benchmark.")
@click.option("--top-k", default=5, type=int, show_default=True, help="Top-k cutoff for recall@k.")
@click.option("--seed", default=1337, type=int, show_default=True, help="Deterministic RNG seed.")
@click.option("--bench-home", default=None, type=click.Path(path_type=Path), help="Optional directory for benchmark vault (defaults to temp dir).")
@global_options
def brain_bench(
    notes: int,
    planted: int,
    queries: int,
    top_k: int,
    seed: int,
    bench_home: Optional[Path],
) -> None:
    """Run the synthetic Brain scale benchmark (index build, query p95, recall@k)."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    if state.in_shell or getattr(state, "shell_invoke_hook", None) is not None:
        raise click.ClickException("brain bench is not permitted inside daemon shell")
    if bench_home is not None:
        resolved_bench = bench_home.expanduser().resolve()
        live_home = AIOSConfig.from_env(state.home).home_dir.resolve()
        if resolved_bench == live_home:
            raise click.ClickException(
                f"--bench-home must not point to the live AIOS home directory ({live_home})"
            )
    try:
        result = run_brain_bench(
            notes=notes,
            planted=planted,
            queries=queries,
            top_k=top_k,
            seed=seed,
            home=bench_home,
            agent_id=state.agent_id,
            allow_existing=False,
        )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    if state.as_json:
        click.echo(json.dumps(result, indent=2, sort_keys=True))
        return
    recall_key = f"recall_at_{top_k}"
    click.echo(
        f"Brain bench ({result['notes']} notes, {result['chunks']} chunks, {result['queries']} queries):\n"
        f"  generate:      {result['generate_s']:.3f}s\n"
        f"  index_build:   {result['index_build_s']:.3f}s\n"
        f"  query_ms_mean: {result['query_ms_mean']:.2f} ms\n"
        f"  query_ms_p50:  {result['query_ms_p50']:.2f} ms\n"
        f"  query_ms_p95:  {result['query_ms_p95']:.2f} ms\n"
        f"  query_ms_max:  {result['query_ms_max']:.2f} ms\n"
        f"  {recall_key}:   {result[recall_key]:.4f} ({result['planted']} planted)"
    )


# ---------------------------------------------------------------------------
# Event subgroup
# ---------------------------------------------------------------------------


@brain_group.group("event")
@global_options
def brain_event_group() -> None:
    """Manage append-only hash-chained Brain events."""
    pass


@brain_event_group.command("append")
@click.argument("kind")
@click.option("--payload", "payload_raw", default="{}", help="JSON object payload.")
@click.option("--space", default="shared", show_default=True, help="Target space.")
@global_options
def brain_event_append(kind: str, payload_raw: str, space: str) -> None:
    """Append an event to brain_events."""
    payload = parse_json_arg(payload_raw)
    invoke_command(
        click.get_current_context(),
        "brain.event.append",
        {"kind": kind, "payload": payload, "space": space},
    )


@brain_event_group.command("verify")
@global_options
def brain_event_verify() -> None:
    """Verify SHA-256 hash chain integrity of brain_events."""
    invoke_command(click.get_current_context(), "brain.event.verify", {})


# ---------------------------------------------------------------------------
# ACL subgroup
# ---------------------------------------------------------------------------


@brain_group.group("acl")
@global_options
def brain_acl_group() -> None:
    """Manage per-space Brain ACL permissions."""
    pass


@brain_acl_group.command("set")
@click.argument("space")
@click.argument("target_agent_id")
@click.argument("perm", type=click.Choice(["read", "write", "admin", "none"], case_sensitive=False))
@global_options
def brain_acl_set(space: str, target_agent_id: str, perm: str) -> None:
    """Set ACL permission for an agent on a Brain space."""
    invoke_command(
        click.get_current_context(),
        "brain.acl.set",
        {
            "space": space,
            "target_agent_id": target_agent_id,
            "perm": perm.lower(),
        },
    )


@brain_acl_group.command("list")
@click.option("--space", default=None, help="Filter by space.")
@global_options
def brain_acl_list(space: Optional[str]) -> None:
    """List Brain space ACL entries."""
    invoke_command(
        click.get_current_context(),
        "brain.acl.list",
        {"space": space},
    )


# ---------------------------------------------------------------------------
# Obsidian subgroup
# ---------------------------------------------------------------------------


@brain_group.group("obsidian")
@global_options
def brain_obsidian_group() -> None:
    """Connect and synchronize an external Obsidian vault or Obsidian MCP server."""
    pass


@brain_obsidian_group.command("connect")
@click.option("--vault-path", default=None, help="Path to local Obsidian vault directory.")
@click.option(
    "--mode",
    default="mirror",
    type=click.Choice(["primary", "mirror"], case_sensitive=False),
    show_default=True,
    help="Vault integration mode.",
)
@click.option("--mcp-server-id", default=None, help="Obsidian MCP server identifier.")
@click.option(
    "--mcp-transport",
    default=None,
    type=click.Choice(["stdio", "http"], case_sensitive=False),
    help="Obsidian MCP transport.",
)
@click.option("--mcp-command", "mcp_command", multiple=True, help="Stdio MCP command token (repeatable).")
@click.option("--mcp-url", default=None, help="HTTP MCP server URL.")
@click.option("--api-key", default=None, help="Obsidian Local REST API key (stored encrypted).")
@global_options
def brain_obsidian_connect(
    vault_path: Optional[str],
    mode: str,
    mcp_server_id: Optional[str],
    mcp_transport: Optional[str],
    mcp_command: tuple[str, ...],
    mcp_url: Optional[str],
    api_key: Optional[str],
) -> None:
    """Connect an Obsidian vault and/or Obsidian MCP server."""
    invoke_command(
        click.get_current_context(),
        "brain.obsidian.connect",
        {
            "vault_path": vault_path,
            "mode": mode.lower(),
            "mcp_server_id": mcp_server_id,
            "mcp_transport": mcp_transport.lower() if mcp_transport else None,
            "mcp_command": list(mcp_command) if mcp_command else None,
            "mcp_url": mcp_url,
            "api_key": api_key,
        },
    )


@brain_obsidian_group.command("status")
@global_options
def brain_obsidian_status() -> None:
    """Show Obsidian vault and MCP bridge status."""
    invoke_command(click.get_current_context(), "brain.obsidian.status", {})


@brain_obsidian_group.command("sync")
@click.option(
    "--direction",
    default="bidirectional",
    type=click.Choice(["bidirectional", "pull", "push"], case_sensitive=False),
    show_default=True,
    help="Sync direction.",
)
@global_options
def brain_obsidian_sync(direction: str) -> None:
    """Sync Markdown notes with the connected Obsidian vault and rebuild index."""
    invoke_command(
        click.get_current_context(),
        "brain.obsidian.sync",
        {"direction": direction.lower()},
    )


@brain_group.group("git")
@global_options
def brain_git() -> None:
    """Confined Git versioning for the Brain vault."""
    pass


@brain_git.command("init")
@global_options
def brain_git_init() -> None:
    """Initialize a confined Git repository in the Brain vault."""
    invoke_command(click.get_current_context(), "brain.git.init", {})


@brain_git.command("status")
@global_options
def brain_git_status() -> None:
    """Show git repository status and changed vault files."""
    invoke_command(click.get_current_context(), "brain.git.status", {})


@brain_git.command("commit")
@click.option("--message", default="AIOS Brain snapshot", show_default=True, help="Commit message.")
@click.option("--author-name", default="AIOS", show_default=True, help="Git author name.")
@click.option("--author-email", default="aios@local", show_default=True, help="Git author email.")
@global_options
def brain_git_commit(message: str, author_name: str, author_email: str) -> None:
    """Create a git snapshot commit of clean Brain vault markdown notes."""
    invoke_command(
        click.get_current_context(),
        "brain.git.commit",
        {
            "message": message,
            "author_name": author_name,
            "author_email": author_email,
        },
    )


@brain_git.command("history")
@click.option("--limit", default=20, type=int, show_default=True, help="Maximum commit history entries.")
@global_options
def brain_git_history(limit: int) -> None:
    """Show recent vault git commit history."""
    invoke_command(
        click.get_current_context(),
        "brain.git.history",
        {"limit": limit},
    )
