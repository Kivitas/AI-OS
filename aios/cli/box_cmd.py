# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

from typing import Any, Optional

import click

from aios.box.backend import DEFAULT_BOX_IMAGE, VALID_NETWORK_MODES
from aios.cli.common import global_options, invoke_command


def _parse_env_pairs(pairs: tuple[str, ...]) -> dict[str, str]:
    env: dict[str, str] = {}
    for item in pairs:
        if "=" not in item:
            raise click.UsageError(f"Invalid --env entry '{item}'. Expected KEY=VALUE.")
        k, v = item.split("=", 1)
        env[k.strip()] = v
    return env


@click.group("box")
@global_options
def box_group() -> None:
    """Manage isolated AIOS sandbox boxes."""
    pass


@box_group.command("create")
@click.option("--box-id", default=None, help="Optional unique box ID.")
@click.option("--name", default=None, help="Human-readable box name.")
@click.option("--agent-id", default=None, help="Assigned agent ID (defaults to caller).")
@click.option("--backend", default=None, help="Backend: container, podman, docker, or local.")
@click.option("--image", default=DEFAULT_BOX_IMAGE, show_default=True, help="Container image.")
@click.option(
    "--network-mode",
    type=click.Choice(list(VALID_NETWORK_MODES)),
    default="open",
    show_default=True,
    help="Network isolation mode.",
)
@click.option("--allow-lan", is_flag=True, default=False, help="Opt-in to allow LAN/private network access.")
@click.option("--allowlist-domain", "allowlist_domains", multiple=True, help="Allowed domain (repeatable).")
@click.option("--cpu", type=float, default=2.0, show_default=True, help="CPU core limit.")
@click.option("--mem-mb", type=int, default=2048, show_default=True, help="Memory limit in MiB.")
@click.option("--disk-mb", type=int, default=10240, show_default=True, help="Workspace disk limit in MiB.")
@click.option("--pids", type=int, default=256, show_default=True, help="Maximum PIDs inside box.")
@click.option("--ttl-s", type=int, default=None, help="Optional box TTL in seconds.")
@click.option("--mount", "mounts", multiple=True, help="Host mount spec 'src:dst[:ro|rw]' (repeatable).")
@click.option("--brain-mount", default=None, help="Optional host path mounted read-only at /brain.")
@click.option("-e", "--env", "env_pairs", multiple=True, help="Environment variable KEY=VALUE (repeatable).")
@click.option("--start", is_flag=True, default=False, help="Start the box immediately after creation.")
@global_options
def box_create(
    box_id: Optional[str],
    name: Optional[str],
    agent_id: Optional[str],
    backend: Optional[str],
    image: str,
    network_mode: str,
    allow_lan: bool,
    allowlist_domains: tuple[str, ...],
    cpu: float,
    mem_mb: int,
    disk_mb: int,
    pids: int,
    ttl_s: Optional[int],
    mounts: tuple[str, ...],
    brain_mount: Optional[str],
    env_pairs: tuple[str, ...],
    start: bool,
) -> None:
    """Create a new sandbox box."""
    payload: dict[str, Any] = {
        "image": image,
        "network_mode": network_mode,
        "allow_lan": allow_lan,
        "cpu": cpu,
        "mem_mb": mem_mb,
        "disk_mb": disk_mb,
        "pids": pids,
        "start": start,
    }
    if box_id is not None:
        payload["box_id"] = box_id
    if name is not None:
        payload["name"] = name
    if agent_id is not None:
        payload["agent_id"] = agent_id
    if backend is not None:
        payload["backend"] = backend
    if allowlist_domains:
        payload["allowlist_domains"] = list(allowlist_domains)
    if ttl_s is not None:
        payload["ttl_s"] = ttl_s
    if mounts:
        payload["mounts"] = list(mounts)
    if brain_mount is not None:
        payload["brain_mount"] = brain_mount
    if env_pairs:
        payload["env"] = _parse_env_pairs(env_pairs)
    invoke_command(click.get_current_context(), "box.create", payload)


@box_group.command("start")
@click.argument("box_id")
@global_options
def box_start(box_id: str) -> None:
    """Start a created or stopped box."""
    invoke_command(click.get_current_context(), "box.start", {"box_id": box_id})


@box_group.command("stop")
@click.argument("box_id")
@global_options
def box_stop(box_id: str) -> None:
    """Stop a running box."""
    invoke_command(click.get_current_context(), "box.stop", {"box_id": box_id})


@box_group.command("rm")
@click.argument("box_id")
@click.option("-f", "--force", is_flag=True, default=False, help="Force remove even if running.")
@global_options
def box_rm(box_id: str, force: bool) -> None:
    """Remove a box and its workspace."""
    invoke_command(click.get_current_context(), "box.rm", {"box_id": box_id, "force": force})


@box_group.command("ls")
@click.option("--agent-id", default=None, help="Filter boxes by agent ID.")
@click.option("--status", default=None, help="Filter boxes by status.")
@global_options
def box_ls(agent_id: Optional[str], status: Optional[str]) -> None:
    """List sandbox boxes."""
    payload: dict[str, Any] = {}
    if agent_id is not None:
        payload["agent_id"] = agent_id
    if status is not None:
        payload["status"] = status
    invoke_command(click.get_current_context(), "box.ls", payload)


@box_group.command("inspect")
@click.argument("box_id")
@global_options
def box_inspect(box_id: str) -> None:
    """Inspect a sandbox box."""
    invoke_command(click.get_current_context(), "box.inspect", {"box_id": box_id})


@box_group.command(
    "exec",
    context_settings={
        "ignore_unknown_options": True,
        "allow_extra_args": True,
        "allow_interspersed_args": False,
    },
)
@click.argument("box_id")
@click.option("--cwd", default=None, help="Working directory inside the box.")
@click.option("-e", "--env", "env_pairs", multiple=True, help="Environment variable KEY=VALUE (repeatable).")
@click.option("--timeout", "timeout_s", type=float, default=60.0, show_default=True, help="Timeout in seconds.")
@click.argument("argv", nargs=-1, required=True, type=click.UNPROCESSED)
@global_options
def box_exec(
    box_id: str,
    cwd: Optional[str],
    env_pairs: tuple[str, ...],
    timeout_s: float,
    argv: tuple[str, ...],
) -> None:
    """Execute a command inside a running box."""
    cmd_argv = list(argv)
    if cmd_argv and cmd_argv[0] == "--":
        cmd_argv = cmd_argv[1:]
    if not cmd_argv:
        raise click.UsageError("Missing command to execute inside the box.")
    payload: dict[str, Any] = {
        "box_id": box_id,
        "argv": cmd_argv,
        "timeout_s": timeout_s,
    }
    if cwd is not None:
        payload["cwd"] = cwd
    if env_pairs:
        payload["env"] = _parse_env_pairs(env_pairs)
    invoke_command(click.get_current_context(), "box.exec", payload)


@box_group.command("snapshot")
@click.argument("box_id")
@click.option("--label", default="", help="Optional snapshot label.")
@click.option("--snap-id", default=None, help="Optional custom snapshot ID.")
@global_options
def box_snapshot(box_id: str, label: str, snap_id: Optional[str]) -> None:
    """Capture a snapshot of a box workspace."""
    payload: dict[str, Any] = {"box_id": box_id, "label": label}
    if snap_id is not None:
        payload["snap_id"] = snap_id
    invoke_command(click.get_current_context(), "box.snapshot", payload)


@box_group.command("restore")
@click.argument("box_id")
@click.argument("snap_id")
@global_options
def box_restore(box_id: str, snap_id: str) -> None:
    """Restore a box workspace from a snapshot."""
    invoke_command(click.get_current_context(), "box.restore", {"box_id": box_id, "snap_id": snap_id})


@box_group.command("snapshots")
@click.argument("box_id")
@global_options
def box_snapshots(box_id: str) -> None:
    """List snapshots for a box."""
    invoke_command(click.get_current_context(), "box.snapshots", {"box_id": box_id})


@box_group.command("stats")
@click.argument("box_id")
@global_options
def box_stats(box_id: str) -> None:
    """Show resource statistics for a box."""
    invoke_command(click.get_current_context(), "box.stats", {"box_id": box_id})


@box_group.command("logs")
@click.argument("box_id")
@click.option("--tail", type=int, default=100, show_default=True, help="Number of trailing log lines.")
@global_options
def box_logs(box_id: str, tail: int) -> None:
    """Read trailing logs from a box."""
    invoke_command(click.get_current_context(), "box.logs", {"box_id": box_id, "tail": tail})


@box_group.command("backends")
@global_options
def box_backends() -> None:
    """List available box backends and isolation levels."""
    invoke_command(click.get_current_context(), "box.backends", {})
