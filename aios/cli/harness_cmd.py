from __future__ import annotations

import sys
from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command


@click.group()
@global_options
def harness() -> None:
    """Manage coding harnesses and IDE/agent runtimes."""
    pass


@harness.command("detect")
@global_options
def harness_detect() -> None:
    """Detect installed coding harnesses in the environment."""
    invoke_command(click.get_current_context(), "harness.detect", {})


@harness.command("list")
@global_options
def harness_list() -> None:
    """List configured and running harnesses."""
    invoke_command(click.get_current_context(), "harness.list", {})


@harness.command("add")
@click.argument("harness_id")
@click.option("--kind", required=True, default="generic", show_default=True, help="Harness kind.")
@click.option("--name", help="Display name.")
@click.option("--command", help="Execution command.")
@click.option("--arg", "args", multiple=True, help="Command argument (can be specified multiple times).")
@click.option("--workdir", help="Working directory.")
@click.option("--config-dir", help="Configuration directory.")
@click.option("--model", "model_spec", help="Default model specification.")
@click.option("--gateway-url", help="Gateway URL.")
@global_options
def harness_add(
    harness_id: str,
    kind: str,
    name: Optional[str],
    command: Optional[str],
    args: tuple[str, ...],
    workdir: Optional[str],
    config_dir: Optional[str],
    model_spec: Optional[str],
    gateway_url: Optional[str],
) -> None:
    """Add or register a harness."""
    payload: dict[str, Any] = {"harness_id": harness_id, "kind": kind}
    if name is not None:
        payload["name"] = name
    if command is not None:
        payload["command"] = command
    if args:
        payload["args"] = list(args)
    if workdir is not None:
        payload["workdir"] = workdir
    if config_dir is not None:
        payload["config_dir"] = config_dir
    if model_spec is not None:
        payload["model_spec"] = model_spec
    if gateway_url is not None:
        payload["gateway_url"] = gateway_url
    invoke_command(click.get_current_context(), "harness.add", payload)


@harness.command("configure")
@click.argument("harness_id")
@click.option("--model", "model_spec", help="Default model specification.")
@click.option("--gateway-url", help="Gateway URL.")
@click.option("--workdir", help="Working directory.")
@click.option("--command", help="Execution command.")
@click.option("--arg", "args", multiple=True, help="Command argument (can be specified multiple times).")
@global_options
def harness_configure(
    harness_id: str,
    model_spec: Optional[str],
    gateway_url: Optional[str],
    workdir: Optional[str],
    command: Optional[str],
    args: tuple[str, ...],
) -> None:
    """Configure harness settings."""
    payload: dict[str, Any] = {"harness_id": harness_id}
    if model_spec is not None:
        payload["model_spec"] = model_spec
    if gateway_url is not None:
        payload["gateway_url"] = gateway_url
    if workdir is not None:
        payload["workdir"] = workdir
    if command is not None:
        payload["command"] = command
    if args:
        payload["args"] = list(args)
    invoke_command(click.get_current_context(), "harness.configure", payload)


@harness.command("start")
@click.argument("harness_id")
@click.option("--prompt", "task_prompt", help="Initial prompt or task.")
@click.option("--timeout", "timeout_s", type=int, help="Timeout in seconds.")
@global_options
def harness_start(
    harness_id: str,
    task_prompt: Optional[str],
    timeout_s: Optional[int],
) -> None:
    """Start a harness session."""
    payload: dict[str, Any] = {"harness_id": harness_id}
    if task_prompt is not None:
        payload["task_prompt"] = task_prompt
    if timeout_s is not None:
        payload["timeout_s"] = timeout_s
    invoke_command(click.get_current_context(), "harness.start", payload)


@harness.command("stop")
@click.argument("harness_id")
@global_options
def harness_stop(harness_id: str) -> None:
    """Stop a running harness session."""
    invoke_command(click.get_current_context(), "harness.stop", {"harness_id": harness_id})


@harness.command("logs")
@click.argument("harness_id")
@click.option("--tail", type=int, help="Number of lines to tail.")
@global_options
def harness_logs(harness_id: str, tail: Optional[int]) -> None:
    """View harness execution logs."""
    payload: dict[str, Any] = {"harness_id": harness_id}
    if tail is not None:
        payload["tail"] = tail
    invoke_command(click.get_current_context(), "harness.logs", payload)


@harness.command("rm")
@click.argument("harness_id")
@global_options
def harness_rm(harness_id: str) -> None:
    """Remove a registered harness."""
    invoke_command(click.get_current_context(), "harness.rm", {"harness_id": harness_id})
