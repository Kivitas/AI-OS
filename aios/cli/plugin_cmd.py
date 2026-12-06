from __future__ import annotations

from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command, parse_json_arg


@click.group()
@global_options
def plugin() -> None:
    """Manage plugins."""
    pass


@plugin.command("list")
@global_options
def plugin_list() -> None:
    """List available plugins."""
    invoke_command(
        click.get_current_context(),
        "plugin.list",
        {},
    )


@plugin.command("enable")
@click.argument("name")
@global_options
def plugin_enable(name: str) -> None:
    """Enable a plugin."""
    invoke_command(
        click.get_current_context(),
        "plugin.enable",
        {"name": name},
    )


@plugin.command("disable")
@click.argument("name")
@global_options
def plugin_disable(name: str) -> None:
    """Disable a plugin."""
    invoke_command(
        click.get_current_context(),
        "plugin.disable",
        {"name": name},
    )


@plugin.command("scaffold")
@click.argument("name")
@click.option("--description", help="Plugin description.")
@global_options
def plugin_scaffold(
    name: str,
    description: Optional[str],
) -> None:
    """Scaffold a new plugin."""
    args: dict[str, Any] = {"name": name}
    if description:
        args["description"] = description

    invoke_command(
        click.get_current_context(),
        "plugin.scaffold",
        args,
    )


@plugin.command("run")
@click.argument("command")
@click.option("--args", "args_json", help="Command arguments JSON string.")
@click.option("--stdin", is_flag=True, help="Read command arguments JSON from stdin.")
@global_options
def plugin_run(
    command: str,
    args_json: Optional[str],
    stdin: bool,
) -> None:
    """Run a plugin command."""
    args = parse_json_arg(args_json, use_stdin=stdin)
    target_cmd = command if command.startswith("plugin.") else f"plugin.{command}"
    invoke_command(
        click.get_current_context(),
        target_cmd,
        args,
    )
