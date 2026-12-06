from __future__ import annotations

from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command


@click.group()
@global_options
def skill() -> None:
    """Manage skills and skill packs."""
    pass


@skill.command("install")
@click.argument("source")
@global_options
def skill_install(source: str) -> None:
    """Install a skill from source (path, URL, or catalog)."""
    invoke_command(click.get_current_context(), "skill.install", {"source": source})


@skill.command("list")
@global_options
def skill_list() -> None:
    """List installed skills."""
    invoke_command(click.get_current_context(), "skill.list", {})


@skill.command("show")
@click.argument("name")
@global_options
def skill_show(name: str) -> None:
    """Show details of a specific skill."""
    invoke_command(click.get_current_context(), "skill.show", {"name": name})


@skill.command("enable")
@click.argument("name")
@global_options
def skill_enable(name: str) -> None:
    """Enable a skill."""
    invoke_command(click.get_current_context(), "skill.enable", {"name": name})


@skill.command("disable")
@click.argument("name")
@global_options
def skill_disable(name: str) -> None:
    """Disable a skill."""
    invoke_command(click.get_current_context(), "skill.disable", {"name": name})


@skill.command("rm")
@click.argument("name")
@global_options
def skill_rm(name: str) -> None:
    """Remove an installed skill."""
    invoke_command(click.get_current_context(), "skill.rm", {"name": name})


@skill.command("search")
@click.argument("query")
@global_options
def skill_search(query: str) -> None:
    """Search available skills in catalogs."""
    invoke_command(click.get_current_context(), "skill.search", {"query": query})


@skill.command("render")
@click.argument("names", nargs=-1, required=True)
@global_options
def skill_render(names: tuple[str, ...]) -> None:
    """Render combined instructions/prompts for specified skills."""
    invoke_command(click.get_current_context(), "skill.render", {"names": list(names)})
