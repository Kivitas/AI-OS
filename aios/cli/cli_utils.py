# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import click
from typing import Any, Dict, List, Optional, Tuple

class CategorizedGroup(click.Group):
    """A Click Group that categorizes top-level commands into clean sections in help output."""

    SECTIONS: List[Tuple[str, Tuple[str, ...]]] = [
        ("Quickstart", ("up", "onboard", "ui", "chat", "run", "doctor", "status", "shell")),
        ("Workspaces & Brain", ("box", "brain", "desktop", "browser", "app", "swarm")),
        ("Agents, Providers & Tools", (
            "agent", "provider", "model", "route", "harness", "task", "runs",
            "mcpx", "mcp", "skill", "plugin", "workflow", "jobs", "channel", "trigger"
        )),
        ("Security, Wallet & Ops", (
            "profile", "inbox", "rbac", "policy", "wallet", "cost", "usage",
            "budget", "trace", "backup", "restore", "eval", "daemon", "service-file", "completion"
        )),
    ]

    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        commands = self.list_commands(ctx)
        if not commands:
            return

        # Keep track of which commands have been categorized
        categorized = set()
        
        # Helper to get command and help text
        def get_rows(cmd_names: Tuple[str, ...]) -> List[Tuple[str, str]]:
            rows = []
            for name in cmd_names:
                if name in commands and name not in categorized:
                    cmd = self.get_command(ctx, name)
                    if cmd is not None and not cmd.hidden:
                        help_str = cmd.get_short_help_str()
                        rows.append((name, help_str or ""))
                        categorized.add(name)
            return rows

        # Render defined sections
        for section_title, cmd_names in self.SECTIONS:
            rows = get_rows(cmd_names)
            if rows:
                with formatter.section(section_title):
                    formatter.write_dl(rows)

        # Low-Level & Utilities (anything remaining)
        remaining_names = [n for n in commands if n not in categorized]
        remaining_rows = []
        for name in remaining_names:
            cmd = self.get_command(ctx, name)
            if cmd is not None and not cmd.hidden:
                help_str = cmd.get_short_help_str()
                remaining_rows.append((name, help_str or ""))
                categorized.add(name)

        if remaining_rows:
            with formatter.section("Low-Level & Utilities"):
                formatter.write_dl(remaining_rows)


def install_cli_aliases(root_group: click.Group) -> None:
    """Recursively walk click groups and install universal ls/list/rm/remove/delete aliases."""
    visited = set()

    def _walk(group: click.Group) -> None:
        group_id = id(group)
        if group_id in visited:
            return
        visited.add(group_id)

        # Wrap get_command idempotently
        if not getattr(group, "_aios_aliases_installed", False):
            orig_get_command = group.get_command

            def new_get_command(ctx: click.Context, cmd_name: str) -> Optional[click.Command]:
                cmd = orig_get_command(ctx, cmd_name)
                if cmd is not None:
                    return cmd

                # Check aliases
                alias_map = {
                    "list": "ls",
                    "ls": "list",
                    "remove": "rm",
                    "rm": "remove",
                    "delete": "rm",
                }
                
                # Special handling for delete -> remove if rm doesn't exist but remove does
                target_name = alias_map.get(cmd_name)
                if target_name is not None:
                    res = orig_get_command(ctx, target_name)
                    if res is not None:
                        return res

                if cmd_name == "delete":
                    # Try remove first, then rm
                    for alt in ("remove", "rm"):
                        res = orig_get_command(ctx, alt)
                        if res is not None:
                            return res

                return None

            group.get_command = new_get_command
            group._aios_aliases_installed = True

        # Recursively walk subcommands that are groups
        for name in group.list_commands(None):  # type: ignore
            sub = group.get_command(None, name)  # type: ignore
            if isinstance(sub, click.Group):
                _walk(sub)

    _walk(root_group)
