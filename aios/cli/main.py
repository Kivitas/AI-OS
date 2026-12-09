from __future__ import annotations

import importlib
import sys
from typing import Optional

import click

from aios.cli.backup_cmd import backup_group
from aios.cli.cli_utils import CategorizedGroup, install_cli_aliases
from aios.cli.common import CLIState, global_options
from aios.cli.completion_cmd import completion as completion_cmd
from aios.cli.daemon_cmd import daemon
from aios.cli.doctor_cmd import doctor_cmd, status_cmd, version_cmd
from aios.cli.onboard_cmd import onboard_cmd, restore_cmd, service_file_cmd
from aios.cli.shell import shell
from aios.cli.tools_cmd import tools
from aios.cli.ui_cmd import ui_cmd
from aios.cli.up_cmd import up_cmd


@click.group(name="aios", cls=CategorizedGroup)
@global_options
@click.pass_context
def cli(ctx: click.Context) -> None:
    """AIOS — Agentic Operating System CLI."""
    ctx.ensure_object(CLIState)


cli.add_command(status_cmd, name="status")
cli.add_command(version_cmd, name="version")
cli.add_command(doctor_cmd, name="doctor")
cli.add_command(daemon, name="daemon")
cli.add_command(tools, name="tools")
cli.add_command(shell, name="shell")
cli.add_command(ui_cmd, name="ui")
cli.add_command(onboard_cmd, name="onboard")
cli.add_command(up_cmd, name="up")
cli.add_command(completion_cmd, name="completion")
cli.add_command(backup_group, name="backup")
cli.add_command(restore_cmd, name="restore")
cli.add_command(service_file_cmd, name="service-file")


def _attach_optional_group(module_path: str, attr_name: str, cmd_name: Optional[str] = None) -> None:
    try:
        mod = importlib.import_module(module_path)
    except ImportError:
        return
    cmd = getattr(mod, attr_name, None)
    if isinstance(cmd, click.Command):
        cli.add_command(cmd, name=cmd_name or cmd.name or attr_name)


for _mod_path, _attr, _name in (
    ("aios.cli.agent_cmd", "agent", "agent"),
    ("aios.cli.policy_cmd", "policy", "policy"),
    ("aios.cli.memory_cmd", "memory", "memory"),
    ("aios.cli.bus_cmd", "bus", "bus"),
    ("aios.cli.plugin_cmd", "plugin", "plugin"),
    ("aios.cli.browser_cmd", "browser", "browser"),
    ("aios.cli.wallet_cmd", "wallet", "wallet"),
    ("aios.cli.jobs_cmd", "jobs", "jobs"),
    ("aios.cli.jobs_cmd", "workflow", "workflow"),
    ("aios.cli.mcp_cmd", "mcp", "mcp"),
    ("aios.cli.trace_cmd", "trace", "trace"),
    ("aios.cli.provider_cmd", "provider", "provider"),
    ("aios.cli.provider_cmd", "model", "model"),
    ("aios.cli.provider_cmd", "usage_cmd", "usage"),
    ("aios.cli.provider_cmd", "budget", "budget"),
    ("aios.cli.provider_cmd", "route", "route"),
    ("aios.cli.runtime_cmd", "run_cmd", "run"),
    ("aios.cli.runtime_cmd", "chat_cmd", "chat"),
    ("aios.cli.runtime_cmd", "runs", "runs"),
    ("aios.cli.harness_cmd", "harness", "harness"),
    ("aios.cli.task_cmd", "task", "task"),
    ("aios.cli.os_cmd", "fs", "fs"),
    ("aios.cli.os_cmd", "sh", "sh"),
    ("aios.cli.os_cmd", "git", "git"),
    ("aios.cli.mcpclient_cmd", "mcpx", "mcpx"),
    ("aios.cli.skill_cmd", "skill", "skill"),
    ("aios.cli.channel_cmd", "channel", "channel"),
    ("aios.cli.channel_cmd", "trigger", "trigger"),
    ("aios.cli.box_cmd", "box_group", "box"),
    ("aios.cli.brain_cmd", "brain_group", "brain"),
    ("aios.cli.app_cmd", "app_group", "app"),
    ("aios.cli.profile_cmd", "profile_group", "profile"),
    ("aios.cli.profile_cmd", "inbox_group", "inbox"),
    ("aios.cli.desktop_cmd", "desktop_group", "desktop"),
    ("aios.cli.swarm_cmd", "swarm_group", "swarm"),
    ("aios.cli.eval_cmd", "eval_group", "eval"),
    ("aios.cli.rbac_cmd", "rbac_group", "rbac"),
    ("aios.cli.cost_cmd", "cost_group", "cost"),
):
    _attach_optional_group(_mod_path, _attr, _name)

install_cli_aliases(cli)


def main() -> None:
    cli(prog_name="aios")


if __name__ == "__main__":
    sys.exit(main())
