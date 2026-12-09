# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import unittest
from pathlib import Path
import click
from click.testing import CliRunner

from aios.cli.cli_utils import CategorizedGroup, install_cli_aliases
from aios.cli.completion_cmd import completion
from aios.cli.common import CLIState


class TestTier1CLIErgonomics(unittest.TestCase):

    def test_categorized_group_help(self):
        @click.group(cls=CategorizedGroup, name="root")
        def root():
            pass

        @root.command()
        def up():
            """Up command."""
            pass

        @root.command()
        def brain():
            """Brain command."""
            pass

        @root.command()
        def agent():
            """Agent command."""
            pass

        @root.command()
        def profile():
            """Profile command."""
            pass

        @root.command()
        def custom_util():
            """Custom util command."""
            pass

        runner = CliRunner()
        result = runner.invoke(root, ["--help"])
        self.assertEqual(result.exit_code, 0)
        output = result.output

        self.assertIn("Quickstart", output)
        self.assertIn("Workspaces & Brain", output)
        self.assertIn("Agents, Providers & Tools", output)
        self.assertIn("Security, Wallet & Ops", output)
        self.assertIn("Low-Level & Utilities", output)
        self.assertIn("custom-util", output)

    def test_install_cli_aliases(self):
        @click.group(name="root")
        def root():
            pass

        @root.group(name="box")
        def box():
            pass

        @box.command(name="list")
        def list_cmd():
            """List items."""
            click.echo("listed items")

        @box.command(name="remove")
        def remove_cmd():
            """Remove item."""
            click.echo("removed item")

        install_cli_aliases(root)
        # Test idempotency (calling twice should be safe)
        install_cli_aliases(root)

        runner = CliRunner()
        
        # Test ls alias for list
        res_ls = runner.invoke(root, ["box", "ls"])
        self.assertEqual(res_ls.exit_code, 0)
        self.assertIn("listed items", res_ls.output)

        # Test rm alias for remove
        res_rm = runner.invoke(root, ["box", "rm"])
        self.assertEqual(res_rm.exit_code, 0)
        self.assertIn("removed item", res_rm.output)

        # Test delete alias for remove
        res_del = runner.invoke(root, ["box", "delete"])
        self.assertEqual(res_del.exit_code, 0)
        self.assertIn("removed item", res_del.output)

    def test_completion_cmd(self):
        runner = CliRunner()

        # Test bash snippet output
        res_bash = runner.invoke(completion, ["bash"])
        self.assertEqual(res_bash.exit_code, 0)
        self.assertIn("_AIOS_COMPLETE=bash_source", res_bash.output)

        # Test zsh snippet output
        res_zsh = runner.invoke(completion, ["zsh"])
        self.assertEqual(res_zsh.exit_code, 0)
        self.assertIn("_AIOS_COMPLETE=zsh_source", res_zsh.output)

        # Test fish snippet output
        res_fish = runner.invoke(completion, ["fish"])
        self.assertEqual(res_fish.exit_code, 0)
        self.assertIn("_AIOS_COMPLETE=fish_source", res_fish.output)

    def test_completion_install_and_in_shell_guard(self):
        runner = CliRunner()

        with runner.isolated_filesystem():
            rc_path = Path("test_rc")

            # Test install
            res = runner.invoke(completion, ["bash", "--install", "--rc-file", str(rc_path)])
            self.assertEqual(res.exit_code, 0)
            self.assertTrue(rc_path.exists())
            content = rc_path.read_text(encoding="utf-8")
            self.assertIn("# >>> AIOS completion >>>", content)

            # Test idempotency (installing again updates / doesn't duplicate blocks)
            res2 = runner.invoke(completion, ["bash", "--install", "--rc-file", str(rc_path)])
            self.assertEqual(res2.exit_code, 0)
            content2 = rc_path.read_text(encoding="utf-8")
            self.assertEqual(content2.count("# >>> AIOS completion >>>"), 1)

            # Test rejection when in_shell=True
            @click.group()
            @click.pass_context
            def dummy_group(ctx):
                state = ctx.ensure_object(CLIState)
                state.in_shell = True

            dummy_group.add_command(completion)
            res_shell = runner.invoke(dummy_group, ["completion", "bash", "--install", "--rc-file", str(rc_path)])
            self.assertNotEqual(res_shell.exit_code, 0)
            self.assertIn("Cannot install completion script while running inside shell session", res_shell.output)


if __name__ == "__main__":
    unittest.main()
