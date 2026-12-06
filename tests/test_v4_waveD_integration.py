# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from click.testing import CliRunner

from aios.box.microvm_backend import MicroVMBackend
from aios.brain.git_sync import BrainGitSync
from aios.cli.main import cli
from aios.core.config import AIOSConfig
from aios.core.formatting import format_result
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.security.eval_harness import AIOSEvalHarness
from aios.swarm.coordinator import SwarmCoordinator


class TestWaveDIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_v4_waved_int_")
        self.home_dir = Path(self._tmp.name)
        self.config = AIOSConfig(home_dir=self.home_dir)
        self.ctx = build_kernel(self.config)
        self.dispatcher = CommandDispatcher(self.ctx)

    def tearDown(self) -> None:
        try:
            self.ctx.close()
        finally:
            self._tmp.cleanup()

    def test_kernel_registers_wave_d_subsystems_and_commands(self) -> None:
        self.assertIsInstance(self.ctx.swarms, SwarmCoordinator)
        self.assertIsInstance(self.ctx.brain_git, BrainGitSync)
        self.assertIsInstance(self.ctx.eval_harness, AIOSEvalHarness)
        self.assertEqual(
            self.ctx.brain_git.vault_root,
            self.ctx.brain.vault.active_root.resolve(),
        )

        expected_commands = (
            "swarm.create",
            "swarm.ls",
            "swarm.inspect",
            "swarm.run",
            "swarm.stop",
            "brain.git.init",
            "brain.git.commit",
            "brain.git.history",
            "brain.git.status",
            "eval.run",
        )
        for cmd_name in expected_commands:
            spec = self.ctx.registry.get(cmd_name)
            self.assertIsNotNone(spec, f"Command '{cmd_name}' was not registered on kernel registry")

    def test_cli_swarm_help_exits_zero(self) -> None:
        runner = CliRunner()
        result = runner.invoke(cli, ["swarm", "--help"])
        self.assertEqual(result.exit_code, 0, msg=result.output)
        for subcmd in ("create", "ls", "inspect", "run", "stop"):
            self.assertIn(subcmd, result.output)

    def test_box_backends_lists_microvm_container_and_local(self) -> None:
        self.assertIn("microvm", self.ctx.boxes.backends)
        self.assertIsInstance(self.ctx.boxes.backends["microvm"], MicroVMBackend)

        res = self.dispatcher.dispatch("box.backends", {})
        self.assertTrue(res.ok, msg=res.error)
        backends = res.data["backends"]
        by_key = {b["key"]: b for b in backends}

        self.assertIn("container", by_key)
        self.assertIn("microvm", by_key)
        self.assertIn("local", by_key)
        self.assertEqual(by_key["microvm"]["isolation_level"], "microvm")
        self.assertTrue(by_key["local"]["available"])

        # Default backend selection keeps container/local (never breaks when KVM is unavailable)
        selected = self.ctx.boxes._select_backend()
        self.assertIn(selected.isolation_level, ("container", "weak_local"))

    def test_eval_run_via_dispatcher_passes_all_four_checks(self) -> None:
        res = self.dispatcher.dispatch("eval.run", {})
        self.assertTrue(res.ok, msg=res.error)
        data = res.data
        self.assertIsInstance(data, dict)
        self.assertEqual(data["total"], 4)
        self.assertEqual(data["passed"], 4)
        self.assertEqual(data["failed"], 0)
        self.assertTrue(data["all_passed"], msg=data)

        check_names = {c["name"] for c in data["checks"]}
        self.assertEqual(
            check_names,
            {
                "zero_box_secrets",
                "brain_lossless_recall",
                "egress_boundaries",
                "provider_presets",
            },
        )

        rendered = format_result(res)
        self.assertIn("AIOS Eval Harness", rendered)
        self.assertIn("PASS", rendered)
        self.assertIn("4/4 passed", rendered)

    def test_wave_d_formatters_for_swarm_ls_and_brain_git_status(self) -> None:
        ls_res = self.dispatcher.dispatch("swarm.ls", {})
        self.assertTrue(ls_res.ok, msg=ls_res.error)
        ls_rendered = format_result(ls_res)
        self.assertIn("no swarms", ls_rendered)

        git_status_res = self.dispatcher.dispatch("brain.git.status", {})
        self.assertTrue(git_status_res.ok, msg=git_status_res.error)
        git_rendered = format_result(git_status_res)
        self.assertIn("Brain Git Status", git_rendered)
        self.assertIn("not initialized", git_rendered)

        init_res = self.dispatcher.dispatch("brain.git.init", {})
        self.assertTrue(init_res.ok, msg=init_res.error)

        git_status_after = self.dispatcher.dispatch("brain.git.status", {})
        self.assertTrue(git_status_after.ok, msg=git_status_after.error)
        after_rendered = format_result(git_status_after)
        self.assertIn("initialized", after_rendered)
        self.assertIn("Working Tree", after_rendered)


if __name__ == "__main__":
    unittest.main()
