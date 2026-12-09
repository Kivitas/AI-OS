# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

import unittest
from pathlib import Path
import tempfile
from click.testing import CliRunner

from aios.cli.main import cli
from aios.cli.common import _close_kernel
from aios.kernel.context import KernelContext
from aios.core.config import AIOSConfig
from aios.store.sqlite_store import SQLiteStore


class TestWave4ContainerCLI(unittest.TestCase):
    def test_daemon_start_help(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["daemon", "start", "--help"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("--foreground", result.output)
        self.assertIn("--http-host", result.output)
        self.assertIn("--http-port", result.output)

    def test_dockerfile_and_compose_contents(self):
        root_dir = Path(__file__).resolve().parent.parent
        dockerfile_path = root_dir / "Dockerfile"
        compose_path = root_dir / "docker-compose.yml"

        dockerfile_text = dockerfile_path.read_text(encoding="utf-8")
        self.assertIn("/v1/health", dockerfile_text)
        self.assertIn("/data/aios", dockerfile_text)
        self.assertIn("--foreground", dockerfile_text)
        self.assertIn("--http-host", dockerfile_text)
        self.assertIn("--http-port", dockerfile_text)

        compose_text = compose_path.read_text(encoding="utf-8")
        self.assertIn("/data/aios", compose_text)
        self.assertIn("--foreground", compose_text)
        self.assertIn("--http-host", compose_text)
        self.assertIn("--http-port", compose_text)

    def test_close_kernel_delegates(self):
        called = {"close": False}
        class DummyCtx:
            def close(self):
                called["close"] = True

        ctx = DummyCtx()
        _close_kernel(ctx)
        self.assertTrue(called["close"])

        # Test real KernelContext close
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = AIOSConfig.from_env(tmpdir)
            store = SQLiteStore(cfg.db_path)
            # minimal mock objects
            kctx = KernelContext(
                config=cfg,
                store=store,
                agents=None,
                policy=None,
                memory=None,
                bus=None,
                registry=None,
            )
            _close_kernel(kctx)

    def test_restore_help_and_no_backup_cmd(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["restore", "--help"])
        self.assertEqual(result.exit_code, 0)

        # Verify backup subcommand is removed from onboard_cmd
        from aios.cli import onboard_cmd
        self.assertFalse(hasattr(onboard_cmd, "backup_cmd"))
