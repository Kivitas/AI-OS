# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import asyncio
import base64
import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import uvicorn
from click.testing import CliRunner

from aios.cli.main import cli
from aios.core.config import AIOSConfig
from aios.core.formatting import format_result
from aios.daemon.server import _close_kernel_context, create_app
from aios.desktop.manager import VirtualDesktopManager
from aios.harnesses.box_bridge import HarnessBoxBridge
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher


def _free_localhost_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestV4WaveCIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="aios_v4_wavec_int_")
        self.home_dir = Path(self._tmpdir.name) / "aios_home"
        self.config = AIOSConfig(home_dir=self.home_dir)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_build_kernel_registers_harness_box_and_desktop(self) -> None:
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            self.assertIsInstance(ctx.harness_box, HarnessBoxBridge)
            self.assertIsInstance(ctx.desktop, VirtualDesktopManager)
            self.assertIs(ctx.desktop.taint_tracker, ctx.security.taint)

            expected_commands = (
                "harness.box.prepare",
                "harness.box.sync_memory",
                "harness.box.export_brain",
                "desktop.start",
                "desktop.stop",
                "desktop.status",
                "desktop.screenshot",
                "desktop.click",
                "desktop.type",
                "desktop.key",
                "desktop.scroll",
            )
            for cmd in expected_commands:
                with self.subTest(command=cmd):
                    self.assertIsNotNone(ctx.registry.get(cmd), f"Missing command: {cmd}")
        finally:
            ctx.close()

    def test_cli_desktop_help_exits_zero(self) -> None:
        runner = CliRunner()
        result = runner.invoke(cli, ["desktop", "--help"])
        self.assertEqual(result.exit_code, 0, msg=result.output)
        for subcmd in ("start", "stop", "status", "screenshot", "click", "type", "key", "scroll"):
            self.assertIn(subcmd, result.output)

    def test_desktop_lifecycle_and_formatters_via_dispatcher(self) -> None:
        ctx = build_kernel(self.config, enable_browser=False)
        ctx.desktop.prefer_mock = True
        dispatcher = CommandDispatcher(ctx)
        try:
            created = dispatcher.dispatch(
                "box.create",
                {"name": "wavec-desk", "backend": "local"},
                agent_id="root",
            )
            self.assertTrue(created.ok, msg=created.error)
            box_id = created.data["box_id"]

            # desktop.start
            started = dispatcher.dispatch(
                "desktop.start",
                {"box_id": box_id, "width": 1024, "height": 640},
                agent_id="root",
            )
            self.assertTrue(started.ok, msg=started.error)
            self.assertEqual(started.data["status"], "running")
            self.assertEqual(started.data["width"], 1024)
            self.assertEqual(started.data["height"], 640)

            # desktop.status + formatter
            status = dispatcher.dispatch(
                "desktop.status",
                {"box_id": box_id},
                agent_id="root",
            )
            self.assertTrue(status.ok, msg=status.error)
            self.assertEqual(status.data["status"], "running")
            formatted_status = format_result(status)
            self.assertIn("Virtual Desktop", formatted_status)
            self.assertIn(box_id, formatted_status)
            self.assertIn("1024x640", formatted_status)

            # desktop.screenshot
            shot = dispatcher.dispatch(
                "desktop.screenshot",
                {"box_id": box_id, "include_base64": True, "save": True},
                agent_id="root",
            )
            self.assertTrue(shot.ok, msg=shot.error)
            self.assertTrue(shot.data["tainted"])
            png_bytes = base64.b64decode(shot.data["image_base64"])
            self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))

            # harness.box.prepare + formatter
            prepared = dispatcher.dispatch(
                "harness.box.prepare",
                {
                    "harness_id": "hermes-int",
                    "kind": "hermes",
                    "box_id": box_id,
                    "gateway_token": "aios_box_test_scoped_token_123456",
                    "model_spec": "openai:gpt-4o-mini",
                },
                agent_id="root",
            )
            self.assertTrue(prepared.ok, msg=prepared.error)
            formatted_prep = format_result(prepared)
            self.assertIn("Harness Box Prepared", formatted_prep)
            self.assertIn("hermes-int", formatted_prep)
            self.assertIn(box_id, formatted_prep)

            # desktop.stop
            stopped = dispatcher.dispatch(
                "desktop.stop",
                {"box_id": box_id},
                agent_id="root",
            )
            self.assertTrue(stopped.ok, msg=stopped.error)
            self.assertEqual(stopped.data["status"], "stopped")
        finally:
            ctx.close()

    def test_kernel_close_and_daemon_close_stop_running_desktops(self) -> None:
        # 1. Verify KernelContext.close() stops running desktops
        ctx = build_kernel(self.config, enable_browser=False)
        ctx.desktop.prefer_mock = True
        dispatcher = CommandDispatcher(ctx)
        created = dispatcher.dispatch("box.create", {"name": "close-test", "backend": "local"}, agent_id="root")
        self.assertTrue(created.ok, msg=created.error)
        box_id = created.data["box_id"]
        started = dispatcher.dispatch("desktop.start", {"box_id": box_id}, agent_id="root")
        self.assertTrue(started.ok, msg=started.error)
        self.assertIn(box_id, ctx.desktop._sessions)
        ctx.close()
        self.assertEqual(len(ctx.desktop._sessions), 0)

        # 2. Verify daemon _close_kernel_context() stops running desktops
        ctx2 = build_kernel(self.config, enable_browser=False)
        ctx2.desktop.prefer_mock = True
        dispatcher2 = CommandDispatcher(ctx2)
        started2 = dispatcher2.dispatch("desktop.start", {"box_id": box_id}, agent_id="root")
        self.assertTrue(started2.ok, msg=started2.error)
        self.assertIn(box_id, ctx2.desktop._sessions)
        asyncio.run(_close_kernel_context(ctx2))
        self.assertEqual(len(ctx2.desktop._sessions), 0)

    def test_live_uvicorn_daemon_serves_ui_v4_assets_and_favicon(self) -> None:
        port = _free_localhost_port()
        app = create_app(self.config, token="test-wavec-token", enable_browser=False)
        uv_cfg = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
        )
        server = uvicorn.Server(uv_cfg)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        base_url = f"http://127.0.0.1:{port}"
        try:
            # Wait for /v1/health to respond
            deadline = time.monotonic() + 10.0
            healthy = False
            while time.monotonic() < deadline:
                try:
                    with urllib.request.urlopen(f"{base_url}/v1/health", timeout=1.0) as resp:
                        if resp.status == 200:
                            healthy = True
                            break
                except Exception:
                    time.sleep(0.1)
            self.assertTrue(healthy, "Uvicorn daemon did not become healthy in time")

            ui_assets = (
                "/ui/index.html",
                "/ui/manifest.json",
                "/ui/views/home.js",
                "/ui/views/brain.js",
                "/ui/views/box.js",
                "/ui/views/approvals.js",
                "/ui/lib/palette.js",
            )
            for path in ui_assets:
                with self.subTest(path=path):
                    with urllib.request.urlopen(f"{base_url}{path}", timeout=3.0) as resp:
                        self.assertEqual(resp.status, 200)
                        body = resp.read()
                        self.assertGreater(len(body), 0)
                        if path == "/ui/manifest.json":
                            parsed = json.loads(body.decode("utf-8"))
                            self.assertIsInstance(parsed, dict)
                            self.assertIn("application/json", resp.headers.get("content-type", ""))

            # Verify /favicon.ico returns 200 or 204 (no 404 console error)
            with urllib.request.urlopen(f"{base_url}/favicon.ico", timeout=3.0) as resp:
                self.assertIn(resp.status, (200, 204))
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
