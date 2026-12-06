# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import asyncio
import http.client
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlencode

import uvicorn
from click.testing import CliRunner

from aios.cli.main import cli
from aios.core.config import AIOSConfig
from aios.core.formatting import format_result
from aios.daemon.server import create_app
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy


class _LiveDaemon:
    """Runs the real FastAPI AIOS daemon on an ephemeral localhost port for HTTP tests."""

    def __init__(self, config: AIOSConfig, token: str) -> None:
        self.shared_state: dict[str, Any] = {}
        self.app = create_app(
            config=config,
            token=token,
            enable_browser=False,
            shared_state=self.shared_state,
        )
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        uv_cfg = uvicorn.Config(
            self.app,
            host="127.0.0.1",
            port=self.port,
            log_level="error",
            access_log=False,
        )
        self._server = uvicorn.Server(uv_cfg)
        self._thread = threading.Thread(target=lambda: asyncio.run(self._server.serve()), daemon=True)

    @property
    def ctx(self) -> Any:
        return self.shared_state["ctx"]

    def __enter__(self) -> "_LiveDaemon":
        self._thread.start()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if "ctx" in self.shared_state:
                try:
                    status, _, _ = self.get("/v1/health")
                    if status == 200:
                        return self
                except OSError:
                    pass
            time.sleep(0.05)
        raise RuntimeError("Live daemon failed to start within timeout")

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)

    def get(
        self,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[int, str, Any]:
        full_path = f"{path}?{urlencode(params)}" if params else path
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5.0)
        try:
            conn.request("GET", full_path, headers=headers or {})
            resp = conn.getresponse()
            text = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text) if text.strip() else None
            except ValueError:
                parsed = None
            return resp.status, text, parsed
        finally:
            conn.close()


class TestV4WaveAIntegration(unittest.TestCase):
    """End-to-end integration tests wiring Box, Brain, and Providers into AIOS kernel, CLI, daemon, and formatters."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_v4_wavea_int_")
        self.home_dir = Path(self._tmp.name)
        self.config = AIOSConfig(home_dir=self.home_dir)
        self.config.ensure_dirs()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_1_build_kernel_registers_wave_a_commands_and_closes_cleanly(self) -> None:
        ctx = build_kernel(self.config)
        try:
            self.assertIsNotNone(ctx.boxes)
            self.assertIsNotNone(ctx.brain)

            registered = {spec.name for spec in ctx.registry.list_specs()}
            expected_box = {
                "box.create",
                "box.start",
                "box.stop",
                "box.rm",
                "box.ls",
                "box.inspect",
                "box.exec",
                "box.snapshot",
                "box.restore",
                "box.snapshots",
                "box.stats",
                "box.logs",
                "box.backends",
            }
            expected_brain = {
                "brain.search",
                "brain.read",
                "brain.write",
                "brain.link",
                "brain.backlinks",
                "brain.neighbors",
                "brain.timeline",
                "brain.query",
                "brain.recent",
                "brain.pin",
                "brain.rebuild",
                "brain.event.append",
                "brain.event.verify",
                "brain.acl.set",
                "brain.acl.list",
                "brain.obsidian.connect",
                "brain.obsidian.status",
                "brain.obsidian.sync",
            }
            self.assertTrue(expected_box.issubset(registered), f"Missing box commands: {expected_box - registered}")
            self.assertTrue(expected_brain.issubset(registered), f"Missing brain commands: {expected_brain - registered}")
            self.assertIn("provider.embed", registered)

            # Create and start a local box, then verify ctx.close() cleanly stops it.
            created = ctx.boxes.create_box(
                box_id="box-close-test",
                name="close-test",
                backend="local",
                start=True,
                caller_agent="root",
            )
            self.assertEqual(created["status"], "running")
        finally:
            ctx.close()

        # Re-open kernel to confirm box is no longer running after clean shutdown.
        ctx2 = build_kernel(self.config)
        try:
            inspected = ctx2.boxes.inspect_box("box-close-test", caller_agent="root")
            self.assertEqual(inspected["status"], "stopped")
        finally:
            ctx2.close()

    def test_2_cli_help_and_provider_presets(self) -> None:
        runner = CliRunner()
        env = {**os.environ, "AIOS_HOME": str(self.home_dir), "NO_COLOR": "1"}

        res_box = runner.invoke(cli, ["box", "--help"], env=env)
        self.assertEqual(res_box.exit_code, 0, msg=res_box.output)
        self.assertIn("create", res_box.output)
        self.assertIn("exec", res_box.output)
        self.assertIn("snapshot", res_box.output)

        res_brain = runner.invoke(cli, ["brain", "--help"], env=env)
        self.assertEqual(res_brain.exit_code, 0, msg=res_brain.output)
        self.assertIn("search", res_brain.output)
        self.assertIn("write", res_brain.output)
        self.assertIn("obsidian", res_brain.output)

        res_presets = runner.invoke(cli, ["--home", str(self.home_dir), "provider", "presets"], env=env)
        self.assertEqual(res_presets.exit_code, 0, msg=res_presets.output)
        self.assertIn("anthropic", res_presets.output)
        self.assertIn("openai", res_presets.output)
        self.assertIn("custom", res_presets.output)

    def test_3_dispatcher_box_and_brain_roundtrip_and_formatters(self) -> None:
        ctx = build_kernel(self.config)
        try:
            dispatcher = CommandDispatcher(ctx)

            # --- Box lifecycle via live dispatcher ---
            res_create = dispatcher.dispatch(
                "box.create",
                {"box_id": "int-box-1", "name": "integration-box", "backend": "local", "start": True},
                agent_id="root",
            )
            self.assertTrue(res_create.ok, msg=res_create.error)
            self.assertEqual(res_create.data["status"], "running")

            res_write = dispatcher.dispatch(
                "box.exec",
                {"box_id": "int-box-1", "argv": ["sh", "-c", "echo 'v1-state' > state.txt && cat state.txt"]},
                agent_id="root",
            )
            self.assertTrue(res_write.ok, msg=res_write.error)
            self.assertEqual(res_write.data["exit_code"], 0, msg=res_write.data)
            self.assertIn("v1-state", res_write.data["stdout"])

            res_snap = dispatcher.dispatch(
                "box.snapshot",
                {"box_id": "int-box-1", "label": "before-mutation"},
                agent_id="root",
            )
            self.assertTrue(res_snap.ok, msg=res_snap.error)
            snap_id = res_snap.data["snap_id"]

            res_mutate = dispatcher.dispatch(
                "box.exec",
                {"box_id": "int-box-1", "argv": ["sh", "-c", "echo 'v2-mutated' > state.txt"]},
                agent_id="root",
            )
            self.assertTrue(res_mutate.ok, msg=res_mutate.error)

            res_restore = dispatcher.dispatch(
                "box.restore",
                {"box_id": "int-box-1", "snap_id": snap_id},
                agent_id="root",
            )
            self.assertTrue(res_restore.ok, msg=res_restore.error)

            res_check = dispatcher.dispatch(
                "box.exec",
                {"box_id": "int-box-1", "argv": ["cat", "state.txt"]},
                agent_id="root",
            )
            self.assertTrue(res_check.ok, msg=res_check.error)
            self.assertIn("v1-state", res_check.data["stdout"])

            # Verify Box formatters
            res_ls = dispatcher.dispatch("box.ls", {}, agent_id="root")
            self.assertTrue(res_ls.ok)
            formatted_ls = format_result(res_ls)
            self.assertIn("int-box-1", formatted_ls)
            self.assertIn("BOX ID", formatted_ls)

            res_backends = dispatcher.dispatch("box.backends", {}, agent_id="root")
            self.assertTrue(res_backends.ok)
            formatted_be = format_result(res_backends)
            self.assertIn("local", formatted_be)
            self.assertIn("ISOLATION", formatted_be)

            res_snaps = dispatcher.dispatch("box.snapshots", {"box_id": "int-box-1"}, agent_id="root")
            self.assertTrue(res_snaps.ok)
            formatted_snaps = format_result(res_snaps)
            self.assertIn(snap_id, formatted_snaps)
            self.assertIn("before-mutation", formatted_snaps)

            res_rm = dispatcher.dispatch(
                "box.rm",
                {"box_id": "int-box-1", "force": True},
                agent_id="root",
            )
            self.assertTrue(res_rm.ok, msg=res_rm.error)

            # --- Brain lifecycle via live dispatcher ---
            res_n1 = dispatcher.dispatch(
                "brain.write",
                {
                    "title": "Architecture Overview",
                    "body": "AIOS v4 introduces sandbox boxes and a markdown knowledge graph.",
                    "space": "shared",
                    "tags": ["architecture", "v4"],
                    "pinned": True,
                },
                agent_id="root",
            )
            self.assertTrue(res_n1.ok, msg=res_n1.error)
            n1_id = res_n1.data["node_id"]

            res_n2 = dispatcher.dispatch(
                "brain.write",
                {
                    "title": "Box Security Design",
                    "body": "Builds on [[Architecture Overview]] with hardened rootless containers.",
                    "space": "shared",
                    "tags": ["security"],
                },
                agent_id="root",
            )
            self.assertTrue(res_n2.ok, msg=res_n2.error)

            res_search = dispatcher.dispatch(
                "brain.search",
                {"query": "markdown knowledge graph", "space": "shared", "limit": 5},
                agent_id="root",
            )
            self.assertTrue(res_search.ok, msg=res_search.error)
            self.assertGreaterEqual(res_search.data["count"], 1)
            self.assertEqual(res_search.data["results"][0]["node_id"], n1_id)

            res_backlinks = dispatcher.dispatch(
                "brain.backlinks",
                {"node_id": n1_id, "space": "shared"},
                agent_id="root",
            )
            self.assertTrue(res_backlinks.ok, msg=res_backlinks.error)
            self.assertEqual(res_backlinks.data["count"], 1)

            res_rebuild = dispatcher.dispatch("brain.rebuild", {}, agent_id="root")
            self.assertTrue(res_rebuild.ok, msg=res_rebuild.error)
            self.assertGreaterEqual(res_rebuild.data["nodes"], 2)

            res_recent = dispatcher.dispatch("brain.recent", {"space": "shared", "limit": 10}, agent_id="root")
            self.assertTrue(res_recent.ok, msg=res_recent.error)
            self.assertGreaterEqual(res_recent.data["count"], 2)

            res_obs = dispatcher.dispatch("brain.obsidian.status", {}, agent_id="root")
            self.assertTrue(res_obs.ok, msg=res_obs.error)
            self.assertFalse(res_obs.data["connected"])

            # Verify Brain formatters
            formatted_search = format_result(res_search)
            self.assertIn("Architecture Overview", formatted_search)
            self.assertIn("Brain Search", formatted_search)

            formatted_recent = format_result(res_recent)
            self.assertIn("NODE ID", formatted_recent)
            self.assertIn("Architecture Overview", formatted_recent)

            formatted_obs = format_result(res_obs)
            self.assertIn("Obsidian Bridge", formatted_obs)
            self.assertIn("disconnected", formatted_obs)
        finally:
            ctx.close()

    def test_4_daemon_http_endpoints_auth_and_tenant_isolation(self) -> None:
        token = "test-root-token-wavea"

        with _LiveDaemon(self.config, token=token) as daemon:
            # Unauthenticated requests must be rejected with 401
            for path in (
                "/v1/boxes",
                "/v1/brain/search?q=hello",
                "/v1/brain/recent",
                "/v1/brain/obsidian",
            ):
                status, _, _ = daemon.get(path)
                self.assertEqual(status, 401, msg=f"Expected 401 for {path}, got {status}")

            headers = {"X-AIOS-Token": token}

            # Seed one box and one brain note via live daemon kernel context
            ctx = daemon.ctx
            ctx.boxes.create_box(
                box_id="http-box-1",
                name="http-box",
                backend="local",
                start=False,
                caller_agent="root",
            )
            ctx.brain.write_note(
                title="Daemon API Note",
                body="Verifying FastAPI endpoints for Wave A brain retrieval.",
                space="shared",
                agent_id="root",
            )

            # Authenticated root requests must succeed with 200
            st, txt, data = daemon.get("/v1/boxes", headers=headers)
            self.assertEqual(st, 200, msg=txt)
            self.assertEqual(data["count"], 1)
            self.assertEqual(data["boxes"][0]["box_id"], "http-box-1")

            st, txt, data = daemon.get(
                "/v1/brain/search",
                params={"q": "FastAPI endpoints", "space": "shared", "limit": 5},
                headers=headers,
            )
            self.assertEqual(st, 200, msg=txt)
            self.assertGreaterEqual(data["count"], 1)
            self.assertEqual(data["results"][0]["title"], "Daemon API Note")

            st, txt, data = daemon.get(
                "/v1/brain/recent",
                params={"space": "shared", "limit": 5},
                headers=headers,
            )
            self.assertEqual(st, 200, msg=txt)
            self.assertGreaterEqual(data["count"], 1)

            st, txt, data = daemon.get("/v1/brain/obsidian", headers=headers)
            self.assertEqual(st, 200, msg=txt)
            self.assertIn("connected", data)
            self.assertFalse(data["connected"])

            # Non-root agent token scope + tenant isolation check
            ctx.agents.register(agent_id="worker-a", name="Worker A", role="worker")
            ctx.policy.set_policy(AgentPolicy(agent_id="worker-a", capabilities=["box.read", "brain.read"]))
            issued = ctx.auth.issue_token("worker-a", scopes=["box.read"])
            worker_headers = {"X-AIOS-Token": issued["token"]}

            # Allowed box.read sees 0 boxes (tenant isolated from root's box)
            st, txt, data = daemon.get("/v1/boxes", headers=worker_headers)
            self.assertEqual(st, 200, msg=txt)
            self.assertEqual(data["count"], 0)

            # Cross-tenant agent_id filter denied with 403
            st, _, _ = daemon.get("/v1/boxes", params={"agent_id": "root"}, headers=worker_headers)
            self.assertEqual(st, 403)

            # Missing brain.read scope denied with 403
            st, _, _ = daemon.get("/v1/brain/recent", headers=worker_headers)
            self.assertEqual(st, 403)


if __name__ == "__main__":
    unittest.main()
