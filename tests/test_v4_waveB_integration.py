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
        self._thread = threading.Thread(
            target=lambda: asyncio.run(self._server.serve()),
            daemon=True,
        )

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

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
        json_body: Any = None,
    ) -> tuple[int, str, Any]:
        full_path = f"{path}?{urlencode(params)}" if params else path
        req_headers = dict(headers or {})
        body_bytes: Optional[bytes] = None
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5.0)
        try:
            conn.request(method, full_path, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            text = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text) if text.strip() else None
            except ValueError:
                parsed = None
            return resp.status, text, parsed
        finally:
            conn.close()

    def get(
        self,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[int, str, Any]:
        return self.request("GET", path, params=params, headers=headers)

    def post(
        self,
        path: str,
        *,
        json_body: Any = None,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[int, str, Any]:
        return self.request("POST", path, params=params, headers=headers, json_body=json_body)


class TestV4WaveBIntegration(unittest.TestCase):
    """End-to-end integration tests wiring Wave B subsystems into AIOS kernel, CLI, daemon, and formatters."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_v4_waveb_int_")
        self.home_dir = Path(self._tmp.name)
        self.config = AIOSConfig(home_dir=self.home_dir)
        self.config.ensure_dirs()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_1_build_kernel_wires_wave_b_subsystems_and_commands(self) -> None:
        ctx = build_kernel(self.config)
        try:
            self.assertIsNotNone(ctx.apps)
            self.assertIsNotNone(ctx.profiles)
            self.assertIsNotNone(ctx.approval_inbox)
            self.assertIsNotNone(ctx.librarian)
            self.assertIsNotNone(ctx.brain_mcp)
            self.assertIsNotNone(ctx.egress_guard)

            registered = {spec.name for spec in ctx.registry.list_specs()}
            expected_app = {
                "app.catalog",
                "app.install",
                "app.uninstall",
                "app.ls",
                "app.inspect",
                "app.run",
            }
            expected_profile = {
                "profile.ls",
                "profile.show",
                "profile.set",
                "profile.evaluate",
            }
            expected_approval = {
                "approval.inbox",
                "approval.request",
                "approval.decide",
            }
            self.assertTrue(
                expected_app.issubset(registered),
                f"Missing app commands: {expected_app - registered}",
            )
            self.assertTrue(
                expected_profile.issubset(registered),
                f"Missing profile commands: {expected_profile - registered}",
            )
            self.assertTrue(
                expected_approval.issubset(registered),
                f"Missing approval commands: {expected_approval - registered}",
            )
        finally:
            ctx.close()

    def test_2_cli_help_for_app_profile_and_inbox(self) -> None:
        runner = CliRunner()
        env = {**os.environ, "AIOS_HOME": str(self.home_dir), "NO_COLOR": "1"}

        res_app = runner.invoke(cli, ["app", "--help"], env=env)
        self.assertEqual(res_app.exit_code, 0, msg=res_app.output)
        self.assertIn("catalog", res_app.output)
        self.assertIn("install", res_app.output)
        self.assertIn("ls", res_app.output)

        res_profile = runner.invoke(cli, ["profile", "--help"], env=env)
        self.assertEqual(res_profile.exit_code, 0, msg=res_profile.output)
        self.assertIn("ls", res_profile.output)
        self.assertIn("show", res_profile.output)
        self.assertIn("set", res_profile.output)
        self.assertIn("evaluate", res_profile.output)

        res_inbox = runner.invoke(cli, ["inbox", "--help"], env=env)
        self.assertEqual(res_inbox.exit_code, 0, msg=res_inbox.output)
        self.assertIn("ls", res_inbox.output)
        self.assertIn("approve", res_inbox.output)
        self.assertIn("reject", res_inbox.output)

    def test_3_formatters_for_wave_b_commands(self) -> None:
        ctx = build_kernel(self.config)
        try:
            dispatcher = CommandDispatcher(ctx)

            res_cat = dispatcher.dispatch("app.catalog", {}, agent_id="root")
            self.assertTrue(res_cat.ok, msg=res_cat.error)
            formatted_cat = format_result(res_cat)
            self.assertIn("NAME", formatted_cat)
            self.assertIn("INSTALLER", formatted_cat)

            res_ls = dispatcher.dispatch("app.ls", {}, agent_id="root")
            self.assertTrue(res_ls.ok, msg=res_ls.error)
            self.assertIn("no installed apps", format_result(res_ls))

            ctx.profiles.set_profile("root", "worker-fmt", "operator")
            res_prof = dispatcher.dispatch("profile.ls", {}, agent_id="root")
            self.assertTrue(res_prof.ok, msg=res_prof.error)
            formatted_prof = format_result(res_prof)
            self.assertIn("Access Profiles", formatted_prof)
            self.assertIn("worker-fmt", formatted_prof)
            self.assertIn("operator", formatted_prof)

            ctx.approval_inbox.request_boundary_approval(
                agent_id="worker-fmt",
                action="host.mount",
                target="/etc/hosts",
                reason="Test boundary gate",
                tainted=True,
            )
            res_inbox = dispatcher.dispatch("approval.inbox", {}, agent_id="root")
            self.assertTrue(res_inbox.ok, msg=res_inbox.error)
            formatted_inbox = format_result(res_inbox)
            self.assertIn("ITEM ID", formatted_inbox)
            self.assertIn("host.mount", formatted_inbox)
            self.assertIn("worker-fmt", formatted_inbox)
        finally:
            ctx.close()

    def test_4_live_daemon_http_endpoints_auth_scope_and_tenant_isolation(self) -> None:
        token = "test-root-token-waveb"

        with _LiveDaemon(self.config, token=token) as daemon:
            ctx = daemon.ctx
            root_headers = {"X-AIOS-Token": token}

            # Seed a box owned by root and log an egress attempt
            ctx.boxes.create_box(
                box_id="root-box-1",
                name="root-box",
                backend="local",
                start=False,
                caller_agent="root",
            )
            allowed, reason = ctx.egress_guard.evaluate_egress(
                box_id="root-box-1",
                agent_id="root",
                host="api.github.com",
                port=443,
                resolved_ips=["140.82.121.6"],
                network_mode="allowlist",
                allow_lan=False,
                allowlist=["api.github.com"],
            )
            self.assertTrue(allowed, msg=reason)

            # 1. Unauthenticated requests must be rejected with 401
            for path in (
                "/v1/apps/catalog",
                "/v1/apps",
                "/v1/approvals/inbox",
                "/v1/profiles",
                "/v1/boxes/root-box-1/egress",
            ):
                st, _, _ = daemon.get(path)
                self.assertEqual(st, 401, msg=f"Expected 401 for GET {path}, got {st}")

            st, _, _ = daemon.post(
                "/v1/brain/mcp",
                json_body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            self.assertEqual(st, 401, msg=f"Expected 401 for POST /v1/brain/mcp, got {st}")

            st, _, _ = daemon.post(
                "/v1/approvals/decide",
                json_body={"item_id": "bap_fake", "decision": "approve"},
            )
            self.assertEqual(st, 401, msg=f"Expected 401 for POST /v1/approvals/decide, got {st}")

            # 2. GET /v1/apps/catalog & GET /v1/apps
            st, txt, data = daemon.get("/v1/apps/catalog", headers=root_headers)
            self.assertEqual(st, 200, msg=txt)
            self.assertGreaterEqual(data["count"], 1)
            self.assertIsInstance(data["apps"], list)

            st, txt, data = daemon.get("/v1/apps", headers=root_headers)
            self.assertEqual(st, 200, msg=txt)
            self.assertEqual(data["count"], 0)

            # 3. GET /v1/profiles
            st, txt, data = daemon.get("/v1/profiles", headers=root_headers)
            self.assertEqual(st, 200, msg=txt)
            self.assertEqual(data["default_profile"], "autonomous")
            self.assertEqual(len(data["profiles"]), 4)

            # 4. GET /v1/approvals/inbox + POST /v1/approvals/decide
            req_rec = ctx.approval_inbox.request_boundary_approval(
                agent_id="worker-a",
                action="host.mount",
                target="/data/export",
                reason="Export report",
            )
            item_id = req_rec["item_id"]

            st, txt, data = daemon.get(
                "/v1/approvals/inbox",
                params={"source": "boundary"},
                headers=root_headers,
            )
            self.assertEqual(st, 200, msg=txt)
            self.assertEqual(data["count"], 1)
            self.assertEqual(data["items"][0]["item_id"], item_id)

            st, txt, data = daemon.post(
                "/v1/approvals/decide",
                json_body={"item_id": item_id, "decision": "approve", "reason": "Verified"},
                headers=root_headers,
            )
            self.assertEqual(st, 200, msg=txt)
            self.assertEqual(data["status"], "approved")

            # 5. GET /v1/boxes/{box_id}/egress (200 for root, 403 cross-tenant for worker-a)
            st, txt, data = daemon.get("/v1/boxes/root-box-1/egress", headers=root_headers)
            self.assertEqual(st, 200, msg=txt)
            self.assertEqual(data["box_id"], "root-box-1")
            self.assertGreaterEqual(data["count"], 1)
            self.assertEqual(data["logs"][0]["host"], "api.github.com")

            # Register two non-root agents to verify tenant isolation and ACLs
            ctx.agents.register(agent_id="worker-a", name="Worker A", role="worker")
            ctx.agents.register(agent_id="worker-b", name="Worker B", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="worker-a",
                    capabilities=["box.read", "brain.read", "brain.write", "app.read"],
                )
            )
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="worker-b",
                    capabilities=["box.read", "brain.read", "app.read"],
                )
            )

            tok_a = ctx.auth.issue_token(
                "worker-a",
                scopes=["box.read", "brain.read", "brain.write", "profile.read", "approval.read"],
            )["token"]
            tok_b = ctx.auth.issue_token(
                "worker-b",
                scopes=["box.read", "brain.read"],
            )["token"]
            headers_a = {"X-AIOS-Token": tok_a}
            headers_b = {"X-AIOS-Token": tok_b}

            # Cross-tenant box egress access must return 403
            st, _, _ = daemon.get("/v1/boxes/root-box-1/egress", headers=headers_a)
            self.assertEqual(st, 403)

            # Cross-tenant profile filter must return 403
            st, _, _ = daemon.get(
                "/v1/profiles",
                params={"agent_id": "worker-b"},
                headers=headers_a,
            )
            self.assertEqual(st, 403)

            # 6. POST /v1/brain/mcp: tools/list, brain.write, brain.search with tenant ACL
            st, txt, data = daemon.post(
                "/v1/brain/mcp",
                json_body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers=headers_a,
            )
            self.assertEqual(st, 200, msg=txt)
            tool_names = {t["name"] for t in data["result"]["tools"]}
            self.assertIn("brain.search", tool_names)
            self.assertIn("brain.write", tool_names)

            # Configure private Brain space with ACL for worker-a only
            ctx.brain.set_acl(
                space="worker-a-private",
                target_agent_id="worker-a",
                perm="write",
                caller="root",
            )

            # worker-a writes a private note to its own space "worker-a-private"
            st, txt, data = daemon.post(
                "/v1/brain/mcp",
                json_body={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "brain.write",
                        "arguments": {
                            "title": "Worker A Secret Plan",
                            "body": "Confidential quantum flux capacitor blueprint for worker-a.",
                            "space": "worker-a-private",
                        },
                    },
                },
                headers=headers_a,
            )
            self.assertEqual(st, 200, msg=txt)
            self.assertFalse(data["result"]["isError"], msg=data)
            written = json.loads(data["result"]["content"][0]["text"])
            self.assertTrue(written["ok"])
            self.assertEqual(written["data"]["space"], "worker-a-private")

            # worker-a can search and find its own private note
            st, txt, data = daemon.post(
                "/v1/brain/mcp",
                json_body={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "brain.search",
                        "arguments": {
                            "query": "quantum flux capacitor",
                            "limit": 5,
                        },
                    },
                },
                headers=headers_a,
            )
            self.assertEqual(st, 200, msg=txt)
            self.assertFalse(data["result"]["isError"], msg=data)
            search_a = json.loads(data["result"]["content"][0]["text"])
            self.assertGreaterEqual(search_a["data"]["count"], 1)
            self.assertEqual(search_a["data"]["results"][0]["title"], "Worker A Secret Plan")

            # worker-b (brain.read only) cannot call brain.write -> 403 scope denied
            st, _, _ = daemon.post(
                "/v1/brain/mcp",
                json_body={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "brain.write",
                        "arguments": {
                            "title": "Unauthorized",
                            "body": "Should fail scope check.",
                            "space": "shared",
                        },
                    },
                },
                headers=headers_b,
            )
            self.assertEqual(st, 403)

            # worker-b searching globally must NOT see worker-a's private note (tenant ACL)
            st, txt, data = daemon.post(
                "/v1/brain/mcp",
                json_body={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "brain.search",
                        "arguments": {
                            "query": "quantum flux capacitor",
                            "limit": 5,
                        },
                    },
                },
                headers=headers_b,
            )
            self.assertEqual(st, 200, msg=txt)
            self.assertFalse(data["result"]["isError"], msg=data)
            search_b = json.loads(data["result"]["content"][0]["text"])
            self.assertEqual(search_b["data"]["count"], 0)

            # worker-b explicitly targeting worker-a's space must be denied by Brain ACL
            st, txt, data = daemon.post(
                "/v1/brain/mcp",
                json_body={
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "brain.search",
                        "arguments": {
                            "query": "quantum flux capacitor",
                            "space": "worker-a-private",
                        },
                    },
                },
                headers=headers_b,
            )
            self.assertEqual(st, 200, msg=txt)
            self.assertTrue(data["result"]["isError"], msg=data)
            err_b = json.loads(data["result"]["content"][0]["text"])
            self.assertEqual(err_b["error"]["code"], "ERR_POLICY_DENIED")


if __name__ == "__main__":
    unittest.main()
