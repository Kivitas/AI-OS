# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Wave 4 security audit remediation tests (Carbon 1.1, 1.2 MCP, and 2.2)."""

from __future__ import annotations

import asyncio
import http.client
import json
import secrets
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Optional

import uvicorn

from aios.core.backup import _detect_db_schema_version
from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode, PolicyDeniedError
from aios.daemon.server import create_app
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy
from aios.mcp.server import MCPServer


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LiveServerHarness:
    """Runs the real FastAPI daemon app on a localhost port via uvicorn."""

    def __init__(self, app: Any, host: str = "127.0.0.1") -> None:
        self.app = app
        self.host = host
        self.port = _find_free_port()
        self._server: Optional[uvicorn.Server] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        cfg = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            log_level="error",
            lifespan="on",
        )
        self._server = uvicorn.Server(cfg)
        self._thread = threading.Thread(
            target=lambda: asyncio.run(self._server.serve()),  # type: ignore[union-attr]
            daemon=True,
        )
        self._thread.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if getattr(self._server, "started", False):
                return
            time.sleep(0.05)
        raise RuntimeError("Live test server failed to start within 10s")

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def request_json(
        self,
        method: str,
        path: str,
        *,
        headers: Optional[dict[str, str]] = None,
        payload: Optional[dict[str, Any]] = None,
    ) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        try:
            req_headers = dict(headers or {})
            body: Optional[bytes] = None
            if payload is not None:
                body = json.dumps(payload).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw) if raw.strip() else {}
            return resp.status, parsed
        finally:
            conn.close()


class TestWave4AuditSec(unittest.TestCase):
    """Verify Carbon 1.1 (/v1/shell/exec), 1.2 (MCP aios://status), and 2.2 (/v1/settings & backup)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home_dir = Path(self._tmp.name)
        self.config = AIOSConfig.from_env(str(self.home_dir))
        self.root_token = f"aios_root_{secrets.token_hex(16)}"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_shell_exec_blocks_privilege_escalation_and_scope_bypass(self) -> None:
        app = create_app(self.config, token=self.root_token, enable_browser=False)
        srv = _LiveServerHarness(app)
        srv.start()
        try:
            ctx = app.state.ctx
            # Create restricted non-root agent with only system.status token scope.
            ctx.agents.register(agent_id="bot1", name="Bot One", role="worker")
            minted = ctx.auth.issue_token(
                agent_id="bot1",
                scopes=["system.status"],
            )
            bot_headers = {"X-AIOS-Token": minted["token"]}

            # Positive controls: allowed by scope
            st, ok_status = srv.request_json(
                "POST",
                "/v1/shell/exec",
                headers=bot_headers,
                payload={"line": "status", "as_json": True},
            )
            self.assertEqual(st, 200)
            self.assertTrue(ok_status["ok"], ok_status)

            st, ok_tool = srv.request_json(
                "POST",
                "/v1/shell/exec",
                headers=bot_headers,
                payload={"line": "tools call aios_system_status", "as_json": True},
            )
            self.assertEqual(st, 200)
            self.assertTrue(ok_tool["ok"], ok_tool)

            # tools schema must only expose tools allowed by principal scope/policy
            st, schema_body = srv.request_json(
                "POST",
                "/v1/shell/exec",
                headers=bot_headers,
                payload={"line": "tools schema --format raw", "as_json": False},
            )
            self.assertEqual(st, 200)
            self.assertTrue(schema_body["ok"], schema_body)
            exported = json.loads(schema_body["output"])
            exported_names = {item["name"] for item in exported}
            self.assertIn("system.status", exported_names)
            self.assertNotIn("policy.set", exported_names)
            self.assertNotIn("wallet.unlock", exported_names)
            self.assertNotIn("agent.create", exported_names)

            pwn_target = self.home_dir / "pwn_service_file"
            denied_lines = [
                'tools call aios_policy_set -a root --args \'{"agent_id":"bot1","capability":"*","effect":"allow"}\'',
                'tools call aios_policy_set --args \'{"agent_id":"bot1","capability":"*","effect":"allow"}\'',
                "doctor -a root",
                "doctor",
                f"service-file --output {pwn_target}",
                "completion bash --install",
                "--standalone status",
                f"--home {self.home_dir} status",
                f"--token {self.root_token} status",
                "-a root status",
                "up",
                "backup verify /tmp/x",
            ]
            for line in denied_lines:
                st, data = srv.request_json(
                    "POST",
                    "/v1/shell/exec",
                    headers=bot_headers,
                    payload={"line": line, "as_json": True},
                )
                self.assertEqual(st, 200, f"Unexpected HTTP status for line: {line}")
                self.assertFalse(data["ok"], f"Expected denial for line '{line}', got: {data}")
                self.assertNotEqual(data["exit_code"], 0, f"Expected non-zero exit_code for '{line}'")
                self.assertEqual(
                    data["exit_code"],
                    int(ExitCode.ERR_POLICY_DENIED),
                    f"Expected ERR_POLICY_DENIED for '{line}', got: {data}",
                )
                self.assertIn("ERR_POLICY_DENIED", data["output"], f"Missing ERR_POLICY_DENIED in '{line}': {data}")

            self.assertFalse(pwn_target.exists(), "service-file must not have written output file")
        finally:
            srv.stop()

    def test_settings_brain_notes_vault_dir_and_active_profile(self) -> None:
        app = create_app(self.config, token=self.root_token, enable_browser=False)
        srv = _LiveServerHarness(app)
        srv.start()
        try:
            ctx = app.state.ctx
            root_headers = {"X-AIOS-Token": self.root_token}

            # Write a Brain note via RPC
            st, write_body = srv.request_json(
                "POST",
                "/v1/rpc",
                headers=root_headers,
                payload={
                    "command": "brain.write",
                    "args": {
                        "space": "shared",
                        "title": "Audit Test Note",
                        "body": "Verifying brain_nodes count and vault_dir in /v1/settings.",
                    },
                },
            )
            self.assertEqual(st, 200)
            self.assertTrue(write_body["ok"], write_body)

            # Root /v1/settings
            st, body = srv.request_json("GET", "/v1/settings", headers=root_headers)
            self.assertEqual(st, 200)
            self.assertTrue(body["brain"]["available"])
            self.assertGreaterEqual(body["brain"]["notes_count"], 1)
            self.assertTrue(body["brain"].get("vault_dir"))
            self.assertEqual(body["brain"]["vault_dir"], str(ctx.brain.vault.active_root))
            self.assertIsInstance(body["brain"]["obsidian"].get("connected"), bool)
            self.assertNotEqual(body["security"]["active_profile"], "balanced")
            self.assertIn(body["security"]["active_profile"], {"root", "autonomous"})

            # Non-root /v1/settings with profile.read + brain.read gets default "autonomous" and scrubbed paths
            ctx.agents.register(agent_id="reader1", name="Reader One", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="reader1",
                    capabilities=["profile.read", "brain.read"],
                )
            )
            reader_tok = ctx.auth.issue_token(
                agent_id="reader1",
                scopes=["profile.ls", "profile.show", "profile.read", "brain.obsidian.status", "brain.read"],
            )["token"]
            st, nr_body = srv.request_json("GET", "/v1/settings", headers={"X-AIOS-Token": reader_tok})
            self.assertEqual(st, 200)
            self.assertEqual(nr_body["security"]["active_profile"], "autonomous")
            self.assertNotIn("vault_dir", nr_body["brain"])
            self.assertNotIn("local_vault_root", nr_body["brain"]["obsidian"])
            self.assertNotIn("active_vault_root", nr_body["brain"]["obsidian"])

            # Verify fallback when profile.show is absent returns "autonomous" (not "balanced")
            orig_spec = ctx.registry._specs.pop("profile.show", None)
            try:
                st, fallback_body = srv.request_json("GET", "/v1/settings", headers=root_headers)
                self.assertEqual(st, 200)
                self.assertEqual(fallback_body["security"]["active_profile"], "autonomous")
            finally:
                if orig_spec is not None:
                    ctx.registry._specs["profile.show"] = orig_spec
        finally:
            srv.stop()

    def test_backup_detect_schema_version_uses_brain_nodes(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE brain_nodes (node_id TEXT PRIMARY KEY)")
            self.assertEqual(_detect_db_schema_version(conn), "4.0")
        finally:
            conn.close()

    def test_mcp_status_resource_enforces_system_read_policy(self) -> None:
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            dispatcher = CommandDispatcher(ctx)
            server = MCPServer(ctx, dispatcher)

            # Root is always allowed
            root_res = server._read_resource("aios://status", "root")
            self.assertIn("contents", root_res)

            # Non-root without system.read is denied
            ctx.agents.register(agent_id="mcp_bot", name="MCP Bot", role="worker")
            with self.assertRaises(PolicyDeniedError):
                server._read_resource("aios://status", "mcp_bot")

            # Non-root with system.read is allowed
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="mcp_bot",
                    capabilities=["system.read"],
                )
            )
            allowed_res = server._read_resource("aios://status", "mcp_bot")
            self.assertIn("contents", allowed_res)
            payload = json.loads(allowed_res["contents"][0]["text"])
            self.assertIn("version", payload)
        finally:
            ctx.close()


if __name__ == "__main__":
    unittest.main()
