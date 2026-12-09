# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Wave-4 audit tests for daemon MCP/tool caps, MCP scopes, and dual-app shared_state."""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import secrets
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Optional
from unittest import mock

import uvicorn

from aios.core.config import AIOSConfig
from aios.daemon.server import create_app
from aios.kernel.policy import AgentPolicy


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal HTTPConnection over a Unix domain socket."""

    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class _DualAppHarness:
    """Runs uds_app (on UDS) and http_app (on TCP) with a shared_state dict in one event loop."""

    def __init__(self, config: AIOSConfig, token: str) -> None:
        self.config = config
        self.token = token
        self.port = _find_free_port()
        self.shared_state: dict[str, Any] = {}
        self.uds_app = create_app(
            config=config,
            token=token,
            enable_browser=False,
            shared_state=self.shared_state,
        )
        self.http_app = create_app(
            config=config,
            token=token,
            enable_browser=False,
            shared_state=self.shared_state,
        )
        self._uds_server: Optional[uvicorn.Server] = None
        self._http_server: Optional[uvicorn.Server] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        asyncio.run(self._serve_both())

    async def _serve_both(self) -> None:
        self._loop = asyncio.get_running_loop()
        self.shared_state["stop_event"] = asyncio.Event()
        uds_cfg = uvicorn.Config(
            self.uds_app,
            uds=str(self.config.socket_path),
            log_level="error",
            access_log=False,
            timeout_graceful_shutdown=2.0,
        )
        http_cfg = uvicorn.Config(
            self.http_app,
            host="127.0.0.1",
            port=self.port,
            log_level="error",
            access_log=False,
            timeout_graceful_shutdown=2.0,
        )
        self._uds_server = uvicorn.Server(uds_cfg)
        self._http_server = uvicorn.Server(http_cfg)
        # Start UDS first so uds_app owns ctx and http_app attaches to shared_state
        t_uds = asyncio.create_task(self._uds_server._serve())
        deadline = time.monotonic() + 8.0
        while "ctx" not in self.shared_state and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
        t_http = asyncio.create_task(self._http_server._serve())
        await asyncio.gather(t_uds, t_http)

    def __enter__(self) -> "_DualAppHarness":
        self.config.ensure_dirs()
        self._thread.start()
        deadline = time.monotonic() + 10.0
        uds_ready = False
        http_ready = False
        while time.monotonic() < deadline:
            if not uds_ready and self.config.socket_path.exists():
                try:
                    st, _ = self.uds_request("GET", "/v1/health")
                    if st == 200:
                        uds_ready = True
                except OSError:
                    pass
            if not http_ready:
                try:
                    st, _ = self.http_request("GET", "/v1/health")
                    if st == 200:
                        http_ready = True
                except OSError:
                    pass
            if uds_ready and http_ready:
                return self
            time.sleep(0.03)
        raise RuntimeError("DualAppHarness failed to start within timeout")

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def stop(self) -> None:
        if self._loop is not None:
            def _trigger() -> None:
                stop_ev = self.shared_state.get("stop_event")
                if isinstance(stop_ev, asyncio.Event):
                    stop_ev.set()
                if self._http_server is not None:
                    self._http_server.should_exit = True
                if self._uds_server is not None:
                    self._uds_server.should_exit = True

            try:
                self._loop.call_soon_threadsafe(_trigger)
            except RuntimeError:
                pass
        self._thread.join(timeout=8.0)

    def _do_request(
        self,
        conn: http.client.HTTPConnection,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        json_body: Any = None,
        raw_body: Optional[bytes] = None,
    ) -> tuple[int, Any]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["X-AIOS-Token"] = token
        body = raw_body
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif body is not None:
            headers.setdefault("Content-Type", "application/json")
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else None
            except ValueError:
                parsed = raw
            return resp.status, parsed
        finally:
            conn.close()

    def http_request(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        json_body: Any = None,
        raw_body: Optional[bytes] = None,
    ) -> tuple[int, Any]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10.0)
        return self._do_request(conn, method, path, token=token, json_body=json_body, raw_body=raw_body)

    def uds_request(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        json_body: Any = None,
        raw_body: Optional[bytes] = None,
    ) -> tuple[int, Any]:
        conn = _UnixHTTPConnection(str(self.config.socket_path), timeout=10.0)
        return self._do_request(conn, method, path, token=token, json_body=json_body, raw_body=raw_body)


class TestWave4AuditDaemon(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_w4_audit_")
        self.addCleanup(self._tmp.cleanup)
        self._old_home = os.environ.get("AIOS_HOME")
        os.environ["AIOS_HOME"] = self._tmp.name
        self.config = AIOSConfig(home_dir=Path(self._tmp.name))
        self.root_token = secrets.token_hex(24)

    def tearDown(self) -> None:
        if self._old_home is None:
            os.environ.pop("AIOS_HOME", None)
        else:
            os.environ["AIOS_HOME"] = self._old_home

    def test_mcp_body_cap_batch_cap_and_resource_scopes(self) -> None:
        with _DualAppHarness(self.config, self.root_token) as srv:
            ctx = srv.shared_state["ctx"]
            # Seed a memory entry and an event so resources exist
            ctx.memory.set_kv("ns", "k", {"secret": "value"}, agent_id="root")
            ctx.bus.publish("audit.test", {"ok": True}, agent_id="root")

            # Register a non-root agent with broad policy but narrow token scope ["system.status"]
            ctx.agents.register("scoped_agent", name="Scoped Agent", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="scoped_agent",
                    capabilities=["system.*", "agent.read", "wallet.read", "bus.read", "memory.read"],
                )
            )
            scoped_tok = ctx.auth.issue_token("scoped_agent", scopes=["system.status"])["token"]

            # 1. POST /mcp > 1 MiB -> 413
            oversized = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"' + (b"x" * (1024 * 1024 + 64)) + b'"}}'
            st, _ = srv.http_request("POST", "/mcp", token=self.root_token, raw_body=oversized)
            self.assertEqual(st, 413)

            # 2. POST /mcp batch > 50 -> -32600
            batch_51 = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(51)]
            st, data = srv.http_request("POST", "/mcp", token=self.root_token, json_body=batch_51)
            self.assertEqual(st, 400)
            self.assertIn("error", data)
            self.assertEqual(data["error"]["code"], -32600)

            # Empty batch -> -32600
            st, data = srv.http_request("POST", "/mcp", token=self.root_token, json_body=[])
            self.assertEqual(st, 400)
            self.assertEqual(data["error"]["code"], -32600)

            # 3. Scoped non-root token (scopes=["system.status"]) denied on unauthorized resources/read URIs
            for idx, uri in enumerate(
                (
                    "aios://wallet/accounts",
                    "aios://agents",
                    "aios://memory/ns/k",
                    "aios://events/recent",
                ),
                start=100,
            ):
                st, resp = srv.http_request(
                    "POST",
                    "/mcp",
                    token=scoped_tok,
                    json_body={
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "resources/read",
                        "params": {"uri": uri},
                    },
                )
                self.assertEqual(st, 200, f"Unexpected HTTP status for {uri}")
                self.assertIn("error", resp, f"Expected JSON-RPC error for {uri}, got {resp}")
                self.assertEqual(resp["error"]["code"], -32001, f"Expected -32001 for {uri}, got {resp}")

            # Allowed URI aios://status succeeds for scoped_agent (scope system.status + policy system.*)
            st, ok_resp = srv.http_request(
                "POST",
                "/mcp",
                token=scoped_tok,
                json_body={
                    "jsonrpc": "2.0",
                    "id": 200,
                    "method": "resources/read",
                    "params": {"uri": "aios://status"},
                },
            )
            self.assertEqual(st, 200)
            self.assertIn("result", ok_resp)
            self.assertNotIn("error", ok_resp)

            # resources/list & tools/list for scoped_agent only expose permitted entries
            st, res_list = srv.http_request(
                "POST",
                "/mcp",
                token=scoped_tok,
                json_body={"jsonrpc": "2.0", "id": 201, "method": "resources/list"},
            )
            self.assertEqual(st, 200)
            listed_uris = {r["uri"] for r in res_list["result"]["resources"]}
            self.assertEqual(listed_uris, {"aios://status"})
            self.assertEqual(res_list["result"]["resourceTemplates"], [])

            st, tool_list = srv.http_request(
                "POST",
                "/mcp",
                token=scoped_tok,
                json_body={"jsonrpc": "2.0", "id": 202, "method": "tools/list"},
            )
            self.assertEqual(st, 200)
            listed_tools = {t["name"] for t in tool_list["result"]["tools"]}
            self.assertIn("aios_system_status", listed_tools)
            self.assertNotIn("aios_memory_set", listed_tools)

            # 4. POST /v1/tools/system__status > 1 MiB -> 413
            oversized_tool = b'{"pad":"' + (b"y" * (1024 * 1024 + 64)) + b'"}'
            st, _ = srv.http_request(
                "POST",
                "/v1/tools/system__status",
                token=self.root_token,
                raw_body=oversized_tool,
            )
            self.assertEqual(st, 413)

    def test_dual_app_shared_state_librarian_and_chat_threads(self) -> None:
        stop_calls = 0
        orig_stop = None

        with _DualAppHarness(self.config, self.root_token) as srv:
            # Verify both apps share exact same librarian_scheduler and chat_threads instances
            uds_sched = getattr(srv.uds_app.state, "librarian_scheduler", None)
            http_sched = getattr(srv.http_app.state, "librarian_scheduler", None)
            self.assertIsNotNone(uds_sched)
            self.assertIs(uds_sched, http_sched)
            self.assertIs(uds_sched, srv.shared_state.get("librarian_scheduler"))

            uds_ct = getattr(srv.uds_app.state, "chat_threads", None)
            http_ct = getattr(srv.http_app.state, "chat_threads", None)
            self.assertIsNotNone(uds_ct)
            self.assertIs(uds_ct, http_ct)
            self.assertIs(uds_ct, srv.shared_state.get("chat_threads"))

            # Wrap librarian_scheduler.stop to verify it is called exactly once on owner shutdown
            orig_stop = uds_sched.stop

            def _counting_stop() -> None:
                nonlocal stop_calls
                stop_calls += 1
                orig_stop()

            uds_sched.stop = _counting_stop  # type: ignore[method-assign]

            # GET /v1/settings via http_app sees the shared scheduler as available
            st, settings_before = srv.http_request("GET", "/v1/settings", token=self.root_token)
            self.assertEqual(st, 200)
            self.assertTrue(settings_before["librarian"]["available"])
            self.assertEqual(settings_before["librarian"]["interval_s"], float(uds_sched.interval_s))

            # POST /v1/settings/librarian via http_app updates the shared scheduler
            st, updated = srv.http_request(
                "POST",
                "/v1/settings/librarian",
                token=self.root_token,
                json_body={"interval_s": 42.5, "run_now": False},
            )
            self.assertEqual(st, 200)
            self.assertTrue(updated["ok"])
            self.assertEqual(updated["librarian"]["interval_s"], 42.5)
            self.assertEqual(uds_sched.interval_s, 42.5)

            # GET /v1/settings via uds_app reflects the exact same updated interval_s
            st, uds_settings = srv.uds_request("GET", "/v1/settings", token=self.root_token)
            self.assertEqual(st, 200)
            self.assertTrue(uds_settings["librarian"]["available"])
            self.assertEqual(uds_settings["librarian"]["interval_s"], 42.5)

        # After both apps shut down, librarian_scheduler.stop() was called once by the owner
        self.assertEqual(stop_calls, 1)


if __name__ == "__main__":
    unittest.main()
