from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Iterator, Optional

import uvicorn
from wsproto import ConnectionType, WSConnection
from wsproto.events import (
    AcceptConnection,
    CloseConnection,
    Message,
    RejectConnection,
    Request as WSRequest,
    TextMessage,
)

import aios
from aios.core.config import AIOSConfig
from aios.daemon.server import create_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _FakeUsage:
    def __init__(self, tokens_in: int = 5, tokens_out: int = 4, cost_usd: float = 0.0001) -> None:
        self.tokens_in = tokens_in
        self.tokens_out = tokens_out
        self.total_tokens = tokens_in + tokens_out
        self.cost_usd = cost_usd


class _FakeChunk:
    def __init__(
        self,
        delta_content: str = "",
        delta_tool_calls: Any = None,
        finish_reason: Any = None,
        usage: Any = None,
    ) -> None:
        self.delta_content = delta_content
        self.delta_tool_calls = delta_tool_calls
        self.finish_reason = finish_reason
        self.usage = usage


class _SimpleWSClient:
    """Minimal real WebSocket client built on wsproto + stdlib socket."""

    def __init__(self, host: str, port: int, target: str, headers: Optional[dict[str, str]] = None) -> None:
        self.sock = socket.create_connection((host, port), timeout=5.0)
        self.sock.settimeout(5.0)
        self.ws = WSConnection(ConnectionType.CLIENT)
        extra = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
        req = WSRequest(host=f"{host}:{port}", target=target, extra_headers=extra)
        self.sock.sendall(self.ws.send(req))
        self.accepted = False
        self.close_code: Optional[int] = None
        self.rejected_status: Optional[int] = None
        self._closed = False
        self._partial_text: list[str] = []
        self._buffered_messages: list[str] = []
        self._handshake()

    def _consume_events(self) -> None:
        for ev in self.ws.events():
            if isinstance(ev, AcceptConnection):
                self.accepted = True
            elif isinstance(ev, RejectConnection):
                self.rejected_status = ev.status_code
            elif isinstance(ev, CloseConnection):
                self.close_code = ev.code
                self._closed = True
            elif isinstance(ev, TextMessage):
                self._partial_text.append(ev.data)
                if ev.message_finished:
                    self._buffered_messages.append("".join(self._partial_text))
                    self._partial_text.clear()

    def _handshake(self) -> None:
        while not self.accepted and self.close_code is None and self.rejected_status is None:
            data = self.sock.recv(4096)
            if not data:
                break
            self.ws.receive_data(data)
            self._consume_events()

    def send_text(self, text: str) -> None:
        self.sock.sendall(self.ws.send(Message(data=text)))

    def recv_json(self, timeout_s: float = 5.0) -> Optional[dict[str, Any]]:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self._buffered_messages:
                raw = self._buffered_messages.pop(0)
                return json.loads(raw)
            if self._closed:
                return None
            self.sock.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            self.ws.receive_data(data)
            self._consume_events()
        if self._buffered_messages:
            return json.loads(self._buffered_messages.pop(0))
        return None

    def close(self) -> None:
        try:
            self.sock.sendall(self.ws.send(CloseConnection(code=1000)))
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


class TestPhase3UIUX(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.home_dir = Path(cls._tmp.name) / "aios_home"
        cls.home_dir.mkdir(parents=True, exist_ok=True)
        cls.token = "test-p3-root-token"
        cls.port = _find_free_port()
        cls.app = create_app(AIOSConfig(home_dir=cls.home_dir), token=cls.token, enable_browser=False)

        uv_config = uvicorn.Config(
            cls.app,
            host="127.0.0.1",
            port=cls.port,
            log_level="error",
            ws="wsproto",
        )
        cls.server = uvicorn.Server(uv_config)
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()

        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=1.0)
                conn.request("GET", "/v1/health")
                resp = conn.getresponse()
                resp.read()
                conn.close()
                if resp.status == 200:
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("Uvicorn test server failed to start")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.should_exit = True
        cls.thread.join(timeout=8.0)
        cls._tmp.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10.0)
        req_headers = dict(headers or {})
        raw_body = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw_body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, resp_headers, data

    def test_version_4_0_0_everywhere(self) -> None:
        self.assertEqual(aios.__version__, "5.0.0")
        hdrs = {"X-AIOS-Token": self.token}

        status, _, data = self._request("GET", "/v1/ui/bootstrap", headers=hdrs)
        self.assertEqual(status, 200, data)
        self.assertEqual(json.loads(data)["health"]["version"], "5.0.0")

        status, _, data = self._request(
            "POST",
            "/mcp",
            headers=hdrs,
            body={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(json.loads(data)["result"]["serverInfo"]["version"], "5.0.0")

    def test_pwa_service_worker_and_manifest_routes(self) -> None:
        status, hdrs, data = self._request("GET", "/sw.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", hdrs.get("content-type", "").lower())
        self.assertEqual(hdrs.get("service-worker-allowed"), "/")
        text = data.decode("utf-8")
        self.assertIn("/v1/", text)
        self.assertIn("aios-shell-", text)

        status, hdrs, data = self._request("GET", "/manifest.json")
        self.assertEqual(status, 200)
        mf = json.loads(data)
        self.assertEqual(mf["short_name"], "AIOS")
        self.assertIn("icons", mf)

    def test_pty_websocket_requires_auth(self) -> None:
        ws = _SimpleWSClient("127.0.0.1", self.port, "/v1/ws/pty")
        try:
            self.assertFalse(ws.accepted)
            self.assertTrue(
                ws.rejected_status in (403, 401) or ws.close_code == 4401,
                f"Expected rejection/4401, got status={ws.rejected_status} close={ws.close_code}",
            )
        finally:
            ws.close()

    def test_pty_websocket_authenticated_echo_and_resize(self) -> None:
        ws = _SimpleWSClient(
            "127.0.0.1",
            self.port,
            "/v1/ws/pty",
            headers={"X-AIOS-Token": self.token},
        )
        try:
            self.assertTrue(ws.accepted, f"WS not accepted: status={ws.rejected_status} close={ws.close_code}")
            ready = ws.recv_json(timeout_s=5.0)
            self.assertIsNotNone(ready)
            assert ready is not None
            self.assertEqual(ready["type"], "ready")
            self.assertEqual(ready["mode"], "local")
            pid = int(ready["pid"])
            self.assertGreater(pid, 0)

            ws.send_text(json.dumps({"type": "resize", "cols": 100, "rows": 32}))
            ws.send_text(json.dumps({"type": "input", "data": "echo AIOS_PTY_ECHO_TEST\n"}))

            collected = ""
            for _ in range(30):
                msg = ws.recv_json(timeout_s=3.0)
                if msg is None:
                    break
                if msg.get("type") == "output":
                    collected += msg.get("data", "")
                    if "AIOS_PTY_ECHO_TEST" in collected:
                        break
            self.assertIn("AIOS_PTY_ECHO_TEST", collected)
            ws.send_text(json.dumps({"type": "input", "data": "exit\n"}))
        finally:
            ws.close()

    def test_pty_websocket_large_burst_backpressure_and_clean_exit(self) -> None:
        """Streaming >1.2 MB and exiting immediately must flush all output and emit exit without hanging."""
        ws = _SimpleWSClient(
            "127.0.0.1",
            self.port,
            "/v1/ws/pty",
            headers={"X-AIOS-Token": self.token},
        )
        try:
            self.assertTrue(ws.accepted, f"WS not accepted: status={ws.rejected_status} close={ws.close_code}")
            ready = ws.recv_json(timeout_s=5.0)
            self.assertIsNotNone(ready)
            assert ready is not None
            self.assertEqual(ready["type"], "ready")

            burst_bytes = 1300 * 1024  # > 1.2 MiB (>256 x 4 KiB chunks)
            cmd = (
                f"{sys.executable} -c "
                f"'import sys; sys.stdout.write(\"X\" * {burst_bytes} + \"\\nBURST_DONE\\n\"); sys.stdout.flush()'; "
                "exit 0\n"
            )
            ws.send_text(json.dumps({"type": "input", "data": cmd}))

            total_x = 0
            tail_window = ""
            exit_msg: Optional[dict[str, Any]] = None
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                remaining = max(0.2, deadline - time.monotonic())
                msg = ws.recv_json(timeout_s=min(5.0, remaining))
                if msg is None:
                    break
                mtype = msg.get("type")
                if mtype == "output":
                    chunk = str(msg.get("data", ""))
                    total_x += chunk.count("X")
                    tail_window = (tail_window + chunk)[-256:]
                elif mtype == "exit":
                    exit_msg = msg
                    break

            self.assertIsNotNone(exit_msg, "PTY WebSocket hung or closed without emitting exit event after >1.2 MB burst")
            assert exit_msg is not None
            self.assertEqual(exit_msg.get("exit_code"), 0)
            self.assertGreaterEqual(total_x, burst_bytes, f"Expected >= {burst_bytes} burst bytes, got {total_x}")
            self.assertIn("BURST_DONE", tail_window)
        finally:
            ws.close()

    def test_sse_chat_completions_streaming(self) -> None:
        ctx = self.app.state.ctx
        orig_chat = ctx.router.chat

        def _fake_stream_chat(**kwargs: Any) -> Iterator[_FakeChunk]:
            self.assertTrue(kwargs.get("stream"))
            yield _FakeChunk(delta_content="Hello ")
            yield _FakeChunk(delta_content="AIOS ")
            yield _FakeChunk(delta_content="v4!", finish_reason="stop", usage=_FakeUsage())

        ctx.router.chat = _fake_stream_chat  # type: ignore[method-assign]
        try:
            status, hdrs, data = self._request(
                "POST",
                "/v1/chat/completions",
                headers={"X-AIOS-Token": self.token},
                body={
                    "messages": [{"role": "user", "content": "Say hello"}],
                    "stream": True,
                },
            )
        finally:
            ctx.router.chat = orig_chat  # type: ignore[method-assign]

        self.assertEqual(status, 200, data)
        self.assertIn("text/event-stream", hdrs.get("content-type", "").lower())
        lines = [l for l in data.decode("utf-8").splitlines() if l.strip()]
        data_lines = [l[5:].strip() for l in lines if l.startswith("data:")]
        self.assertGreaterEqual(len(data_lines), 4)
        self.assertEqual(data_lines[-1], "[DONE]")

        tokens = []
        for raw in data_lines[:-1]:
            evt = json.loads(raw)
            delta = evt["choices"][0]["delta"]
            if "content" in delta:
                tokens.append(delta["content"])
        self.assertEqual("".join(tokens), "Hello AIOS v4!")

    def test_settings_and_librarian_api_wiring(self) -> None:
        hdrs = {"X-AIOS-Token": self.token}
        status, _, data = self._request("GET", "/v1/settings", headers=hdrs)
        self.assertEqual(status, 200, data)
        body = json.loads(data)
        self.assertEqual(body["version"], "5.0.0")
        for key in ("daemon", "brain", "librarian", "providers", "security"):
            self.assertIn(key, body)

        status, _, data = self._request(
            "POST",
            "/v1/settings/librarian",
            headers=hdrs,
            body={"interval_s": 120, "run_now": True},
        )
        self.assertEqual(status, 200, data)
        upd_body = json.loads(data)
        self.assertTrue(upd_body["ok"])
        self.assertEqual(upd_body["librarian"]["interval_s"], 120.0)
        self.assertGreaterEqual(upd_body["librarian"]["runs"], 1)

    def test_wallet_and_policy_rpc_wiring(self) -> None:
        hdrs = {"X-AIOS-Token": self.token}
        status, _, data = self._request(
            "POST",
            "/v1/rpc",
            headers=hdrs,
            body={"command": "wallet.status", "args": {}, "agent_id": "root"},
        )
        self.assertEqual(status, 200, data)
        self.assertTrue(json.loads(data)["ok"])

        status, _, data = self._request(
            "POST",
            "/v1/rpc",
            headers=hdrs,
            body={"command": "policy.get", "args": {"agent_id": "root"}, "agent_id": "root"},
        )
        self.assertEqual(status, 200, data)
        self.assertTrue(json.loads(data)["ok"])

        status, _, data = self._request("GET", "/v1/usage", headers=hdrs)
        self.assertEqual(status, 200, data)

    def _create_non_root_agent_token(self, agent_id: str, scopes: list[str]) -> str:
        ctx = self.app.state.ctx
        try:
            ctx.agents.get(agent_id)
        except Exception:
            ctx.agents.register(agent_id=agent_id, name=agent_id, role="worker")
        issued = ctx.auth.issue_token(agent_id, scopes=scopes)
        return str(issued["token"])

    def _create_session_cookie(self, raw_token: str) -> str:
        status, hdrs, data = self._request(
            "POST",
            "/v1/auth/session",
            body={"token": raw_token},
        )
        self.assertEqual(status, 200, data)
        set_cookie = hdrs.get("set-cookie", "")
        cookie_pair = set_cookie.split(";", 1)[0].strip()
        self.assertTrue(cookie_pair.startswith("aios_session="), set_cookie)
        return cookie_pair

    def test_security_non_root_host_pty_rejected(self) -> None:
        ag_tok = self._create_non_root_agent_token("ag-pty-nonroot", scopes=["*"])
        ws = _SimpleWSClient(
            "127.0.0.1",
            self.port,
            "/v1/ws/pty",
            headers={"Authorization": f"Bearer {ag_tok}"},
        )
        try:
            self.assertFalse(ws.accepted)
            self.assertTrue(
                ws.rejected_status in (403, 401) or ws.close_code == 4403,
                f"Expected 4403/403 for non-root host PTY, got status={ws.rejected_status} close={ws.close_code}",
            )
        finally:
            ws.close()

    def test_security_ws_cookie_origin_null_and_missing_rejected(self) -> None:
        cookie = self._create_session_cookie(self.token)

        # Origin: null must be rejected
        ws_null = _SimpleWSClient(
            "127.0.0.1",
            self.port,
            "/v1/ws/pty",
            headers={"Cookie": cookie, "Origin": "null"},
        )
        try:
            self.assertFalse(ws_null.accepted)
            self.assertTrue(
                ws_null.rejected_status in (401, 403) or ws_null.close_code == 4401,
                f"Expected rejection for Origin: null, got status={ws_null.rejected_status} close={ws_null.close_code}",
            )
        finally:
            ws_null.close()

        # Missing Origin must be rejected for cookie-authenticated WebSocket
        ws_missing = _SimpleWSClient(
            "127.0.0.1",
            self.port,
            "/v1/ws/pty",
            headers={"Cookie": cookie},
        )
        try:
            self.assertFalse(ws_missing.accepted)
            self.assertTrue(
                ws_missing.rejected_status in (401, 403) or ws_missing.close_code == 4401,
                f"Expected rejection for missing Origin, got status={ws_missing.rejected_status} close={ws_missing.close_code}",
            )
        finally:
            ws_missing.close()

        # Matching same-origin http://127.0.0.1:<port> must succeed
        ws_ok = _SimpleWSClient(
            "127.0.0.1",
            self.port,
            "/v1/ws/pty",
            headers={"Cookie": cookie, "Origin": f"http://127.0.0.1:{self.port}"},
        )
        try:
            self.assertTrue(ws_ok.accepted, f"Expected same-origin cookie WS accept, got {ws_ok.rejected_status}/{ws_ok.close_code}")
            ready = ws_ok.recv_json(timeout_s=5.0)
            self.assertIsNotNone(ready)
            assert ready is not None
            self.assertEqual(ready["type"], "ready")
            ws_ok.send_text(json.dumps({"type": "input", "data": "exit\n"}))
        finally:
            ws_ok.close()

    def test_security_ws_query_token_rejected_bearer_accepted(self) -> None:
        ws_q = _SimpleWSClient(
            "127.0.0.1",
            self.port,
            f"/v1/ws/pty?token={self.token}",
        )
        try:
            self.assertFalse(ws_q.accepted)
            self.assertTrue(
                ws_q.rejected_status in (401, 403) or ws_q.close_code == 4401,
                f"Expected rejection for ?token= auth, got status={ws_q.rejected_status} close={ws_q.close_code}",
            )
        finally:
            ws_q.close()

        old_secret = os.environ.get("OPENAI_API_KEY")
        os.environ["OPENAI_API_KEY"] = "sk-test-must-not-leak"
        ws_bearer = _SimpleWSClient(
            "127.0.0.1",
            self.port,
            "/v1/ws/pty",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        try:
            self.assertTrue(ws_bearer.accepted)
            ready = ws_bearer.recv_json(timeout_s=5.0)
            self.assertIsNotNone(ready)
            assert ready is not None
            self.assertEqual(ready["type"], "ready")
            # Verify invalid resize payload does not crash session and host API key is not leaked
            ws_bearer.send_text(json.dumps({"type": "resize", "rows": "bad", "cols": None}))
            ws_bearer.send_text(json.dumps({"type": "input", "data": "echo LEAK_CHECK:${OPENAI_API_KEY:-NONE}\n"}))
            collected = ""
            for _ in range(30):
                msg = ws_bearer.recv_json(timeout_s=3.0)
                if msg is None:
                    break
                if msg.get("type") == "output":
                    collected += msg.get("data", "")
                    if "LEAK_CHECK:NONE" in collected:
                        break
            self.assertIn("LEAK_CHECK:NONE", collected)
            self.assertNotIn("sk-test-must-not-leak", collected)
            ws_bearer.send_text(json.dumps({"type": "input", "data": "exit\n"}))
        finally:
            ws_bearer.close()
            if old_secret is None:
                os.environ.pop("OPENAI_API_KEY", None)
            else:
                os.environ["OPENAI_API_KEY"] = old_secret

    def test_security_non_root_librarian_settings_rejected(self) -> None:
        ag_tok = self._create_non_root_agent_token("ag-lib-writer", scopes=["brain.write", "brain.read"])
        status, _, data = self._request(
            "POST",
            "/v1/settings/librarian",
            headers={"Authorization": f"Bearer {ag_tok}"},
            body={"interval_s": 60, "run_now": False},
        )
        self.assertEqual(status, 403, data)

    def test_security_non_root_get_settings_omits_paths_and_gates_slices(self) -> None:
        ag_tok = self._create_non_root_agent_token("ag-settings-min", scopes=["bus.read"])
        status, _, data = self._request(
            "GET",
            "/v1/settings",
            headers={"Authorization": f"Bearer {ag_tok}"},
        )
        self.assertEqual(status, 200, data)
        body = json.loads(data)
        self.assertNotIn("home_dir", body["daemon"])
        self.assertNotIn("vault_dir", body["brain"])
        self.assertFalse(body["brain"].get("authorized", True))
        self.assertFalse(body["librarian"].get("authorized", True))
        self.assertEqual(body["providers"]["items"], [])
        self.assertEqual(body["security"]["profiles"], [])

    def test_security_pty_container_ref_validation_and_fail_closed(self) -> None:
        from aios.daemon.server import _is_valid_container_ref

        self.assertTrue(_is_valid_container_ref("aios-box_1.2"))
        self.assertTrue(_is_valid_container_ref("a1b2c3d4e5f6"))
        self.assertFalse(_is_valid_container_ref(""))
        self.assertFalse(_is_valid_container_ref("-bad-leading-dash"))
        self.assertFalse(_is_valid_container_ref("box;rm -rf /"))
        self.assertFalse(_is_valid_container_ref("box$(id)"))
        self.assertFalse(_is_valid_container_ref("a" * 129))

        # Mock a running container box with an invalid container_ref and verify fail-closed (no host shell fallback)
        ctx = self.app.state.ctx
        orig_boxes = ctx.boxes

        class _FakeBoxes:
            def inspect_box(self, box_id: str, caller_agent: str = "root") -> dict[str, Any]:
                return {
                    "box_id": box_id,
                    "status": "running",
                    "backend": "docker",
                    "isolation_level": "container",
                    "meta": {"container_id": "--privileged;sh"},
                }

        ctx.boxes = _FakeBoxes()  # type: ignore[assignment]
        try:
            ws = _SimpleWSClient(
                "127.0.0.1",
                self.port,
                "/v1/boxes/box-bad-ref/pty",
                headers={"Authorization": f"Bearer {self.token}"},
            )
            try:
                self.assertFalse(ws.accepted)
                self.assertTrue(
                    ws.rejected_status in (403, 409) or ws.close_code == 4409,
                    f"Expected fail-closed 4409 for invalid container_ref, got status={ws.rejected_status} close={ws.close_code}",
                )
            finally:
                ws.close()
        finally:
            ctx.boxes = orig_boxes


if __name__ == "__main__":
    unittest.main()
