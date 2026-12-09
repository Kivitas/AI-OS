# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Playwright E2E tests for Wave 4 UI fixes (Batch B2: Carbon 3.1 + 3.2)."""

from __future__ import annotations

import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

import uvicorn
from playwright.sync_api import sync_playwright

from aios.core.config import AIOSConfig
from aios.daemon.server import create_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _MockOpenAIServer:
    """Minimal loopback OpenAI-compatible HTTP + SSE server for deterministic chat E2E."""

    def __init__(self, reply_text: str = "SSE_STREAM_OK") -> None:
        self.reply_text = reply_text
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()

        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.rstrip("/").endswith("/models"):
                    body = json.dumps(
                        {
                            "object": "list",
                            "data": [{"id": "gpt-4o", "object": "model", "owned_by": "mock"}],
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b"{}"
                req_json = json.loads(raw.decode("utf-8"))
                with parent._lock:
                    parent.requests.append(req_json)

                if req_json.get("stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    evt = {
                        "id": "chatcmpl-w4",
                        "object": "chat.completion.chunk",
                        "model": "gpt-4o",
                        "choices": [
                            {"index": 0, "delta": {"content": parent.reply_text}, "finish_reason": "stop"}
                        ],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                    }
                    self.wfile.write(f"data: {json.dumps(evt)}\n\n".encode("utf-8"))
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                    return

                body = json.dumps(
                    {
                        "id": "chatcmpl-w4",
                        "object": "chat.completion",
                        "model": "gpt-4o",
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": parent.reply_text},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}/v1"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


class TestWave4UIFixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="aios_w4_ui_")
        cls.home_dir = Path(cls._tmp.name) / "aios_home"
        cls.home_dir.mkdir(parents=True, exist_ok=True)
        cls.token = "wave4-ui-root-token"

        cls.mock_openai = _MockOpenAIServer("SSE_STREAM_REPLY_OK")
        cls.mock_openai.start()

        cls.app = create_app(
            AIOSConfig(home_dir=cls.home_dir),
            token=cls.token,
            enable_browser=False,
        )

        last_err: Optional[Exception] = None
        for _ in range(5):
            cls.port = _find_free_port()
            uv_config = uvicorn.Config(
                cls.app,
                host="127.0.0.1",
                port=cls.port,
                log_level="error",
                access_log=False,
                ws="wsproto",
            )
            cls.server = uvicorn.Server(uv_config)
            cls.thread = threading.Thread(target=cls.server.run, daemon=True)
            cls.thread.start()

            deadline = time.monotonic() + 10.0
            started = False
            while time.monotonic() < deadline:
                if not cls.thread.is_alive():
                    break
                try:
                    st, _, _ = cls._http_request_cls("GET", "/v1/health")
                    if st == 200:
                        started = True
                        break
                except OSError:
                    time.sleep(0.05)
            if started:
                break
            cls.server.should_exit = True
            cls.thread.join(timeout=2.0)
            last_err = RuntimeError(f"Failed binding port {cls.port}")
        else:
            cls.mock_openai.stop()
            cls._tmp.cleanup()
            raise RuntimeError(f"Uvicorn server failed to start: {last_err}")

        ctx = cls.app.state.ctx
        ctx.providers.add_provider(
            "openai",
            kind="openai_compat",
            base_url=cls.mock_openai.base_url,
            api_key="sk-w4-mock",
        )
        ctx.providers.sync_models("openai")
        ctx.router.set_profile("root", default_model="openai:gpt-4o")

        # Register a second agent for agent-switching and cross-agent thread tests
        try:
            ctx.agents.get("worker-b")
        except Exception:
            ctx.agents.register(agent_id="worker-b", name="Worker B", role="worker")

        # Seed a Brain note for citation verification
        ctx.brain.write_note(
            title="Wave4 Kernel Spec",
            body="Kernel routing tiers and tool-enabled chat specification.",
            space="global",
            kind="note",
            tags=["wave4"],
            agent_id="root",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.should_exit = True
        cls.thread.join(timeout=8.0)
        try:
            cls.app.state.ctx.close()
        except Exception:
            pass
        try:
            cls.mock_openai.stop()
        except Exception:
            pass
        cls._tmp.cleanup()

    @classmethod
    def _http_request_cls(
        cls,
        method: str,
        path: str,
        token: Optional[str] = None,
        body: Optional[dict[str, Any]] = None,
    ) -> tuple[int, dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=15.0)
        try:
            headers: dict[str, str] = {}
            raw_body: Optional[bytes] = None
            if token:
                headers["X-AIOS-Token"] = token
            if body is not None:
                headers["Content-Type"] = "application/json"
                raw_body = json.dumps(body).encode("utf-8")
            conn.request(method, path, body=raw_body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
        finally:
            conn.close()

    def _mint_auth_url(self) -> str:
        st, _, raw = self._http_request_cls("POST", "/v1/auth/ticket", token=self.token, body={})
        self.assertEqual(st, 200, raw)
        code = json.loads(raw)["code"]
        return f"http://127.0.0.1:{self.port}/v1/auth/exchange?code={code}"

    def test_routing_tiers_and_default_tier_init(self) -> None:
        auth_url = self._mint_auth_url()
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            try:
                page.goto(auth_url, wait_until="networkidle", timeout=20000)
                page.locator("#home-model-picker").wait_for(state="visible", timeout=10000)

                tier_values = page.evaluate(
                    """() => Array.from(
                        document.querySelectorAll('#home-model-picker optgroup[label="Routing Tiers"] option')
                    ).map(o => o.value)"""
                )
                self.assertEqual(
                    tier_values,
                    ["tier:auto", "tier:planner", "tier:coder", "tier:fast", "tier:vision"],
                )
                self.assertEqual(page.locator("#home-model-picker").input_value(), "tier:auto")

                # Prefixed defaultTier in localStorage
                page.evaluate("() => localStorage.setItem('aios.ui.defaultTier', 'tier:coder')")
                page.reload(wait_until="networkidle", timeout=20000)
                page.locator("#home-model-picker").wait_for(state="visible", timeout=10000)
                self.assertEqual(page.locator("#home-model-picker").input_value(), "tier:coder")

                # Unprefixed defaultTier in localStorage
                page.evaluate("() => localStorage.setItem('aios.ui.defaultTier', 'planner')")
                page.reload(wait_until="networkidle", timeout=20000)
                page.locator("#home-model-picker").wait_for(state="visible", timeout=10000)
                self.assertEqual(page.locator("#home-model-picker").input_value(), "tier:planner")

                # Invalid defaultTier falls back to tier:auto
                page.evaluate("() => localStorage.setItem('aios.ui.defaultTier', 'tier:balanced')")
                page.reload(wait_until="networkidle", timeout=20000)
                page.locator("#home-model-picker").wait_for(state="visible", timeout=10000)
                self.assertEqual(page.locator("#home-model-picker").input_value(), "tier:auto")
            finally:
                browser.close()

    def test_tools_toggle_and_active_run_id_reset(self) -> None:
        # Create a thread owned by worker-b with a persisted run_id to test cross-agent switch
        st, _, raw = self._http_request_cls(
            "POST",
            "/v1/chat/threads",
            token=self.token,
            body={"title": "Worker B Thread", "agent_id": "worker-b"},
        )
        self.assertIn(st, (200, 201), raw)
        worker_thread_id = json.loads(raw)["thread"]["thread_id"]
        st, _, raw = self._http_request_cls(
            "POST",
            f"/v1/chat/threads/{worker_thread_id}/messages",
            token=self.token,
            body={
                "role": "assistant",
                "content": "Worker B previous reply",
                "run_id": "run_worker_b_999999",
            },
        )
        self.assertIn(st, (200, 201), raw)

        auth_url = self._mint_auth_url()
        rpc_calls: list[dict[str, Any]] = []
        sse_calls: list[dict[str, Any]] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()

            def _handle_rpc(route: Any) -> None:
                req = route.request
                body = json.loads(req.post_data or "{}")
                if body.get("command") == "runtime.chat":
                    rpc_calls.append(body)
                    run_idx = len(rpc_calls)
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "ok": True,
                                "exit_code": 0,
                                "data": {
                                    "run_id": f"run_tools_chat_{run_idx:04d}",
                                    "reply": f"TOOLS_CHAT_REPLY_{run_idx}",
                                    "model": "openai:gpt-4o",
                                    "tool_calls": [
                                        {
                                            "tool_name": "system.status",
                                            "kind": "tool",
                                            "tool_args": {},
                                            "tool_result": {"ok": True},
                                            "duration_ms": 12,
                                        }
                                    ],
                                    "recalled_notes": [
                                        {
                                            "node_id": "note_w4",
                                            "title": "Wave4 Kernel Spec",
                                            "space": "global",
                                        }
                                    ],
                                },
                            }
                        ),
                    )
                    return
                route.continue_()

            def _track_sse(route: Any) -> None:
                sse_calls.append(json.loads(route.request.post_data or "{}"))
                route.continue_()

            page.route("**/v1/rpc", _handle_rpc)
            page.route("**/v1/chat/completions", _track_sse)

            try:
                page.goto(auth_url, wait_until="networkidle", timeout=20000)
                page.locator("#home-composer-input").wait_for(state="visible", timeout=10000)

                # Start from a clean thread for root
                page.locator("#home-new-chat-btn").click()
                page.wait_for_timeout(300)

                tools_toggle = page.locator("#home-tools-toggle")
                tools_toggle.wait_for(state="visible", timeout=10000)
                self.assertFalse(tools_toggle.is_checked())

                # 1) Default Chat mode (Tools OFF) -> streams via /v1/chat/completions
                page.locator("#home-composer-input").fill("Hello SSE stream")
                page.locator("#home-composer-input").press("Enter")
                page.locator(".chat-turn-assistant", has_text="SSE_STREAM_REPLY_OK").first.wait_for(
                    state="visible", timeout=15000
                )
                self.assertEqual(len(sse_calls), 1)
                self.assertEqual(len(rpc_calls), 0)

                # 2) Toggle Tools ON -> routes directly through ctx.rpc('runtime.chat', ...)
                tools_toggle.check()
                self.assertTrue(tools_toggle.is_checked())

                page.locator("#home-composer-input").fill("Run tool status check")
                page.locator("#home-composer-input").press("Enter")
                page.locator(".chat-turn-assistant", has_text="TOOLS_CHAT_REPLY_1").first.wait_for(
                    state="visible", timeout=15000
                )
                self.assertEqual(len(sse_calls), 1)  # Did NOT hit SSE
                self.assertEqual(len(rpc_calls), 1)
                self.assertNotIn("run_id", rpc_calls[0].get("args", {}))

                # Tool-call card + recalled note citation + run badge rendered
                page.locator(".tool-call-card", has_text="system.status").first.wait_for(
                    state="visible", timeout=10000
                )
                page.locator(".brain-citation-chip", has_text="Wave4 Kernel Spec").first.wait_for(
                    state="visible", timeout=10000
                )
                run_badge = page.locator(".home-chat-topbar-left .badge", has_text="run ")
                run_badge.wait_for(state="visible", timeout=10000)

                # 3a) Switching #home-agent-picker clears activeRunId immediately
                page.select_option("#home-agent-picker", "worker-b")
                self.assertEqual(run_badge.count(), 0)

                # Next runtime.chat should NOT pass the old run_id
                page.locator("#home-composer-input").fill("Follow up as worker-b")
                page.locator("#home-composer-input").press("Enter")
                page.locator(".chat-turn-assistant", has_text="TOOLS_CHAT_REPLY_2").first.wait_for(
                    state="visible", timeout=15000
                )
                self.assertEqual(len(rpc_calls), 2)
                self.assertNotIn("run_id", rpc_calls[1].get("args", {}))
                run_badge.wait_for(state="visible", timeout=10000)

                # 3b) Creating a new thread clears activeRunId
                page.locator("#home-new-chat-btn").click()
                page.wait_for_function(
                    "() => !document.querySelector('.home-chat-topbar-left .badge')",
                    timeout=10000,
                )
                self.assertEqual(run_badge.count(), 0)

                # 3c) Switch back to root, then open Worker B's thread -> activeRunId must stay cleared
                page.select_option("#home-agent-picker", "root")
                worker_btn = page.locator(f'[data-thread-id="{worker_thread_id}"]')
                worker_btn.wait_for(state="visible", timeout=10000)
                worker_btn.click()
                page.locator(".chat-turn-assistant", has_text="Worker B previous reply").first.wait_for(
                    state="visible", timeout=10000
                )
                self.assertEqual(run_badge.count(), 0)
            finally:
                browser.close()

    def test_traces_eventsource_401_clean_shutdown(self) -> None:
        auth_url = self._mint_auth_url()
        stream_requests: list[int] = []
        session_probes: list[int] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()

            def _on_response(resp: Any) -> None:
                if "/v1/events/stream" in resp.url:
                    stream_requests.append(resp.status)
                elif "/v1/auth/session" in resp.url:
                    session_probes.append(resp.status)

            page.on("response", _on_response)

            try:
                page.goto(auth_url, wait_until="networkidle", timeout=20000)
                page.wait_for_function("() => window.location.pathname === '/ui'", timeout=10000)

                # Navigate to #traces and verify live SSE connection
                page.evaluate("() => { window.location.hash = '#traces'; }")
                page.locator("#sse-status-pill .pill-text", has_text="LIVE").wait_for(
                    state="visible", timeout=15000
                )

                # Expire server-side UI sessions so both /v1/events/stream and /v1/auth/session return 401
                self.app.state.ui_sessions.clear()
                stream_requests.clear()
                session_probes.clear()

                # Trigger SSE reconnect via topic subscribe form
                page.locator("#sse-topic-input").fill("system.*")
                page.locator('#sse-topic-form button[type="submit"]').click()

                # EventSource.onerror should probe /v1/auth/session, close EventSource, and set AUTH REQUIRED
                page.locator("#sse-status-pill .pill-text", has_text="AUTH REQUIRED").wait_for(
                    state="visible", timeout=10000
                )
                self.assertIn(401, session_probes)

                # Wait 1.2s and confirm EventSource did NOT enter an infinite 401 reconnect loop
                count_after_close = len(stream_requests)
                page.wait_for_timeout(1200)
                self.assertEqual(
                    len(stream_requests),
                    count_after_close,
                    f"EventSource kept looping after 401: {stream_requests}",
                )
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
