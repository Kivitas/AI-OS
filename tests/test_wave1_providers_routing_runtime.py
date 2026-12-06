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
from urllib.parse import urlparse

import uvicorn

from aios.core.config import AIOSConfig
from aios.core.errors import BudgetExceededError, ExitCode, ProviderError
from aios.daemon.server import create_app
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.providers.models import ChatResponse
from aios.runtime.loop import sanitize_tool_name, unsanitize_tool_name


class _MockLLMState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []
        self.fail_paths: dict[str, int] = {}
        self.scripted_openai_responses: list[dict[str, Any]] = []

    def record(self, method: str, path: str, headers: dict[str, str], body: Any) -> None:
        with self.lock:
            self.requests.append(
                {
                    "method": method,
                    "path": path,
                    "headers": {k.lower(): v for k, v in headers.items()},
                    "body": body,
                }
            )

    def pop_scripted(self) -> Optional[dict[str, Any]]:
        with self.lock:
            if self.scripted_openai_responses:
                return self.scripted_openai_responses.pop(0)
            return None


def _make_handler(state: _MockLLMState) -> type[BaseHTTPRequestHandler]:
    class MockLLMHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_sse(self, lines: list[str]) -> None:
            raw = "".join(lines).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            state.record("GET", path, dict(self.headers.items()), None)

            if path in ("/openai/v1/models", "/local/v1/models", "/fallback/v1/models", "/failing/v1/models"):
                self._send_json(
                    200,
                    {
                        "object": "list",
                        "data": [
                            {"id": "gpt-4o", "object": "model"},
                            {"id": "gpt-4o-mini", "object": "model"},
                        ],
                    },
                )
                return

            if path == "/anthropic/v1/models":
                self._send_json(
                    200,
                    {
                        "data": [
                            {
                                "id": "claude-3-5-sonnet-20241022",
                                "display_name": "Claude 3.5 Sonnet",
                            }
                        ]
                    },
                )
                return

            if path == "/gemini/v1beta/models":
                self._send_json(
                    200,
                    {
                        "models": [
                            {
                                "name": "models/gemini-1.5-pro",
                                "displayName": "Gemini 1.5 Pro",
                                "inputTokenLimit": 1000000,
                            }
                        ]
                    },
                )
                return

            self._send_json(404, {"error": {"message": f"Unknown GET path {path}"}})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            length = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except ValueError:
                body = {}
            state.record("POST", path, dict(self.headers.items()), body)

            for prefix, status_code in state.fail_paths.items():
                if path.startswith(prefix):
                    self._send_json(status_code, {"error": {"message": f"Injected HTTP {status_code}"}})
                    return

            if path.endswith("/chat/completions"):
                model = str(body.get("model") or "gpt-4o")
                if body.get("stream"):
                    chunk1 = {
                        "id": "chatcmpl-stream-1",
                        "object": "chat.completion.chunk",
                        "model": model,
                        "choices": [{"index": 0, "delta": {"content": "Hello "}, "finish_reason": None}],
                    }
                    chunk2 = {
                        "id": "chatcmpl-stream-1",
                        "object": "chat.completion.chunk",
                        "model": model,
                        "choices": [{"index": 0, "delta": {"content": "stream!"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                    }
                    self._send_sse(
                        [
                            f"data: {json.dumps(chunk1)}\n\n",
                            f"data: {json.dumps(chunk2)}\n\n",
                            "data: [DONE]\n\n",
                        ]
                    )
                    return

                scripted = state.pop_scripted()
                if scripted is not None:
                    self._send_json(200, scripted)
                    return

                self._send_json(
                    200,
                    {
                        "id": "chatcmpl-mock",
                        "object": "chat.completion",
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": f"openai:{path}:{model}",
                                },
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 1000,
                            "completion_tokens": 500,
                            "total_tokens": 1500,
                        },
                    },
                )
                return

            if path == "/anthropic/v1/messages":
                model = str(body.get("model") or "claude-3-5-sonnet-20241022")
                self._send_json(
                    200,
                    {
                        "id": "msg_mock_1",
                        "type": "message",
                        "role": "assistant",
                        "model": model,
                        "content": [{"type": "text", "text": f"anthropic:{model}"}],
                        "stop_reason": "end_turn",
                        "usage": {"input_tokens": 2000, "output_tokens": 1000},
                    },
                )
                return

            if path.startswith("/gemini/v1beta/models/") and path.endswith(":generateContent"):
                model = path[len("/gemini/v1beta/models/") : -len(":generateContent")]
                self._send_json(
                    200,
                    {
                        "candidates": [
                            {
                                "content": {
                                    "role": "model",
                                    "parts": [{"text": f"gemini:{model}"}],
                                },
                                "finishReason": "STOP",
                            }
                        ],
                        "usageMetadata": {
                            "promptTokenCount": 4000,
                            "candidatesTokenCount": 2000,
                            "totalTokenCount": 6000,
                        },
                    },
                )
                return

            self._send_json(404, {"error": {"message": f"Unknown POST path {path}"}})

    return MockLLMHandler


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LiveUvicornServer:
    def __init__(self, app: Any) -> None:
        self.app = app
        self.host = "127.0.0.1"
        self.port = _find_free_port()
        self._server: Optional[uvicorn.Server] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        uv_cfg = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            log_level="error",
            lifespan="on",
        )
        self._server = uvicorn.Server(uv_cfg)
        self._server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._server.started:
                return
            time.sleep(0.02)
        raise RuntimeError("Uvicorn test server failed to start in time")

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def request(
        self,
        method: str,
        path: str,
        headers: Optional[dict[str, str]] = None,
        json_body: Optional[dict[str, Any]] = None,
    ) -> tuple[int, str]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10.0)
        try:
            req_headers = dict(headers or {})
            body_bytes: Optional[bytes] = None
            if json_body is not None:
                body_bytes = json.dumps(json_body).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, raw
        finally:
            conn.close()


class TestWave1ProvidersRoutingRuntime(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp_dir.name)
        self.mock_state = _MockLLMState()
        self.mock_server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.mock_state))
        host, port = self.mock_server.server_address
        self.mock_base_url = f"http://{host}:{port}"
        self.mock_thread = threading.Thread(target=self.mock_server.serve_forever, daemon=True)
        self.mock_thread.start()

    def tearDown(self) -> None:
        self.mock_server.shutdown()
        self.mock_server.server_close()
        self.mock_thread.join(timeout=2.0)
        self.tmp_dir.cleanup()

    def _make_kernel(self, subdir: str = ".aios"):
        cfg = AIOSConfig(home_dir=self.tmp_path / subdir)
        ctx = build_kernel(cfg, enable_browser=False)
        dispatcher = CommandDispatcher(ctx)
        return cfg, ctx, dispatcher

    def test_1_provider_vault_and_audit_redaction(self) -> None:
        _cfg, ctx, dispatcher = self._make_kernel("vault_test")
        try:
            secret_key = "sk-super-secret-live-key-987654321"
            res_add = dispatcher.dispatch(
                "provider.add",
                {
                    "provider_id": "openai",
                    "kind": "openai_compat",
                    "base_url": f"{self.mock_base_url}/openai/v1",
                    "api_key": secret_key,
                },
            )
            self.assertTrue(res_add.ok, res_add.error)
            self.assertTrue(res_add.data["has_key"])
            self.assertNotIn(secret_key, json.dumps(res_add.data))

            # List never exposes raw key
            res_list = dispatcher.dispatch("provider.list", {})
            self.assertTrue(res_list.ok)
            serialized = json.dumps(res_list.data)
            self.assertNotIn(secret_key, serialized)
            self.assertNotEqual(res_list.data["providers"][0]["key_hint"], secret_key)

            # Audit log must redact api_key
            audit_entries = ctx.policy.list_audit(limit=20)
            add_entries = [e for e in audit_entries if e["command"] == "provider.add"]
            self.assertTrue(add_entries)
            self.assertNotIn(secret_key, add_entries[0]["args_json"])
            self.assertIn("[REDACTED]", add_entries[0]["args_json"])

            # Rotate key
            new_key = "sk-rotated-secret-key-111222333"
            res_rot = dispatcher.dispatch(
                "provider.rotate",
                {"provider_id": "openai", "api_key": new_key},
            )
            self.assertTrue(res_rot.ok)
            self.assertNotIn(new_key, json.dumps(res_rot.data))
            audit_after = ctx.policy.list_audit(limit=20)
            rot_entries = [e for e in audit_after if e["command"] == "provider.rotate"]
            self.assertTrue(rot_entries)
            self.assertNotIn(new_key, rot_entries[0]["args_json"])

            # Remove provider
            res_rm = dispatcher.dispatch("provider.rm", {"provider_id": "openai"})
            self.assertTrue(res_rm.ok)
            self.assertTrue(res_rm.data["removed"])
            self.assertEqual(ctx.providers.list_providers(), [])
        finally:
            ctx.store.close()

    def test_2_multi_provider_adapters_sync_and_cost(self) -> None:
        _cfg, ctx, _dispatcher = self._make_kernel("adapters_test")
        try:
            ctx.providers.add_provider(
                "openai",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/openai/v1",
                api_key="sk-openai-test",
                meta={"local": False},
            )
            ctx.providers.add_provider(
                "anthropic",
                kind="anthropic",
                base_url=f"{self.mock_base_url}/anthropic",
                api_key="sk-ant-test",
                meta={"local": False},
            )
            ctx.providers.add_provider(
                "gemini",
                kind="gemini",
                base_url=f"{self.mock_base_url}/gemini",
                api_key="gem-test-key",
                meta={"local": False},
            )

            sync_res = ctx.providers.sync_models()
            self.assertGreaterEqual(sync_res["total_models"], 4)

            r_openai = ctx.providers.chat("openai", "gpt-4o", [{"role": "user", "content": "hi"}])
            self.assertIsInstance(r_openai, ChatResponse)
            self.assertIn("openai:", r_openai.content)
            # gpt-4o preset: $5/M in, $15/M out -> 1000 in ($0.005) + 500 out ($0.0075) = $0.0125
            self.assertAlmostEqual(r_openai.usage.cost_usd, 0.0125, places=6)

            r_anth = ctx.providers.chat("anthropic", "claude-3-5-sonnet-20241022", [{"role": "user", "content": "hi"}])
            self.assertIsInstance(r_anth, ChatResponse)
            self.assertIn("anthropic:", r_anth.content)
            # claude-3-5-sonnet preset: $3/M in, $15/M out -> 2000 in ($0.006) + 1000 out ($0.015) = $0.021
            self.assertAlmostEqual(r_anth.usage.cost_usd, 0.021, places=6)

            r_gem = ctx.providers.chat("gemini", "gemini-1.5-pro", [{"role": "user", "content": "hi"}])
            self.assertIsInstance(r_gem, ChatResponse)
            self.assertIn("gemini:", r_gem.content)
            # gemini-1.5-pro preset: $1.25/M in, $5/M out -> 4000 in ($0.005) + 2000 out ($0.01) = $0.015
            self.assertAlmostEqual(r_gem.usage.cost_usd, 0.015, places=6)

            summary = ctx.providers.usage_summary(by="provider")
            self.assertEqual(summary["totals"]["calls"], 3)
            self.assertAlmostEqual(summary["totals"]["cost_usd"], 0.0125 + 0.021 + 0.015, places=6)
        finally:
            ctx.store.close()

    def test_3_routing_tiers_local_only_and_fallback(self) -> None:
        _cfg, ctx, _dispatcher = self._make_kernel("routing_test")
        try:
            ctx.providers.add_provider(
                "primary_cloud",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/failing/v1",
                api_key="sk-fail",
                meta={"local": False, "max_retries": 0},
            )
            ctx.providers.add_provider(
                "backup_cloud",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/fallback/v1",
                api_key="sk-backup",
                meta={"local": False, "max_retries": 0},
            )
            ctx.providers.add_provider(
                "ollama",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/local/v1",
                requires_key=False,
                meta={"local": True, "max_retries": 0},
            )

            ctx.router.set_profile(
                agent_id="root",
                default_model="primary_cloud:gpt-4o",
                tiers={
                    "planner": "backup_cloud:gpt-4o",
                    "coder": "backup_cloud:gpt-4o-mini",
                    "fast": "ollama:llama3",
                },
                fallback=["backup_cloud:gpt-4o"],
                local_only=False,
            )

            # Tier routing
            r_fast = ctx.router.chat("root", [{"role": "user", "content": "ping"}], tier="fast")
            self.assertIsInstance(r_fast, ChatResponse)
            self.assertEqual(r_fast.provider_id, "ollama")

            r_coder = ctx.router.chat("root", [{"role": "user", "content": "code"}], tier="coder")
            self.assertIsInstance(r_coder, ChatResponse)
            self.assertEqual(r_coder.provider_id, "backup_cloud")
            self.assertEqual(r_coder.model_id, "gpt-4o-mini")

            # Automatic fallback when primary returns HTTP 500
            self.mock_state.fail_paths["/failing/"] = 500
            r_fb = ctx.router.chat("root", [{"role": "user", "content": "need fallback"}])
            self.assertIsInstance(r_fb, ChatResponse)
            self.assertEqual(r_fb.provider_id, "backup_cloud")

            fb_events = ctx.bus.history(topic="llm.fallback", limit=10)
            self.assertGreaterEqual(len(fb_events), 1)
            self.assertEqual(fb_events[-1].payload["from_provider"], "primary_cloud")
            self.assertEqual(fb_events[-1].payload["to_provider"], "backup_cloud")

            # Local-only enforcement
            ctx.router.set_profile(
                agent_id="local_agent",
                default_model="backup_cloud:gpt-4o",
                fallback=["ollama:llama3"],
                local_only=True,
            )
            cands = ctx.router.resolve_candidates("local_agent")
            self.assertEqual(cands, [("ollama", "llama3")])

            ctx.router.set_profile(
                agent_id="strict_local",
                default_model="backup_cloud:gpt-4o",
                fallback=[],
                local_only=True,
            )
            with self.assertRaises(ProviderError):
                ctx.router.chat("strict_local", [{"role": "user", "content": "blocked"}])
        finally:
            ctx.store.close()

    def test_4_budget_hard_stop_and_warning_events(self) -> None:
        _cfg, ctx, _dispatcher = self._make_kernel("budget_test")
        try:
            ctx.providers.add_provider(
                "openai",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/openai/v1",
                api_key="sk-budget-test",
                meta={"local": False},
            )
            ctx.router.set_profile("root", default_model="openai:gpt-4o")

            # Each mock call costs $0.0125. Limit $0.015:
            # Call 1 -> $0.0125 spent (83.3%)
            # Call 2 -> emits budget.warning (>=80%), succeeds -> $0.025 spent
            # Call 3 -> exceeds $0.015 -> emits budget.exceeded & raises BudgetExceededError (exit code 11)
            ctx.budgets.set_budget("agent", "root", max_usd_day=0.015, hard_stop=True)

            ctx.router.chat("root", [{"role": "user", "content": "call 1"}])
            ctx.router.chat("root", [{"role": "user", "content": "call 2"}])

            warn_events = ctx.bus.history(topic="budget.warning", limit=10)
            self.assertGreaterEqual(len(warn_events), 1)

            with self.assertRaises(BudgetExceededError) as cm:
                ctx.router.chat("root", [{"role": "user", "content": "call 3"}])
            self.assertEqual(int(cm.exception.exit_code), int(ExitCode.ERR_BUDGET_EXCEEDED))
            self.assertEqual(int(cm.exception.exit_code), 11)

            exceeded_events = ctx.bus.history(topic="budget.exceeded", limit=10)
            self.assertGreaterEqual(len(exceeded_events), 1)
            self.assertEqual(exceeded_events[-1].payload["scope_type"], "agent")
            self.assertEqual(exceeded_events[-1].payload["scope_id"], "root")

            # Reset budget removes row and unblocks
            reset_res = ctx.budgets.reset_budget("agent", "root")
            self.assertTrue(reset_res["deleted"])
            ctx.router.chat("root", [{"role": "user", "content": "call 4 after reset"}])
        finally:
            ctx.store.close()

    def test_5_agent_runtime_multistep_tools_resume_and_chat(self) -> None:
        _cfg, ctx, dispatcher = self._make_kernel("runtime_test")
        try:
            self.assertEqual(sanitize_tool_name("memory.set"), "memory__set")
            self.assertEqual(unsanitize_tool_name("memory__set"), "memory.set")

            ctx.providers.add_provider(
                "openai",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/openai/v1",
                api_key="sk-runtime-test",
            )
            ctx.router.set_profile("root", default_model="openai:gpt-4o")

            self.mock_state.scripted_openai_responses = [
                {
                    "id": "cmpl-1",
                    "object": "chat.completion",
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {
                                            "name": "memory__set",
                                            "arguments": json.dumps(
                                                {"namespace": "mission", "key": "status", "value": "ready"}
                                            ),
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
                },
                {
                    "id": "cmpl-2",
                    "object": "chat.completion",
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {
                                        "id": "call_2",
                                        "type": "function",
                                        "function": {
                                            "name": "memory__get",
                                            "arguments": json.dumps({"namespace": "mission", "key": "status"}),
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 140, "completion_tokens": 20, "total_tokens": 160},
                },
                {
                    "id": "cmpl-3",
                    "object": "chat.completion",
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {
                                        "id": "call_3",
                                        "type": "function",
                                        "function": {
                                            "name": "agent__list",
                                            "arguments": "{}",
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 180, "completion_tokens": 20, "total_tokens": 200},
                },
                {
                    "id": "cmpl-4",
                    "object": "chat.completion",
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "Mission complete: stored status=ready and verified root agent.",
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 220, "completion_tokens": 30, "total_tokens": 250},
                },
            ]

            # Hit max_steps=2 first to verify snapshot persistence + resume_run
            partial = ctx.runtime.run(
                goal="Store mission status and list agents.",
                agent_id="root",
                max_steps=2,
                tool_prefixes=["memory.", "agent."],
            )
            self.assertEqual(partial["status"], "max_steps")
            self.assertEqual(partial["step_count"], 2)
            run_id = partial["run_id"]

            mem_res = dispatcher.dispatch("memory.get", {"namespace": "mission", "key": "status"})
            self.assertTrue(mem_res.ok, mem_res.error)
            self.assertEqual(mem_res.data["value"], "ready")

            # Resume run to completion
            completed = ctx.runtime.resume_run(run_id, extra_steps=5)
            self.assertEqual(completed["status"], "completed")
            self.assertEqual(completed["step_count"], 4)
            self.assertIn("Mission complete", completed["final_answer"] or "")
            self.assertEqual(len(completed["steps"]), 7)  # 4 LLM steps + 3 tool steps

            # Continue conversation via runtime.chat
            self.mock_state.scripted_openai_responses = [
                {
                    "id": "cmpl-5",
                    "object": "chat.completion",
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "Follow-up acknowledged."},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 260, "completion_tokens": 15, "total_tokens": 275},
                }
            ]
            chat_res = ctx.runtime.chat("Thanks! Confirm follow-up.", run_id=run_id)
            self.assertEqual(chat_res["status"], "completed")
            self.assertEqual(chat_res["final_answer"], "Follow-up acknowledged.")
            self.assertEqual(chat_res["step_count"], 5)

            runs = ctx.runtime.list_runs(agent_id="root")
            self.assertTrue(any(r["run_id"] == run_id for r in runs))
        finally:
            ctx.store.close()

    def test_6_daemon_llm_proxy_with_agent_token_and_read_endpoints(self) -> None:
        cfg = AIOSConfig(home_dir=self.tmp_path / "daemon_test")
        daemon_token = "aios-admin-test-token"
        app = create_app(cfg, token=daemon_token, enable_browser=False)
        server = _LiveUvicornServer(app)
        server.start()
        try:
            ctx = app.state.ctx
            provider_secret = "sk-daemon-only-secret-key-xyz"
            ctx.providers.add_provider(
                "openai",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/openai/v1",
                api_key=provider_secret,
            )
            ctx.providers.sync_models("openai")
            ctx.router.set_profile("root", default_model="openai:gpt-4o")

            # Register non-root worker agent and issue aios_ag_* token
            ctx.agents.register("worker1", name="Worker 1", role="agent")
            issued = ctx.auth.issue_token("worker1", scopes=["*"])
            agent_token = issued["token"]
            self.assertTrue(agent_token.startswith("aios_ag_"))

            # Non-streaming proxy call via /v1/chat/completions
            status, body_text = server.request(
                "POST",
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {agent_token}"},
                json_body={
                    "model": "openai:gpt-4o",
                    "messages": [{"role": "user", "content": "Hello via proxy"}],
                },
            )
            self.assertEqual(status, 200, body_text)
            data = json.loads(body_text)
            self.assertEqual(data["object"], "chat.completion")
            self.assertEqual(data["choices"][0]["message"]["role"], "assistant")
            self.assertIn("openai:", data["choices"][0]["message"]["content"])
            self.assertEqual(data["usage"]["prompt_tokens"], 1000)
            self.assertNotIn(provider_secret, body_text)

            # Upstream received the decrypted key (injected inside daemon only)
            upstream_posts = [
                r
                for r in self.mock_state.requests
                if r["method"] == "POST" and r["path"].endswith("/chat/completions")
            ]
            self.assertTrue(upstream_posts)
            self.assertEqual(
                upstream_posts[-1]["headers"].get("authorization"),
                f"Bearer {provider_secret}",
            )

            # Verify llm_usage recorded under worker1
            u_status, u_text = server.request(
                "GET",
                "/v1/usage?by=agent",
                headers={"Authorization": f"Bearer {daemon_token}"},
            )
            self.assertEqual(u_status, 200, u_text)
            usage_data = json.loads(u_text)
            worker_groups = [g for g in usage_data["groups"] if g["key"] == "worker1"]
            self.assertEqual(len(worker_groups), 1)
            self.assertEqual(worker_groups[0]["calls"], 1)

            # Streaming SSE via /v1/llm/chat alias
            s_status, s_text = server.request(
                "POST",
                "/v1/llm/chat",
                headers={"Authorization": f"Bearer {agent_token}"},
                json_body={
                    "model": "openai:gpt-4o",
                    "messages": [{"role": "user", "content": "Stream me"}],
                    "stream": True,
                },
            )
            self.assertEqual(s_status, 200, s_text)
            self.assertIn("data: [DONE]", s_text)
            self.assertIn("Hello ", s_text)
            self.assertIn("stream!", s_text)

            # Authenticated read endpoints
            p_status, p_text = server.request(
                "GET",
                "/v1/providers",
                headers={"Authorization": f"Bearer {agent_token}"},
            )
            self.assertEqual(p_status, 200, p_text)
            self.assertEqual(len(json.loads(p_text)["providers"]), 1)
            self.assertNotIn(provider_secret, p_text)

            m_status, m_text = server.request(
                "GET",
                "/v1/models",
                headers={"Authorization": f"Bearer {agent_token}"},
            )
            self.assertEqual(m_status, 200, m_text)
            self.assertGreaterEqual(len(json.loads(m_text)["models"]), 1)

            r_status, r_text = server.request(
                "GET",
                "/v1/runs",
                headers={"Authorization": f"Bearer {agent_token}"},
            )
            self.assertEqual(r_status, 200, r_text)
            self.assertIn("runs", json.loads(r_text))
        finally:
            server.stop()

    def test_7_gemini_no_key_leak_schema_and_provider_edge_cases(self) -> None:
        from aios.providers.anthropic import AnthropicAdapter
        from aios.providers.gemini import GeminiAdapter, _sanitize_gemini_schema
        from aios.providers.models import ChatMessage

        secret = "AIzaSySecretKeyNeverLeak123456"
        adapter = GeminiAdapter(
            provider_id="gemini_test",
            base_url="http://127.0.0.1:1/gemini",
            api_key=secret,
            timeout_s=0.5,
            max_retries=0,
        )
        # _url must NEVER include key= in query params; key lives in x-goog-api-key header
        built_url = adapter._url("/v1beta/models/gemini-1.5-pro:generateContent")
        self.assertNotIn(secret, built_url)
        self.assertNotIn("key=", built_url)
        self.assertEqual(adapter._headers().get("x-goog-api-key"), secret)

        # Network error must never leak API key or query params in details["url"]
        with self.assertRaises(ProviderError) as cm_chat:
            adapter.chat("gemini-1.5-pro", [{"role": "user", "content": "hi"}])
        self.assertNotIn(secret, json.dumps(cm_chat.exception.details))
        self.assertNotIn("?", str(cm_chat.exception.details.get("url", "")))

        with self.assertRaises(ProviderError) as cm_stream:
            list(adapter.chat_stream("gemini-1.5-pro", [{"role": "user", "content": "hi"}]))
        self.assertNotIn(secret, json.dumps(cm_stream.exception.details))
        self.assertNotIn("?", str(cm_stream.exception.details.get("url", "")))

        # _sanitize_gemini_schema preserves "title" and "default" property names & resolves $ref/$defs
        raw_schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "MyToolArgs",
            "type": "object",
            "additionalProperties": False,
            "$defs": {
                "NestedItem": {
                    "type": "object",
                    "title": "NestedTitle",
                    "properties": {
                        "default": {"type": "string", "default": "abc"},
                    },
                }
            },
            "properties": {
                "title": {"type": "string", "title": "TitleField", "default": "Untitled"},
                "default": {"type": "boolean", "default": True},
                "nested": {"$ref": "#/$defs/NestedItem"},
                "dangling": {"$ref": "#/$defs/DoesNotExist"},
            },
        }
        cleaned = _sanitize_gemini_schema(raw_schema)
        self.assertNotIn("title", cleaned)
        self.assertNotIn("$defs", cleaned)
        self.assertNotIn("additionalProperties", cleaned)
        self.assertIn("title", cleaned["properties"])
        self.assertIn("default", cleaned["properties"])
        self.assertNotIn("default", cleaned["properties"]["title"])
        self.assertNotIn("$ref", json.dumps(cleaned))
        self.assertIn("default", cleaned["properties"]["nested"]["properties"])

        # Anthropic skips empty assistant text blocks & ChatMessage.from_dict handles role=None
        _sys_prompt, anth_msgs = AnthropicAdapter._translate_messages(
            [
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": ""},
                {"role": "user", "content": "again"},
            ]
        )
        self.assertEqual(len(anth_msgs), 2)
        self.assertTrue(all(m["role"] == "user" for m in anth_msgs))

        msg_none_role = ChatMessage.from_dict({"role": None, "content": "safe"})
        self.assertEqual(msg_none_role.role, "user")

        # Provider list redacts sensitive headers inside meta
        _cfg, ctx, dispatcher = self._make_kernel("meta_redact_test")
        try:
            ctx.providers.add_provider(
                "custom_prov",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/openai/v1",
                api_key="sk-main",
                meta={
                    "headers": {
                        "Authorization": "Bearer secret-header-token",
                        "x-api-key": "ant-header-secret",
                        "x-goog-api-key": "gem-header-secret",
                        "X-Custom-Safe": "visible",
                    }
                },
            )
            res = dispatcher.dispatch("provider.list", {})
            self.assertTrue(res.ok)
            serialized = json.dumps(res.data)
            self.assertNotIn("secret-header-token", serialized)
            self.assertNotIn("ant-header-secret", serialized)
            self.assertNotIn("gem-header-secret", serialized)
            self.assertIn("visible", serialized)
        finally:
            ctx.store.close()

    def test_8_runtime_tenant_isolation_and_tool_redaction(self) -> None:
        from pydantic import BaseModel

        from aios.kernel.policy import AgentPolicy
        from aios.kernel.registry import CommandSpec

        _cfg, ctx, dispatcher = self._make_kernel("tenant_iso_test")
        try:
            ctx.providers.add_provider(
                "openai",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/openai/v1",
                api_key="sk-tenant-test",
            )
            ctx.router.set_profile("root", default_model="openai:gpt-4o")

            ctx.agents.register("worker_a", name="Worker A", role="agent")
            ctx.agents.register("worker_b", name="Worker B", role="agent")
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="worker_a",
                    capabilities=["runtime.execute", "runtime.read", "memory.*", "llm.chat"],
                )
            )
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="worker_b",
                    capabilities=["runtime.execute", "runtime.read", "memory.*", "llm.chat"],
                )
            )

            # Root creates a run
            root_run = dispatcher.dispatch("runtime.run", {"goal": "root goal"}, agent_id="root")
            self.assertTrue(root_run.ok, root_run.error)
            root_run_id = root_run.data["run_id"]

            # worker_a cannot impersonate root in runtime.run or runtime.chat or runtime.runs.list
            imp_run = dispatcher.dispatch(
                "runtime.run",
                {"goal": "steal root", "agent_id": "root"},
                agent_id="worker_a",
            )
            self.assertFalse(imp_run.ok)
            self.assertEqual(imp_run.error.code, "ERR_POLICY_DENIED")

            imp_chat = dispatcher.dispatch(
                "runtime.chat",
                {"message": "hijack", "run_id": root_run_id},
                agent_id="worker_a",
            )
            self.assertFalse(imp_chat.ok)
            self.assertEqual(imp_chat.error.code, "ERR_POLICY_DENIED")

            imp_list = dispatcher.dispatch(
                "runtime.runs.list",
                {"agent_id": "root"},
                agent_id="worker_a",
            )
            self.assertFalse(imp_list.ok)
            self.assertEqual(imp_list.error.code, "ERR_POLICY_DENIED")

            # worker_a cannot show, resume, or cancel root's run
            for cmd in ("runtime.runs.show", "runtime.runs.resume", "runtime.runs.cancel"):
                res_denied = dispatcher.dispatch(cmd, {"run_id": root_run_id}, agent_id="worker_a")
                self.assertFalse(res_denied.ok, f"{cmd} should be denied")
                self.assertEqual(res_denied.error.code, "ERR_POLICY_DENIED")

            # worker_a listing without agent_id only sees its own runs (not root's)
            own_list = dispatcher.dispatch("runtime.runs.list", {}, agent_id="worker_a")
            self.assertTrue(own_list.ok)
            self.assertFalse(any(r["run_id"] == root_run_id for r in own_list.data["runs"]))

            # Tool call arguments with sensitive keys are redacted in steps and bus events
            secret_val = "sk-tool-arg-secret-999"
            self.mock_state.scripted_openai_responses = [
                {
                    "id": "cmpl-redact-1",
                    "object": "chat.completion",
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {
                                        "id": "call_sec_1",
                                        "type": "function",
                                        "function": {
                                            "name": "memory__set",
                                            "arguments": json.dumps(
                                                {
                                                    "namespace": "sec",
                                                    "key": "k",
                                                    "value": "v",
                                                    "api_key": secret_val,
                                                }
                                            ),
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
                },
                {
                    "id": "cmpl-redact-2",
                    "object": "chat.completion",
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "Done."},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                },
            ]
            sec_run = ctx.runtime.run(goal="test redaction", agent_id="root", tool_prefixes=["memory."])
            self.assertNotIn(secret_val, json.dumps(sec_run["steps"]))
            tc_events = ctx.bus.history(topic="runtime.tool_call", limit=10)
            self.assertTrue(tc_events)
            self.assertNotIn(secret_val, json.dumps(tc_events[-1].payload))

            # Tool name deduplication and 64-char clamping
            class _DummyArgs(BaseModel):
                pass

            long_prefix = "custom_" + ("a" * 58)
            ctx.registry.register(
                CommandSpec(
                    name=f"{long_prefix}.one",
                    description="d1",
                    args_model=_DummyArgs,
                    required_capability=None,
                    handler=lambda _c, _a: {},
                )
            )
            ctx.registry.register(
                CommandSpec(
                    name=f"{long_prefix}.two",
                    description="d2",
                    args_model=_DummyArgs,
                    required_capability=None,
                    handler=lambda _c, _a: {},
                )
            )
            built_tools, _name_map = ctx.runtime.build_tools("root", tool_prefixes=[long_prefix])
            names = [t["function"]["name"] for t in built_tools]
            self.assertEqual(len(names), 2)
            self.assertEqual(len(set(names)), 2)
            self.assertTrue(all(len(n) <= 64 for n in names))
            self.assertTrue(any(n.endswith("_2") for n in names))
        finally:
            ctx.store.close()

    def test_9_router_local_only_no_bypass_and_streaming_fallback(self) -> None:
        _cfg, ctx, _dispatcher = self._make_kernel("router_fix_test")
        try:
            ctx.providers.add_provider(
                "primary_cloud",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/failing/v1",
                api_key="sk-fail",
                meta={"local": False, "max_retries": 0},
            )
            ctx.providers.add_provider(
                "backup_cloud",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/fallback/v1",
                api_key="sk-backup",
                meta={"local": False, "max_retries": 0},
            )
            ctx.providers.add_provider(
                "ollama",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/local/v1",
                requires_key=False,
                meta={"local": True, "max_retries": 0},
            )

            # local_only=True profile CANNOT be bypassed by caller passing local_only=False
            ctx.router.set_profile(
                agent_id="strict_local_agent",
                default_model="backup_cloud:gpt-4o",
                fallback=[],
                local_only=True,
            )
            cands = ctx.router.resolve_candidates("strict_local_agent", local_only=False)
            self.assertEqual(cands, [])
            with self.assertRaises(ProviderError):
                ctx.router.chat(
                    "strict_local_agent",
                    [{"role": "user", "content": "try bypass"}],
                    local_only=False,
                )

            # Streaming fallback triggers when primary fails with HTTP 500
            ctx.router.set_profile(
                agent_id="root",
                default_model="primary_cloud:gpt-4o",
                fallback=["backup_cloud:gpt-4o"],
                local_only=False,
            )
            self.mock_state.fail_paths["/failing/"] = 500
            stream = ctx.router.chat(
                "root",
                [{"role": "user", "content": "stream fallback"}],
                stream=True,
            )
            chunks = list(stream)
            combined = "".join(c.delta_content for c in chunks)
            self.assertEqual(combined, "Hello stream!")
            fb_events = ctx.bus.history(topic="llm.fallback", limit=10)
            self.assertTrue(fb_events)
            self.assertEqual(fb_events[-1].payload["to_provider"], "backup_cloud")
        finally:
            ctx.store.close()

    def test_10_daemon_proxy_and_read_route_security(self) -> None:
        from aios.kernel.policy import AgentPolicy

        cfg = AIOSConfig(home_dir=self.tmp_path / "daemon_sec_test")
        daemon_token = "aios-admin-sec-token"
        app = create_app(cfg, token=daemon_token, enable_browser=False)
        server = _LiveUvicornServer(app)
        server.start()
        try:
            ctx = app.state.ctx
            ctx.providers.add_provider(
                "openai",
                kind="openai_compat",
                base_url=f"{self.mock_base_url}/openai/v1",
                api_key="sk-sec-test",
            )
            ctx.router.set_profile("root", default_model="openai:gpt-4o")

            # Seed root run + usage
            root_run = ctx.runtime.run(goal="root secret run", agent_id="root")
            root_run_id = root_run["run_id"]

            # Register worker and issue scoped-out token (only memory.read)
            ctx.agents.register("worker_sec", name="Worker Sec", role="agent")
            narrow_tok = ctx.auth.issue_token("worker_sec", scopes=["memory.read"])["token"]
            full_tok = ctx.auth.issue_token("worker_sec", scopes=["*"])["token"]

            # Scoped-out token rejected with 403 on proxy and read endpoints
            st_chat, _ = server.request(
                "POST",
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {narrow_tok}"},
                json_body={"model": "openai:gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(st_chat, 403)

            for path in ("/v1/providers", "/v1/models", "/v1/usage", "/v1/runs"):
                st, _ = server.request("GET", path, headers={"Authorization": f"Bearer {narrow_tok}"})
                self.assertEqual(st, 403, f"{path} should reject narrow token")

            # Non-root cannot query root's usage or runs via ?agent_id=root
            st_u_other, _ = server.request(
                "GET",
                "/v1/usage?agent_id=root",
                headers={"Authorization": f"Bearer {full_tok}"},
            )
            self.assertEqual(st_u_other, 403)

            st_r_other, _ = server.request(
                "GET",
                "/v1/runs?agent_id=root",
                headers={"Authorization": f"Bearer {full_tok}"},
            )
            self.assertEqual(st_r_other, 403)

            # Non-root querying /v1/runs without agent_id only sees its own runs (not root's)
            st_r_own, body_r_own = server.request(
                "GET",
                "/v1/runs",
                headers={"Authorization": f"Bearer {full_tok}"},
            )
            self.assertEqual(st_r_own, 200)
            self.assertFalse(any(r["run_id"] == root_run_id for r in json.loads(body_r_own)["runs"]))

            # Non-root cannot spoof root's run_id on /v1/chat/completions
            st_spoof, _ = server.request(
                "POST",
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {full_tok}"},
                json_body={
                    "model": "openai:gpt-4o",
                    "messages": [{"role": "user", "content": "hi"}],
                    "run_id": root_run_id,
                },
            )
            self.assertEqual(st_spoof, 403)

            # Policy without llm.chat is rejected with 403
            ctx.policy.set_policy(AgentPolicy(agent_id="worker_sec", capabilities=["memory.read"]))
            st_pol, _ = server.request(
                "POST",
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {full_tok}"},
                json_body={"model": "openai:gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(st_pol, 403)

            # Restore llm.chat capability, then pause agent -> rejected with 403
            ctx.policy.set_policy(AgentPolicy(agent_id="worker_sec", capabilities=["llm.chat"]))
            ctx.agents.set_status("worker_sec", "paused")
            st_paused, _ = server.request(
                "POST",
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {full_tok}"},
                json_body={"model": "openai:gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(st_paused, 403)
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
