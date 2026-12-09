# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Tier-2 tests for persistent chat threads, Brain context preview, local-detect, and recalled_notes."""

from __future__ import annotations

import asyncio
import http.client
import json
import socket
import tempfile
import threading
import time
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from unittest import mock
from urllib.parse import urlencode

import uvicorn
from fastapi import FastAPI

from aios.core.config import AIOSConfig
from aios.core.errors import NotFoundError, PolicyDeniedError, UsageError
from aios.daemon.routes_chat import register_chat_routes
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy
from aios.runtime.chat_threads import ChatThreadStore, ensure_chat_threads_schema
from aios.store.sqlite_store import SQLiteStore


class _TinyChatAppServer:
    """Ephemeral FastAPI + uvicorn server mounting only routes_chat on a real KernelContext."""

    def __init__(self, config: AIOSConfig, token: str) -> None:
        self.config = config
        self.token = token
        self.ctx = build_kernel(config, enable_browser=False)
        self.dispatcher = CommandDispatcher(self.ctx)

        self.app = FastAPI(title="AIOS Tier2 Chat Test")
        self.app.state.config = config
        self.app.state.token = token
        self.app.state.ctx = self.ctx
        self.app.state.dispatcher = self.dispatcher
        self.app.state.ui_sessions = {}
        self.app.state.auth_tickets = {}

        @self.app.get("/v1/health")
        async def _health() -> dict[str, Any]:
            return {"status": "ok"}

        register_chat_routes(self.app)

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

    def __enter__(self) -> "_TinyChatAppServer":
        self._thread.start()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                st, _, _ = self.request("GET", "/v1/health")
                if st == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.03)
        raise RuntimeError("Tiny chat test server did not start within timeout")

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)
        self.ctx.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
        json_body: Any = None,
        raw_body: Optional[bytes] = None,
    ) -> tuple[int, dict[str, str], Any]:
        full_path = f"{path}?{urlencode(params)}" if params else path
        req_headers = dict(headers or {})
        body_bytes = raw_body
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10.0)
        try:
            conn.request(method, full_path, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            try:
                parsed = json.loads(raw) if raw.strip() else None
            except ValueError:
                parsed = raw
            return resp.status, resp_headers, parsed
        finally:
            conn.close()


class _MockOpenAIState:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.lock = threading.Lock()
        self.responses = list(responses)
        self.requests: list[dict[str, Any]] = []

    def next_response(self) -> dict[str, Any]:
        with self.lock:
            if self.responses:
                return self.responses.pop(0)
            return {
                "id": "cmpl-default",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Acknowledged."},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 30, "completion_tokens": 10, "total_tokens": 40},
            }


def _make_mock_openai_handler(state: _MockOpenAIState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            body = json.loads(raw.decode("utf-8"))
            with state.lock:
                state.requests.append(body)
            payload = state.next_response()
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    return Handler


class TestChatThreadStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_t2_chat_store_")
        self.home = Path(self._tmp.name)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.cfg.ensure_dirs()
        self.store = SQLiteStore(self.cfg.db_path)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_schema_idempotent_and_transaction_compatible(self) -> None:
        with self.store.transaction(immediate=True) as conn:
            ensure_chat_threads_schema(conn)
            ensure_chat_threads_schema(conn)
        ensure_chat_threads_schema(self.store)

        tables = {
            str(r["name"])
            for r in self.store.fetchall("SELECT name FROM sqlite_master WHERE type='table'")
        }
        self.assertIn("chat_threads", tables)
        self.assertIn("chat_messages", tables)

        # Verify create_thread and append_message work inside outer SQLiteStore.transaction()
        tstore = ChatThreadStore(self.store)
        with self.store.transaction(immediate=True):
            thr = tstore.create_thread(agent_id="alice", title="Outer TX", caller_agent="alice")
            msg = tstore.append_message(
                thr["thread_id"],
                "user",
                "inside transaction",
                caller_agent="alice",
            )
        fetched = tstore.get_thread(thr["thread_id"], caller_agent="alice")
        self.assertEqual(fetched["title"], "Outer TX")
        self.assertEqual(len(fetched["messages"]), 1)
        self.assertEqual(fetched["messages"][0]["message_id"], msg["message_id"])

    def test_crud_cross_agent_isolation_and_cascade_delete(self) -> None:
        tstore = ChatThreadStore(self.store)
        t_alice = tstore.create_thread(
            agent_id="alice",
            title="Alice Thread",
            model_spec="openai:gpt-4o",
            box_id="box_1",
            caller_agent="alice",
        )
        t_bob = tstore.create_thread(
            agent_id="bob",
            title="Bob Thread",
            caller_agent="bob",
        )

        # Non-root cannot create for another agent
        with self.assertRaises(PolicyDeniedError):
            tstore.create_thread(agent_id="bob", title="Spoof", caller_agent="alice")

        # Append messages with structured metadata
        m1 = tstore.append_message(
            t_alice["thread_id"],
            "user",
            "Hello Brain",
            recalled_notes=[{"node_id": "shared/n1", "title": "N1", "space": "shared", "kind": "note"}],
            attachments=[{"name": "spec.md", "size": 120}],
            caller_agent="alice",
        )
        m2 = tstore.append_message(
            t_alice["thread_id"],
            "assistant",
            "Hi Alice!",
            model="openai:gpt-4o",
            tier="balanced",
            cost_usd=0.0012,
            run_id="run_abc",
            tool_calls=[{"name": "brain.search", "ok": True}],
            caller_agent="alice",
        )
        self.assertEqual(m1["role"], "user")
        self.assertEqual(m2["cost_usd"], 0.0012)
        self.assertEqual(m2["tool_calls"][0]["name"], "brain.search")

        # list_threads scoped by tenant
        alice_list = tstore.list_threads(caller_agent="alice")
        self.assertEqual([t["thread_id"] for t in alice_list], [t_alice["thread_id"]])
        with self.assertRaises(PolicyDeniedError):
            tstore.list_threads(agent_id="bob", caller_agent="alice")
        root_list = tstore.list_threads(caller_agent="root")
        self.assertEqual(len(root_list), 2)

        # Cross-agent access raises PolicyDeniedError
        with self.assertRaises(PolicyDeniedError):
            tstore.get_thread(t_alice["thread_id"], caller_agent="bob")
        with self.assertRaises(PolicyDeniedError):
            tstore.rename_thread(t_alice["thread_id"], "Hijack", caller_agent="bob")
        with self.assertRaises(PolicyDeniedError):
            tstore.append_message(t_alice["thread_id"], "user", "inject", caller_agent="bob")
        with self.assertRaises(PolicyDeniedError):
            tstore.delete_thread(t_alice["thread_id"], caller_agent="bob")

        # Missing thread raises NotFoundError
        with self.assertRaises(NotFoundError):
            tstore.get_thread("thr_missing", caller_agent="alice")

        # Rename works for owner
        renamed = tstore.rename_thread(t_alice["thread_id"], "Alice Renamed", caller_agent="alice")
        self.assertEqual(renamed["title"], "Alice Renamed")

        # get_thread includes ordered messages
        full = tstore.get_thread(t_alice["thread_id"], caller_agent="alice")
        self.assertEqual(len(full["messages"]), 2)
        self.assertEqual(full["messages"][0]["content"], "Hello Brain")
        self.assertEqual(full["messages"][1]["content"], "Hi Alice!")

        # delete_thread cascades to chat_messages
        del_res = tstore.delete_thread(t_alice["thread_id"], caller_agent="alice")
        self.assertTrue(del_res["deleted"])
        remaining_msgs = self.store.fetchall(
            "SELECT * FROM chat_messages WHERE thread_id = ?",
            (t_alice["thread_id"],),
        )
        self.assertEqual(remaining_msgs, [])
        with self.assertRaises(NotFoundError):
            tstore.get_thread(t_alice["thread_id"], caller_agent="root")
        # Bob's thread untouched
        self.assertEqual(tstore.get_thread(t_bob["thread_id"], caller_agent="bob")["title"], "Bob Thread")


class TestChatRoutesAndRuntimeRecalledNotes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_t2_chat_http_")
        self.home = Path(self._tmp.name)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.root_token = "root-chat-test-token"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_chat_http_routes_auth_crud_preview_and_local_detect(self) -> None:
        with _TinyChatAppServer(self.cfg, self.root_token) as srv:
            ctx = srv.ctx
            # Register alice (full chat/brain/provider perms), bob (chat perms), lowpriv (no chat perms)
            ctx.agents.register(agent_id="alice", name="Alice", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="alice",
                    capabilities=["runtime.read", "runtime.execute", "brain.read", "provider.read"],
                )
            )
            alice_tok = ctx.auth.issue_token(
                "alice", scopes=["runtime.read", "runtime.execute", "brain.read", "provider.read"]
            )["token"]

            ctx.agents.register(agent_id="bob", name="Bob", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="bob",
                    capabilities=["runtime.read", "runtime.execute"],
                )
            )
            bob_tok = ctx.auth.issue_token("bob", scopes=["runtime.read", "runtime.execute"])["token"]

            ctx.agents.register(agent_id="lowpriv", name="Low", role="worker")
            ctx.policy.set_policy(AgentPolicy(agent_id="lowpriv", capabilities=["memory.read"]))
            low_tok = ctx.auth.issue_token("lowpriv", scopes=["memory.read"])["token"]

            ctx.agents.register(agent_id="paused_ag", name="Paused", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(agent_id="paused_ag", capabilities=["runtime.read", "runtime.execute"])
            )
            paused_tok = ctx.auth.issue_token("paused_ag", scopes=["runtime.read", "runtime.execute"])["token"]
            ctx.agents.set_status("paused_ag", "paused")

            # 1. Unauthenticated -> 401
            for method, path, body in (
                ("GET", "/v1/chat/threads", None),
                ("POST", "/v1/chat/threads", {"title": "x"}),
                ("POST", "/v1/chat/context-preview", {"query": "hello"}),
                ("GET", "/v1/providers/local-detect", None),
            ):
                st, _, _ = srv.request(method, path, json_body=body)
                self.assertEqual(st, 401, f"Expected 401 on {method} {path}")

            # 2. Low-scope token & suspended agent -> 403
            for tok in (low_tok, paused_tok):
                st_get, _, _ = srv.request("GET", "/v1/chat/threads", headers={"X-AIOS-Token": tok})
                self.assertEqual(st_get, 403)
                st_post, _, _ = srv.request(
                    "POST", "/v1/chat/threads", headers={"X-AIOS-Token": tok}, json_body={"title": "x"}
                )
                self.assertEqual(st_post, 403)

            # 3. Create thread as alice
            st, _, created = srv.request(
                "POST",
                "/v1/chat/threads",
                headers={"X-AIOS-Token": alice_tok},
                json_body={"title": "Design Review", "model_spec": "openai:gpt-4o"},
            )
            self.assertIn(st, (200, 201), created)
            thread = created["thread"]
            tid = thread["thread_id"]
            self.assertEqual(thread["agent_id"], "alice")
            self.assertEqual(thread["title"], "Design Review")

            # List threads as alice (own only) vs requesting bob's threads (403)
            st, _, listed = srv.request("GET", "/v1/chat/threads", headers={"X-AIOS-Token": alice_tok})
            self.assertEqual(st, 200)
            self.assertEqual([t["thread_id"] for t in listed["threads"]], [tid])
            st, _, _ = srv.request(
                "GET", "/v1/chat/threads", params={"agent_id": "bob"}, headers={"X-AIOS-Token": alice_tok}
            )
            self.assertEqual(st, 403)

            # Append messages (valid roles + invalid role + >256 KiB cap)
            for role in ("user", "assistant", "error"):
                st, _, msg_resp = srv.request(
                    "POST",
                    f"/v1/chat/threads/{tid}/messages",
                    headers={"X-AIOS-Token": alice_tok},
                    json_body={
                        "role": role,
                        "content": f"msg-{role}",
                        "model": "openai:gpt-4o",
                        "tier": "balanced",
                        "cost_usd": 0.01,
                        "run_id": "run_1",
                        "tool_calls": [{"name": "brain.search"}],
                        "recalled_notes": [{"node_id": "shared/a", "title": "A", "space": "shared", "kind": "note"}],
                        "attachments": [{"name": "a.txt"}],
                    },
                )
                self.assertIn(st, (200, 201), msg_resp)
                self.assertEqual(msg_resp["message"]["role"], role)

            st_bad_role, _, _ = srv.request(
                "POST",
                f"/v1/chat/threads/{tid}/messages",
                headers={"X-AIOS-Token": alice_tok},
                json_body={"role": "system", "content": "nope"},
            )
            self.assertEqual(st_bad_role, 400)

            st_oversize, _, _ = srv.request(
                "POST",
                f"/v1/chat/threads/{tid}/messages",
                headers={"X-AIOS-Token": alice_tok},
                json_body={"role": "user", "content": "A" * (256 * 1024 + 1)},
            )
            self.assertEqual(st_oversize, 413)

            # Get thread & rename thread
            st, _, got = srv.request(
                "GET", f"/v1/chat/threads/{tid}", headers={"X-AIOS-Token": alice_tok}
            )
            self.assertEqual(st, 200)
            self.assertEqual(len(got["thread"]["messages"]), 3)

            st, _, renamed = srv.request(
                "PATCH",
                f"/v1/chat/threads/{tid}",
                headers={"X-AIOS-Token": alice_tok},
                json_body={"title": "Updated Title"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(renamed["thread"]["title"], "Updated Title")

            # Cross-agent (bob) -> 403 on GET / PATCH / POST msg / DELETE; missing -> 404
            for method, sub, body in (
                ("GET", f"/v1/chat/threads/{tid}", None),
                ("PATCH", f"/v1/chat/threads/{tid}", {"title": "Hijack"}),
                ("POST", f"/v1/chat/threads/{tid}/messages", {"role": "user", "content": "hi"}),
                ("DELETE", f"/v1/chat/threads/{tid}", None),
            ):
                st, _, _ = srv.request(method, sub, headers={"X-AIOS-Token": bob_tok}, json_body=body)
                self.assertEqual(st, 403, f"Expected 403 for bob on {method} {sub}")

            st_missing, _, _ = srv.request(
                "GET", "/v1/chat/threads/thr_does_not_exist", headers={"X-AIOS-Token": alice_tok}
            )
            self.assertEqual(st_missing, 404)

            # Delete as alice -> 200 and then 404
            st_del, _, _ = srv.request(
                "DELETE", f"/v1/chat/threads/{tid}", headers={"X-AIOS-Token": alice_tok}
            )
            self.assertEqual(st_del, 200)
            st_after, _, _ = srv.request(
                "GET", f"/v1/chat/threads/{tid}", headers={"X-AIOS-Token": alice_tok}
            )
            self.assertEqual(st_after, 404)

            # 4. Context preview: Brain ACL + brain.read scope & policy
            ctx.brain.write_note(
                title="Shared Architecture Note",
                body="The phoenix recovery protocol uses deterministic checkpoints.",
                space="shared",
                kind="spec",
                agent_id="root",
            )
            ctx.brain.write_note(
                title="Bob Private Secret",
                body="phoenix secret alpha-beta-gamma",
                space="agent-bob",
                kind="fact",
                agent_id="bob",
            )

            st_prev_bob_denied, _, _ = srv.request(
                "POST",
                "/v1/chat/context-preview",
                headers={"X-AIOS-Token": bob_tok},
                json_body={"query": "phoenix"},
            )
            self.assertEqual(st_prev_bob_denied, 403)

            st_prev, _, prev_data = srv.request(
                "POST",
                "/v1/chat/context-preview",
                headers={"X-AIOS-Token": alice_tok},
                json_body={"query": "phoenix", "limit": 5},
            )
            self.assertEqual(st_prev, 200, prev_data)
            notes = prev_data["notes"]
            self.assertTrue(any(n["title"] == "Shared Architecture Note" for n in notes))
            self.assertFalse(any(n["space"] == "agent-bob" for n in notes))
            for n in notes:
                self.assertEqual(set(n.keys()), {"node_id", "title", "space", "kind", "score", "snippet"})

            # 5. Local detect: root & provider.read non-root allowed, bob denied
            st_ld_denied, _, _ = srv.request(
                "GET", "/v1/providers/local-detect", headers={"X-AIOS-Token": bob_tok}
            )
            self.assertEqual(st_ld_denied, 403)

            # Real detect_local_llm_endpoints endpoint test (loopback probes with fast offline fallback)
            st_ld_real, _, ld_real = srv.request(
                "GET",
                "/v1/providers/local-detect",
                headers={"X-AIOS-Token": self.root_token},
            )
            self.assertEqual(st_ld_real, 200, ld_real)
            self.assertIn("endpoints", ld_real)
            self.assertIsInstance(ld_real["endpoints"], list)

            fake_mod = types.ModuleType("aios.providers.local_detect")
            fake_mod.detect_local_llm_endpoints = lambda: [  # type: ignore[attr-defined]
                {"runtime": "ollama", "base_url": "http://127.0.0.1:11434/v1", "models": ["llama3"], "reachable": True}
            ]
            with mock.patch.dict("sys.modules", {"aios.providers.local_detect": fake_mod}):
                st_ld_root, _, ld_root = srv.request(
                    "GET",
                    "/v1/providers/local-detect",
                    headers={"X-AIOS-Token": self.root_token},
                )
                self.assertEqual(st_ld_root, 200, ld_root)
                self.assertEqual(len(ld_root["endpoints"]), 1)
                self.assertEqual(ld_root["endpoints"][0]["runtime"], "ollama")

                st_ld_alice, _, ld_alice = srv.request(
                    "GET",
                    "/v1/providers/local-detect",
                    headers={"X-AIOS-Token": alice_tok},
                )
                self.assertEqual(st_ld_alice, 200, ld_alice)
                self.assertEqual(ld_alice["endpoints"][0]["runtime"], "ollama")

    def test_runtime_run_and_chat_return_recalled_notes(self) -> None:
        scripted = [
            {
                "id": "cmpl-1",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Checked policy."},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 40, "completion_tokens": 12, "total_tokens": 52},
            },
            {
                "id": "cmpl-2",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Follow-up complete."},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 45, "completion_tokens": 14, "total_tokens": 59},
            },
        ]
        mock_state = _MockOpenAIState(scripted)
        mock_server = ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_openai_handler(mock_state))
        host, port = mock_server.server_address
        mock_thread = threading.Thread(target=mock_server.serve_forever, daemon=True)
        mock_thread.start()

        cfg = AIOSConfig(home_dir=self.home / "rt_recalled")
        ctx = build_kernel(cfg, enable_browser=False)
        try:
            ctx.brain.write_note(
                title="Safety Directive",
                body="Always check orbit telemetry before burn.",
                space="shared",
                kind="policy",
                pinned=True,
                agent_id="root",
            )
            # Create 15 relevant notes to verify deduplication & 12-item cap
            for idx in range(15):
                ctx.brain.write_note(
                    title=f"Orbit Note {idx}",
                    body=f"Telemetry orbit calibration constant #{idx} for thrusters.",
                    space="shared",
                    kind="fact",
                    agent_id="root",
                )

            ctx.providers.add_provider(
                "openai",
                kind="openai_compat",
                base_url=f"http://{host}:{port}/v1",
                api_key="sk-test-recalled",
            )
            ctx.router.set_profile("root", default_model="openai:gpt-4o")

            run_res = ctx.runtime.run(
                goal="Verify orbit calibration telemetry and safety directive.",
                agent_id="root",
                max_steps=4,
            )
            self.assertEqual(run_res["status"], "completed")
            self.assertIn("final_answer", run_res)
            self.assertIn("steps", run_res)
            self.assertIn("recalled_notes", run_res)

            recalled = run_res["recalled_notes"]
            self.assertGreaterEqual(len(recalled), 2)
            self.assertLessEqual(len(recalled), 12)
            node_ids = [n["node_id"] for n in recalled]
            self.assertEqual(len(node_ids), len(set(node_ids)), "recalled_notes must be unique")
            for note in recalled:
                self.assertEqual(set(note.keys()), {"node_id", "title", "space", "kind"})
            safety = next(n for n in recalled if n["title"] == "Safety Directive")
            self.assertEqual(safety["kind"], "policy")

            # chat() continuing same run_id also includes recalled_notes & preserves keys
            chat_res = ctx.runtime.chat(
                message="Report orbit calibration constant summary.",
                run_id=run_res["run_id"],
                agent_id="root",
                max_steps=4,
            )
            self.assertEqual(chat_res["status"], "completed")
            self.assertEqual(chat_res["run_id"], run_res["run_id"])
            self.assertIn("recalled_notes", chat_res)
            self.assertGreaterEqual(len(chat_res["recalled_notes"]), 1)
            self.assertLessEqual(len(chat_res["recalled_notes"]), 12)
        finally:
            ctx.close()
            mock_server.shutdown()
            mock_server.server_close()
            mock_thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
