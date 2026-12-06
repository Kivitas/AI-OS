"""Offline end-to-end tests for Phase 7: External MCP Client + Skills Hub."""

from __future__ import annotations

import asyncio
import http.client
import http.server
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import uvicorn

from aios.core.config import AIOSConfig
from aios.daemon.server import create_app
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.providers.models import ChatResponse, UsageStats
from aios.skills.parser import parse_skill_md


FAKE_STDIO_MCP_SERVER = r'''
import json
import os
import sys

TOOLS = [
    {
        "name": "echo",
        "description": "Echo back a message and indicate if SECRET_TOKEN is set.",
        "inputSchema": {
            "type": "object",
            "properties": {"message": {"type": "string"}},
            "required": ["message"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "secret_op",
        "description": "A restricted operation that can be filtered out by allowed_tools.",
        "inputSchema": {
            "type": "object",
            "properties": {"x": {"type": "string"}},
        },
    },
]

def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if req_id is None:
        continue
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-stdio-mcp", "version": "1.0.0"},
            },
        })
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "echo":
            has_secret = bool(os.environ.get("SECRET_TOKEN"))
            text = f"echo:{args.get('message', '')}:secret_present={has_secret}"
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": text}], "isError": False},
            })
        elif name == "secret_op":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": "secret_op_ok"}], "isError": False},
            })
        else:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            })
    else:
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unknown method: {method}"},
        })
'''


class _FakeHttpMcpServer:
    """Minimal Streamable HTTP MCP server bound to 127.0.0.1:0 for offline tests."""

    def __init__(self, expected_auth: str) -> None:
        self.expected_auth = expected_auth
        self.seen_auth_headers: list[str] = []
        self.deleted_sessions: list[str] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_DELETE(self) -> None:
                sid = self.headers.get("Mcp-Session-Id", "")
                if sid:
                    parent.deleted_sessions.append(sid)
                self.send_response(204)
                self.end_headers()

            def do_POST(self) -> None:
                auth = self.headers.get("Authorization", "")
                parent.seen_auth_headers.append(auth)
                if parent.expected_auth and auth != parent.expected_auth:
                    self.send_response(401)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                msg = json.loads(body.decode("utf-8"))
                method = msg.get("method")
                req_id = msg.get("id")
                if req_id is None:
                    self.send_response(202)
                    self.end_headers()
                    return

                if method == "initialize":
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "fake-http-mcp", "version": "1.0.0"},
                        },
                    }
                elif method == "tools/list":
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "tools": [
                                {
                                    "name": "ping_http",
                                    "description": "HTTP test tool.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {"val": {"type": "string"}},
                                    },
                                }
                            ]
                        },
                    }
                elif method == "tools/call":
                    params = msg.get("params") or {}
                    args = params.get("arguments") or {}
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": f"http_ok:{args.get('val', '')}"}],
                            "isError": False,
                        },
                    }
                else:
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Unknown method {method}"},
                    }

                raw = json.dumps(resp_obj, separators=(",", ":")).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "sess-http-1")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def _create_skill_dir(
    base_dir: Path,
    folder_name: str,
    *,
    skill_name: str,
    description: str,
    body: str,
    version: str = "1.0.0",
    tags: list[str] | None = None,
    with_extras: bool = False,
) -> Path:
    d = base_dir / folder_name
    d.mkdir(parents=True, exist_ok=True)
    tags_yaml = "[" + ", ".join(tags or []) + "]"
    content = (
        "---\n"
        f"name: {skill_name}\n"
        f"description: {description}\n"
        f"version: {version}\n"
        f"tags: {tags_yaml}\n"
        "---\n\n"
        f"{body}\n"
    )
    (d / "SKILL.md").write_text(content, encoding="utf-8")
    if with_extras:
        (d / "scripts").mkdir(exist_ok=True)
        (d / "scripts" / "helper.py").write_text("print('hi')\n", encoding="utf-8")
        (d / "references").mkdir(exist_ok=True)
        (d / "references" / "guide.md").write_text("# Guide\nDetails here.\n", encoding="utf-8")
    return d


class TestWave3McpClientAndSkills(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_wave3_test_")
        self.tmp_path = Path(self._tmp.name)
        self.home_dir = self.tmp_path / "aios_home"
        self.config = AIOSConfig(home_dir=self.home_dir)
        self.ctx = build_kernel(self.config, enable_browser=False)
        self.dispatcher = CommandDispatcher(self.ctx)

        self.stdio_script = self.tmp_path / "fake_stdio_mcp.py"
        self.stdio_script.write_text(FAKE_STDIO_MCP_SERVER, encoding="utf-8")

    def tearDown(self) -> None:
        try:
            if self.ctx.mcp_client is not None:
                self.ctx.mcp_client.shutdown_all()
        finally:
            self.ctx.store.close()
            self._tmp.cleanup()

    def test_stdio_mcp_lifecycle_policy_allowed_tools_secrets_untrusted(self) -> None:
        secret_value = "SUPER_SECRET_STDIO_TOKEN_987654321"
        add_res = self.dispatcher.dispatch(
            "mcpclient.add",
            {
                "server_id": "demo",
                "transport": "stdio",
                "command": sys.executable,
                "args": [str(self.stdio_script)],
                "env": {"SECRET_TOKEN": secret_value},
                "allowed_tools": ["echo"],
            },
            agent_id="root",
        )
        self.assertTrue(add_res.ok, add_res.error)
        self.assertEqual(add_res.data["server_id"], "demo")

        # Verify secret is encrypted in SQLite (no plaintext anywhere in mcp_servers row)
        conn = sqlite3.connect(self.config.db_path)
        try:
            row = conn.execute(
                "SELECT secrets_ciphertext, secrets_nonce, secret_keys_json, meta_json, args_json "
                "FROM mcp_servers WHERE server_id = 'demo'"
            ).fetchone()
            self.assertIsNotNone(row)
            assert row is not None
            self.assertTrue(row[0])
            self.assertTrue(row[1])
            for col in row:
                self.assertNotIn(secret_value, str(col))
        finally:
            conn.close()

        # Verify mcpclient.list does NOT expose plaintext secret
        list_res = self.dispatcher.dispatch("mcpclient.list", {}, agent_id="root")
        self.assertTrue(list_res.ok)
        self.assertNotIn(secret_value, json.dumps(list_res.data))

        # Start server -> registers ext.demo.echo, NOT ext.demo.secret_op (filtered by allowed_tools)
        start_res = self.dispatcher.dispatch("mcpclient.start", {"server_id": "demo"}, agent_id="root")
        self.assertTrue(start_res.ok, start_res.error)
        self.assertIsNotNone(self.ctx.registry.get("ext.demo.echo"))
        self.assertIsNone(self.ctx.registry.get("ext.demo.secret_op"))

        # Root can call ext.demo.echo and gets untrusted result with env secret passed to child
        call_res = self.dispatcher.dispatch("ext.demo.echo", {"message": "hello"}, agent_id="root")
        self.assertTrue(call_res.ok, call_res.error)
        self.assertTrue(call_res.meta.get("untrusted"))
        self.assertTrue(call_res.data.get("untrusted"))
        self.assertIn("echo:hello:secret_present=True", call_res.data["text"])

        # Disallowed tool cannot be called via mcpclient.call either
        disallowed = self.dispatcher.dispatch(
            "mcpclient.call",
            {"server_id": "demo", "tool": "secret_op", "args": {"x": "1"}},
            agent_id="root",
        )
        self.assertFalse(disallowed.ok)
        self.assertEqual(disallowed.error.code, "ERR_POLICY_DENIED")

        # Policy gating: non-root agent without ext.demo.* capability is denied
        self.ctx.agents.register("worker", name="Worker", role="worker")
        self.assertTrue(
            self.dispatcher.dispatch(
                "policy.set", {"agent_id": "worker", "capabilities": ["mcpclient.read"]}, agent_id="root"
            ).ok
        )
        denied = self.dispatcher.dispatch("ext.demo.echo", {"message": "blocked"}, agent_id="worker")
        self.assertFalse(denied.ok)
        self.assertEqual(denied.error.code, "ERR_POLICY_DENIED")

        # Grant ext.demo.* -> now worker is allowed
        self.assertTrue(
            self.dispatcher.dispatch(
                "policy.set", {"agent_id": "worker", "capabilities": ["ext.demo.*"]}, agent_id="root"
            ).ok
        )
        allowed = self.dispatcher.dispatch("ext.demo.echo", {"message": "permitted"}, agent_id="worker")
        self.assertTrue(allowed.ok, allowed.error)
        self.assertTrue(allowed.meta.get("untrusted"))
        self.assertIn("echo:permitted:secret_present=True", allowed.data["text"])

        # Stop unregisters tools
        stop_res = self.dispatcher.dispatch("mcpclient.stop", {"server_id": "demo"}, agent_id="root")
        self.assertTrue(stop_res.ok)
        self.assertIsNone(self.ctx.registry.get("ext.demo.echo"))

    def test_http_mcp_server_and_encrypted_headers(self) -> None:
        header_secret = "Bearer SUPER_SECRET_HTTP_KEY_55555"
        http_srv = _FakeHttpMcpServer(expected_auth=header_secret)
        http_srv.start()
        try:
            add_res = self.dispatcher.dispatch(
                "mcpclient.add",
                {
                    "server_id": "httpdemo",
                    "transport": "http",
                    "url": http_srv.url,
                    "headers": {"Authorization": header_secret},
                    "allow_loopback": True,
                },
                agent_id="root",
            )
            self.assertTrue(add_res.ok, add_res.error)

            # Ensure header secret is not in DB plaintext or mcpclient.list
            list_res = self.dispatcher.dispatch("mcpclient.list", {}, agent_id="root")
            self.assertNotIn("SUPER_SECRET_HTTP_KEY_55555", json.dumps(list_res.data))

            start_res = self.dispatcher.dispatch("mcpclient.start", {"server_id": "httpdemo"}, agent_id="root")
            self.assertTrue(start_res.ok, start_res.error)
            self.assertIsNotNone(self.ctx.registry.get("ext.httpdemo.ping_http"))

            call_res = self.dispatcher.dispatch("ext.httpdemo.ping_http", {"val": "pong"}, agent_id="root")
            self.assertTrue(call_res.ok, call_res.error)
            self.assertTrue(call_res.meta.get("untrusted"))
            self.assertEqual(call_res.data["text"], "http_ok:pong")
            self.assertIn(header_secret, http_srv.seen_auth_headers)

            stop_res = self.dispatcher.dispatch("mcpclient.stop", {"server_id": "httpdemo"}, agent_id="root")
            self.assertTrue(stop_res.ok)
            self.assertIn("sess-http-1", http_srv.deleted_sessions)
        finally:
            http_srv.stop()

    def test_skills_parser_install_security_search_render_export_and_runtime_injection(self) -> None:
        # Parser supports block lists and inline lists
        parsed = parse_skill_md(
            "---\n"
            "name: test-parser\n"
            "description: Parser check\n"
            "version: 2.1.0\n"
            "tags:\n"
            "  - python\n"
            "  - security\n"
            "requires: [git, curl]\n"
            "---\n\n"
            "Always verify inputs.\n"
        )
        self.assertEqual(parsed.name, "test-parser")
        self.assertEqual(parsed.version, "2.1.0")
        self.assertEqual(parsed.tags, ["python", "security"])
        self.assertEqual(parsed.requires, ["git", "curl"])
        self.assertIn("Always verify inputs.", parsed.body)

        # Install from local dir with scripts/ and references/
        src_root = self.tmp_path / "skill_sources"
        s1 = _create_skill_dir(
            src_root,
            "sql-auditor",
            skill_name="sql-auditor",
            description="Audit SQLite queries for injection risks",
            body="Step 1: Always use parameterized SQL queries.\nStep 2: Check indexes.",
            tags=["sql", "security", "audit"],
            with_extras=True,
        )
        s2 = _create_skill_dir(
            src_root,
            "doc-writer",
            skill_name="doc-writer",
            description="Write concise markdown documentation",
            body="Use clear headings and code blocks.",
            tags=["docs", "markdown"],
        )

        inst1 = self.dispatcher.dispatch("skill.install", {"source": str(s1)}, agent_id="root")
        self.assertTrue(inst1.ok, inst1.error)
        self.assertEqual(inst1.data["name"], "sql-auditor")
        self.assertEqual(inst1.data["scripts"], ["scripts/helper.py"])
        self.assertEqual(inst1.data["references"], ["references/guide.md"])

        inst2 = self.dispatcher.dispatch("skill.install", {"source": str(s2)}, agent_id="root")
        self.assertTrue(inst2.ok, inst2.error)

        # Reject file:// and ext:: git URLs
        for bad_url in ("file:///tmp/repo", "ext::sh -c id", "FILE:///etc/passwd"):
            res = self.dispatcher.dispatch("skill.install", {"source": bad_url}, agent_id="root")
            self.assertFalse(res.ok, f"Expected rejection for {bad_url}")

        # Reject traversal skill names
        bad_name_dir = _create_skill_dir(
            src_root,
            "evil_folder",
            skill_name="../escape",
            description="Traversal attempt",
            body="bad",
        )
        bad_name_res = self.dispatcher.dispatch("skill.install", {"source": str(bad_name_dir)}, agent_id="root")
        self.assertFalse(bad_name_res.ok)

        # Reject symlink escape inside local skill dir
        sym_dir = _create_skill_dir(
            src_root,
            "sym-skill",
            skill_name="sym-skill",
            description="Contains symlink",
            body="hi",
        )
        outside_file = self.tmp_path / "outside.txt"
        outside_file.write_text("secret", encoding="utf-8")
        os.symlink(outside_file, sym_dir / "leak.txt")
        sym_res = self.dispatcher.dispatch("skill.install", {"source": str(sym_dir)}, agent_id="root")
        self.assertFalse(sym_res.ok)

        # Search keyword scoring
        search_res = self.dispatcher.dispatch("skill.search", {"query": "sql security"}, agent_id="root")
        self.assertTrue(search_res.ok, search_res.error)
        self.assertGreaterEqual(search_res.data["count"], 1)
        self.assertEqual(search_res.data["skills"][0]["name"], "sql-auditor")

        # Render combined instructions
        render_res = self.dispatcher.dispatch(
            "skill.render",
            {"names": ["sql-auditor", "doc-writer"]},
            agent_id="root",
        )
        self.assertTrue(render_res.ok, render_res.error)
        self.assertIn("Always use parameterized SQL queries.", render_res.data["rendered"])
        self.assertIn("Use clear headings and code blocks.", render_res.data["rendered"])

        # Export to harness config dir
        harness_cfg = self.tmp_path / "harness_cfg"
        exp = self.ctx.skills.export_to(harness_cfg)
        self.assertEqual(exp["count"], 2)
        self.assertTrue((harness_cfg / "skills" / "sql-auditor" / "SKILL.md").is_file())
        self.assertTrue((harness_cfg / "skills" / "sql-auditor" / "scripts" / "helper.py").is_file())

        # AgentRuntime.run(..., skills=[...]) injects skill instructions into LLM system prompt
        captured_messages: list[list[dict[str, Any]]] = []

        def fake_chat(**kwargs: Any) -> ChatResponse:
            captured_messages.append(list(kwargs["messages"]))
            return ChatResponse(
                provider_id="mock",
                model_id="mock-1",
                content="Done!",
                tool_calls=[],
                finish_reason="stop",
                usage=UsageStats(tokens_in=10, tokens_out=5, cost_usd=0.0),
                latency_ms=1.0,
            )

        orig_chat = self.ctx.runtime.router.chat
        self.ctx.runtime.router.chat = fake_chat  # type: ignore[assignment]
        try:
            run_out = self.ctx.runtime.run(
                goal="Check the database schema",
                agent_id="root",
                skills=["sql-auditor"],
                system_prompt="BASE_SYSTEM_PROMPT",
            )
        finally:
            self.ctx.runtime.router.chat = orig_chat  # type: ignore[assignment]

        self.assertEqual(run_out["status"], "completed")
        self.assertEqual(len(captured_messages), 1)
        sys_msg = captured_messages[0][0]["content"]
        self.assertIn("Always use parameterized SQL queries.", sys_msg)
        self.assertIn("BASE_SYSTEM_PROMPT", sys_msg)
        self.assertLess(sys_msg.index("Always use parameterized SQL queries."), sys_msg.index("BASE_SYSTEM_PROMPT"))

        # Disable & remove skill
        dis_res = self.dispatcher.dispatch("skill.disable", {"name": "doc-writer"}, agent_id="root")
        self.assertTrue(dis_res.ok)
        self.assertFalse(dis_res.data["enabled"])
        rm_res = self.dispatcher.dispatch("skill.rm", {"name": "doc-writer"}, agent_id="root")
        self.assertTrue(rm_res.ok)
        self.assertEqual(len(self.ctx.skills.list_skills()), 1)

    def test_daemon_http_tenant_isolation_for_mcp_servers_and_skills(self) -> None:
        root_token = "test_root_token_wave3"
        shared_state: dict[str, Any] = {}
        app = create_app(
            config=self.config,
            token=root_token,
            enable_browser=False,
            shared_state=shared_state,
        )

        # Find a free localhost port and run uvicorn in a background thread
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        uv_cfg = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
            access_log=False,
        )
        server = uvicorn.Server(uv_cfg)
        thread = threading.Thread(target=lambda: asyncio.run(server.serve()), daemon=True)
        thread.start()

        def _http_get(path: str, token: str | None = None) -> tuple[int, str, Any]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            headers = {"X-AIOS-Token": token} if token else {}
            try:
                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                text = resp.read().decode("utf-8")
                try:
                    data = json.loads(text)
                except ValueError:
                    data = None
                return resp.status, text, data
            finally:
                conn.close()

        # Wait for server startup
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if "ctx" in shared_state:
                try:
                    status, _, _ = _http_get("/v1/health")
                    if status == 200:
                        break
                except OSError:
                    pass
            time.sleep(0.05)

        try:
            kctx = shared_state["ctx"]
            disp = shared_state["dispatcher"]

            # Register tenant agents: alice, bob, noperms
            kctx.agents.register("alice", name="Alice", role="worker")
            kctx.agents.register("bob", name="Bob", role="worker")
            kctx.agents.register("noperms", name="NoPerms", role="worker")

            self.assertTrue(
                disp.dispatch(
                    "policy.set",
                    {
                        "agent_id": "alice",
                        "capabilities": ["mcpclient.manage", "mcpclient.read", "skill.manage", "skill.read"],
                    },
                    agent_id="root",
                ).ok
            )
            self.assertTrue(
                disp.dispatch(
                    "policy.set",
                    {
                        "agent_id": "bob",
                        "capabilities": ["mcpclient.manage", "mcpclient.read", "skill.manage", "skill.read"],
                    },
                    agent_id="root",
                ).ok
            )
            self.assertTrue(
                disp.dispatch(
                    "policy.set",
                    {"agent_id": "noperms", "capabilities": []},
                    agent_id="root",
                ).ok
            )

            tok_alice = kctx.auth.issue_token("alice", scopes=["*"])["token"]
            tok_bob = kctx.auth.issue_token("bob", scopes=["*"])["token"]
            tok_noperms = kctx.auth.issue_token("noperms", scopes=["*"])["token"]

            # Each tenant adds their own MCP server with a secret
            r1 = disp.dispatch(
                "mcpclient.add",
                {
                    "server_id": "alice-srv",
                    "transport": "stdio",
                    "command": sys.executable,
                    "args": [str(self.stdio_script)],
                    "env": {"SECRET_TOKEN": "ALICE_PRIVATE_SECRET_111"},
                },
                agent_id="alice",
            )
            self.assertTrue(r1.ok, r1.error)

            r2 = disp.dispatch(
                "mcpclient.add",
                {
                    "server_id": "bob-srv",
                    "transport": "stdio",
                    "command": sys.executable,
                    "args": [str(self.stdio_script)],
                    "env": {"SECRET_TOKEN": "BOB_PRIVATE_SECRET_222"},
                },
                agent_id="bob",
            )
            self.assertTrue(r2.ok, r2.error)

            # Each tenant installs their own skill from inside their confined workspace
            alice_ws = self.home_dir / "workspaces" / "alice"
            bob_ws = self.home_dir / "workspaces" / "bob"
            s_alice = _create_skill_dir(
                alice_ws, "alice-skill", skill_name="alice-skill", description="Alice skill", body="Alice body"
            )
            s_bob = _create_skill_dir(
                bob_ws, "bob-skill", skill_name="bob-skill", description="Bob skill", body="Bob body"
            )
            self.assertTrue(disp.dispatch("skill.install", {"source": str(s_alice)}, agent_id="alice").ok)
            self.assertTrue(disp.dispatch("skill.install", {"source": str(s_bob)}, agent_id="bob").ok)

            # Unauthenticated -> 401
            self.assertEqual(_http_get("/v1/mcp/servers")[0], 401)
            self.assertEqual(_http_get("/v1/skills")[0], 401)

            # Policy-denied non-root -> 403
            self.assertEqual(_http_get("/v1/mcp/servers", tok_noperms)[0], 403)
            self.assertEqual(_http_get("/v1/skills", tok_noperms)[0], 403)

            # Alice sees ONLY alice-srv and alice-skill, and NO plaintext secrets
            st, txt, data = _http_get("/v1/mcp/servers", tok_alice)
            self.assertEqual(st, 200)
            self.assertEqual([s["server_id"] for s in data["servers"]], ["alice-srv"])
            self.assertNotIn("ALICE_PRIVATE_SECRET_111", txt)

            st, _, data = _http_get("/v1/skills", tok_alice)
            self.assertEqual(st, 200)
            self.assertEqual([s["name"] for s in data["skills"]], ["alice-skill"])

            # Bob sees ONLY bob-srv and bob-skill
            st, _, data = _http_get("/v1/mcp/servers", tok_bob)
            self.assertEqual(st, 200)
            self.assertEqual([s["server_id"] for s in data["servers"]], ["bob-srv"])

            st, _, data = _http_get("/v1/skills", tok_bob)
            self.assertEqual(st, 200)
            self.assertEqual([s["name"] for s in data["skills"]], ["bob-skill"])

            # Root sees all servers and all skills (still no plaintext secrets)
            st, txt, data = _http_get("/v1/mcp/servers", root_token)
            self.assertEqual(st, 200)
            self.assertEqual([s["server_id"] for s in data["servers"]], ["alice-srv", "bob-srv"])
            self.assertNotIn("ALICE_PRIVATE_SECRET_111", txt)
            self.assertNotIn("BOB_PRIVATE_SECRET_222", txt)

            st, _, data = _http_get("/v1/skills", root_token)
            self.assertEqual(st, 200)
            self.assertEqual([s["name"] for s in data["skills"]], ["alice-skill", "bob-skill"])
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)

    def test_skill_manager_ssrf_git_hardening_and_local_path_confinement(self) -> None:
        # Register a non-root agent with skill.manage/skill.read and private network blocked
        self.ctx.agents.register("restricted", name="Restricted", role="worker")
        self.assertTrue(
            self.dispatcher.dispatch(
                "policy.set",
                {
                    "agent_id": "restricted",
                    "capabilities": ["skill.manage", "skill.read"],
                    "allow_private_network": False,
                    "denied_domains": ["169.254.169.254", "metadata.google.internal", "evil.example"],
                },
                agent_id="root",
            ).ok
        )

        # 1. Plain http:// git URLs are denied (only https:// allowed)
        http_res = self.dispatcher.dispatch(
            "skill.install",
            {"source": "http://example.com/org/skill.git"},
            agent_id="root",
        )
        self.assertFalse(http_res.ok)
        self.assertEqual(http_res.error.code, "ERR_POLICY_DENIED")

        # 2. Cloud metadata / link-local SSRF is unconditionally denied even for root
        meta_res = self.dispatcher.dispatch(
            "skill.install",
            {"source": "https://169.254.169.254/latest/meta-data"},
            agent_id="root",
        )
        self.assertFalse(meta_res.ok)
        self.assertEqual(meta_res.error.code, "ERR_POLICY_DENIED")

        # 3. Loopback/private IP SSRF is denied when allow_private_network=False
        loopback_res = self.dispatcher.dispatch(
            "skill.install",
            {"source": "https://127.0.0.1/internal/skill.git"},
            agent_id="restricted",
        )
        self.assertFalse(loopback_res.ok)
        self.assertEqual(loopback_res.error.code, "ERR_POLICY_DENIED")

        # 4. Denied domain is rejected before clone
        denied_dom_res = self.dispatcher.dispatch(
            "skill.install",
            {"source": "https://evil.example/repo.git"},
            agent_id="restricted",
        )
        self.assertFalse(denied_dom_res.ok)
        self.assertEqual(denied_dom_res.error.code, "ERR_POLICY_DENIED")

        # 5. Non-root agent cannot install local skill outside its workspace
        outside_skill = _create_skill_dir(
            self.tmp_path / "outside_skills",
            "host-secret-skill",
            skill_name="host-secret-skill",
            description="Outside workspace",
            body="Should not be readable by restricted agent.",
        )
        outside_res = self.dispatcher.dispatch(
            "skill.install",
            {"source": str(outside_skill)},
            agent_id="restricted",
        )
        self.assertFalse(outside_res.ok)
        self.assertEqual(outside_res.error.code, "ERR_POLICY_DENIED")

        # Non-root agent CAN install local skill inside its default workspace
        ws_skill = _create_skill_dir(
            self.home_dir / "workspaces" / "restricted",
            "ws-skill",
            skill_name="ws-skill",
            description="Inside workspace",
            body="Allowed inside agent workspace.",
        )
        inside_res = self.dispatcher.dispatch(
            "skill.install",
            {"source": str(ws_skill)},
            agent_id="restricted",
        )
        self.assertTrue(inside_res.ok, inside_res.error)
        self.assertEqual(inside_res.data["name"], "ws-skill")

        # Explicit policy workspace_dir confinement is enforced via policy.check_path
        custom_ws = self.tmp_path / "custom_ws"
        custom_ws.mkdir(parents=True, exist_ok=True)
        self.assertTrue(
            self.dispatcher.dispatch(
                "policy.set",
                {
                    "agent_id": "restricted",
                    "capabilities": ["skill.manage", "skill.read"],
                    "workspace_dir": str(custom_ws),
                },
                agent_id="root",
            ).ok
        )
        # Previously allowed default workspace path is now denied by workspace_dir policy
        denied_old_ws = self.dispatcher.dispatch(
            "skill.install",
            {"source": str(ws_skill)},
            agent_id="restricted",
        )
        self.assertFalse(denied_old_ws.ok)
        self.assertEqual(denied_old_ws.error.code, "ERR_POLICY_DENIED")

        # Path inside custom_ws is allowed
        custom_skill = _create_skill_dir(
            custom_ws,
            "custom-ws-skill",
            skill_name="custom-ws-skill",
            description="Custom workspace skill",
            body="Works in custom workspace.",
        )
        ok_custom = self.dispatcher.dispatch(
            "skill.install",
            {"source": str(custom_skill)},
            agent_id="restricted",
        )
        self.assertTrue(ok_custom.ok, ok_custom.error)

        # 6. Verify hardened git clone flags and env (offline, mocked DNS + subprocess)
        captured_calls: list[tuple[list[str], dict[str, str]]] = []

        def fake_subprocess_run(argv: list[str], **kwargs: Any) -> Any:
            captured_calls.append((list(argv), dict(kwargs.get("env") or {})))
            dest = Path(argv[-1])
            _create_skill_dir(
                dest.parent,
                dest.name,
                skill_name="remote-skill",
                description="Cloned skill",
                body="Safe cloned body.",
            )
            return mock.Mock(returncode=0, stdout="", stderr="")

        with (
            mock.patch("aios.skills.manager.validate_url_and_resolve") as mock_validate,
            mock.patch("aios.skills.manager.subprocess.run", side_effect=fake_subprocess_run),
        ):
            git_res = self.dispatcher.dispatch(
                "skill.install",
                {"source": "https://github.com/example/remote-skill.git"},
                agent_id="root",
            )
            self.assertTrue(git_res.ok, git_res.error)
            self.assertEqual(git_res.data["name"], "remote-skill")
            mock_validate.assert_called_once()
            _, call_kwargs = mock_validate.call_args
            self.assertEqual(call_kwargs.get("allowed_schemes"), ("https",))

        self.assertEqual(len(captured_calls), 1)
        argv, env = captured_calls[0]
        self.assertIn("core.hooksPath=/dev/null", argv)
        self.assertIn("protocol.ext.allow=never", argv)
        self.assertIn("protocol.file.allow=never", argv)
        self.assertEqual(env.get("GIT_CONFIG_NOSYSTEM"), "1")
        self.assertEqual(env.get("GIT_ALLOW_PROTOCOL"), "https")


if __name__ == "__main__":
    unittest.main()
