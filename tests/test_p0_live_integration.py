# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Phase P0 real-world live integration tests (gated on AIOS_LIVE=1).

All tests skip cleanly when ``AIOS_LIVE != 1`` or when an external binary/image
(Docker + ``aios-box:latest``, Hermes, OpenClaw, Xvfb) is unavailable.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Optional

from aios.box.container_backend import ContainerBackend
from aios.box.manager import BoxManager
from aios.brain.manager import ensure_brain_schema
from aios.brain.obsidian import ObsidianBridge
from aios.brain.vault import BrainVault
from aios.core.config import AIOSConfig
from aios.desktop.manager import VirtualDesktopManager, _render_mock_png
from aios.harnesses.base import HarnessProfile
from aios.harnesses.hermes import HermesAdapter
from aios.harnesses.openclaw import OpenClawAdapter
from aios.store.sqlite_store import SQLiteStore

LIVE_ENABLED = os.environ.get("AIOS_LIVE") == "1"
REPO_ROOT = Path(__file__).resolve().parent.parent


def _is_trusted_tmp_binary(path_str: str) -> bool:
    """Only allow /tmp fallback binaries if explicitly opted in or owned by current uid (not world-writable)."""
    p = Path(path_str)
    if not p.is_file():
        return False
    if os.environ.get("AIOS_ALLOW_TMP_HARNESS_BIN") == "1":
        return True
    try:
        st = p.stat()
    except OSError:
        return False
    return st.st_uid == os.getuid() and not bool(st.st_mode & 0o002)


def _find_hermes_bin() -> Optional[str]:
    for candidate in (
        os.environ.get("AIOS_HERMES_BIN"),
        shutil.which("hermes"),
    ):
        if candidate and Path(candidate).is_file():
            return str(candidate)
    fallback = "/tmp/p0/hv/bin/hermes"
    if _is_trusted_tmp_binary(fallback):
        return fallback
    return None


def _find_openclaw_bin() -> Optional[str]:
    for candidate in (
        os.environ.get("AIOS_OPENCLAW_BIN"),
        shutil.which("openclaw"),
    ):
        if candidate and Path(candidate).is_file():
            return str(candidate)
    fallback = "/tmp/p0/oc/node_modules/.bin/openclaw"
    if _is_trusted_tmp_binary(fallback):
        return fallback
    return None


def _docker_image_available(image: str = "aios-box:latest") -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _start_fake_openai_server(reply_text: str = "PONG-FROM-AIOS-GW"):
    """Start a local OpenAI-compatible HTTP server supporting /v1/models and /v1/chat/completions."""
    requests_log: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def _send_json(self, obj: dict[str, Any], status: int = 200) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            requests_log.append(
                {
                    "method": "GET",
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                }
            )
            self._send_json(
                {
                    "object": "list",
                    "data": [{"id": "default", "object": "model"}],
                }
            )

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            requests_log.append(
                {
                    "method": "POST",
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "model": body.get("model"),
                    "stream": body.get("stream"),
                }
            )
            model_name = body.get("model") or "default"
            if body.get("stream"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                for delta in ({"role": "assistant", "content": reply_text}, {}):
                    chunk = {
                        "id": "chatcmpl-p0",
                        "object": "chat.completion.chunk",
                        "model": model_name,
                        "choices": [
                            {
                                "index": 0,
                                "delta": delta,
                                "finish_reason": None if delta else "stop",
                            }
                        ],
                    }
                    self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                return

            self._send_json(
                {
                    "id": "chatcmpl-p0",
                    "object": "chat.completion",
                    "model": model_name,
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": reply_text},
                        }
                    ],
                    "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
                }
            )

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/v1", requests_log


_OBSIDIAN_STDIO_MCP_SERVER_SCRIPT = r'''
import json
import os
import sys
from pathlib import Path

vault_dir = Path(sys.argv[1]).resolve()
api_key_seen = os.environ.get("OBSIDIAN_API_KEY", "")


def respond(req_id, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": req_id}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "initialize":
        respond(
            req_id,
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "obsidian-vault-mcp", "version": "1.0.0"},
            },
        )
    elif method == "notifications/initialized":
        continue
    elif method == "ping":
        respond(req_id, {})
    elif method == "tools/list":
        respond(
            req_id,
            {
                "tools": [
                    {
                        "name": "search_notes",
                        "description": "Search markdown notes in the Obsidian vault.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"query": {"type": "string"}},
                            "required": ["query"],
                        },
                    },
                    {
                        "name": "read_note",
                        "description": "Read a markdown note by relative path.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"path": {"type": "string"}},
                            "required": ["path"],
                        },
                    },
                ]
            },
        )
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "search_notes":
            q = str(args.get("query") or "").lower()
            matches = []
            for md in sorted(vault_dir.rglob("*.md")):
                text = md.read_text(encoding="utf-8", errors="replace")
                if q in text.lower() or q in md.name.lower():
                    matches.append(
                        {
                            "path": str(md.relative_to(vault_dir)),
                            "snippet": text.strip()[:200],
                        }
                    )
            respond(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {"matches": matches, "auth_present": bool(api_key_seen)}
                            ),
                        }
                    ],
                    "isError": False,
                },
            )
        elif name == "read_note":
            rel = str(args.get("path") or "")
            target = (vault_dir / rel).resolve()
            if not target.is_relative_to(vault_dir) or not target.is_file():
                respond(
                    req_id,
                    {
                        "content": [{"type": "text", "text": f"Note not found: {rel}"}],
                        "isError": True,
                    },
                )
            else:
                respond(
                    req_id,
                    {
                        "content": [
                            {"type": "text", "text": target.read_text(encoding="utf-8")}
                        ],
                        "isError": False,
                    },
                )
        else:
            respond(req_id, error={"code": -32601, "message": f"Unknown tool: {name}"})
    elif req_id is not None:
        respond(req_id, error={"code": -32601, "message": f"Unknown method: {method}"})
'''


@unittest.skipUnless(LIVE_ENABLED, "Set AIOS_LIVE=1 to run P0 live integration tests")
class TestP0LiveIntegration(unittest.TestCase):
    """End-to-end real-world validation tests for Phase P0."""

    def test_live_docker_container_backend_cli_e2e(self) -> None:
        if not _docker_image_available("aios-box:latest"):
            self.skipTest("Docker or aios-box:latest image not available")

        tmp = Path(tempfile.mkdtemp(prefix="aios_p0_box_test_"))
        box_id: Optional[str] = None
        try:
            def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-m", "aios", "--home", str(tmp), "--json", *args],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )

            r_start = run_cli("daemon", "start")
            self.assertEqual(r_start.returncode, 0, r_start.stderr or r_start.stdout)

            r_create = run_cli(
                "box",
                "create",
                "--backend",
                "container",
                "--image",
                "aios-box:latest",
                "--network-mode",
                "offline",
            )
            self.assertEqual(r_create.returncode, 0, r_create.stderr or r_create.stdout)
            created = json.loads(r_create.stdout)["data"]
            box_id = created["box_id"]
            self.assertEqual(created["backend"], "docker")

            r_bstart = run_cli("box", "start", box_id)
            self.assertEqual(r_bstart.returncode, 0, r_bstart.stderr or r_bstart.stdout)

            r_exec = run_cli(
                "box",
                "exec",
                box_id,
                "--",
                "sh",
                "-c",
                "echo p0-live-ok > /work/probe.txt && cat /work/probe.txt",
            )
            self.assertEqual(r_exec.returncode, 0, r_exec.stderr or r_exec.stdout)
            ex = json.loads(r_exec.stdout)["data"]
            self.assertEqual(ex["exit_code"], 0)
            self.assertIn("p0-live-ok", ex["stdout"])

            r_stats = run_cli("box", "stats", box_id)
            self.assertEqual(r_stats.returncode, 0, r_stats.stderr or r_stats.stdout)
            stats = json.loads(r_stats.stdout)["data"]
            self.assertEqual(stats["backend"], "docker")
            self.assertEqual(stats["isolation_level"], "container")

            r_bstop = run_cli("box", "stop", box_id)
            self.assertEqual(r_bstop.returncode, 0, r_bstop.stderr or r_bstop.stdout)

            r_rm = run_cli("box", "rm", box_id)
            self.assertEqual(r_rm.returncode, 0, r_rm.stderr or r_rm.stdout)
            cname = ContainerBackend.container_name(box_id)
            box_id = None

            inspect = subprocess.run(
                ["docker", "inspect", cname],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(inspect.returncode, 0, f"Container {cname} was not removed")
        finally:
            if box_id is not None:
                subprocess.run(
                    ["docker", "rm", "-f", ContainerBackend.container_name(box_id)],
                    capture_output=True,
                    check=False,
                )
            subprocess.run(
                [sys.executable, "-m", "aios", "--home", str(tmp), "daemon", "stop"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                check=False,
            )
            shutil.rmtree(tmp, ignore_errors=True)

    def test_live_hermes_adapter_real_run(self) -> None:
        hermes_bin = _find_hermes_bin()
        if not hermes_bin:
            self.skipTest("Hermes binary not installed")

        srv, gw_url, reqs = _start_fake_openai_server("PONG-FROM-AIOS-GW")
        tmp = Path(tempfile.mkdtemp(prefix="aios_p0_hermes_test_"))
        try:
            profile = HarnessProfile(
                harness_id="h-p0-live",
                name="hermes-p0-live",
                agent_id="ag-p0",
                kind="hermes",
                config_dir=tmp,
                gateway_url=gw_url,
                agent_token="tok-hermes-live",
                model_spec="default",
                command=hermes_bin,
                workdir=str(tmp),
            )
            adapter = HermesAdapter()
            adapter.generate_config(profile)
            spec = adapter.build_launch_spec(profile, task_prompt="Reply with PONG")

            proc = subprocess.run(
                spec.cmd,
                env=spec.env,
                cwd=spec.cwd,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertIn("PONG-FROM-AIOS-GW", proc.stdout)
            completions = [
                r for r in reqs if r["method"] == "POST" and "/chat/completions" in r["path"]
            ]
            self.assertTrue(completions, f"No chat completions hit gateway: {reqs}")
            self.assertEqual(completions[-1]["auth"], "Bearer tok-hermes-live")
        finally:
            srv.shutdown()
            srv.server_close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_live_openclaw_adapter_real_run(self) -> None:
        openclaw_bin = _find_openclaw_bin()
        if not openclaw_bin:
            self.skipTest("OpenClaw binary not installed")

        srv, gw_url, reqs = _start_fake_openai_server("PONG-FROM-AIOS-GW")
        tmp = Path(tempfile.mkdtemp(prefix="aios_p0_openclaw_test_"))
        try:
            profile = HarnessProfile(
                harness_id="o-p0-live",
                name="openclaw-p0-live",
                agent_id="ag-p0",
                kind="openclaw",
                config_dir=tmp,
                gateway_url=gw_url,
                agent_token="tok-openclaw-live",
                model_spec="default",
                command=openclaw_bin,
                workdir=str(tmp),
            )
            adapter = OpenClawAdapter()
            adapter.generate_config(profile)
            spec = adapter.build_launch_spec(profile, task_prompt="Reply with PONG")

            proc = subprocess.run(
                spec.cmd,
                env=spec.env,
                cwd=spec.cwd,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertIn("PONG-FROM-AIOS-GW", proc.stdout)
            completions = [
                r for r in reqs if r["method"] == "POST" and "/chat/completions" in r["path"]
            ]
            self.assertTrue(completions, f"No chat completions hit gateway: {reqs}")
            self.assertEqual(completions[-1]["auth"], "Bearer tok-openclaw-live")
        finally:
            srv.shutdown()
            srv.server_close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_live_xvfb_real_desktop_screenshot_and_input(self) -> None:
        if shutil.which("Xvfb") is None:
            self.skipTest("Xvfb not installed")

        tmp = Path(tempfile.mkdtemp(prefix="aios_p0_xvfb_test_"))
        store: Optional[SQLiteStore] = None
        dm: Optional[VirtualDesktopManager] = None
        box_id: Optional[str] = None
        try:
            cfg = AIOSConfig(home_dir=tmp)
            cfg.ensure_dirs()
            store = SQLiteStore(cfg.db_path)
            bm = BoxManager(config=cfg, store=store)
            box = bm.create_box(agent_id="root", backend="local")
            box_id = box["box_id"]

            dm = VirtualDesktopManager(config=cfg, store=store, box_manager=bm, prefer_mock=False)
            started = dm.start(box_id, width=640, height=480)
            self.assertEqual(started["mode"], "xvfb")
            self.assertIsNotNone(started["pid"])
            self.assertEqual(started["status"], "running")

            shot = dm.screenshot(box_id, include_base64=True, save=True)
            self.assertEqual(shot["mode"], "xvfb")
            self.assertTrue(Path(shot["path"]).is_file())
            png_bytes = base64.b64decode(shot["image_base64"])
            self.assertEqual(png_bytes[:8], b"\x89PNG\r\n\x1a\n")
            self.assertNotEqual(
                png_bytes,
                _render_mock_png(640, 480),
                "Expected real X11 screenshot bytes, got virtual_mock PNG",
            )

            self.assertTrue(dm.click(box_id, 120, 90)["ok"])
            self.assertTrue(dm.type_text(box_id, "aios")["ok"])
            self.assertTrue(dm.key(box_id, "Return")["ok"])
            self.assertTrue(dm.scroll(box_id, 0, -1)["ok"])

            stopped = dm.stop(box_id)
            self.assertEqual(stopped["status"], "stopped")
            self.assertTrue(stopped["stopped"])
            box_id = None
        finally:
            if dm is not None and box_id is not None:
                try:
                    dm.stop(box_id)
                except Exception:
                    pass
            if store is not None:
                store.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_live_obsidian_mcp_stdio_real_server(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aios_p0_obs_stdio_"))
        store: Optional[SQLiteStore] = None
        try:
            vault_dir = tmp / "my_obsidian_vault"
            vault_dir.mkdir(parents=True)
            (vault_dir / "Architecture.md").write_text(
                "# AIOS Architecture\n\nQuantum-resistant roadmap and sandbox isolation.\n",
                encoding="utf-8",
            )
            (vault_dir / "Roadmap.md").write_text(
                "# Roadmap\n\nPhase P0 validates real integrations.\n",
                encoding="utf-8",
            )
            server_script = tmp / "obsidian_mcp_server.py"
            server_script.write_text(_OBSIDIAN_STDIO_MCP_SERVER_SCRIPT, encoding="utf-8")

            home_dir = tmp / "aios_home"
            cfg = AIOSConfig(home_dir=home_dir)
            cfg.ensure_dirs()
            store = SQLiteStore(cfg.db_path)
            ensure_brain_schema(store)
            vault = BrainVault(home_dir)
            bridge = ObsidianBridge(config=cfg, store=store, vault=vault)

            status = bridge.connect_vault(
                vault_path=vault_dir,
                mode="mirror",
                mcp_server_id="obsidian-local",
                mcp_transport="stdio",
                mcp_command=[sys.executable, str(server_script), str(vault_dir)],
                api_key="obs-stdio-secret-key",
            )
            self.assertTrue(status["connected"])
            self.assertTrue(status["api_key_configured"])
            self.assertEqual(status["mcp_transport"], "stdio")

            sync_res = bridge.sync_now(direction="bidirectional")
            self.assertTrue(sync_res["ok"])

            probe = bridge.probe_mcp(timeout=15.0)
            self.assertTrue(probe["ok"])
            self.assertEqual(probe["transport"], "stdio")
            self.assertEqual(probe["server_info"].get("name"), "obsidian-vault-mcp")
            self.assertIn("search_notes", probe["tools"])
            self.assertIn("read_note", probe["tools"])

            query_res = bridge.query_mcp("quantum", timeout=15.0)
            self.assertTrue(query_res["ok"])
            self.assertEqual(query_res["tool"], "search_notes")
            payload = json.loads(query_res["result"]["content"][0]["text"])
            self.assertTrue(payload["auth_present"])
            self.assertEqual(len(payload["matches"]), 1)
            self.assertEqual(payload["matches"][0]["path"], "Architecture.md")

            read_res = bridge.call_mcp_tool(
                "read_note", {"path": "Roadmap.md"}, timeout=15.0
            )
            self.assertTrue(read_res["ok"])
            self.assertIn("Phase P0 validates real integrations", read_res["result"]["content"][0]["text"])
        finally:
            if store is not None:
                store.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_live_obsidian_mcp_http_real_server(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aios_p0_obs_http_"))
        store: Optional[SQLiteStore] = None
        vault_dir = tmp / "http_vault"
        vault_dir.mkdir(parents=True)
        (vault_dir / "Notes.md").write_text(
            "# HTTP Vault\n\nObsidian Streamable HTTP MCP works.\n",
            encoding="utf-8",
        )
        expected_token = "obs-http-secret-token"
        seen_auth: list[Optional[str]] = []

        class McpHttpHandler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                seen_auth.append(self.headers.get("Authorization"))
                if self.headers.get("Authorization") != f"Bearer {expected_token}":
                    self.send_response(401)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(length) or b"{}")
                req_id = req.get("id")
                method = req.get("method")
                params = req.get("params") or {}

                if method == "notifications/initialized":
                    self.send_response(202)
                    self.end_headers()
                    return

                if method == "initialize":
                    result: dict[str, Any] = {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "obsidian-http-mcp", "version": "1.0.0"},
                    }
                elif method == "tools/list":
                    result = {
                        "tools": [
                            {
                                "name": "obsidian_simple_search",
                                "description": "Search notes via Obsidian HTTP MCP.",
                                "inputSchema": {"type": "object"},
                            }
                        ]
                    }
                elif method == "tools/call":
                    q = str((params.get("arguments") or {}).get("query") or "").lower()
                    hits = [
                        md.name
                        for md in vault_dir.glob("*.md")
                        if q in md.read_text(encoding="utf-8").lower()
                    ]
                    result = {
                        "content": [{"type": "text", "text": json.dumps({"hits": hits})}],
                        "isError": False,
                    }
                else:
                    result = {}

                body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Mcp-Session-Id", "sess-p0-http")
                self.end_headers()
                self.wfile.write(body)

            def do_DELETE(self) -> None:
                self.send_response(204)
                self.end_headers()

        srv = HTTPServer(("127.0.0.1", 0), McpHttpHandler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()

        try:
            home_dir = tmp / "aios_home"
            cfg = AIOSConfig(home_dir=home_dir)
            cfg.ensure_dirs()
            store = SQLiteStore(cfg.db_path)
            ensure_brain_schema(store)
            vault = BrainVault(home_dir)
            bridge = ObsidianBridge(config=cfg, store=store, vault=vault)

            bridge.connect_vault(
                vault_path=vault_dir,
                mode="mirror",
                mcp_server_id="obsidian-http",
                mcp_transport="http",
                mcp_url=f"http://127.0.0.1:{port}/mcp",
                api_key=expected_token,
            )

            probe = bridge.probe_mcp(allow_loopback=True, timeout=15.0)
            self.assertTrue(probe["ok"])
            self.assertEqual(probe["transport"], "http")
            self.assertEqual(probe["server_info"].get("name"), "obsidian-http-mcp")
            self.assertIn("obsidian_simple_search", probe["tools"])

            qres = bridge.query_mcp("streamable", allow_loopback=True, timeout=15.0)
            self.assertTrue(qres["ok"])
            self.assertEqual(qres["tool"], "obsidian_simple_search")
            data = json.loads(qres["result"]["content"][0]["text"])
            self.assertEqual(data["hits"], ["Notes.md"])
            self.assertTrue(all(a == f"Bearer {expected_token}" for a in seen_auth))
        finally:
            srv.shutdown()
            srv.server_close()
            if store is not None:
                store.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_live_smoke_script_no_keys_and_custom_endpoint(self) -> None:
        smoke_script = REPO_ROOT / "scripts" / "live_smoke.py"
        self.assertTrue(smoke_script.is_file())

        clean_env = dict(os.environ)
        for key in (
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "DASHSCOPE_API_KEY",
            "OPENROUTER_API_KEY",
            "MISTRAL_API_KEY",
            "NVIDIA_API_KEY",
            "CUSTOM_BASE_URL",
            "CUSTOM_API_KEY",
        ):
            clean_env.pop(key, None)

        proc_skip = subprocess.run(
            [sys.executable, str(smoke_script), "--json"],
            cwd=str(REPO_ROOT),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc_skip.returncode, 0, proc_skip.stderr or proc_skip.stdout)
        rep = json.loads(proc_skip.stdout)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["summary"]["skipped"], 8)
        self.assertEqual(rep["summary"]["failed"], 0)

        srv, gw_url, _ = _start_fake_openai_server("PONG")
        try:
            custom_env = dict(clean_env)
            custom_env["CUSTOM_BASE_URL"] = gw_url
            proc_custom = subprocess.run(
                [sys.executable, str(smoke_script), "--provider", "custom", "--json"],
                cwd=str(REPO_ROOT),
                env=custom_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_custom.returncode, 0, proc_custom.stderr or proc_custom.stdout)
            crep = json.loads(proc_custom.stdout)
            self.assertTrue(crep["ok"])
            self.assertEqual(crep["summary"]["passed"], 1)
            self.assertEqual(crep["results"][0]["provider"], "custom")
            self.assertEqual(crep["results"][0]["status"], "PASS")
            self.assertEqual(crep["results"][0]["response_preview"], "PONG")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
