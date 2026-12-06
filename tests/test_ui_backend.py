from __future__ import annotations

import asyncio
import http.client
import json
import secrets
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Optional
from unittest.mock import patch

import uvicorn
from click.testing import CliRunner

from aios.cli.main import cli
from aios.core.config import AIOSConfig
from aios.daemon.server import create_app


class _StubBrowser:
    def __init__(self) -> None:
        self.active_agent: str = "root"

    def set_active_agent(self, agent_id: str, session_id: Optional[str] = None) -> None:
        self.active_agent = agent_id

    def status_snapshot(self) -> dict[str, Any]:
        return {
            "running": True,
            "sessions_count": 1,
            "sessions": [{"session_id": "default", "tabs_count": 1, "active_tab_id": "tab_1"}],
        }

    async def capture_frame(
        self,
        session_id: str = "default",
        tab_id: Optional[str] = None,
        annotate: bool = False,
        annotate_all: bool = False,
        full_page: bool = False,
    ) -> tuple[bytes, dict[str, Any]]:
        png_stub = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        return png_stub, {"annotated_refs": 7 if annotate else 0, "session_id": session_id}


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LiveServerHarness:
    """Runs the real FastAPI daemon app on a real localhost port via uvicorn."""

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
            access_log=False,
        )
        self._server = uvicorn.Server(cfg)

        def _run() -> None:
            assert self._server is not None
            asyncio.run(self._server._serve())

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                status, _, _ = self.request("GET", "/v1/health")
                if status == 200:
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("Timed out waiting for test uvicorn server to start")

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Optional[dict[str, str]] = None,
        json_body: Optional[dict[str, Any]] = None,
    ) -> tuple[int, dict[str, str], bytes]:
        req_headers = dict(headers or {})
        body_bytes: Optional[bytes] = None
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15.0)
        try:
            conn.request(method, path, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()


class TestUIBackend(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.home_dir = Path(self._tmpdir.name)
        self.config = AIOSConfig.from_env(str(self.home_dir))
        self.root_token = secrets.token_hex(24)
        self.shared_state: dict[str, Any] = {}
        self.app = create_app(
            config=self.config,
            token=self.root_token,
            enable_browser=False,
            shared_state=self.shared_state,
        )
        self.srv = _LiveServerHarness(self.app)
        self.srv.start()

    def tearDown(self) -> None:
        self.srv.stop()
        self._tmpdir.cleanup()

    def _issue_scoped_token(self, agent_id: str, scopes: list[str]) -> str:
        headers = {"X-AIOS-Token": self.root_token}
        st1, _, raw1 = self.srv.request(
            "POST",
            "/v1/rpc",
            headers=headers,
            json_body={
                "command": "agent.register",
                "args": {"agent_id": agent_id, "name": f"Agent {agent_id}", "role": "worker"},
            },
        )
        self.assertEqual(st1, 200)
        self.assertTrue(json.loads(raw1)["ok"], raw1)

        st2, _, raw2 = self.srv.request(
            "POST",
            "/v1/rpc",
            headers=headers,
            json_body={
                "command": "agent.token.issue",
                "args": {"agent_id": agent_id, "scopes": scopes},
            },
        )
        self.assertEqual(st2, 200)
        body = json.loads(raw2)
        self.assertTrue(body["ok"], body)
        return str(body["data"]["token"])

    @staticmethod
    def _extract_session_cookie(set_cookie_header: str) -> str:
        # Extracts "aios_session=<value>" from Set-Cookie header
        first_part = set_cookie_header.split(";", 1)[0].strip()
        assert first_part.startswith("aios_session="), f"Unexpected Set-Cookie: {set_cookie_header}"
        return first_part

    def test_ticket_exchange_cookie_and_single_use(self) -> None:
        # Mint one-time ticket using root token
        st, _, raw = self.srv.request(
            "POST",
            "/v1/auth/ticket",
            headers={"X-AIOS-Token": self.root_token},
        )
        self.assertEqual(st, 200)
        t_data = json.loads(raw)
        code = t_data["code"]
        self.assertTrue(code.startswith("aios_ui_"))
        self.assertEqual(t_data["expires_in_s"], 60)

        # Exchange ticket -> 303 redirect to /ui + HttpOnly; SameSite=Strict cookie
        st_ex, hdr_ex, _ = self.srv.request("GET", f"/v1/auth/exchange?code={code}")
        self.assertEqual(st_ex, 303)
        self.assertEqual(hdr_ex.get("location"), "/ui")
        set_cookie = hdr_ex.get("set-cookie", "")
        self.assertIn("aios_session=", set_cookie)
        self.assertIn("httponly", set_cookie.lower())
        self.assertIn("samesite=strict", set_cookie.lower())
        cookie_pair = self._extract_session_cookie(set_cookie)

        # Reusing the same ticket must fail with 401
        st_reuse, _, _ = self.srv.request("GET", f"/v1/auth/exchange?code={code}")
        self.assertEqual(st_reuse, 401)

        # Cookie now authenticates GET /v1/auth/session without X-AIOS-Token
        st_sess, _, raw_sess = self.srv.request(
            "GET",
            "/v1/auth/session",
            headers={"Cookie": cookie_pair},
        )
        self.assertEqual(st_sess, 200)
        sess_data = json.loads(raw_sess)
        self.assertTrue(sess_data["authenticated"])
        self.assertEqual(sess_data["agent_id"], "root")
        self.assertTrue(sess_data["is_root"])

        # Logout clears cookie session
        st_out, _, raw_out = self.srv.request(
            "POST",
            "/v1/auth/logout",
            headers={"Cookie": cookie_pair},
        )
        self.assertEqual(st_out, 200)
        self.assertFalse(json.loads(raw_out)["authenticated"])

        # Old cookie is now rejected
        st_after, _, _ = self.srv.request(
            "GET",
            "/v1/auth/session",
            headers={"Cookie": cookie_pair},
        )
        self.assertEqual(st_after, 401)

    def test_cookie_csrf_protection(self) -> None:
        # Login via POST /v1/auth/session
        st_login, hdr_login, raw_login = self.srv.request(
            "POST",
            "/v1/auth/session",
            json_body={"token": self.root_token},
        )
        self.assertEqual(st_login, 200)
        self.assertTrue(json.loads(raw_login)["authenticated"])
        cookie_pair = self._extract_session_cookie(hdr_login.get("set-cookie", ""))

        # Cross-origin Origin header on cookie-authenticated POST /v1/rpc -> 403
        st_evil, _, _ = self.srv.request(
            "POST",
            "/v1/rpc",
            headers={"Cookie": cookie_pair, "Origin": "https://evil.example"},
            json_body={"command": "system.version", "args": {}},
        )
        self.assertEqual(st_evil, 403)

        # Cross-origin Referer header on cookie-authenticated POST /v1/rpc -> 403
        st_ref, _, _ = self.srv.request(
            "POST",
            "/v1/rpc",
            headers={"Cookie": cookie_pair, "Referer": "https://evil.example/attack"},
            json_body={"command": "system.version", "args": {}},
        )
        self.assertEqual(st_ref, 403)

        # Same-origin Origin header -> 200
        same_origin = f"http://{self.srv.host}:{self.srv.port}"
        st_ok, _, raw_ok = self.srv.request(
            "POST",
            "/v1/rpc",
            headers={"Cookie": cookie_pair, "Origin": same_origin},
            json_body={"command": "system.version", "args": {}},
        )
        self.assertEqual(st_ok, 200)
        self.assertTrue(json.loads(raw_ok)["ok"])

    def test_ui_bootstrap_real_counts_and_scoped_wallet_forbidden(self) -> None:
        # Fresh DB bootstrap as root: zero ghost data!
        st, _, raw = self.srv.request(
            "GET",
            "/v1/ui/bootstrap",
            headers={"X-AIOS-Token": self.root_token},
        )
        self.assertEqual(st, 200)
        data = json.loads(raw)

        for key in ("health", "principal", "system", "counts", "metrics", "wallet", "browser", "agents", "recent"):
            self.assertIn(key, data)

        counts = data["counts"]
        self.assertEqual(counts["jobs"], 0)
        self.assertEqual(counts["approvals_pending"], 0)
        self.assertEqual(counts["sim_transactions"], 0)
        self.assertEqual(counts["memory_kv"], 0)
        self.assertEqual(counts["agents"], 1)  # root agent
        self.assertEqual(counts["agents_active"], 1)

        # Browser disabled -> never cold-starts Chromium
        self.assertEqual(data["browser"]["running"], False)
        self.assertEqual(data["browser"]["sessions_count"], 0)

        # Scoped agent token with only memory.read gets forbidden: true on wallet slice
        scoped_tok = self._issue_scoped_token("mem_reader", ["memory.read"])
        st_sc, _, raw_sc = self.srv.request(
            "GET",
            "/v1/ui/bootstrap",
            headers={"X-AIOS-Token": scoped_tok},
        )
        self.assertEqual(st_sc, 200)
        scoped_data = json.loads(raw_sc)
        self.assertEqual(scoped_data["principal"]["agent_id"], "mem_reader")
        self.assertFalse(scoped_data["principal"]["is_root"])
        self.assertEqual(scoped_data["wallet"], {"forbidden": True})

    def test_browser_frame_endpoint(self) -> None:
        # Browser disabled -> 503
        st_dis, _, _ = self.srv.request(
            "GET",
            "/v1/browser/frame",
            headers={"X-AIOS-Token": self.root_token},
        )
        self.assertEqual(st_dis, 503)

        # Attach stub browser to live kernel context
        self.app.state.ctx.browser = _StubBrowser()

        # Root gets PNG frame with Cache-Control: no-store and X-AIOS-Annotated-Refs
        st_ok, hdr_ok, body_ok = self.srv.request(
            "GET",
            "/v1/browser/frame?annotate=true",
            headers={"X-AIOS-Token": self.root_token},
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(hdr_ok.get("content-type"), "image/png")
        self.assertEqual(hdr_ok.get("cache-control"), "no-store")
        self.assertEqual(hdr_ok.get("x-aios-annotated-refs"), "7")
        self.assertTrue(body_ok.startswith(b"\x89PNG"))

        # Scoped token without browser.read -> 403
        scoped_tok = self._issue_scoped_token("no_browser", ["memory.read"])
        st_den, _, _ = self.srv.request(
            "GET",
            "/v1/browser/frame",
            headers={"X-AIOS-Token": scoped_tok},
        )
        self.assertEqual(st_den, 403)

    def test_shell_exec_pipelines_vars_and_scope_enforcement(self) -> None:
        headers = {"X-AIOS-Token": self.root_token}

        # Pipeline 1: agent list --json | pick .data.agents | count
        st1, _, raw1 = self.srv.request(
            "POST",
            "/v1/shell/exec",
            headers=headers,
            json_body={"line": "agent list --json | pick .data.agents | count"},
        )
        self.assertEqual(st1, 200)
        d1 = json.loads(raw1)
        self.assertTrue(d1["ok"], d1)
        self.assertEqual(d1["exit_code"], 0)
        self.assertEqual(d1["output"].strip(), "1")
        self.assertIsNotNone(d1["last_trace_id"])
        self.assertIsInstance(d1["duration_ms"], (int, float))

        # Pipeline 2: $v = memory set ns k hello | pick .data.value
        st2, _, raw2 = self.srv.request(
            "POST",
            "/v1/shell/exec",
            headers=headers,
            json_body={"line": "$v = memory set ns k hello | pick .data.value", "as_json": True},
        )
        self.assertEqual(st2, 200)
        d2 = json.loads(raw2)
        self.assertTrue(d2["ok"], d2)
        self.assertEqual(d2["exit_code"], 0)
        self.assertEqual(d2["vars"].get("v"), "hello")

        # Verify persisted value in SQLite via subsequent shell exec using vars
        st3, _, raw3 = self.srv.request(
            "POST",
            "/v1/shell/exec",
            headers=headers,
            json_body={
                "line": "memory get ns k --json | pick .data.value | assert-eq $v",
                "vars": d2["vars"],
            },
        )
        self.assertEqual(st3, 200)
        d3 = json.loads(raw3)
        self.assertTrue(d3["ok"], d3)
        self.assertEqual(d3["output"].strip(), "hello")

        # Scoped token enforcement inside shell exec
        scoped_tok = self._issue_scoped_token("readonly_shell", ["memory.read"])
        st_den, _, raw_den = self.srv.request(
            "POST",
            "/v1/shell/exec",
            headers={"X-AIOS-Token": scoped_tok},
            json_body={"line": "memory set ns forbidden nope --json"},
        )
        self.assertEqual(st_den, 200)
        d_den = json.loads(raw_den)
        self.assertFalse(d_den["ok"])
        self.assertNotEqual(d_den["exit_code"], 0)

    def test_root_redirect_and_ui_path_traversal_blocked(self) -> None:
        st_root, hdr_root, _ = self.srv.request("GET", "/")
        self.assertEqual(st_root, 303)
        self.assertEqual(hdr_root.get("location"), "/ui")

        # Path traversal must be rejected with 404
        st_trav, _, _ = self.srv.request("GET", "/ui/..%2Fdaemon/server.py")
        self.assertEqual(st_trav, 404)

    def test_cli_ui_command_usage_error_and_json_output(self) -> None:
        runner = CliRunner()

        # Running daemon without HTTP and without --restart -> UsageError
        with (
            patch("aios.cli.ui_cmd.DaemonClient.health", return_value={"status": "ok", "pid": 4242}),
            patch(
                "aios.cli.ui_cmd.DaemonClient.read_info",
                return_value={"pid": 4242, "uds": "/tmp/a.sock", "http_url": None},
            ),
        ):
            res_err = runner.invoke(cli, ["--home", str(self.home_dir), "--json", "ui"])
            self.assertNotEqual(res_err.exit_code, 0)
            parsed = json.loads(res_err.output)
            self.assertFalse(parsed["ok"])
            self.assertIn("--restart", parsed["error"]["message"])

        # Running daemon with HTTP enabled -> mints ticket & prints JSON payload
        with (
            patch("aios.cli.ui_cmd.DaemonClient.health", return_value={"status": "ok", "pid": 4242}),
            patch(
                "aios.cli.ui_cmd.DaemonClient.read_info",
                return_value={"pid": 4242, "uds": "/tmp/a.sock", "http_url": "http://127.0.0.1:8420"},
            ),
            patch(
                "aios.cli.ui_cmd.DaemonClient._request_json",
                return_value=(200, {"code": "aios_ui_testcode123", "expires_in_s": 60}),
            ),
        ):
            res_ok = runner.invoke(cli, ["--home", str(self.home_dir), "--json", "ui"])
            self.assertEqual(res_ok.exit_code, 0, res_ok.output)
            parsed = json.loads(res_ok.output)
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["data"]["ui_url"], "http://127.0.0.1:8420/ui")
            self.assertEqual(
                parsed["data"]["auth_url"],
                "http://127.0.0.1:8420/v1/auth/exchange?code=aios_ui_testcode123",
            )
            self.assertEqual(parsed["data"]["pid"], 4242)


if __name__ == "__main__":
    unittest.main()
