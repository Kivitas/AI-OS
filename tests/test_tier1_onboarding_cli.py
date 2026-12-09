# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Tier 1 tests for local LLM / env-key auto-detection and `aios up` launcher."""

from __future__ import annotations

import http.client
import http.server
import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import urlparse

from click.testing import CliRunner

from aios.cli.common import CLIState
from aios.cli.up_cmd import _track_detached_proc, up_cmd
from aios.core.config import AIOSConfig
from aios.core.errors import UsageError
from aios.daemon.client import DaemonClient
from aios.providers.local_detect import (
    NonLoopbackTargetError,
    detect_env_provider_keys,
    detect_local_llm_endpoints,
)

_ALL_PROVIDER_ENV_VARS: tuple[str, ...] = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "DASHSCOPE_API_KEY",
    "QWEN_API_KEY",
    "OPENROUTER_API_KEY",
    "MISTRAL_API_KEY",
    "NVIDIA_API_KEY",
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _clean_env_overrides(**extra: str) -> dict[str, str]:
    overrides = {name: "" for name in _ALL_PROVIDER_ENV_VARS}
    overrides.update(extra)
    return overrides


class _MockLLMHandler(http.server.BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, dict[str, str], bytes]] = {}

    def do_GET(self) -> None:  # noqa: N802
        entry = self.routes.get(self.path)
        if entry is None:
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            body = b'{"error":"not found"}'
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        status, headers, body = entry
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def _start_mock_http_server(
    routes: dict[str, tuple[int, dict[str, str], bytes]],
) -> tuple[http.server.ThreadingHTTPServer, int]:
    class _Handler(_MockLLMHandler):
        pass

    _Handler.routes = routes
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, port


class TestLocalDetect(unittest.TestCase):
    def test_detect_local_llm_endpoints_rejects_non_loopback_targets(self) -> None:
        bad_targets = [
            [{"runtime": "ollama", "probe_url": "http://192.168.1.50:11434/api/tags"}],
            [{"runtime": "ollama", "probe_url": "http://example.com:11434/api/tags"}],
            [{"runtime": "ollama", "probe_url": "http://169.254.169.254/latest/meta-data"}],
            [{"runtime": "ollama", "probe_url": "http://0.0.0.0:11434/api/tags"}],
            [{"runtime": "ollama", "probe_url": "ftp://127.0.0.1:11434/api/tags"}],
            [{"runtime": "ollama", "probe_url": "http://127.0.0.1@evil.example:11434/api/tags"}],
            [{"runtime": "ollama", "probe_url": "http://localhost.:11434/api/tags"}],
            [
                {
                    "runtime": "ollama",
                    "probe_url": "http://127.0.0.1:11434/api/tags",
                    "base_url": "http://10.0.0.5:11434/v1",
                }
            ],
        ]
        for targets in bad_targets:
            with self.subTest(targets=targets):
                with self.assertRaises((NonLoopbackTargetError, UsageError, ValueError)):
                    detect_local_llm_endpoints(timeout_s=0.2, targets=targets)

    def test_detect_local_llm_endpoints_ollama_and_openai_and_no_redirect(self) -> None:
        ollama_body = json.dumps(
            {
                "models": [
                    {"name": "llama3.2:latest", "size": 2000000},
                    {"name": "qwen2.5-coder:7b", "size": 4000000},
                ]
            }
        ).encode("utf-8")
        openai_body = json.dumps(
            {
                "object": "list",
                "data": [
                    {"id": "lmstudio-community/qwen2.5-7b-instruct"},
                ],
            }
        ).encode("utf-8")

        srv, port = _start_mock_http_server(
            {
                "/api/tags": (200, {"Content-Type": "application/json"}, ollama_body),
                "/v1/models": (200, {"Content-Type": "application/json"}, openai_body),
                "/redirect": (302, {"Location": "http://example.com/api/tags"}, b""),
            }
        )
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))

        closed_port = _find_free_port()
        results = detect_local_llm_endpoints(
            timeout_s=0.4,
            targets=[
                {"runtime": "ollama", "probe_url": f"http://127.0.0.1:{port}/api/tags"},
                {"runtime": "lmstudio", "probe_url": f"http://localhost:{port}/v1/models"},
                {"runtime": "redirect_test", "probe_url": f"http://127.0.0.1:{port}/redirect"},
                {"runtime": "down", "probe_url": f"http://127.0.0.1:{closed_port}/api/tags"},
            ],
        )

        self.assertEqual(len(results), 4)

        ep_ollama = results[0]
        self.assertTrue(ep_ollama["reachable"])
        self.assertEqual(ep_ollama["runtime"], "ollama")
        self.assertEqual(ep_ollama["base_url"], f"http://127.0.0.1:{port}/v1")
        self.assertEqual(ep_ollama["models"], ["llama3.2:latest", "qwen2.5-coder:7b"])

        ep_lms = results[1]
        self.assertTrue(ep_lms["reachable"])
        self.assertEqual(ep_lms["runtime"], "lmstudio")
        self.assertEqual(ep_lms["base_url"], f"http://localhost:{port}/v1")
        self.assertEqual(ep_lms["models"], ["lmstudio-community/qwen2.5-7b-instruct"])

        ep_redirect = results[2]
        self.assertFalse(ep_redirect["reachable"])
        self.assertEqual(ep_redirect["models"], [])

        ep_down = results[3]
        self.assertFalse(ep_down["reachable"])
        self.assertEqual(ep_down["models"], [])

    def test_detect_env_provider_keys_mapping(self) -> None:
        env = {
            "ANTHROPIC_API_KEY": "  sk-ant-111  ",
            "OPENAI_API_KEY": "sk-open-222",
            "GEMINI_API_KEY": "gem-333",
            "GOOGLE_API_KEY": "goog-ignored-when-gemini-set",
            "QWEN_API_KEY": "qwen-444",
            "OPENROUTER_API_KEY": "or-555",
            "MISTRAL_API_KEY": "mis-666",
            "NVIDIA_API_KEY": "nv-777",
        }
        detected = detect_env_provider_keys(env)
        by_pid = {item["provider_id"]: item for item in detected}
        self.assertEqual(
            set(by_pid.keys()),
            {"anthropic", "openai", "google", "qwen", "openrouter", "mistral", "nvidia"},
        )
        self.assertEqual(by_pid["anthropic"], {"provider_id": "anthropic", "env_var": "ANTHROPIC_API_KEY", "api_key": "sk-ant-111"})
        self.assertEqual(by_pid["openai"], {"provider_id": "openai", "env_var": "OPENAI_API_KEY", "api_key": "sk-open-222"})
        self.assertEqual(by_pid["google"], {"provider_id": "google", "env_var": "GEMINI_API_KEY", "api_key": "gem-333"})
        self.assertEqual(by_pid["qwen"], {"provider_id": "qwen", "env_var": "QWEN_API_KEY", "api_key": "qwen-444"})
        self.assertEqual(by_pid["openrouter"]["api_key"], "or-555")
        self.assertEqual(by_pid["mistral"]["api_key"], "mis-666")
        self.assertEqual(by_pid["nvidia"]["api_key"], "nv-777")

        # Fallback env vars and blank filtering
        detected_alt = detect_env_provider_keys(
            {
                "OPENAI_API_KEY": "   ",
                "GOOGLE_API_KEY": "goog-only-888",
                "DASHSCOPE_API_KEY": "ds-999",
                "QWEN_API_KEY": "qwen-ignored",
            }
        )
        by_pid_alt = {item["provider_id"]: item for item in detected_alt}
        self.assertNotIn("openai", by_pid_alt)
        self.assertEqual(by_pid_alt["google"], {"provider_id": "google", "env_var": "GOOGLE_API_KEY", "api_key": "goog-only-888"})
        self.assertEqual(by_pid_alt["qwen"], {"provider_id": "qwen", "env_var": "DASHSCOPE_API_KEY", "api_key": "ds-999"})


class TestUpCommandCLI(unittest.TestCase):
    def _make_home(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home_dir = Path(tmp.name) / "aios_home"
        home_dir.mkdir(parents=True, exist_ok=True)

        def _stop_daemon() -> None:
            try:
                cfg = AIOSConfig.from_env(str(home_dir))
                DaemonClient(cfg).stop(wait_seconds=5.0)
            except Exception:
                pass
            try:
                _track_detached_proc(None)
            except Exception:
                pass

        self.addCleanup(_stop_daemon)
        return home_dir

    def test_up_cmd_rejects_in_shell_cleanly(self) -> None:
        home_dir = self._make_home()
        runner = CliRunner()

        res_json = runner.invoke(
            up_cmd,
            ["--home", str(home_dir), "--json"],
            obj=CLIState(in_shell=True),
        )
        self.assertNotEqual(res_json.exit_code, 0)
        parsed = json.loads(res_json.output)
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["command"], "system.up")
        self.assertEqual(parsed["error"]["code"], "ERR_POLICY_DENIED")
        self.assertIn("daemon shell", parsed["error"]["message"])

        res_human = runner.invoke(
            up_cmd,
            ["--home", str(home_dir)],
            obj=CLIState(in_shell=True),
        )
        self.assertNotEqual(res_human.exit_code, 0)
        self.assertIn("daemon shell", res_human.output)

        # Ensure no daemon was started
        cfg = AIOSConfig.from_env(str(home_dir))
        self.assertIsNone(DaemonClient(cfg).health())

    def test_up_cmd_with_mock_ollama_provisions_all_and_validates_ticket(self) -> None:
        home_dir = self._make_home()
        ollama_body = json.dumps(
            {
                "models": [
                    {"name": "llama3.2:latest"},
                    {"name": "nomic-embed-text:latest"},
                ]
            }
        ).encode("utf-8")
        srv, ollama_port = _start_mock_http_server(
            {"/api/tags": (200, {"Content-Type": "application/json"}, ollama_body)}
        )
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))

        closed_lms_port = _find_free_port()
        patched_targets = (
            {
                "runtime": "ollama",
                "probe_url": f"http://127.0.0.1:{ollama_port}/api/tags",
                "base_url": f"http://127.0.0.1:{ollama_port}/v1",
            },
            {
                "runtime": "lmstudio",
                "probe_url": f"http://127.0.0.1:{closed_lms_port}/v1/models",
                "base_url": f"http://127.0.0.1:{closed_lms_port}/v1",
            },
        )
        http_port = _find_free_port()
        runner = CliRunner()

        with (
            mock.patch.dict(os.environ, _clean_env_overrides(), clear=False),
            mock.patch("aios.providers.local_detect._DEFAULT_LOCAL_TARGETS", patched_targets),
            mock.patch("aios.cli.up_cmd.webbrowser.open") as mock_open,
        ):
            res = runner.invoke(
                up_cmd,
                [
                    "--home",
                    str(home_dir),
                    "--port",
                    str(http_port),
                    "--no-browser",
                    "--json",
                ],
            )

        self.assertEqual(res.exit_code, 0, res.output)
        mock_open.assert_not_called()

        payload = json.loads(res.output)
        self.assertTrue(payload["ok"], payload)
        self.assertEqual(payload["command"], "system.up")
        data = payload["data"]
        self.assertEqual(data["daemon_action"], "started")
        self.assertEqual(data["ui_url"], f"http://127.0.0.1:{http_port}/ui")
        self.assertIn(f"http://127.0.0.1:{http_port}/v1/auth/exchange?code=", data["auth_url"])

        # Daemon master token must NEVER appear in stdout/JSON output
        cfg = AIOSConfig.from_env(str(home_dir))
        client = DaemonClient(cfg)
        info = client.read_info()
        self.assertIsNotNone(info)
        assert info is not None
        master_token = str(info["token"])
        self.assertTrue(master_token)
        self.assertNotIn(master_token, res.output)

        # Verify custom provider & route provisioned in live daemon
        plist = client.rpc("provider.list", {})
        self.assertTrue(plist.ok, plist)
        providers = plist.data["providers"]
        self.assertEqual(len(providers), 1)
        self.assertEqual(providers[0]["provider_id"], "custom")
        self.assertEqual(providers[0]["base_url"], f"http://127.0.0.1:{ollama_port}/v1")
        self.assertTrue(providers[0]["local"])
        self.assertEqual(providers[0]["meta"].get("detected_runtime"), "ollama")

        rshow = client.rpc("route.show", {"agent_id": "root"})
        self.assertTrue(rshow.ok, rshow)
        self.assertEqual(rshow.data["default_model"], "custom:llama3.2:latest")
        self.assertTrue(rshow.data["local_only"])

        # Verify default box provisioned and running
        bls = client.rpc("box.ls", {})
        self.assertTrue(bls.ok, bls)
        boxes = bls.data["boxes"]
        self.assertEqual(len(boxes), 1)
        self.assertEqual(boxes[0]["box_id"], "default")
        self.assertEqual(boxes[0]["backend"], "local")
        self.assertEqual(boxes[0]["network_mode"], "logged")
        self.assertFalse(boxes[0]["allow_lan"])
        self.assertEqual(boxes[0]["status"], "running")

        # Verify one-time login URL exchanges cleanly for cookie and is single-use
        parsed_auth = urlparse(data["auth_url"])
        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10.0)
        try:
            conn.request("GET", f"{parsed_auth.path}?{parsed_auth.query}")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 303)
            self.assertEqual(resp.getheader("Location"), "/ui")
            set_cookie = resp.getheader("Set-Cookie") or ""
            self.assertIn("aios_session=", set_cookie)
            cookie_pair = set_cookie.split(";", 1)[0]

            # Ticket is single-use
            conn.request("GET", f"{parsed_auth.path}?{parsed_auth.query}")
            resp2 = conn.getresponse()
            resp2.read()
            self.assertEqual(resp2.status, 401)

            # Session cookie works on /v1/auth/session
            conn.request("GET", "/v1/auth/session", headers={"Cookie": cookie_pair})
            resp3 = conn.getresponse()
            sess_data = json.loads(resp3.read().decode("utf-8"))
            self.assertEqual(resp3.status, 200)
            self.assertTrue(sess_data["authenticated"])
            self.assertEqual(sess_data["agent_id"], "root")
        finally:
            conn.close()

    def test_up_cmd_with_openai_env_key_hides_secret_in_json_and_human_output(self) -> None:
        home_dir = self._make_home()
        http_port = _find_free_port()
        secret_api_key = "sk-test-super-secret-do-not-leak-99887766"
        runner = CliRunner()

        with mock.patch.dict(
            os.environ,
            _clean_env_overrides(OPENAI_API_KEY=f"  {secret_api_key}  "),
            clear=False,
        ):
            res_json = runner.invoke(
                up_cmd,
                [
                    "--home",
                    str(home_dir),
                    "--port",
                    str(http_port),
                    "--no-browser",
                    "--json",
                ],
            )
            self.assertEqual(res_json.exit_code, 0, res_json.output)
            parsed = json.loads(res_json.output)
            self.assertTrue(parsed["ok"], parsed)
            providers_out = parsed["data"]["providers"]
            self.assertEqual([p["provider_id"] for p in providers_out], ["openai"])
            self.assertEqual(providers_out[0]["env_var"], "OPENAI_API_KEY")
            self.assertNotIn("api_key", providers_out[0])
            self.assertNotIn(secret_api_key, res_json.output)

            cfg = AIOSConfig.from_env(str(home_dir))
            client = DaemonClient(cfg)
            info = client.read_info() or {}
            master_token = str(info.get("token") or "")
            self.assertTrue(master_token)
            self.assertNotIn(master_token, res_json.output)

            plist = client.rpc("provider.list", {})
            self.assertTrue(plist.ok, plist)
            self.assertEqual(len(plist.data["providers"]), 1)
            self.assertEqual(plist.data["providers"][0]["provider_id"], "openai")
            self.assertTrue(plist.data["providers"][0]["has_key"])

            # Second invocation without --json reuses running daemon and prints human summary
            res_human = runner.invoke(
                up_cmd,
                [
                    "--home",
                    str(home_dir),
                    "--port",
                    str(http_port),
                    "--no-browser",
                ],
            )
            self.assertEqual(res_human.exit_code, 0, res_human.output)
            self.assertIn("Login URL:", res_human.output)
            self.assertIn("UI URL:", res_human.output)
            self.assertIn("Providers:", res_human.output)
            self.assertIn("openai", res_human.output)
            self.assertIn("Box:", res_human.output)
            self.assertIn("default", res_human.output)
            self.assertNotIn(secret_api_key, res_human.output)
            self.assertNotIn(master_token, res_human.output)

    def test_up_cmd_existing_no_http_restart_and_open_flags(self) -> None:
        home_dir = self._make_home()
        cfg = AIOSConfig.from_env(str(home_dir))
        pre_client = DaemonClient(cfg)
        pre_client.start_background(enable_browser=False)

        def _reap_pre_proc() -> None:
            proc = getattr(pre_client, "_proc", None)
            if proc is not None:
                try:
                    proc.wait(timeout=5.0)
                except Exception:
                    pass

        self.addCleanup(_reap_pre_proc)

        runner = CliRunner()
        http_port = _find_free_port()

        # Without --restart -> UsageError
        res_err = runner.invoke(
            up_cmd,
            ["--home", str(home_dir), "--port", str(http_port), "--no-browser", "--json"],
        )
        self.assertNotEqual(res_err.exit_code, 0)
        err_payload = json.loads(res_err.output)
        self.assertFalse(err_payload["ok"])
        self.assertEqual(err_payload["error"]["code"], "ERR_USAGE")
        self.assertIn("--restart", err_payload["error"]["message"])

        # With --restart --no-box --no-autodetect --open
        with (
            mock.patch.dict(os.environ, _clean_env_overrides(OPENAI_API_KEY="sk-ignored"), clear=False),
            mock.patch("aios.cli.up_cmd.webbrowser.open") as mock_open,
        ):
            res_ok = runner.invoke(
                up_cmd,
                [
                    "--home",
                    str(home_dir),
                    "--port",
                    str(http_port),
                    "--restart",
                    "--no-box",
                    "--no-autodetect",
                    "--open",
                    "--no-browser",
                    "--json",
                ],
            )

        _reap_pre_proc()
        self.assertEqual(res_ok.exit_code, 0, res_ok.output)
        ok_payload = json.loads(res_ok.output)
        self.assertTrue(ok_payload["ok"], ok_payload)
        self.assertEqual(ok_payload["data"]["daemon_action"], "restarted")
        self.assertEqual(ok_payload["data"]["providers"], [])
        self.assertIsNone(ok_payload["data"]["box"])
        mock_open.assert_called_once_with(ok_payload["data"]["auth_url"])

        client = DaemonClient(cfg)
        self.assertEqual(client.rpc("provider.list", {}).data["providers"], [])
        self.assertEqual(client.rpc("box.ls", {}).data["boxes"], [])


if __name__ == "__main__":
    unittest.main()
