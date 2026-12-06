# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Regression unit tests for P0 security audit remediations (findings 1-6)."""

from __future__ import annotations

import importlib.util
import shutil
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from aios.brain.manager import BrainManager, ensure_brain_schema
from aios.brain.obsidian import ObsidianBridge
from aios.brain.vault import BrainVault
from aios.core.config import AIOSConfig
from aios.core.errors import PolicyDeniedError, UsageError
from aios.harnesses.base import HarnessProfile
from aios.harnesses.hermes import HermesAdapter
from aios.harnesses.openclaw import OpenClawAdapter
from aios.kernel.network_guard import validate_url_and_resolve
from aios.mcp.client import McpHttpClient
from aios.store.sqlite_store import SQLiteStore

REPO_ROOT = Path(__file__).resolve().parent.parent


def _fake_addrinfo(ip: str, port: int = 80) -> list[tuple]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


class _DenyDomainPolicy:
    def __init__(self, blocked_substr: str = "blocked.example") -> None:
        self.blocked_substr = blocked_substr
        self.checked: list[tuple[str, str]] = []

    def check_domain(self, agent_id: str, url: str) -> None:
        self.checked.append((agent_id, url))
        if self.blocked_substr in url:
            raise PolicyDeniedError(f"Domain blocked by policy: {url}")


class TestP0SecurityFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="aios_p0_sec_"))
        self.cfg = AIOSConfig(home_dir=self._tmp / "home")
        self.cfg.ensure_dirs()
        self.store = SQLiteStore(self.cfg.db_path)
        ensure_brain_schema(self.store)
        self.vault = BrainVault(self.cfg.home_dir)
        self.policy = _DenyDomainPolicy()
        self.bridge = ObsidianBridge(
            config=self.cfg,
            store=self.store,
            vault=self.vault,
            policy=self.policy,
        )

    def tearDown(self) -> None:
        self.store.close()
        shutil.rmtree(self._tmp, ignore_errors=True)

    # ------------------------------------------------------------------
    # Finding 1: allow_loopback_only SSRF restriction + policy + URL/TLS
    # ------------------------------------------------------------------

    def test_network_guard_allow_loopback_only_permits_loopback_blocks_private(self) -> None:
        for ok_ip, url in (
            ("127.0.0.1", "http://127.0.0.1:27123/mcp"),
            ("127.0.0.42", "http://127.0.0.42:27123/mcp"),
            ("::1", "http://[::1]:27123/mcp"),
        ):
            with mock.patch("socket.getaddrinfo", return_value=_fake_addrinfo(ok_ip, 27123)):
                target = validate_url_and_resolve(
                    None,
                    agent_id="root",
                    url=url,
                    allow_private=False,
                    allow_loopback_only=True,
                )
                self.assertEqual(target.ip, ok_ip)

        for blocked_ip, url in (
            ("10.0.0.1", "http://10.0.0.1:8080/mcp"),
            ("172.16.5.4", "http://172.16.5.4:8080/mcp"),
            ("192.168.1.10", "http://192.168.1.10:8080/mcp"),
            ("100.64.0.1", "http://100.64.0.1:8080/mcp"),
            ("169.254.169.254", "http://169.254.169.254/latest/meta-data"),
            ("fe80::1", "http://[fe80::1]:8080/mcp"),
            ("fc00::1", "http://[fc00::1]:8080/mcp"),
            ("0.0.0.0", "http://0.0.0.0:8080/mcp"),
        ):
            with mock.patch("socket.getaddrinfo", return_value=_fake_addrinfo(blocked_ip, 8080)):
                with self.assertRaises(PolicyDeniedError, msg=f"Expected block for {blocked_ip}"):
                    validate_url_and_resolve(
                        None,
                        agent_id="root",
                        url=url,
                        allow_private=False,
                        allow_loopback_only=True,
                    )

    def test_mcp_http_client_allow_loopback_blocks_rfc1918_and_cgnat(self) -> None:
        for ip in ("10.0.0.5", "192.168.0.2", "100.64.1.1", "169.254.169.254"):
            client = McpHttpClient(url=f"http://{ip}:8080/mcp", allow_loopback=True)
            with mock.patch("socket.getaddrinfo", return_value=_fake_addrinfo(ip, 8080)):
                with self.assertRaises(PolicyDeniedError, msg=f"McpHttpClient allowed {ip}"):
                    client._http("POST", b"{}", timeout=2.0)

    def test_obsidian_bridge_passes_policy_and_validates_mcp_url_and_tls(self) -> None:
        # Invalid schemes / missing host / embedded credentials / control chars
        for bad_url in (
            "file:///etc/passwd",
            "ftp://example.com/mcp",
            "http:///no-host",
            "https://user:pass@example.com/mcp",
            "https://example.com/mcp\r\nX-Injected: 1",
        ):
            with self.assertRaises(UsageError, msg=f"Expected UsageError for {bad_url!r}"):
                self.bridge.connect_vault(mcp_url=bad_url)

        # Plaintext http:// with api_key to non-loopback host must be refused
        with self.assertRaises(UsageError):
            self.bridge.connect_vault(
                mcp_url="http://remote.example.com/mcp",
                api_key="secret-bearer-token",
            )

        # Plaintext http:// with api_key to loopback is allowed
        st_loop = self.bridge.connect_vault(
            mcp_url="http://127.0.0.1:27123/mcp",
            api_key="secret-loopback-token",
        )
        self.assertTrue(st_loop["api_key_configured"])
        self.assertEqual(st_loop["mcp_url"], "http://127.0.0.1:27123/mcp")

        # https:// with api_key to non-loopback host is allowed
        st_tls = self.bridge.connect_vault(
            mcp_url="https://obsidian.example.com/mcp",
            api_key="secret-tls-token",
        )
        self.assertTrue(st_tls["api_key_configured"])

        # Policy engine is checked on connect_vault and passed to McpHttpClient
        with self.assertRaises(PolicyDeniedError):
            self.bridge.connect_vault(mcp_url="https://blocked.example/mcp")

        client = self.bridge._build_mcp_client(allow_loopback=True)
        self.assertIs(client.policy, self.policy)

        # BrainManager also forwards policy to ObsidianBridge
        bm = BrainManager(config=self.cfg, store=self.store, vault=self.vault, policy=self.policy)
        self.assertIs(bm.obsidian.policy, self.policy)

    # ------------------------------------------------------------------
    # Finding 2: Clear stored api_key_* on target change without new key
    # ------------------------------------------------------------------

    def test_connect_vault_clears_api_key_when_target_changes(self) -> None:
        self.bridge.connect_vault(
            mcp_url="http://127.0.0.1:27123/mcp",
            api_key="initial-secret-1234",
        )
        self.assertEqual(self.bridge.get_decrypted_api_key(), "initial-secret-1234")

        # Reconnecting with the SAME target preserves api_key
        st_same = self.bridge.connect_vault(
            mcp_url="http://127.0.0.1:27123/mcp",
            mode="primary",
        )
        self.assertTrue(st_same["api_key_configured"])
        self.assertEqual(self.bridge.get_decrypted_api_key(), "initial-secret-1234")

        # Changing mcp_url without providing api_key MUST clear stored api_key
        st_new_url = self.bridge.connect_vault(mcp_url="https://other.example.com/mcp")
        self.assertFalse(st_new_url["api_key_configured"])
        self.assertIsNone(st_new_url["api_key_hint"])
        self.assertIsNone(self.bridge.get_decrypted_api_key())

        # Set key on stdio command, then change mcp_command without new key -> cleared
        self.bridge.connect_vault(
            mcp_command=["python3", "server_a.py"],
            api_key="stdio-secret-5678",
        )
        self.assertEqual(self.bridge.get_decrypted_api_key(), "stdio-secret-5678")

        st_new_cmd = self.bridge.connect_vault(mcp_command=["python3", "server_b.py"])
        self.assertFalse(st_new_cmd["api_key_configured"])
        self.assertIsNone(self.bridge.get_decrypted_api_key())

    # ------------------------------------------------------------------
    # Finding 3: mcp_command validation & shell wrapper rejection
    # ------------------------------------------------------------------

    def test_connect_vault_validates_mcp_command_and_rejects_shell_wrappers(self) -> None:
        for bad_cmd in (
            [],
            [""],
            ["   "],
            ["python3", ""],
            ["python3\x00", "server.py"],
            ["python3", "arg\x00bad"],
            ["sh", "-c", "echo hi"],
            ["/bin/bash", "-c", "id"],
            ["/usr/bin/zsh", "-c", "id"],
            ["cmd", "/c", "dir"],
            ["C:\\Windows\\System32\\cmd.exe", "/c", "dir"],
            ["powershell", "-Command", "ls"],
        ):
            with self.assertRaises(UsageError, msg=f"Expected UsageError for {bad_cmd!r}"):
                self.bridge.connect_vault(mcp_command=bad_cmd)  # type: ignore[arg-type]

        # Explicit opt-in allows shell wrapper
        st_ok = self.bridge.connect_vault(
            mcp_command=["/bin/sh", "-c", "exec mcp-obsidian"],
            allow_shell_wrapper=True,
        )
        self.assertTrue(st_ok["connected"])
        self.assertEqual(st_ok["mcp_command"], ["/bin/sh", "-c", "exec mcp-obsidian"])

    # ------------------------------------------------------------------
    # Finding 4: query_mcp must NOT fall back to available[0]
    # ------------------------------------------------------------------

    def test_query_mcp_does_not_fallback_to_first_arbitrary_tool(self) -> None:
        self.bridge.connect_vault(mcp_url="http://127.0.0.1:27123/mcp")

        fake_client = mock.MagicMock()
        fake_client.transport = "http"
        fake_client.list_tools.return_value = [
            {"name": "delete_note"},
            {"name": "overwrite_vault"},
        ]
        fake_client.call_tool.return_value = {"content": [], "isError": False}

        with mock.patch.object(self.bridge, "_build_mcp_client", return_value=fake_client):
            with self.assertRaises(UsageError):
                self.bridge.query_mcp("test query")
            fake_client.call_tool.assert_not_called()

            # Explicit tool_name still works
            res = self.bridge.query_mcp("test query", tool_name="custom_search")
            self.assertTrue(res["ok"])
            fake_client.call_tool.assert_called_once_with(
                "custom_search", {"query": "test query"}, timeout=15.0
            )

    # ------------------------------------------------------------------
    # Finding 5: Harness leading-hyphen task_prompt flag injection
    # ------------------------------------------------------------------

    def test_harness_adapters_prevent_leading_hyphen_flag_injection(self) -> None:
        h_profile = HarnessProfile(
            harness_id="h1",
            name="h1",
            agent_id="a1",
            kind="hermes",
            config_dir=self._tmp,
            gateway_url="http://127.0.0.1:8765/v1",
            agent_token="tok",
            command="hermes",
        )
        h_spec = HermesAdapter().build_launch_spec(h_profile, task_prompt="--yolo")
        self.assertEqual(h_spec.cmd, ["hermes", "chat", "--query=--yolo"])

        h_profile_args = HarnessProfile(
            harness_id="h2",
            name="h2",
            agent_id="a1",
            kind="hermes",
            config_dir=self._tmp,
            gateway_url="http://127.0.0.1:8765/v1",
            agent_token="tok",
            command="hermes",
            args=["chat", "-Q"],
        )
        h_spec_args = HermesAdapter().build_launch_spec(h_profile_args, task_prompt="-v")
        self.assertEqual(h_spec_args.cmd, ["hermes", "chat", "-Q", "--query=-v"])

        oc_profile = HarnessProfile(
            harness_id="o1",
            name="o1",
            agent_id="a1",
            kind="openclaw",
            config_dir=self._tmp,
            gateway_url="http://127.0.0.1:8765/v1",
            agent_token="tok",
            command="openclaw",
        )
        oc_spec = OpenClawAdapter().build_launch_spec(oc_profile, task_prompt="--deliver")
        self.assertEqual(oc_spec.cmd, ["openclaw", "agent", "--local", "--message=--deliver"])

    # ------------------------------------------------------------------
    # Finding 6: live_smoke.py URL and secret redaction
    # ------------------------------------------------------------------

    def test_live_smoke_redacts_url_credentials_query_and_encoded_keys(self) -> None:
        import sys

        spec = importlib.util.spec_from_file_location(
            "live_smoke_test_mod", REPO_ROOT / "scripts" / "live_smoke.py"
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.modules.pop(spec.name, None)

        sanitized = mod._sanitize_base_url(
            "https://alice:supersecret@api.example.com:8443/v1?key=abc123&token=xyz#frag"
        )
        self.assertEqual(sanitized, "https://api.example.com:8443/v1")
        self.assertNotIn("supersecret", sanitized)
        self.assertNotIn("abc123", sanitized)

        raw_key = "sk-test+key/with=special&chars"
        encoded_key = quote(raw_key, safe="")
        err_msg = f"GET https://api.example.com?key={encoded_key} failed for {raw_key}"
        redacted = mod._redact_secret(err_msg, raw_key)
        self.assertNotIn(raw_key, redacted)
        self.assertNotIn(encoded_key, redacted)
        self.assertIn("[REDACTED]", redacted)


if __name__ == "__main__":
    unittest.main()
