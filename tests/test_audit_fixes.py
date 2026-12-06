from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

from click.testing import CliRunner

import aios
from aios.cli.main import cli
from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode, PolicyDeniedError
from aios.daemon.client import DaemonClient
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.network_guard import safe_http_get
from aios.kernel.policy import AgentPolicy
from aios.wallet.hd import _CURATED_BIP39_WORDS, generate_mnemonic


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestAuditFixes(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.aios_home = Path(self.temp_dir.name) / "aios_home"
        self.aios_home.mkdir(parents=True, exist_ok=True)
        self._old_home = os.environ.get("AIOS_HOME")
        self._old_agent_id = os.environ.get("AIOS_AGENT_ID")
        self._old_agent_token = os.environ.get("AIOS_AGENT_TOKEN")
        os.environ["AIOS_HOME"] = str(self.aios_home)
        self.config = AIOSConfig.from_env(str(self.aios_home))

    def tearDown(self) -> None:
        if self._old_home is None:
            os.environ.pop("AIOS_HOME", None)
        else:
            os.environ["AIOS_HOME"] = self._old_home
        if self._old_agent_id is None:
            os.environ.pop("AIOS_AGENT_ID", None)
        else:
            os.environ["AIOS_AGENT_ID"] = self._old_agent_id
        if self._old_agent_token is None:
            os.environ.pop("AIOS_AGENT_TOKEN", None)
        else:
            os.environ["AIOS_AGENT_TOKEN"] = self._old_agent_token

    def test_bip39_wordlist_2048_and_generate_mnemonic(self) -> None:
        self.assertEqual(len(_CURATED_BIP39_WORDS), 2048)
        self.assertEqual(len(set(_CURATED_BIP39_WORDS)), 2048)
        self.assertIn("youth", _CURATED_BIP39_WORDS)
        mnemonic = generate_mnemonic(128)
        self.assertEqual(len(mnemonic.split()), 12)

    def test_cli_root_groups_help_and_browser_wallet_agent_subcommands(self) -> None:
        runner = CliRunner()
        for group in ("mcp", "jobs", "workflow", "trace", "browser", "wallet", "agent"):
            res = runner.invoke(cli, [group, "--help"])
            self.assertEqual(res.exit_code, 0, f"{group} --help failed: {res.output}")

        # Verify browser v2 flags and subcommands exist in CLI
        for args in (
            ["browser", "a11y", "--help"],
            ["browser", "snapshot", "--help"],
            ["browser", "screenshot", "--help"],
            ["browser", "extract", "--help"],
            ["browser", "upload", "--help"],
            ["browser", "dialog", "--help"],
            ["browser", "downloads", "--help"],
            ["browser", "session-save", "--help"],
            ["browser", "session-load", "--help"],
        ):
            res = runner.invoke(cli, args)
            self.assertEqual(res.exit_code, 0, f"{args} failed: {res.output}")
        self.assertIn("--diff", runner.invoke(cli, ["browser", "a11y", "--help"]).output)
        self.assertIn("--diff", runner.invoke(cli, ["browser", "snapshot", "--help"]).output)
        self.assertIn("--annotate", runner.invoke(cli, ["browser", "screenshot", "--help"]).output)
        self.assertIn("article", runner.invoke(cli, ["browser", "extract", "--help"]).output)

        # Verify agent supervisor subcommands
        for sub in ("spawn", "kill", "tree", "watchdog-sweep"):
            res = runner.invoke(cli, ["agent", sub, "--help"])
            self.assertEqual(res.exit_code, 0, f"agent {sub} failed: {res.output}")

        # Verify wallet x402-fetch supports --timeout / --max-timeout
        x402_help = runner.invoke(cli, ["wallet", "x402-fetch", "--help"]).output
        self.assertIn("--timeout", x402_help)
        self.assertIn("--max-timeout", x402_help)

    def test_jobs_timer_create_and_workflow_run_cli(self) -> None:
        client = DaemonClient(self.config)
        client.start_background(enable_browser=False)
        self.addCleanup(client.stop)

        runner = CliRunner()

        # jobs timer-create uses interval_s matching TimerCreateArgs
        res_timer = runner.invoke(
            cli,
            [
                "--json",
                "jobs",
                "timer-create",
                "audit-timer",
                "--interval",
                "5.0",
                "--command",
                "system.version",
            ],
        )
        self.assertEqual(res_timer.exit_code, 0, res_timer.output)
        timer_payload = json.loads(res_timer.output)
        self.assertTrue(timer_payload["ok"])
        self.assertEqual(timer_payload["data"]["interval_s"], 5.0)

        # workflow run with JSON list via --steps
        steps_list = [
            {
                "id": "s1",
                "command": "memory.set",
                "args": {"namespace": "wf_cli", "key": "k_list", "value": "ok_list"},
            }
        ]
        res_wf_list = runner.invoke(
            cli,
            [
                "--json",
                "workflow",
                "run",
                "wf_from_list",
                "--steps",
                json.dumps(steps_list),
            ],
        )
        self.assertEqual(res_wf_list.exit_code, 0, res_wf_list.output)
        wf_list_payload = json.loads(res_wf_list.output)
        self.assertTrue(wf_list_payload["ok"])
        self.assertEqual(wf_list_payload["data"]["status"], "completed")

        # workflow run with JSON object {"steps": [...], "inputs": {...}} via --file
        wf_file = Path(self.temp_dir.name) / "workflow.json"
        wf_file.write_text(
            json.dumps(
                {
                    "inputs": {"val": "from_file"},
                    "steps": [
                        {
                            "id": "s1",
                            "command": "memory.set",
                            "args": {
                                "namespace": "wf_cli",
                                "key": "k_file",
                                "value": "${inputs.val}",
                            },
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        res_wf_file = runner.invoke(
            cli,
            ["--json", "workflow", "run", "wf_from_file", "--file", str(wf_file)],
        )
        self.assertEqual(res_wf_file.exit_code, 0, res_wf_file.output)
        wf_file_payload = json.loads(res_wf_file.output)
        self.assertTrue(wf_file_payload["ok"])
        self.assertEqual(wf_file_payload["data"]["status"], "completed")

        # workflow run via --stdin
        res_wf_stdin = runner.invoke(
            cli,
            ["--json", "workflow", "run", "wf_from_stdin", "--stdin"],
            input=json.dumps(
                {
                    "inputs": {"val": "from_stdin"},
                    "steps": [
                        {
                            "id": "s1",
                            "command": "memory.set",
                            "args": {
                                "namespace": "wf_cli",
                                "key": "k_stdin",
                                "value": "${inputs.val}",
                            },
                        }
                    ],
                }
            ),
        )
        self.assertEqual(res_wf_stdin.exit_code, 0, res_wf_stdin.output)
        wf_stdin_payload = json.loads(res_wf_stdin.output)
        self.assertTrue(wf_stdin_payload["ok"])
        self.assertEqual(wf_stdin_payload["data"]["status"], "completed")

        # Verify all 3 workflow keys persisted
        for key, expected in (
            ("k_list", "ok_list"),
            ("k_file", "from_file"),
            ("k_stdin", "from_stdin"),
        ):
            mem = client.rpc("memory.get", {"namespace": "wf_cli", "key": key})
            self.assertTrue(mem.ok)
            self.assertEqual(mem.data["value"], expected)

    def test_wallet_abi_encode_and_hd_cli(self) -> None:
        client = DaemonClient(self.config)
        client.start_background(enable_browser=False)
        self.addCleanup(client.stop)

        runner = CliRunner()
        addr = "0x1111111111111111111111111111111111111111"

        # 1. wallet abi-encode with signature
        res_sig = runner.invoke(
            cli,
            [
                "--json",
                "wallet",
                "abi-encode",
                "transfer(address,uint256)",
                "--values",
                json.dumps([addr, 100]),
            ],
        )
        self.assertEqual(res_sig.exit_code, 0, res_sig.output)
        sig_data = json.loads(res_sig.output)["data"]
        self.assertTrue(sig_data["encoded_hex"].startswith("0xa9059cbb"))
        self.assertEqual(sig_data["selector"], "0xa9059cbb")

        # 2. wallet abi-encode with comma-separated types (no "(")
        res_types = runner.invoke(
            cli,
            [
                "--json",
                "wallet",
                "abi-encode",
                "address,uint256",
                "--values",
                json.dumps([addr, 100]),
            ],
        )
        self.assertEqual(res_types.exit_code, 0, res_types.output)
        types_data = json.loads(res_types.output)["data"]
        self.assertIsNone(types_data["selector"])
        self.assertEqual(types_data["byte_length"], 64)

        # 3. wallet init -> hd-import -> hd-derive
        res_init = runner.invoke(
            cli, ["--json", "wallet", "init", "--passphrase", "audit-pass"]
        )
        self.assertEqual(res_init.exit_code, 0, res_init.output)

        res_hd_imp = runner.invoke(
            cli,
            ["--json", "wallet", "hd-import", "--strict-wordlist"],
        )
        self.assertEqual(res_hd_imp.exit_code, 0, res_hd_imp.output)
        self.assertTrue(json.loads(res_hd_imp.output)["ok"])

        res_hd_der = runner.invoke(
            cli,
            ["--json", "wallet", "hd-derive", "hd-eth-0", "--chain", "eth", "--index", "0"],
        )
        self.assertEqual(res_hd_der.exit_code, 0, res_hd_der.output)
        der_data = json.loads(res_hd_der.output)["data"]
        self.assertEqual(der_data["name"], "hd-eth-0")
        self.assertTrue(der_data["address"].startswith("0x"))

    def test_daemon_token_scopes_agent_env_identity_token_list_and_versions(self) -> None:
        http_port = _find_free_port()
        client = DaemonClient(self.config)
        info = client.start_background(
            http_host="127.0.0.1",
            http_port=http_port,
            enable_browser=False,
        )
        self.addCleanup(client.stop)

        # system.version and system.status must match aios.__version__
        ver = client.rpc("system.version", {}, agent_id="root")
        self.assertTrue(ver.ok)
        self.assertEqual(ver.data["version"], aios.__version__)

        stat = client.rpc("system.status", {}, agent_id="root")
        self.assertTrue(stat.ok)
        self.assertEqual(stat.data["version"], aios.__version__)

        # Register worker and admin agents
        self.assertTrue(
            client.rpc("agent.register", {"agent_id": "scoped_worker", "name": "Scoped"}).ok
        )
        self.assertTrue(
            client.rpc("agent.register", {"agent_id": "other_worker", "name": "Other"}).ok
        )
        self.assertTrue(
            client.rpc(
                "policy.set",
                {
                    "agent_id": "scoped_worker",
                    "capabilities": ["memory.*", "bus.*", "agent.admin"],
                },
            ).ok
        )

        # Issue token scoped ONLY to memory.* for scoped_worker
        tok_worker = client.rpc(
            "agent.token.issue",
            {"agent_id": "scoped_worker", "scopes": ["memory.*"]},
        ).data["token"]
        # Issue token for other_worker so we can test _agent_token_list restriction
        client.rpc("agent.token.issue", {"agent_id": "other_worker", "scopes": ["*"]})

        # 1. /v1/rpc allows memory.set but denies bus.publish (out of token scope -> exit_code=4)
        worker_client = DaemonClient(self.config, token=tok_worker)
        ok_rpc = worker_client.rpc(
            "memory.set",
            {"namespace": "scoped", "key": "k1", "value": "v1"},
            agent_id="scoped_worker",
        )
        self.assertTrue(ok_rpc.ok, ok_rpc.error)

        denied_rpc = worker_client.rpc(
            "bus.publish",
            {"topic": "scoped.ev", "payload": {}},
            agent_id="scoped_worker",
        )
        self.assertFalse(denied_rpc.ok)
        self.assertEqual(denied_rpc.exit_code, int(ExitCode.ERR_POLICY_DENIED))

        # 2. /v1/tools/{tool_name} denies out-of-scope tool
        denied_tool = worker_client.call_tool(
            "aios_bus_publish",
            {"topic": "scoped.ev", "payload": {}},
            agent_id="scoped_worker",
        )
        self.assertFalse(denied_tool.ok)
        self.assertEqual(denied_tool.exit_code, int(ExitCode.ERR_POLICY_DENIED))

        # 3. /mcp tools/call denies out-of-scope tool
        mcp_req = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/mcp",
            data=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "aios_bus_publish",
                        "arguments": {"topic": "scoped.ev", "payload": {}},
                    },
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-AIOS-Token": tok_worker},
            method="POST",
        )
        with urllib.request.urlopen(mcp_req, timeout=5) as resp:
            mcp_body = json.loads(resp.read().decode("utf-8"))
        self.assertTrue(mcp_body["result"]["isError"])
        mcp_inner = json.loads(mcp_body["result"]["content"][0]["text"])
        self.assertEqual(mcp_inner["exit_code"], int(ExitCode.ERR_POLICY_DENIED))

        # 4. AIOS_AGENT_ID + AIOS_AGENT_TOKEN works seamlessly without -a via CLI
        os.environ["AIOS_AGENT_ID"] = "scoped_worker"
        os.environ["AIOS_AGENT_TOKEN"] = tok_worker
        runner = CliRunner()
        cli_ok = runner.invoke(cli, ["--json", "memory", "get", "scoped", "k1"])
        self.assertEqual(cli_ok.exit_code, 0, cli_ok.output)
        cli_payload = json.loads(cli_ok.output)
        self.assertEqual(cli_payload["agent_id"], "scoped_worker")
        self.assertEqual(cli_payload["data"]["value"], "v1")

        # 5. _agent_token_list restricts non-root agent lacking agent.admin to own tokens
        os.environ.pop("AIOS_AGENT_ID", None)
        os.environ.pop("AIOS_AGENT_TOKEN", None)
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            ctx.policy.set_policy(
                AgentPolicy(agent_id="other_worker", capabilities=["memory.*"])
            )
            dispatcher = CommandDispatcher(ctx)
            # Bypass capability check or test handler directly / with policy lacking agent.admin
            from aios.kernel.dispatcher import AgentTokenListArgs, _handle_agent_token_list

            other_ctx = ctx.with_request(agent_id="other_worker", trace_id="tr_test")
            listed = _handle_agent_token_list(
                other_ctx, AgentTokenListArgs(agent_id="scoped_worker")
            )
            self.assertTrue(len(listed["tokens"]) >= 1)
            self.assertTrue(all(t["agent_id"] == "other_worker" for t in listed["tokens"]))
        finally:
            ctx.store.close()

    def test_browser_file_scheme_blocked_and_safe_http_get_headers_and_wallet_rpc_guard(self) -> None:
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            dispatcher = CommandDispatcher(ctx)
            ctx.agents.register("b_worker", "Browser Worker", "worker")
            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="b_worker",
                    capabilities=["browser.read", "wallet.read", "wallet.send"],
                    allow_private_network=False,
                    allowed_domains=["*"],
                )
            )
            # file:// blocked for non-root agent
            res_file = dispatcher.dispatch(
                "browser.open",
                {"url": "file:///etc/passwd"},
                agent_id="b_worker",
            )
            self.assertEqual(res_file.exit_code, int(ExitCode.ERR_POLICY_DENIED))

            # javascript: blocked for non-root agent
            res_js = dispatcher.dispatch(
                "browser.open",
                {"url": "javascript:alert(1)"},
                agent_id="b_worker",
            )
            self.assertEqual(res_js.exit_code, int(ExitCode.ERR_POLICY_DENIED))

            # Wallet rpc_url SSRF blocked for non-root agent
            assert ctx.wallet is not None
            ctx.wallet.init_vault("rpc-guard-pass")
            ctx.wallet.create_account("b-eth", "eth", owner_agent="b_worker")
            res_rpc = dispatcher.dispatch(
                "wallet.balance",
                {"account": "b-eth", "chain": "eth", "rpc_url": "http://127.0.0.1:8545"},
                agent_id="b_worker",
            )
            self.assertEqual(res_rpc.exit_code, int(ExitCode.ERR_POLICY_DENIED))
        finally:
            ctx.store.close()

        # safe_http_get returns lowercased headers dict
        class HeaderHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                body = b"ok"
                self.send_response(200)
                self.send_header("X-Custom-Header", "audit-val")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), HeaderHandler)
        t = Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        ctx2 = build_kernel(self.config, enable_browser=False)
        try:
            resp = safe_http_get(
                ctx2.policy,
                "root",
                f"http://127.0.0.1:{srv.server_address[1]}/",
                allow_private=True,
            )
            self.assertEqual(resp["headers"].get("x-custom-header"), "audit-val")
        finally:
            ctx2.store.close()


if __name__ == "__main__":
    unittest.main()
