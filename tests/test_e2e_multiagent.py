from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from typing import Any

from aios.core.errors import ExitCode
from aios.daemon.client import _is_pid_alive

AIOS_BIN = "/home/antigravity/aios/bin/aios"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestE2EMultiAgent(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.aios_home = Path(self.temp_dir.name) / "aios_home"
        self.aios_home.mkdir(parents=True, exist_ok=True)
        self.script_dir = Path(self.temp_dir.name) / "scripts"
        self.script_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        try:
            self._run_cli(["--json", "daemon", "stop"], timeout=15)
        except Exception:
            pass

    def _run_cli(
        self,
        args: list[str],
        timeout: int = 30,
        env_extra: dict[str, str] | None = None,
    ) -> tuple[int, Any, subprocess.CompletedProcess[str]]:
        env = os.environ.copy()
        env["AIOS_HOME"] = str(self.aios_home)
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, AIOS_BIN, *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
        parsed: Any = {}
        stdout = proc.stdout.strip()
        if stdout:
            try:
                parsed = json.loads(stdout)
            except json.JSONDecodeError:
                parsed = {"raw_stdout": stdout}
        return proc.returncode, parsed, proc

    def test_multiagent_daemon_wallet_tools_shell_plugins_and_shutdown(self) -> None:
        http_port = _find_free_port()

        # 1. Start daemon with UDS + TCP HTTP (browser disabled for fast multi-agent orchestration)
        rc, start_res, proc = self._run_cli(
            [
                "--json",
                "daemon",
                "start",
                "--http-host",
                "127.0.0.1",
                "--http-port",
                str(http_port),
                "--no-browser",
            ]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(start_res["ok"])
        daemon_pid = int(start_res["data"]["pid"])
        self.assertTrue(_is_pid_alive(daemon_pid))
        self.assertTrue((self.aios_home / "daemon.sock").exists())

        # Verify TCP HTTP /v1/health endpoint is reachable
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/v1/health", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            health_payload = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(health_payload["status"], "ok")
            self.assertEqual(health_payload["pid"], daemon_pid)

        # 2. Register two agents (trader and researcher) with distinct policies
        rc, _, proc = self._run_cli(
            ["--json", "agent", "register", "trader", "--name", "Trader Agent", "--role", "trader"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, _, proc = self._run_cli(
            ["--json", "agent", "register", "researcher", "--name", "Researcher Agent", "--role", "researcher"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        trader_policy = json.dumps(
            {
                "capabilities": ["memory.*", "bus.*", "wallet.read", "wallet.sign", "wallet.send", "plugin.*"],
                "wallet": {
                    "allowed_chains": ["sim-eth", "sim-sol"],
                    "allowed_recipients": ["*"],
                    "denied_recipients": [],
                    "autonomous_tx_limit": {"sim-eth": "1.0", "sim-sol": "10.0"},
                    "hard_tx_limit": {"sim-eth": "5.0", "sim-sol": "50.0"},
                    "daily_limit": {"sim-eth": "10.0", "sim-sol": "100.0"},
                },
            }
        )
        rc, _, proc = self._run_cli(
            ["--json", "policy", "set", "trader", "--policy", trader_policy]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        researcher_policy = json.dumps(
            {
                "capabilities": ["memory.*", "bus.*", "browser.read", "wallet.read", "plugin.*"],
                "allowed_domains": ["example.com"],
            }
        )
        rc, _, proc = self._run_cli(
            ["--json", "policy", "set", "researcher", "--policy", researcher_policy]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        # Researcher lacks wallet.send capability -> ERR_POLICY_DENIED
        rc, denied_send, proc = self._run_cli(
            [
                "--json",
                "--agent",
                "researcher",
                "wallet",
                "send",
                "trader-eth",
                "--to",
                "0x000000000000000000000000000000000000dEaD",
                "--amount",
                "0.1",
            ]
        )
        self.assertEqual(rc, int(ExitCode.ERR_POLICY_DENIED))
        self.assertEqual(denied_send["error"]["code"], "ERR_POLICY_DENIED")

        # 3. Wallet workflow via daemon: init/unlock -> create ETH & SOL accounts -> faucet -> autonomous & gated sends -> root approve -> balances & bus events
        rc, init_res, proc = self._run_cli(
            ["--json", "wallet", "init", "--passphrase", "e2e-vault-pass"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(init_res["data"]["unlocked"])

        # Lock and unlock explicitly through daemon
        rc, lock_res, proc = self._run_cli(["--json", "wallet", "lock"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertFalse(lock_res["data"]["unlocked"])

        rc, unlock_res, proc = self._run_cli(
            ["--json", "wallet", "unlock", "--passphrase", "e2e-vault-pass"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(unlock_res["data"]["unlocked"])

        # Create ETH & SOL accounts
        rc, trader_eth_res, proc = self._run_cli(
            ["--json", "--agent", "root", "wallet", "create", "trader-eth", "--chain", "eth"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        trader_eth_addr = trader_eth_res["data"]["address"]
        self.assertTrue(trader_eth_addr.startswith("0x"))

        rc, recv_eth_res, proc = self._run_cli(
            ["--json", "--agent", "root", "wallet", "create", "recv-eth", "--chain", "eth"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        recv_eth_addr = recv_eth_res["data"]["address"]

        rc, trader_sol_res, proc = self._run_cli(
            ["--json", "--agent", "root", "wallet", "create", "trader-sol", "--chain", "sol"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(len(trader_sol_res["data"]["address"]) >= 32)

        # Faucet 5.0 sim-eth
        rc, faucet_res, proc = self._run_cli(
            ["--json", "wallet", "faucet", "trader-eth", "5.0", "--chain", "sim-eth"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(faucet_res["data"]["balance_human"], "5")

        # Trader sends 0.5 sim-eth autonomously (exit 0)
        rc, auto_send_res, proc = self._run_cli(
            [
                "--json",
                "--agent",
                "trader",
                "wallet",
                "send",
                "trader-eth",
                "--to",
                recv_eth_addr,
                "--amount",
                "0.5",
                "--chain",
                "sim-eth",
                "--memo",
                "auto-trade",
            ]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(auto_send_res["data"]["status"], "confirmed")

        # Trader attempts 2.0 sim-eth -> exceeds autonomous_tx_limit 1.0 -> exit 5 (ERR_APPROVAL_REQUIRED)
        rc, gated_res, proc = self._run_cli(
            [
                "--json",
                "--agent",
                "trader",
                "wallet",
                "send",
                "trader-eth",
                "--to",
                recv_eth_addr,
                "--amount",
                "2.0",
                "--chain",
                "sim-eth",
                "--memo",
                "large-trade",
            ]
        )
        self.assertEqual(rc, int(ExitCode.ERR_APPROVAL_REQUIRED))
        self.assertEqual(rc, 5)
        self.assertFalse(gated_res["ok"])
        self.assertEqual(gated_res["error"]["code"], "ERR_APPROVAL_REQUIRED")
        approval_id = gated_res["data"]["approval_id"]
        self.assertTrue(approval_id.startswith("apr_"))

        # Root approves the pending transfer
        rc, approve_res, proc = self._run_cli(
            ["--json", "--agent", "root", "wallet", "approve", approval_id]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(approve_res["data"]["approval"]["status"], "approved")
        self.assertEqual(approve_res["data"]["tx"]["status"], "confirmed")

        # Verify updated balances: trader-eth = 5.0 - 0.5 - 2.0 = 2.5; recv-eth = 2.5
        rc, bal_trader, proc = self._run_cli(
            ["--json", "wallet", "balance", "trader-eth", "--chain", "sim-eth"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(bal_trader["data"]["balance_human"], "2.5")

        rc, bal_recv, proc = self._run_cli(
            ["--json", "wallet", "balance", "recv-eth", "--chain", "sim-eth"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(bal_recv["data"]["balance_human"], "2.5")

        # Verify bus history --topic wallet.* events
        rc, bus_res, proc = self._run_cli(
            ["--json", "bus", "history", "--topic", "wallet.*", "--limit", "50"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        topics = {ev["topic"] for ev in bus_res["data"]}
        self.assertIn("wallet.faucet.credited", topics)
        self.assertIn("wallet.approval.requested", topics)
        self.assertIn("wallet.approval.approved", topics)
        self.assertIn("wallet.tx.settled", topics)

        # 4. Tools schema export (openai, mcp) + tools call roundtrip (aios_memory_set / aios_memory_get)
        rc, openai_tools, proc = self._run_cli(["tools", "schema", "--format", "openai"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertIsInstance(openai_tools, list)
        openai_names = {item["function"]["name"] for item in openai_tools if item.get("type") == "function"}
        self.assertIn("aios_memory_set", openai_names)
        self.assertIn("aios_memory_get", openai_names)
        self.assertIn("aios_wallet_send", openai_names)

        rc, mcp_tools, proc = self._run_cli(["tools", "schema", "--format", "mcp"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertIsInstance(mcp_tools, list)
        mcp_by_name = {item["name"]: item for item in mcp_tools}
        self.assertIn("aios_memory_set", mcp_by_name)
        self.assertIn("inputSchema", mcp_by_name["aios_memory_set"])

        rc, tool_set_res, proc = self._run_cli(
            [
                "--json",
                "tools",
                "call",
                "aios_memory_set",
                "--args",
                json.dumps({"namespace": "e2e", "key": "greeting", "value": {"msg": "hello tools"}}),
            ]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(tool_set_res["ok"])

        rc, tool_get_res, proc = self._run_cli(
            [
                "--json",
                "tools",
                "call",
                "aios_memory_get",
                "--args",
                json.dumps({"namespace": "e2e", "key": "greeting"}),
            ]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(tool_get_res["data"]["value"], {"msg": "hello tools"})

        # 5. Batch script execution via `aios shell --script <tmp.aios>`
        script_path = self.script_dir / "batch.aios"
        script_path.write_text(
            "\n".join(
                [
                    "# Batch AIOS test script",
                    "use researcher",
                    "json on",
                    'memory set batch_ns batch_key "from-batch-script"',
                    "memory get batch_ns batch_key",
                    "exit",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        rc, _, proc = self._run_cli(["shell", "--stop-on-error", "--script", str(script_path)])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertIn("Active agent set to 'researcher'", proc.stdout)
        self.assertIn("from-batch-script", proc.stdout)

        rc, batch_mem_res, proc = self._run_cli(
            ["--json", "memory", "get", "batch_ns", "batch_key"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(batch_mem_res["data"]["value"], "from-batch-script")
        self.assertEqual(batch_mem_res["data"]["agent_id"], "researcher")

        # 6. Builtin echo plugin execution
        rc, echo_res, proc = self._run_cli(
            [
                "--json",
                "--agent",
                "trader",
                "plugin",
                "run",
                "echo.run",
                "--args",
                '{"message":"hello aios","uppercase":true}',
            ]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(echo_res["data"]["echo"], "HELLO AIOS")
        self.assertEqual(echo_res["data"]["length"], 10)
        self.assertEqual(echo_res["data"]["agent_id"], "trader")

        # 7. Stop daemon and verify PID is no longer running and daemon.sock is removed
        rc, stop_res, proc = self._run_cli(["--json", "daemon", "stop"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(stop_res["data"]["stopped"])
        self.assertFalse(_is_pid_alive(daemon_pid))
        self.assertFalse((self.aios_home / "daemon.sock").exists())


if __name__ == "__main__":
    unittest.main()
