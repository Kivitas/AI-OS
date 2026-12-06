from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from aios.core.config import AIOSConfig
from aios.core.errors import ChainRPCError, ExitCode
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.wallet import eth, sol
from aios.wallet.rpc import ChainRPCClient
from aios.wallet.sim_chain import from_base_units, to_base_units


class TestWalletSubsystem(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self._old_home = os.environ.get("AIOS_HOME")
        os.environ["AIOS_HOME"] = self.temp_dir.name
        self.config = AIOSConfig.from_env(self.temp_dir.name)
        self.ctx = build_kernel(self.config, enable_browser=False)
        self.dispatcher = CommandDispatcher(self.ctx)

    def tearDown(self) -> None:
        self.ctx.store.close()
        if self._old_home is None:
            os.environ.pop("AIOS_HOME", None)
        else:
            os.environ["AIOS_HOME"] = self._old_home

    def test_decimal_unit_conversions(self) -> None:
        self.assertEqual(to_base_units("sim-eth", "1.5"), 1_500_000_000_000_000_000)
        self.assertEqual(from_base_units("sim-eth", 1_500_000_000_000_000_000), "1.5")
        self.assertEqual(to_base_units("sim-sol", "0.25"), 250_000_000)
        self.assertEqual(from_base_units("sim-sol", "250000000"), "0.25")
        self.assertEqual(from_base_units("sim-eth", 0), "0")

    def test_end_to_end_wallet_workflow(self) -> None:
        self.assertIsNotNone(self.ctx.wallet)

        # 1. Init vault
        res = self.dispatcher.dispatch("wallet.init", {"passphrase": "secret-passphrase"})
        self.assertEqual(res.exit_code, ExitCode.OK, res.error)
        self.assertTrue(res.data["initialized"])
        self.assertTrue(res.data["unlocked"])

        # 2. Register an autonomous agent ("trader")
        res = self.dispatcher.dispatch(
            "agent.register",
            {"agent_id": "trader", "name": "Trader Agent", "role": "trader"},
        )
        self.assertEqual(res.exit_code, ExitCode.OK, res.error)

        # 3. Create ETH & SOL accounts (owned by trader / root)
        res_eth = self.dispatcher.dispatch(
            "wallet.account.create",
            {"name": "eth-main", "chain": "eth", "owner_agent": "trader"},
        )
        self.assertEqual(res_eth.exit_code, ExitCode.OK, res_eth.error)
        eth_addr = res_eth.data["address"]
        self.assertTrue(eth_addr.startswith("0x"))

        res_eth_bob = self.dispatcher.dispatch(
            "wallet.account.create",
            {"name": "eth-bob", "chain": "eth"},
        )
        self.assertEqual(res_eth_bob.exit_code, ExitCode.OK, res_eth_bob.error)
        bob_addr = res_eth_bob.data["address"]

        res_sol = self.dispatcher.dispatch(
            "wallet.account.create",
            {"name": "sol-main", "chain": "sol", "owner_agent": "trader"},
        )
        self.assertEqual(res_sol.exit_code, ExitCode.OK, res_sol.error)
        sol_addr = res_sol.data["address"]

        res_sol_bob = self.dispatcher.dispatch(
            "wallet.account.create",
            {"name": "sol-bob", "chain": "sol"},
        )
        self.assertEqual(res_sol_bob.exit_code, ExitCode.OK, res_sol_bob.error)

        # 4. Faucet ETH & SOL
        res_faucet = self.dispatcher.dispatch(
            "wallet.faucet",
            {"account": "eth-main", "amount": "5.0", "chain": "sim-eth"},
        )
        self.assertEqual(res_faucet.exit_code, ExitCode.OK, res_faucet.error)
        self.assertEqual(res_faucet.data["balance_human"], "5")

        res_faucet_sol = self.dispatcher.dispatch(
            "wallet.faucet",
            {"account": "sol-main", "amount": "20.0", "chain": "sim-sol"},
        )
        self.assertEqual(res_faucet_sol.exit_code, ExitCode.OK, res_faucet_sol.error)
        self.assertEqual(res_faucet_sol.data["balance_human"], "20")

        # 5. EIP-191 personal_sign + verification
        msg = "Authorize AIOS trade #42"
        res_sign = self.dispatcher.dispatch(
            "wallet.sign",
            {"account": "eth-main", "message": msg},
            agent_id="trader",
        )
        self.assertEqual(res_sign.exit_code, ExitCode.OK, res_sign.error)
        self.assertEqual(res_sign.data["scheme"], "eip191")
        recovered_signer = eth.verify_personal_sign(msg, res_sign.data["signature"])
        self.assertEqual(recovered_signer, eth_addr)

        # SOL Ed25519 sign + verification
        res_sign_sol = self.dispatcher.dispatch(
            "wallet.sign",
            {"account": "sol-main", "message": msg},
            agent_id="trader",
        )
        self.assertEqual(res_sign_sol.exit_code, ExitCode.OK, res_sign_sol.error)
        self.assertTrue(sol.verify_message(sol_addr, msg, res_sign_sol.data["signature"]))

        # EIP-712 typed data sign
        typed_data = {
            "types": {
                "Mail": [
                    {"name": "from", "type": "address"},
                    {"name": "to", "type": "address"},
                    {"name": "contents", "type": "string"},
                ]
            },
            "primaryType": "Mail",
            "domain": {"name": "AIOS", "version": "1", "chainId": 1337},
            "message": {"from": eth_addr, "to": bob_addr, "contents": "Hello"},
        }
        res_typed = self.dispatcher.dispatch(
            "wallet.sign.typed",
            {"account": "eth-main", "data": typed_data},
            agent_id="trader",
        )
        self.assertEqual(res_typed.exit_code, ExitCode.OK, res_typed.error)
        self.assertEqual(res_typed.data["scheme"], "eip712")

        # Sign offline tx
        res_sign_tx = self.dispatcher.dispatch(
            "wallet.sign.tx",
            {"account": "eth-main", "to": bob_addr, "amount": "0.1", "chain": "sim-eth"},
            agent_id="trader",
        )
        self.assertEqual(res_sign_tx.exit_code, ExitCode.OK, res_sign_tx.error)
        recovered_tx = eth.recover_eip1559_tx(res_sign_tx.data["raw_tx"])
        self.assertEqual(recovered_tx["from"], eth_addr)

        # 6. Autonomous send (0.5 sim-eth <= 1.0 limit)
        res_send_auto = self.dispatcher.dispatch(
            "wallet.send",
            {"account": "eth-main", "to": bob_addr, "amount": "0.5", "chain": "sim-eth", "memo": "auto"},
            agent_id="trader",
        )
        self.assertEqual(res_send_auto.exit_code, ExitCode.OK, res_send_auto.error)
        self.assertEqual(res_send_auto.data["status"], "confirmed")

        # Autonomous SOL send
        res_send_sol = self.dispatcher.dispatch(
            "wallet.send",
            {"account": "sol-main", "to": res_sol_bob.data["address"], "amount": "1.25", "chain": "sim-sol"},
            agent_id="trader",
        )
        self.assertEqual(res_send_sol.exit_code, ExitCode.OK, res_send_sol.error)

        # 7. Gated send (2.0 sim-eth > 1.0 autonomous limit -> ExitCode.ERR_APPROVAL_REQUIRED == 5)
        res_send_gated = self.dispatcher.dispatch(
            "wallet.send",
            {"account": "eth-main", "to": bob_addr, "amount": "2.0", "chain": "sim-eth", "memo": "gated"},
            agent_id="trader",
        )
        self.assertFalse(res_send_gated.ok)
        self.assertEqual(res_send_gated.exit_code, ExitCode.ERR_APPROVAL_REQUIRED)
        self.assertEqual(res_send_gated.exit_code, 5)
        approval_id = res_send_gated.data["approval_id"]
        self.assertEqual(res_send_gated.data["status"], "pending_approval")

        # Non-root trader cannot approve its own request (lacks wallet.approve)
        res_self_approve = self.dispatcher.dispatch(
            "wallet.approval.approve",
            {"approval_id": approval_id},
            agent_id="trader",
        )
        self.assertEqual(res_self_approve.exit_code, ExitCode.ERR_POLICY_DENIED)

        # 8. Root approves -> tx settles
        res_approve = self.dispatcher.dispatch(
            "wallet.approval.approve",
            {"approval_id": approval_id},
            agent_id="root",
        )
        self.assertEqual(res_approve.exit_code, ExitCode.OK, res_approve.error)
        self.assertEqual(res_approve.data["approval"]["status"], "approved")
        self.assertEqual(res_approve.data["tx"]["status"], "confirmed")

        # Check settled balances: eth-main started 5.0 - 0.5 - 2.0 = 2.5; eth-bob = 2.5
        bal_main = self.dispatcher.dispatch(
            "wallet.balance", {"account": "eth-main", "chain": "sim-eth"}
        )
        bal_bob = self.dispatcher.dispatch(
            "wallet.balance", {"account": "eth-bob", "chain": "sim-eth"}
        )
        self.assertEqual(bal_main.data["balance_human"], "2.5")
        self.assertEqual(bal_bob.data["balance_human"], "2.5")

        # 9. Escrow create + release
        res_escrow = self.dispatcher.dispatch(
            "wallet.escrow.create",
            {
                "chain": "sim-eth",
                "depositor": "eth-main",
                "beneficiary": "eth-bob",
                "arbiter": "eth-bob",
                "amount": "1.0",
                "condition": "deliver work",
            },
            agent_id="root",
        )
        self.assertEqual(res_escrow.exit_code, ExitCode.OK, res_escrow.error)
        escrow_id = res_escrow.data["escrow_id"]
        self.assertEqual(res_escrow.data["status"], "funded")

        bal_main_locked = self.dispatcher.dispatch(
            "wallet.balance", {"account": "eth-main", "chain": "sim-eth"}
        )
        self.assertEqual(bal_main_locked.data["balance_human"], "1.5")

        res_release = self.dispatcher.dispatch(
            "wallet.escrow.release",
            {"escrow_id": escrow_id, "caller": "eth-bob"},
            agent_id="root",
        )
        self.assertEqual(res_release.exit_code, ExitCode.OK, res_release.error)
        self.assertEqual(res_release.data["status"], "released")

        bal_bob_final = self.dispatcher.dispatch(
            "wallet.balance", {"account": "eth-bob", "chain": "sim-eth"}
        )
        self.assertEqual(bal_bob_final.data["balance_human"], "3.5")

        # Verify bus events were emitted
        events = self.ctx.bus.history(topic="wallet.*", limit=50)
        topics = {e.topic for e in events}
        self.assertIn("wallet.approval.requested", topics)
        self.assertIn("wallet.approval.approved", topics)
        self.assertIn("wallet.tx.settled", topics)
        self.assertIn("wallet.escrow.created", topics)
        self.assertIn("wallet.escrow.released", topics)

    def test_rpc_client_with_local_server(self) -> None:
        class RpcHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                method = req["method"]
                if method == "eth_getBalance":
                    resp = {"jsonrpc": "2.0", "id": req["id"], "result": "0xde0b6b3a7640000"}
                elif method == "eth_chainId":
                    resp = {"jsonrpc": "2.0", "id": req["id"], "result": "0x539"}
                elif method == "getBalance":
                    resp = {"jsonrpc": "2.0", "id": req["id"], "result": {"value": 123456789}}
                elif method == "getLatestBlockhash":
                    resp = {"jsonrpc": "2.0", "id": req["id"], "result": {"value": {"blockhash": "11111111111111111111111111111111"}}}
                else:
                    resp = {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601, "message": "Method not found"}}
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), RpcHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        url = f"http://127.0.0.1:{server.server_address[1]}"
        client = ChainRPCClient()
        self.assertEqual(client.eth_get_balance(url, "0x0000000000000000000000000000000000000000"), 10**18)
        self.assertEqual(client.eth_chain_id(url), 1337)
        self.assertEqual(client.sol_get_balance(url, "11111111111111111111111111111111"), 123456789)
        self.assertEqual(client.sol_get_latest_blockhash(url), "11111111111111111111111111111111")
        with self.assertRaises(ChainRPCError):
            client.call(url, "eth_unknownMethod", [])


if __name__ == "__main__":
    unittest.main()
