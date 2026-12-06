from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from aios.core.config import AIOSConfig
from aios.core.errors import ApprovalRequiredError, ExitCode, PolicyDeniedError
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.wallet import abi, eth, hd, sol, sol_tx
from aios.wallet.signer import EnvKeySignerBackend

HARDHAT_MNEMONIC = "test test test test test test test test test test test junk"
HARDHAT_0_PRIV_HEX = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
HARDHAT_0_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
HARDHAT_1_ADDR = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"


class TestPhase4WalletV2(unittest.TestCase):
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

    def test_bip39_bip44_hardhat_and_slip0010_sol_derivation(self) -> None:
        priv0, addr0 = hd.derive_eth_private_key(HARDHAT_MNEMONIC, index=0)
        self.assertEqual(priv0.hex(), HARDHAT_0_PRIV_HEX)
        self.assertEqual(addr0, HARDHAT_0_ADDR)

        _, addr1 = hd.derive_eth_private_key(HARDHAT_MNEMONIC, index=1)
        self.assertEqual(addr1, HARDHAT_1_ADDR)

        # Generated mnemonic passes strict 2048-word BIP-39 + checksum validation
        generated = hd.generate_mnemonic(128)
        words = hd.validate_mnemonic(generated, strict_wordlist=True)
        self.assertEqual(len(words), 12)

        # SLIP-0010 Ed25519 deterministic Solana derivation at m/44'/501'/0'/0'
        sol_seed_0, sol_addr_0 = hd.derive_sol_seed(HARDHAT_MNEMONIC, index=0)
        sol_seed_0_repeat, sol_addr_0_repeat = hd.derive_sol_seed(
            HARDHAT_MNEMONIC, path="m/44'/501'/0'/0'"
        )
        self.assertEqual(len(sol_seed_0), 32)
        self.assertEqual(sol_seed_0, sol_seed_0_repeat)
        self.assertEqual(sol_addr_0, sol_addr_0_repeat)

        _, sol_addr_1 = hd.derive_sol_seed(HARDHAT_MNEMONIC, index=1)
        self.assertNotEqual(sol_addr_0, sol_addr_1)

        # Vault HD import + derive + lock/unlock persistence
        res_init = self.dispatcher.dispatch("wallet.init", {"passphrase": "hd-vault-pass"})
        self.assertEqual(res_init.exit_code, ExitCode.OK, res_init.error)

        res_imp = self.dispatcher.dispatch("wallet.hd.import", {"mnemonic": HARDHAT_MNEMONIC})
        self.assertEqual(res_imp.exit_code, ExitCode.OK, res_imp.error)
        self.assertFalse(res_imp.data["generated"])
        self.assertEqual(res_imp.data["word_count"], 12)

        res_d_eth = self.dispatcher.dispatch(
            "wallet.hd.derive",
            {"name": "hd-eth-0", "chain": "eth", "index": 0},
        )
        self.assertEqual(res_d_eth.exit_code, ExitCode.OK, res_d_eth.error)
        self.assertEqual(res_d_eth.data["address"], HARDHAT_0_ADDR)
        self.assertEqual(res_d_eth.data["derivation_path"], "m/44'/60'/0'/0/0")

        res_d_sol = self.dispatcher.dispatch(
            "wallet.hd.derive",
            {"name": "hd-sol-0", "chain": "sol", "index": 0},
        )
        self.assertEqual(res_d_sol.exit_code, ExitCode.OK, res_d_sol.error)
        self.assertEqual(res_d_sol.data["address"], sol_addr_0)
        self.assertEqual(res_d_sol.data["derivation_path"], "m/44'/501'/0'/0'")

        # Lock and re-unlock preserves mnemonic for deriving index 1
        self.assertEqual(self.dispatcher.dispatch("wallet.lock", {}).exit_code, ExitCode.OK)
        self.assertEqual(
            self.dispatcher.dispatch("wallet.unlock", {"passphrase": "hd-vault-pass"}).exit_code,
            ExitCode.OK,
        )
        res_d_eth_1 = self.dispatcher.dispatch(
            "wallet.hd.derive",
            {"name": "hd-eth-1", "chain": "eth", "index": 1},
        )
        self.assertEqual(res_d_eth_1.exit_code, ExitCode.OK, res_d_eth_1.error)
        self.assertEqual(res_d_eth_1.data["address"], HARDHAT_1_ADDR)

    def test_constant_time_openssl_ecdsa_and_signer_backend(self) -> None:
        priv = bytes.fromhex(HARDHAT_0_PRIV_HEX)
        self.assertEqual(eth.private_key_to_address(priv), HARDHAT_0_ADDR)

        for idx in range(25):
            msg_hash = eth.keccak256(f"openssl-ecdsa-{idx}".encode("utf-8"))
            r, s, recid = eth.sign_hash(priv, msg_hash)
            self.assertIn(recid, (0, 1))
            self.assertLessEqual(s, eth.N // 2)
            self.assertEqual(eth.ecrecover(msg_hash, r, s, recid), HARDHAT_0_ADDR)

        # EnvKeySignerBackend pluggable signer
        env_signer = EnvKeySignerBackend(
            keys={
                "ext-eth": {"chain_type": "eth", "private_key_hex": HARDHAT_0_PRIV_HEX, "owner_agent": "root"}
            },
            load_env=False,
        )
        self.assertTrue(env_signer.has_account("ext-eth"))
        self.ctx.wallet.set_signer(env_signer)
        signed = self.ctx.wallet.sign_message("ext-eth", "SignerBackend check")
        self.assertEqual(eth.verify_personal_sign("SignerBackend check", signed.signature), HARDHAT_0_ADDR)

    def test_solana_versioned_v0_and_legacy_wire_tx_and_rpc_send(self) -> None:
        seed, _, from_addr = sol.generate_keypair()
        _, _, to_addr = sol.generate_keypair()
        recent_blockhash = sol.b58encode(bytes(range(1, 33)))

        # compact-u16 edge values
        for val in (0, 1, 127, 128, 16383, 16384, 65535):
            enc = sol_tx.encode_compact_u16(val)
            dec, next_off = sol_tx.decode_compact_u16(enc, 0)
            self.assertEqual(dec, val)
            self.assertEqual(next_off, len(enc))

        # v0 wire tx sign + verify
        signed_v0 = sol_tx.sign_sol_transaction(
            seed=seed,
            to_address=to_addr,
            lamports=123_456_789,
            recent_blockhash_b58=recent_blockhash,
            version="v0",
        )
        self.assertEqual(signed_v0["version"], "v0")
        verified_v0 = sol_tx.verify_sol_transaction(signed_v0["raw_tx_base64"])
        self.assertTrue(verified_v0["valid"])
        self.assertEqual(verified_v0["version"], "v0")
        self.assertEqual(verified_v0["signers"], [from_addr])
        self.assertEqual(verified_v0["recent_blockhash"], recent_blockhash)
        self.assertEqual(
            verified_v0["instructions"][0]["parsed"],
            {
                "type": "system_transfer",
                "from": from_addr,
                "to": to_addr,
                "lamports": 123_456_789,
            },
        )

        # legacy wire tx sign + verify
        signed_legacy = sol_tx.sign_sol_transaction(
            seed=seed,
            to_address=to_addr,
            lamports=500_000,
            recent_blockhash_b58=recent_blockhash,
            version="legacy",
        )
        verified_legacy = sol_tx.verify_sol_transaction(signed_legacy["raw_tx_base64"])
        self.assertTrue(verified_legacy["valid"])
        self.assertEqual(verified_legacy["version"], "legacy")

        # Tampered wire tx fails Ed25519 signature verification
        raw_bytes = bytearray(base64.b64decode(signed_v0["raw_tx_base64"]))
        raw_bytes[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            sol_tx.verify_sol_transaction(base64.b64encode(bytes(raw_bytes)).decode("ascii"))

        # Command dispatch: wallet.sol.sign_tx + live Solana RPC sendTransaction
        self.dispatcher.dispatch("wallet.init", {"passphrase": "sol-pass"})
        self.dispatcher.dispatch(
            "wallet.account.import",
            {"name": "sol-sender", "chain": "sol", "key": seed.hex()},
        )
        res_cmd = self.dispatcher.dispatch(
            "wallet.sol.sign_tx",
            {
                "account": "sol-sender",
                "to": to_addr,
                "amount": "0.25",
                "recent_blockhash": recent_blockhash,
                "version": "v0",
            },
        )
        self.assertEqual(res_cmd.exit_code, ExitCode.OK, res_cmd.error)
        cmd_verified = sol_tx.verify_sol_transaction(res_cmd.data["raw_tx_base64"])
        self.assertEqual(cmd_verified["instructions"][0]["parsed"]["lamports"], 250_000_000)

        captured_txs: list[str] = []

        class SolRpcHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                method = req["method"]
                if method == "getLatestBlockhash":
                    resp = {"jsonrpc": "2.0", "id": req["id"], "result": {"value": {"blockhash": recent_blockhash}}}
                elif method == "sendTransaction":
                    raw_b64 = req["params"][0]
                    captured_txs.append(raw_b64)
                    v = sol_tx.verify_sol_transaction(raw_b64)
                    resp = {"jsonrpc": "2.0", "id": req["id"], "result": v["signature_b58"]}
                else:
                    resp = {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601, "message": "Not found"}}
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), SolRpcHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        rpc_url = f"http://127.0.0.1:{server.server_address[1]}"
        res_send_live = self.dispatcher.dispatch(
            "wallet.send",
            {
                "account": "sol-sender",
                "to": to_addr,
                "amount": "0.1",
                "chain": "sol",
                "rpc_url": rpc_url,
            },
        )
        self.assertEqual(res_send_live.exit_code, ExitCode.OK, res_send_live.error)
        self.assertEqual(res_send_live.data["status"], "submitted")
        self.assertEqual(len(captured_txs), 1)
        self.assertEqual(
            sol_tx.verify_sol_transaction(captured_txs[0])["instructions"][0]["parsed"]["lamports"],
            100_000_000,
        )

    def test_abi_encode_decode_decimal_gas_and_erc20_approve_policy(self) -> None:
        # ABI roundtrip for static + dynamic types + arrays
        types = ["uint256", "int256", "address", "bool", "bytes32", "string", "bytes", "uint256[]"]
        values = [
            42,
            -99,
            HARDHAT_0_ADDR,
            True,
            b"\xab" * 32,
            "AIOS Phase 4",
            b"\x00\x01\x02\xfe\xff",
            [10, 20, 30],
        ]
        encoded = abi.abi_encode(types, values)
        decoded = abi.abi_decode(types, encoded)
        self.assertEqual(decoded[0], 42)
        self.assertEqual(decoded[1], -99)
        self.assertEqual(decoded[2], HARDHAT_0_ADDR)
        self.assertEqual(decoded[3], True)
        self.assertEqual(decoded[4], b"\xab" * 32)
        self.assertEqual(decoded[5], "AIOS Phase 4")
        self.assertEqual(decoded[6], b"\x00\x01\x02\xfe\xff")
        self.assertEqual(decoded[7], (10, 20, 30))

        # Command endpoints: wallet.abi.encode / decode / wallet.erc20.encode
        res_enc = self.dispatcher.dispatch(
            "wallet.abi.encode",
            {"types": ["address", "uint256"], "values": [HARDHAT_1_ADDR, 1000]},
        )
        self.assertEqual(res_enc.exit_code, ExitCode.OK, res_enc.error)
        res_dec = self.dispatcher.dispatch(
            "wallet.abi.decode",
            {"types": ["address", "uint256"], "data": res_enc.data["encoded_hex"]},
        )
        self.assertEqual(res_dec.exit_code, ExitCode.OK, res_dec.error)
        self.assertEqual(res_dec.data["values"], [HARDHAT_1_ADDR, 1000])

        res_erc20 = self.dispatcher.dispatch(
            "wallet.erc20.encode",
            {"operation": "approve", "to": HARDHAT_1_ADDR, "amount_raw": abi.MAX_UINT256},
        )
        self.assertEqual(res_erc20.exit_code, ExitCode.OK, res_erc20.error)
        unlimited_calldata = res_erc20.data["calldata_hex"]

        # Register agent + import ETH key
        self.dispatcher.dispatch("wallet.init", {"passphrase": "abi-pass"})
        self.dispatcher.dispatch(
            "agent.register",
            {"agent_id": "trader", "name": "Trader", "role": "trader"},
        )
        self.dispatcher.dispatch(
            "wallet.account.import",
            {"name": "eth-trader", "chain": "eth", "key": HARDHAT_0_PRIV_HEX, "owner_agent": "trader"},
        )

        # Decimal Gwei precision + auto intrinsic gas estimation
        res_signed_tx = self.dispatcher.dispatch(
            "wallet.sign.tx",
            {
                "account": "eth-trader",
                "to": HARDHAT_1_ADDR,
                "amount": "0",
                "max_fee_gwei": "1.234567891",
                "max_priority_fee_gwei": "0.111111111",
                "data": "0x" + abi.encode_erc20_transfer(HARDHAT_1_ADDR, 500).hex(),
            },
            agent_id="trader",
        )
        self.assertEqual(res_signed_tx.exit_code, ExitCode.OK, res_signed_tx.error)
        rec_tx = eth.recover_eip1559_tx(res_signed_tx.data["raw_tx"])
        self.assertEqual(rec_tx["max_fee_per_gas"], 1234567891)
        self.assertEqual(rec_tx["max_priority_fee_per_gas"], 111111111)
        expected_gas = abi.compute_intrinsic_gas(abi.encode_erc20_transfer(HARDHAT_1_ADDR, 500))
        self.assertEqual(rec_tx["gas_limit"], expected_gas)
        self.assertGreater(expected_gas, 21000)

        # Non-root agent attempting unlimited ERC-20 approve (MAX_UINT256) is blocked with PolicyDeniedError
        res_blocked_sign = self.dispatcher.dispatch(
            "wallet.sign.tx",
            {
                "account": "eth-trader",
                "to": HARDHAT_1_ADDR,
                "amount": "0",
                "data": unlimited_calldata,
            },
            agent_id="trader",
        )
        self.assertEqual(res_blocked_sign.exit_code, ExitCode.ERR_POLICY_DENIED)

        res_blocked_send = self.dispatcher.dispatch(
            "wallet.send",
            {
                "account": "eth-trader",
                "to": HARDHAT_1_ADDR,
                "amount": "0",
                "chain": "sim-eth",
                "data": unlimited_calldata,
            },
            agent_id="trader",
        )
        self.assertEqual(res_blocked_send.exit_code, ExitCode.ERR_POLICY_DENIED)

        # Root agent IS permitted to sign unlimited ERC-20 approve
        res_root_ok = self.dispatcher.dispatch(
            "wallet.sign.tx",
            {
                "account": "eth-trader",
                "to": HARDHAT_1_ADDR,
                "amount": "0",
                "data": unlimited_calldata,
            },
            agent_id="root",
        )
        self.assertEqual(res_root_ok.exit_code, ExitCode.OK, res_root_ok.error)

    def test_x402_http_402_end_to_end_and_policy_rejection(self) -> None:
        self.dispatcher.dispatch("wallet.init", {"passphrase": "x402-pass"})
        self.dispatcher.dispatch(
            "agent.register",
            {"agent_id": "buyer", "name": "Buyer Agent", "role": "buyer"},
        )
        res_buyer = self.dispatcher.dispatch(
            "wallet.account.create",
            {"name": "buyer-eth", "chain": "eth", "owner_agent": "buyer"},
        )
        self.assertEqual(res_buyer.exit_code, ExitCode.OK, res_buyer.error)
        buyer_addr = res_buyer.data["address"]

        res_merchant = self.dispatcher.dispatch(
            "wallet.account.create",
            {"name": "merchant-eth", "chain": "eth"},
        )
        merchant_addr = res_merchant.data["address"]

        self.dispatcher.dispatch(
            "wallet.faucet",
            {"account": "buyer-eth", "amount": "10.0", "chain": "sim-eth"},
        )

        seen_headers: list[str] = []

        class X402Server(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                sig_hdr = self.headers.get("PAYMENT-SIGNATURE") or self.headers.get("X-PAYMENT")
                if self.path == "/expensive":
                    challenge = {
                        "scheme": "exact",
                        "network": "sim-eth",
                        "maxAmountRequired": "2.5",
                        "payTo": merchant_addr,
                        "asset": "native",
                        "resource": self.path,
                    }
                    body = json.dumps(challenge).encode("utf-8")
                    self.send_response(402)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if not sig_hdr:
                    challenge = {
                        "scheme": "exact",
                        "network": "sim-eth",
                        "maxAmountRequired": "0.25",
                        "payTo": merchant_addr,
                        "asset": "native",
                        "resource": self.path,
                    }
                    body = json.dumps(challenge).encode("utf-8")
                    self.send_response(402)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                seen_headers.append(sig_hdr)
                decoded = json.loads(base64.b64decode(sig_hdr).decode("utf-8"))
                resp = {
                    "ok": True,
                    "secret_data": "premium-market-alpha",
                    "paid_by": decoded["payload"]["from"],
                    "amount": decoded["payload"]["amount"],
                }
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), X402Server)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        base_url = f"http://127.0.0.1:{server.server_address[1]}"

        # 1. Within autonomous limit (0.25 <= 1.0): pays automatically and returns 200 content
        res_ok = self.dispatcher.dispatch(
            "wallet.x402.fetch",
            {"url": f"{base_url}/alpha", "account": "buyer-eth"},
            agent_id="buyer",
        )
        self.assertEqual(res_ok.exit_code, ExitCode.OK, res_ok.error)
        self.assertTrue(res_ok.data["paid"])
        self.assertEqual(res_ok.data["response"]["status"], 200)
        body_json = json.loads(res_ok.data["response"]["body"])
        self.assertEqual(body_json["secret_data"], "premium-market-alpha")
        self.assertEqual(body_json["paid_by"], buyer_addr)
        self.assertEqual(len(seen_headers), 1)

        bal_merchant = self.dispatcher.dispatch(
            "wallet.balance", {"account": "merchant-eth", "chain": "sim-eth"}
        )
        self.assertEqual(bal_merchant.data["balance_human"], "0.25")

        # 2. Exceeds autonomous limit (2.5 > 1.0): rejected with ApprovalRequiredError (exit code 5)
        res_gated = self.dispatcher.dispatch(
            "wallet.x402.fetch",
            {"url": f"{base_url}/expensive", "account": "buyer-eth"},
            agent_id="buyer",
        )
        self.assertEqual(res_gated.exit_code, ExitCode.ERR_APPROVAL_REQUIRED)

        # 3. Exceeds hard_tx_limit (6.0 > 5.0): rejected with PolicyDeniedError (exit code 4)
        res_denied = self.dispatcher.dispatch(
            "wallet.x402.sign",
            {
                "account": "buyer-eth",
                "challenge": {
                    "scheme": "exact",
                    "network": "sim-eth",
                    "maxAmountRequired": "6.0",
                    "payTo": merchant_addr,
                    "asset": "native",
                    "resource": "/too-expensive",
                },
            },
            agent_id="buyer",
        )
        self.assertEqual(res_denied.exit_code, ExitCode.ERR_POLICY_DENIED)


if __name__ == "__main__":
    unittest.main()
