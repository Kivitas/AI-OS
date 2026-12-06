from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aios.core.config import AIOSConfig
from aios.core.errors import (
    ApprovalRequiredError,
    ConflictError,
    ExitCode,
    LockedError,
    PolicyDeniedError,
)
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.network_guard import safe_http_get, validate_url_and_resolve
from aios.kernel.policy import AgentPolicy
from aios.wallet.vault import EncryptedVault, _VAULT_AAD


def _start_test_http_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[HTTPServer, int]:
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, int(server.server_address[1])


class TestPhase1Security(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self._old_home = os.environ.get("AIOS_HOME")
        os.environ["AIOS_HOME"] = self.temp_dir.name
        self.config = AIOSConfig.from_env(self.temp_dir.name)
        self.ctx = build_kernel(self.config, enable_browser=False)
        self.dispatcher = CommandDispatcher(self.ctx)

    def tearDown(self) -> None:
        if self.ctx.plugins is not None and hasattr(self.ctx.plugins, "shutdown"):
            self.ctx.plugins.shutdown()
        self.ctx.store.close()
        if self._old_home is None:
            os.environ.pop("AIOS_HOME", None)
        else:
            os.environ["AIOS_HOME"] = self._old_home

    def test_network_guard_ssrf_redirects_and_pinning(self) -> None:
        class RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/redir-metadata":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data")
                    self.end_headers()
                    return
                if self.path == "/redir-ok":
                    self.send_response(302)
                    self.send_header("Location", "/final")
                    self.end_headers()
                    return
                if self.path == "/final":
                    body = b"hello-safe-network-guard-body"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        server, port = _start_test_http_server(RedirectHandler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        self.ctx.agents.register(agent_id="net_public", name="Public Net", role="agent")
        self.ctx.policy.set_policy(
            AgentPolicy(
                agent_id="net_public",
                allow_private_network=False,
                allowed_domains=["*"],
                denied_domains=[],
            )
        )

        # 1. Blocks 127.0.0.1 when allow_private_network=False
        with self.assertRaises(PolicyDeniedError):
            safe_http_get(self.ctx.policy, "net_public", f"http://127.0.0.1:{port}/final")

        # 2. Blocks non-http schemes
        with self.assertRaises(PolicyDeniedError):
            validate_url_and_resolve(self.ctx.policy, "root", "file:///etc/passwd")

        # 3. Blocks 302 redirect to link-local metadata 169.254.169.254 even when allow_private_network=True
        self.ctx.agents.register(agent_id="net_priv", name="Private Net", role="agent")
        self.ctx.policy.set_policy(
            AgentPolicy(
                agent_id="net_priv",
                allow_private_network=True,
                allowed_domains=["*"],
                denied_domains=[],
            )
        )
        with self.assertRaises(PolicyDeniedError):
            safe_http_get(self.ctx.policy, "net_priv", f"http://127.0.0.1:{port}/redir-metadata")

        # 4. Succeeds against local HTTP server (including safe relative redirect + max_bytes cap)
        res = safe_http_get(
            self.ctx.policy,
            "net_priv",
            f"http://127.0.0.1:{port}/redir-ok",
            max_bytes=10,
        )
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["resolved_ip"], "127.0.0.1")
        self.assertEqual(res["redirects"], 1)
        self.assertEqual(res["body"], "hello-safe")

        # 5. http_fetch plugin delegates to safe_http_get
        plugin_res = self.dispatcher.dispatch(
            "plugin.http_fetch.get",
            {"url": f"http://127.0.0.1:{port}/redir-metadata"},
            agent_id="net_priv",
        )
        self.assertEqual(plugin_res.exit_code, ExitCode.ERR_POLICY_DENIED)

    def test_concurrent_approve_request_executes_once_and_blocks_self_approve(self) -> None:
        assert self.ctx.wallet is not None
        self.ctx.wallet.init_vault("vault-pass")
        self.ctx.agents.register(agent_id="trader", name="Trader", role="trader")
        self.ctx.agents.register(agent_id="supervisor", name="Supervisor", role="supervisor")

        self.ctx.wallet.create_account("trader-eth", "eth", owner_agent="trader")
        recv = self.ctx.wallet.create_account("recv-eth", "eth", owner_agent="root")
        self.ctx.wallet.faucet("trader-eth", "10.0", chain="sim-eth", agent_id="trader")

        with self.assertRaises(ApprovalRequiredError) as ctx_err:
            self.ctx.wallet.send(
                account="trader-eth",
                to_addr=recv.address,
                amount="2.0",
                chain="sim-eth",
                agent_id="trader",
            )
        approval_id = ctx_err.exception.data["approval_id"]

        # Separation of duties: requester cannot self-approve
        with self.assertRaises(PolicyDeniedError):
            self.ctx.wallet.approve_request(approval_id, approver_agent_id="trader")

        # 10 concurrent threads attempt to approve the same approval_id
        barrier = threading.Barrier(10)
        successes: list[dict[str, Any]] = []
        conflicts: list[Exception] = []
        others: list[Exception] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            try:
                barrier.wait(timeout=5)
                out = self.ctx.wallet.approve_request(
                    approval_id,
                    approver_agent_id="root" if idx % 2 == 0 else "supervisor",
                )
                with lock:
                    successes.append(out)
            except ConflictError as exc:
                with lock:
                    conflicts.append(exc)
            except Exception as exc:
                with lock:
                    others.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(others, [])
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(conflicts), 9)
        self.assertEqual(self.ctx.wallet.balance("trader-eth", "sim-eth").balance_human, "8")
        self.assertEqual(self.ctx.wallet.balance("recv-eth", "sim-eth").balance_human, "2")

    def test_escrow_and_faucet_ownership_acls_and_vault_hardening(self) -> None:
        assert self.ctx.wallet is not None
        self.ctx.wallet.init_vault("vault-pass")
        self.ctx.agents.register(agent_id="alice", name="Alice", role="agent")
        self.ctx.agents.register(agent_id="bob", name="Bob", role="agent")

        alice_acct = self.ctx.wallet.create_account("alice-eth", "eth", owner_agent="alice")
        bob_acct = self.ctx.wallet.create_account("bob-eth", "eth", owner_agent="bob")
        self.ctx.wallet.faucet("alice-eth", "5.0", chain="sim-eth", agent_id="alice")

        # Bob cannot faucet into Alice's account or create escrow from Alice's account
        with self.assertRaises(PolicyDeniedError):
            self.ctx.wallet.faucet("alice-eth", "5.0", chain="sim-eth", agent_id="bob")
        with self.assertRaises(PolicyDeniedError):
            self.ctx.wallet.create_escrow(
                depositor="alice-eth",
                beneficiary=bob_acct.address,
                arbiter=bob_acct.address,
                amount="1.0",
                chain="sim-eth",
                agent_id="bob",
            )

        # Alice creates escrow with Bob as arbiter, and Bob can release using Bob's account
        esc = self.ctx.wallet.create_escrow(
            depositor="alice-eth",
            beneficiary=bob_acct.address,
            arbiter=bob_acct.address,
            amount="1.0",
            chain="sim-eth",
            agent_id="alice",
        )
        # Alice cannot spoof caller="bob-eth" (Bob's managed account) to release
        with self.assertRaises(PolicyDeniedError):
            self.ctx.wallet.release_escrow(esc.escrow_id, caller="bob-eth", agent_id="alice")
        released = self.ctx.wallet.release_escrow(esc.escrow_id, caller="bob-eth", agent_id="bob")
        self.assertEqual(released.status, "released")
        self.assertEqual(alice_acct.owner_agent, "alice")

        # Dynamic kdf_params unlock + key scrubbing + auto_lock_seconds
        custom_vault_path = Path(self.temp_dir.name) / "custom_kdf_vault.json"
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        kdf_params = {"n": 32768, "r": 8, "p": 1, "dklen": 32}
        key = hashlib.scrypt(b"strong-pass", salt=salt, **kdf_params, maxmem=64 * 1024 * 1024)
        ct = AESGCM(key).encrypt(nonce, json.dumps({"version": 1, "accounts": []}).encode("utf-8"), _VAULT_AAD)
        custom_vault_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "kdf": "scrypt",
                    "kdf_params": kdf_params,
                    "salt": salt.hex(),
                    "cipher": "AES-256-GCM",
                    "aad": _VAULT_AAD.decode("ascii"),
                    "nonce": nonce.hex(),
                    "ciphertext": ct.hex(),
                }
            ),
            encoding="utf-8",
        )
        vault = EncryptedVault(custom_vault_path, auto_lock_seconds=0.05)
        vault.unlock("strong-pass")
        self.assertTrue(vault.is_unlocked())
        time.sleep(0.08)
        self.assertFalse(vault.is_unlocked())
        with self.assertRaises(LockedError):
            vault.list_accounts()

        vault.unlock("strong-pass")
        key_buf = vault._key
        assert isinstance(key_buf, bytearray)
        vault.lock()
        self.assertTrue(all(b == 0 for b in key_buf))

    def test_sandboxed_plugin_subprocess_isolation_and_hot_unregister(self) -> None:
        plugins_dir = self.config.plugins_dir
        plugins_dir.mkdir(parents=True, exist_ok=True)
        plugin_file = plugins_dir / "probe_plugin.py"
        plugin_file.write_text(
            '''from typing import Any, Dict
import os
from pydantic import BaseModel, Field
from aios.plugins.base import AIOSPlugin, PluginMeta
from aios.kernel.registry import CommandSpec

class Args(BaseModel):
    ping: str = Field(..., description="Ping value")

class ProbePlugin(AIOSPlugin):
    def __init__(self) -> None:
        super().__init__(PluginMeta(name="probe", version="0.1.0", description="Probe", builtin=False))

    def register(self, registry: Any, ctx: Any = None) -> None:
        def handle(ctx: Any, args: Args) -> Dict[str, Any]:
            return {
                "pid": os.getpid(),
                "ping": args.ping,
                "agent_id": getattr(ctx, "agent_id", "unknown"),
                "has_wallet_passphrase": "AIOS_WALLET_PASSPHRASE" in os.environ,
                "has_secret_key": "MY_SECRET_KEY" in os.environ,
                "has_ctx_wallet": hasattr(ctx, "wallet"),
                "has_ctx_store": hasattr(ctx, "store"),
            }

        registry.register(
            CommandSpec(
                name="plugin.probe.run",
                args_model=Args,
                required_capability="plugin.run",
                handler=handle,
                description="Probe plugin",
            )
        )

def create_plugin() -> AIOSPlugin:
    return ProbePlugin()
''',
            encoding="utf-8",
        )

        old_pass = os.environ.get("AIOS_WALLET_PASSPHRASE")
        old_secret = os.environ.get("MY_SECRET_KEY")
        os.environ["AIOS_WALLET_PASSPHRASE"] = "top-secret-passphrase"
        os.environ["MY_SECRET_KEY"] = "do-not-leak"
        try:
            reload_res = self.dispatcher.dispatch("plugin.reload", {}, agent_id="root")
            self.assertEqual(reload_res.exit_code, ExitCode.OK, reload_res.error)

            run_res = self.dispatcher.dispatch(
                "plugin.probe.run",
                {"ping": "pong"},
                agent_id="root",
            )
            self.assertEqual(run_res.exit_code, ExitCode.OK, run_res.error)
            self.assertNotEqual(run_res.data["pid"], os.getpid())
            self.assertEqual(run_res.data["ping"], "pong")
            self.assertFalse(run_res.data["has_wallet_passphrase"])
            self.assertFalse(run_res.data["has_secret_key"])
            self.assertFalse(run_res.data["has_ctx_wallet"])
            self.assertFalse(run_res.data["has_ctx_store"])

            # Disable hot-unregisters command from registry
            dis_res = self.dispatcher.dispatch("plugin.disable", {"name": "probe"}, agent_id="root")
            self.assertEqual(dis_res.exit_code, ExitCode.OK, dis_res.error)
            self.assertIsNone(self.ctx.registry.get("plugin.probe.run"))

            # Enable hot-re-registers command in registry
            en_res = self.dispatcher.dispatch("plugin.enable", {"name": "probe"}, agent_id="root")
            self.assertEqual(en_res.exit_code, ExitCode.OK, en_res.error)
            self.assertIsNotNone(self.ctx.registry.get("plugin.probe.run"))
        finally:
            if old_pass is None:
                os.environ.pop("AIOS_WALLET_PASSPHRASE", None)
            else:
                os.environ["AIOS_WALLET_PASSPHRASE"] = old_pass
            if old_secret is None:
                os.environ.pop("MY_SECRET_KEY", None)
            else:
                os.environ["MY_SECRET_KEY"] = old_secret


if __name__ == "__main__":
    unittest.main()
