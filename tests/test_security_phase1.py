from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode, PolicyDeniedError
from aios.daemon.client import DaemonClient
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy
from aios.store.sqlite_store import SQLiteStore


class TestPhase0AndPhase1Security(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.aios_home = Path(self.temp_dir.name) / "aios_home"
        self.aios_home.mkdir(parents=True, exist_ok=True)
        self._old_home = os.environ.get("AIOS_HOME")
        os.environ["AIOS_HOME"] = str(self.aios_home)
        self.config = AIOSConfig.from_env(str(self.aios_home))

    def tearDown(self) -> None:
        if self._old_home is None:
            os.environ.pop("AIOS_HOME", None)
        else:
            os.environ["AIOS_HOME"] = self._old_home

    def test_schema_migration_and_concurrent_sqlite_reads(self) -> None:
        # Create legacy DB missing prev_hash and entry_hash on audit_log
        legacy_db = Path(self.temp_dir.name) / "legacy.db"
        raw_conn = sqlite3.connect(str(legacy_db))
        raw_conn.executescript(
            """
            CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                trace_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                command TEXT NOT NULL,
                args_json TEXT NOT NULL,
                ok INTEGER NOT NULL,
                exit_code INTEGER NOT NULL,
                duration_ms REAL NOT NULL,
                error_code TEXT,
                created_at TEXT NOT NULL
            );
            """
        )
        raw_conn.close()

        store = SQLiteStore(legacy_db)
        try:
            cols = {r["name"] for r in store.fetchall("PRAGMA table_info(audit_log)")}
            self.assertIn("prev_hash", cols)
            self.assertIn("entry_hash", cols)
            tables = {
                r["name"]
                for r in store.fetchall("SELECT name FROM sqlite_master WHERE type='table'")
            }
            self.assertIn("agent_tokens", tables)
            self.assertIn("idempotency_keys", tables)
            self.assertIn("wallet_transactions", tables)

            # Verify uncommitted write visibility on same thread inside transaction
            with store.transaction(immediate=True) as conn:
                conn.execute(
                    "INSERT INTO agents (agent_id, name, role, status, metadata_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("tx-vis", "TX", "agent", "active", "{}", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
                )
                row_in_tx = store.fetchone("SELECT agent_id FROM agents WHERE agent_id = ?", ("tx-vis",))
                self.assertIsNotNone(row_in_tx)
                self.assertEqual(row_in_tx["agent_id"], "tx-vis")

            # Verify thread-local read connection is query_only and works concurrently across threads
            errors: list[Exception] = []

            def reader_worker() -> None:
                try:
                    for _ in range(20):
                        row = store.fetchone("SELECT agent_id FROM agents WHERE agent_id = ?", ("tx-vis",))
                        self.assertIsNotNone(row)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=reader_worker) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
        finally:
            store.close()

    def test_audit_redaction_and_hash_chain_verification(self) -> None:
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            dispatcher = CommandDispatcher(ctx)
            secret_hex = "0x" + "ab" * 32
            res = dispatcher.dispatch(
                "memory.set",
                {
                    "namespace": "sec",
                    "key": "creds",
                    "value": {
                        "passphrase": "top-secret-password",
                        "nested": {
                            "private_key": "my-priv-key",
                            "token": "aios_ag_tok_123456.abcdef",
                            "raw_hex": secret_hex,
                            "safe": "visible",
                        },
                    },
                },
                agent_id="root",
            )
            self.assertEqual(res.exit_code, ExitCode.OK)

            rows = ctx.store.fetchall("SELECT * FROM audit_log ORDER BY id ASC")
            self.assertGreaterEqual(len(rows), 1)
            logged_args = rows[-1]["args_json"]
            self.assertNotIn("top-secret-password", logged_args)
            self.assertNotIn("my-priv-key", logged_args)
            self.assertNotIn("aios_ag_tok_123456.abcdef", logged_args)
            self.assertNotIn(secret_hex, logged_args)
            self.assertIn("[REDACTED]", logged_args)
            self.assertIn("visible", logged_args)

            # Dispatch a second command so hash chain spans multiple rows before verify
            res2 = dispatcher.dispatch("memory.get", {"namespace": "sec", "key": "creds"}, agent_id="root")
            self.assertEqual(res2.exit_code, ExitCode.OK)

            # Verify valid chain via command
            verify_res = dispatcher.dispatch("policy.audit.verify", {}, agent_id="root")
            self.assertEqual(verify_res.exit_code, ExitCode.OK)
            self.assertTrue(verify_res.data["valid"])
            self.assertGreaterEqual(verify_res.data["checked"], 2)
            self.assertIsNone(verify_res.data["broken_at_id"])

            # Tamper with an audit row and confirm verification detects exact broken row
            target_id = rows[0]["id"]
            with ctx.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE audit_log SET args_json = ? WHERE id = ?",
                    ('{"tampered": true}', target_id),
                )
            tamper_res = dispatcher.dispatch("policy.audit.verify", {}, agent_id="root")
            self.assertEqual(tamper_res.exit_code, ExitCode.OK)
            self.assertFalse(tamper_res.data["valid"])
            self.assertEqual(tamper_res.data["broken_at_id"], target_id)
        finally:
            ctx.store.close()

    def test_dry_run_idempotency_async_offload_and_paused_agent(self) -> None:
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            dispatcher = CommandDispatcher(ctx)

            # 1. --dry-run validates & authorizes without side effects
            dry_res = dispatcher.dispatch(
                "memory.set",
                {"namespace": "dry", "key": "k1", "value": "should-not-write"},
                agent_id="root",
                dry_run=True,
            )
            self.assertEqual(dry_res.exit_code, ExitCode.OK)
            self.assertTrue(dry_res.data["dry_run"])
            self.assertTrue(dry_res.data["would_allow"])
            self.assertEqual(ctx.memory.list_kv(namespace="dry"), [])

            # 2. idempotency_key replays identical calls and rejects conflicting args
            first = dispatcher.dispatch(
                "memory.set",
                {"namespace": "idem", "key": "k1", "value": "v1"},
                agent_id="root",
                idempotency_key="req-001",
            )
            self.assertEqual(first.exit_code, ExitCode.OK)
            self.assertFalse(first.meta.get("replayed", False))

            replay = dispatcher.dispatch(
                "memory.set",
                {"namespace": "idem", "key": "k1", "value": "v1"},
                agent_id="root",
                idempotency_key="req-001",
            )
            self.assertEqual(replay.exit_code, ExitCode.OK)
            self.assertTrue(replay.meta.get("replayed", False))
            self.assertEqual(replay.data, first.data)

            conflict = dispatcher.dispatch(
                "memory.set",
                {"namespace": "idem", "key": "k1", "value": "v2-different"},
                agent_id="root",
                idempotency_key="req-001",
            )
            self.assertEqual(conflict.exit_code, ExitCode.ERR_CONFLICT)

            # 3. Paused non-root agent cannot call agent.register
            ctx.agents.register("worker", "Worker", "agent")
            ctx.policy.set_policy(AgentPolicy(agent_id="worker", capabilities=["*"]))
            ctx.agents.set_status("worker", "paused")
            paused_reg = dispatcher.dispatch(
                "agent.register",
                {"agent_id": "rogue", "name": "Rogue"},
                agent_id="worker",
            )
            self.assertEqual(paused_reg.exit_code, ExitCode.ERR_POLICY_DENIED)

            # 4. Async dispatch offloads sync handlers cleanly
            async_res = asyncio.run(
                dispatcher.dispatch_async(
                    "memory.get",
                    {"namespace": "idem", "key": "k1"},
                    agent_id="root",
                )
            )
            self.assertEqual(async_res.exit_code, ExitCode.OK)
            self.assertEqual(async_res.data["value"], "v1")
        finally:
            ctx.store.close()

    def test_agent_token_anti_spoofing_and_revocation(self) -> None:
        root_client = DaemonClient(self.config)
        root_client.start_background(enable_browser=False)
        self.addCleanup(root_client.stop)

        # Register alice & bob via root token
        r1 = root_client.rpc(
            "agent.register",
            {"agent_id": "alice", "name": "Alice"},
            agent_id="root",
        )
        self.assertTrue(r1.ok)

        r2 = root_client.rpc(
            "agent.register",
            {"agent_id": "bob", "name": "Bob"},
            agent_id="root",
        )
        self.assertTrue(r2.ok)

        # Issue token for alice
        tok_resp = root_client.rpc(
            "agent.token.issue",
            {"agent_id": "alice", "ttl": 300},
            agent_id="root",
        )
        self.assertTrue(tok_resp.ok)
        tok_data = tok_resp.data
        alice_token = tok_data["token"]
        alice_token_id = tok_data["token_id"]
        self.assertTrue(alice_token.startswith("aios_ag_"))

        # Test Bearer authorization + omitted agent_id -> bound to alice
        from aios.daemon.client import UnixHTTPConnection

        conn = UnixHTTPConnection(self.config.socket_path, timeout=5.0)
        try:
            conn.request(
                "POST",
                "/v1/rpc",
                body=json.dumps(
                    {
                        "command": "memory.set",
                        "args": {"namespace": "alice_ns", "key": "k", "value": "ok"},
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {alice_token}",
                },
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            ok_payload = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(ok_payload["ok"])
            self.assertEqual(ok_payload["agent_id"], "alice")
            self.assertEqual(ok_payload["data"]["agent_id"], "alice")
        finally:
            conn.close()

        # Alice tries to impersonate root or bob using DaemonClient(token=alice_token) -> PolicyDeniedError (exit_code=4)
        alice_client = DaemonClient(self.config, token=alice_token)
        for target_agent in ("root", "bob"):
            spoof = alice_client.rpc(
                "memory.set",
                {"namespace": "alice_ns", "key": "k2", "value": "bad"},
                agent_id=target_agent,
            )
            self.assertFalse(spoof.ok)
            self.assertEqual(spoof.exit_code, int(ExitCode.ERR_POLICY_DENIED))

        # Verify AIOS_AGENT_TOKEN env var works cleanly
        old_agent_tok = os.environ.get("AIOS_AGENT_TOKEN")
        os.environ["AIOS_AGENT_TOKEN"] = alice_token
        try:
            env_client = DaemonClient(self.config)
            env_res = env_client.rpc(
                "memory.get",
                {"namespace": "alice_ns", "key": "k"},
                agent_id="alice",
            )
            self.assertTrue(env_res.ok)
            self.assertEqual(env_res.data["value"], "ok")
        finally:
            if old_agent_tok is None:
                os.environ.pop("AIOS_AGENT_TOKEN", None)
            else:
                os.environ["AIOS_AGENT_TOKEN"] = old_agent_tok

        # Revoke alice token -> rejected with HTTP 401
        rev = root_client.rpc(
            "agent.token.revoke",
            {"token_id": alice_token_id},
            agent_id="root",
        )
        self.assertTrue(rev.ok)

        status, err_payload = alice_client._request_json(
            "POST",
            "/v1/rpc",
            body={"command": "system.version", "args": {}},
            require_auth=True,
        )
        self.assertEqual(status, 401, err_payload)

    def test_namespace_bus_acls_private_network_and_symlink_sandbox(self) -> None:
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            dispatcher = CommandDispatcher(ctx)
            ctx.agents.register("agent-a", "Agent A", "agent")

            ws = Path(self.temp_dir.name) / "ws"
            ws.mkdir(parents=True, exist_ok=True)
            outside_dir = Path(self.temp_dir.name) / "outside"
            outside_dir.mkdir(parents=True, exist_ok=True)
            secret_file = outside_dir / "secret.txt"
            secret_file.write_text("top-secret", encoding="utf-8")

            escape_link = ws / "escape_link"
            escape_link.symlink_to(outside_dir)

            ctx.policy.set_policy(
                AgentPolicy(
                    agent_id="agent-a",
                    workspace_dir=str(ws),
                    allowed_memory_namespaces=["agent.{agent_id}.*", "shared.*"],
                    allowed_bus_topics=["agent.{agent_id}.*", "public.*"],
                    allow_private_network=False,
                    allowed_domains=["*"],
                )
            )

            # Symlink escape rejected
            with self.assertRaises(PolicyDeniedError):
                ctx.policy.check_path("agent-a", escape_link / "secret.txt")

            # Valid workspace path allowed
            valid_resolved = ctx.policy.check_path("agent-a", ws / "sub" / "ok.txt")
            self.assertTrue(valid_resolved.is_relative_to(ws.resolve()))

            # Private network SSRF blocked when allow_private_network=False
            with self.assertRaises(PolicyDeniedError):
                ctx.policy.check_domain("agent-a", "http://127.0.0.1:8080/admin")
            with self.assertRaises(PolicyDeniedError):
                ctx.policy.check_domain("agent-a", "http://10.0.0.5/internal")

            # Memory namespace ACL + anti-forgery
            mem_ok = dispatcher.dispatch(
                "memory.set",
                {"namespace": "agent.agent-a.notes", "key": "k", "value": "v"},
                agent_id="agent-a",
            )
            self.assertEqual(mem_ok.exit_code, ExitCode.OK)

            mem_denied = dispatcher.dispatch(
                "memory.set",
                {"namespace": "agent.other.notes", "key": "k", "value": "v"},
                agent_id="agent-a",
            )
            self.assertEqual(mem_denied.exit_code, ExitCode.ERR_POLICY_DENIED)

            mem_forge = dispatcher.dispatch(
                "memory.set",
                {"namespace": "agent.agent-a.notes", "key": "k2", "value": "v", "agent_id": "root"},
                agent_id="agent-a",
            )
            self.assertEqual(mem_forge.exit_code, ExitCode.ERR_POLICY_DENIED)

            # Bus topic ACL + anti-forgery
            bus_ok = dispatcher.dispatch(
                "bus.publish",
                {"topic": "agent.agent-a.status", "payload": {"ok": True}},
                agent_id="agent-a",
            )
            self.assertEqual(bus_ok.exit_code, ExitCode.OK)

            bus_denied = dispatcher.dispatch(
                "bus.publish",
                {"topic": "wallet.tx.settled", "payload": {"forged": True}},
                agent_id="agent-a",
            )
            self.assertEqual(bus_denied.exit_code, ExitCode.ERR_POLICY_DENIED)

            bus_forge = dispatcher.dispatch(
                "bus.publish",
                {"topic": "agent.agent-a.status", "payload": {}, "agent_id": "root"},
                agent_id="agent-a",
            )
            self.assertEqual(bus_forge.exit_code, ExitCode.ERR_POLICY_DENIED)
        finally:
            ctx.store.close()


if __name__ == "__main__":
    unittest.main()
