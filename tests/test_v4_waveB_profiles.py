# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from click.testing import CliRunner

from aios.box.local_backend import LocalFallbackBackend
from aios.box.manager import BoxManager
from aios.cli.profile_cmd import inbox_group, profile_group
from aios.core.config import AIOSConfig
from aios.core.errors import (
    ApprovalRequiredError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.delegation.engine import DelegationEngine
from aios.kernel.agents import AgentManager
from aios.kernel.auth import AuthManager
from aios.kernel.bus import EventBus
from aios.kernel.context import KernelContext
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy, PolicyEngine, WalletPolicy
from aios.kernel.registry import CommandRegistry
from aios.security.profiles import (
    AccessProfile,
    ApprovalInbox,
    DEFAULT_ACCESS_PROFILE,
    ProfileManager,
    ensure_profile_schema,
    register_profile_commands,
)
from aios.store.sqlite_store import SQLiteStore
from aios.wallet.service import WalletService


class TestAccessProfilesAndBoundaryGates(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.store = SQLiteStore(self.cfg.db_path)
        self.policy = PolicyEngine(self.store)
        self.bus = EventBus(self.store)
        self.profiles = ProfileManager(self.store, policy=self.policy, bus=self.bus)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_schema_idempotent(self) -> None:
        with self.store.transaction(immediate=True) as conn:
            ensure_profile_schema(conn)
            ensure_profile_schema(conn)

        tables = {
            str(r["name"])
            for r in self.store.fetchall("SELECT name FROM sqlite_master WHERE type='table'")
        }
        self.assertIn("agent_profiles", tables)
        self.assertIn("boundary_approvals", tables)

    def test_default_profiles(self) -> None:
        self.assertEqual(DEFAULT_ACCESS_PROFILE, AccessProfile.AUTONOMOUS)
        self.assertEqual(self.profiles.get_profile("agent-alpha"), "autonomous")
        self.assertEqual(self.profiles.get_profile("root"), "root")

        rec = self.profiles.get_profile_record("agent-alpha")
        self.assertTrue(rec["is_default"])
        self.assertEqual(rec["profile"], "autonomous")

    def test_observer_profile_matrix(self) -> None:
        self.profiles.set_profile("root", "obs-agent", AccessProfile.OBSERVER)
        self.assertEqual(self.profiles.get_profile("obs-agent"), "observer")

        # Read-only inside box -> allow
        res_read = self.profiles.evaluate_action("obs-agent", "fs.read", scope="in_box")
        self.assertEqual(res_read["decision"], "allow")
        self.assertEqual(res_read["profile"], "observer")
        self.assertFalse(res_read["requires_snapshot"])

        # Mutating inside box -> deny
        res_write = self.profiles.evaluate_action("obs-agent", "fs.write", scope="in_box")
        self.assertEqual(res_write["decision"], "deny")

        res_exec = self.profiles.evaluate_action("obs-agent", "sh.run", scope="in_box")
        self.assertEqual(res_exec["decision"], "deny")

        res_install = self.profiles.evaluate_action("obs-agent", "app.install", scope="in_box")
        self.assertEqual(res_install["decision"], "deny")

        # Boundary & host mount -> deny
        res_boundary = self.profiles.evaluate_action("obs-agent", "wallet.send", scope="boundary")
        self.assertEqual(res_boundary["decision"], "deny")

        res_mount = self.profiles.evaluate_action("obs-agent", "box.create", scope="in_box", has_host_mount=True)
        self.assertEqual(res_mount["decision"], "deny")

    def test_observer_denied_on_query_and_get_app_commands_but_allows_brain_query(self) -> None:
        self.profiles.set_profile("root", "obs-query", AccessProfile.OBSERVER)

        # .query and .get app commands must be denied for OBSERVER
        for denied_action in ("app.sqlite.query", "app.postgres-client.query", "app.httpie.get"):
            res = self.profiles.evaluate_action("obs-query", denied_action, scope="in_box")
            self.assertEqual(
                res["decision"],
                "deny",
                f"Expected OBSERVER to be denied on '{denied_action}'",
            )

        # Explicitly allowlisted safe read-only commands remain allowed
        for allowed_action in ("brain.query", "memory.get"):
            res = self.profiles.evaluate_action("obs-query", allowed_action, scope="in_box")
            self.assertEqual(
                res["decision"],
                "allow",
                f"Expected OBSERVER to be allowed on '{allowed_action}'",
            )

    def test_operator_profile_matrix(self) -> None:
        self.profiles.set_profile("root", "op-agent", AccessProfile.OPERATOR)

        # Normal in-box work -> allow
        res_run = self.profiles.evaluate_action("op-agent", "sh.run", scope="in_box")
        self.assertEqual(res_run["decision"], "allow")
        self.assertTrue(res_run["requires_snapshot"])

        res_write = self.profiles.evaluate_action("op-agent", "fs.write", scope="in_box")
        self.assertEqual(res_write["decision"], "allow")

        # Installing apps -> denied in operator profile
        res_install = self.profiles.evaluate_action("op-agent", "app.install", scope="in_box")
        self.assertEqual(res_install["decision"], "deny")

        # Host-crossing actions -> ask
        res_wallet = self.profiles.evaluate_action("op-agent", "wallet.send", scope="boundary")
        self.assertEqual(res_wallet["decision"], "ask")
        self.assertTrue(res_wallet["requires_snapshot"])

        res_mount = self.profiles.evaluate_action("op-agent", "box.create", scope="in_box", has_host_mount=True)
        self.assertEqual(res_mount["decision"], "ask")
        self.assertTrue(res_mount["requires_snapshot"])

        # Tainted sensitive sink -> ask
        res_tainted = self.profiles.evaluate_action("op-agent", "sh.run", scope="in_box", tainted=True)
        self.assertEqual(res_tainted["decision"], "ask")
        self.assertTrue(res_tainted["requires_snapshot"])

    def test_autonomous_default_profile_matrix(self) -> None:
        # Default profile is autonomous
        self.assertEqual(self.profiles.get_profile("auto-agent"), "autonomous")

        # Full access inside box including app.install, sh.run, internet
        for act in ("app.install", "sh.run", "fs.write", "http.fetch"):
            res = self.profiles.evaluate_action("auto-agent", act, scope="in_box")
            self.assertEqual(res["decision"], "allow", f"Expected allow for {act}")
            self.assertEqual(res["profile"], "autonomous")

        # Crossing box boundary -> ask
        for act in ("wallet.send", "wallet.sign_message", "provider.rotate"):
            res = self.profiles.evaluate_action("auto-agent", act, scope="boundary")
            self.assertEqual(res["decision"], "ask", f"Expected ask for boundary {act}")
            self.assertTrue(res["requires_snapshot"])

        # Host mount -> ask even if scope="in_box"
        res_mount = self.profiles.evaluate_action("auto-agent", "box.create", scope="in_box", has_host_mount=True)
        self.assertEqual(res_mount["decision"], "ask")
        self.assertTrue(res_mount["requires_snapshot"])

        # Tainted sensitive sink -> ask
        res_tainted = self.profiles.evaluate_action("auto-agent", "sh.run", scope="in_box", tainted=True)
        self.assertEqual(res_tainted["decision"], "ask")
        self.assertTrue(res_tainted["requires_snapshot"])

        # Tainted non-sensitive read -> allow
        res_tainted_read = self.profiles.evaluate_action("auto-agent", "fs.read", scope="in_box", tainted=True)
        self.assertEqual(res_tainted_read["decision"], "allow")

    def test_root_profile_matrix(self) -> None:
        self.assertEqual(self.profiles.get_profile("root"), "root")

        # Full access including host mounts & provider changes
        res_mount = self.profiles.evaluate_action("root", "box.create", scope="boundary", has_host_mount=True)
        self.assertEqual(res_mount["decision"], "allow")

        res_prov = self.profiles.evaluate_action("root", "provider.rotate", scope="boundary")
        self.assertEqual(res_prov["decision"], "allow")

        res_install = self.profiles.evaluate_action("root", "app.install", scope="in_box")
        self.assertEqual(res_install["decision"], "allow")

        # Wallet spend limits still ask
        res_spend = self.profiles.evaluate_action("root", "wallet.send", scope="boundary")
        self.assertEqual(res_spend["decision"], "ask")
        self.assertIn("wallet spend", res_spend["reason"].lower())

    def test_privilege_escalation_blocked(self) -> None:
        # Non-root cannot escalate self to root
        with self.assertRaises(PolicyDeniedError):
            self.profiles.set_profile("worker-1", "worker-1", "root")

        # Non-root cannot change another agent's profile
        with self.assertRaises(PolicyDeniedError):
            self.profiles.set_profile("worker-1", "worker-2", "observer")

        # Non-root can downgrade self (autonomous -> observer)
        rec = self.profiles.set_profile("worker-1", "worker-1", "observer")
        self.assertEqual(rec["profile"], "observer")

        # Non-root cannot self-escalate back up from observer -> autonomous
        with self.assertRaises(PolicyDeniedError):
            self.profiles.set_profile("worker-1", "worker-1", "autonomous")

        # Root can set any agent's profile
        rec_root = self.profiles.set_profile("root", "worker-1", "autonomous")
        self.assertEqual(rec_root["profile"], "autonomous")
        self.assertEqual(rec_root["updated_by"], "root")

        # Invalid profile raises UsageError
        with self.assertRaises(UsageError):
            self.profiles.set_profile("root", "worker-1", "superadmin")


class TestSnapshotBeforeRisk(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.store = SQLiteStore(self.cfg.db_path)
        self.policy = PolicyEngine(self.store)
        self.bus = EventBus(self.store)
        self.local_backend = LocalFallbackBackend(self.home)
        self.boxes = BoxManager(
            self.cfg,
            self.store,
            policy=self.policy,
            bus=self.bus,
            backends={"local": self.local_backend},
            default_backend="local",
        )
        self.profiles = ProfileManager(self.store, policy=self.policy, bus=self.bus)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_snapshot_before_risk_creates_recoverable_snapshot(self) -> None:
        box = self.boxes.create_box(
            box_id="risk-box",
            agent_id="worker-1",
            backend="local",
            start=True,
            caller_agent="worker-1",
        )
        self.assertEqual(box["status"], "running")

        # Write a clean file inside box workspace
        self.boxes.exec_in_box(
            "risk-box",
            [sys.executable, "-c", "open('important.txt', 'w').write('safe-v1')"],
            caller_agent="worker-1",
        )

        # Capture pre-risk snapshot via ProfileManager
        ctx = SimpleNamespace(boxes=self.boxes, bus=self.bus)
        snap = self.profiles.snapshot_before_risk(
            ctx,
            agent_id="worker-1",
            box_id="risk-box",
            reason="before app.install risky upgrade",
        )
        self.assertTrue(snap["recoverable"])
        self.assertIsNotNone(snap["snap_id"])
        self.assertIn("pre-risk:", snap["label"])

        # Verify snapshot is stored in BoxManager
        snaps = self.boxes.list_snapshots("risk-box", caller_agent="worker-1")
        self.assertEqual(len(snaps), 1)
        self.assertEqual(snaps[0]["snap_id"], snap["snap_id"])

        # Simulate risky mutation corrupting workspace
        self.boxes.exec_in_box(
            "risk-box",
            [sys.executable, "-c", "open('important.txt', 'w').write('corrupted!')"],
            caller_agent="worker-1",
        )

        # One-click restore recovers original file
        self.boxes.restore_box("risk-box", snap["snap_id"], caller_agent="worker-1")
        check = self.boxes.exec_in_box(
            "risk-box",
            [sys.executable, "-c", "print(open('important.txt').read(), end='')"],
            caller_agent="worker-1",
        )
        self.assertEqual(check["stdout"], "safe-v1")


class TestUnifiedApprovalInbox(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.store = SQLiteStore(self.cfg.db_path)
        self.policy = PolicyEngine(self.store)
        self.bus = EventBus(self.store)
        self.agents = AgentManager(self.store)
        self.auth = AuthManager(self.store)
        self.wallet = WalletService(
            vault_path=self.cfg.vault_path,
            store=self.store,
            policy=self.policy,
            bus=self.bus,
        )
        self.delegation = DelegationEngine(
            ctx=SimpleNamespace(bus=self.bus),
            store=self.store,
            agents=self.agents,
            auth=self.auth,
            policy=self.policy,
            budgets=None,
            runtime=None,
            harnesses=None,
            bus=self.bus,
        )
        self.inbox = ApprovalInbox(
            self.store,
            delegation=self.delegation,
            wallet=self.wallet,
            bus=self.bus,
            policy=self.policy,
        )

        # Set up worker agent and wallet vault with strict autonomous limit
        self.agents.ensure_root()
        self.agents.register("worker-1", name="Worker One", role="worker")
        self.policy.set_policy(
            AgentPolicy(
                agent_id="worker-1",
                capabilities=["*"],
                wallet=WalletPolicy(
                    allowed_chains=["sim-eth"],
                    autonomous_tx_limit={"sim-eth": "0.5"},
                    hard_tx_limit={"sim-eth": "10.0"},
                    daily_limit={"sim-eth": "20.0"},
                ),
            )
        )
        self.wallet.init_vault("test-passphrase-123")
        self.acct = self.wallet.create_account("w1-eth", "eth", owner_agent="worker-1")
        self.dest = self.wallet.create_account("dest-eth", "eth", owner_agent="root")
        self.wallet.faucet(self.acct.address, "5.0", chain="sim-eth")

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _create_all_three_pending_items(self) -> tuple[str, str, str]:
        # 1. Boundary approval
        b_req = self.inbox.request_boundary_approval(
            agent_id="worker-1",
            action="box.mount",
            target="/data/project:/mnt/project:rw",
            reason="Need read-write mount to export build",
            tainted=True,
        )
        boundary_id = b_req["approval_id"]

        # 2. Task awaiting approval
        task = self.delegation.create_task(
            goal="Deploy release bundle",
            created_by="root",
            assignee_agent="worker-1",
        )
        self.delegation.ask_human(
            task["task_id"],
            prompt="Confirm production deploy?",
            caller_agent="worker-1",
        )
        task_id = task["task_id"]

        # 3. Wallet pending approval (exceeds 0.5 sim-eth autonomous limit)
        wallet_id = ""
        try:
            self.wallet.send(
                account="w1-eth",
                to_addr=self.dest.address,
                amount="2.0",
                chain="sim-eth",
                memo="Pay vendor invoice",
                agent_id="worker-1",
            )
        except ApprovalRequiredError as exc:
            wallet_id = str(exc.details["approval_id"])
        self.assertTrue(wallet_id, "Expected wallet.send to create a pending approval")
        return boundary_id, task_id, wallet_id

    def test_unified_inbox_lists_all_sources_and_routes_decisions(self) -> None:
        boundary_id, task_id, wallet_id = self._create_all_three_pending_items()

        # Root sees all 3 pending items together in ONE unified inbox
        all_items = self.inbox.list_pending(caller_agent="root")
        self.assertEqual(len(all_items), 3)
        by_id = {item["item_id"]: item for item in all_items}
        self.assertEqual(by_id[boundary_id]["source"], "boundary")
        self.assertTrue(by_id[boundary_id]["tainted"])
        self.assertEqual(by_id[task_id]["source"], "task")
        self.assertEqual(by_id[wallet_id]["source"], "wallet")

        # Source filtering works
        self.assertEqual(len(self.inbox.list_pending("root", source="boundary")), 1)
        self.assertEqual(len(self.inbox.list_pending("root", source="task")), 1)
        self.assertEqual(len(self.inbox.list_pending("root", source="wallet")), 1)

        # Anti-self-approval blocked on ALL 3 subsystems
        with self.assertRaises(PolicyDeniedError):
            self.inbox.decide("worker-1", boundary_id, decision="approve")
        with self.assertRaises(PolicyDeniedError):
            self.inbox.decide("worker-1", task_id, decision="approve")
        with self.assertRaises(PolicyDeniedError):
            self.inbox.decide("worker-1", wallet_id, decision="approve")

        # Tenant isolation: another non-root agent cannot see or decide worker-1's items
        with self.assertRaises(PolicyDeniedError):
            self.inbox.list_pending("worker-2", agent_id="worker-1")
        self.assertEqual(self.inbox.list_pending("worker-2"), [])
        with self.assertRaises(PolicyDeniedError):
            self.inbox.decide("worker-2", boundary_id, decision="approve")

        # Root approves boundary request
        res_b = self.inbox.decide("root", boundary_id, decision="approve", reason="verified mount")
        self.assertEqual(res_b["source"], "boundary")
        self.assertEqual(res_b["status"], "approved")

        # Double-decide fails with ConflictError
        with self.assertRaises(ConflictError):
            self.inbox.decide("root", boundary_id, decision="reject")

        # Root approves task -> routed to DelegationEngine
        res_t = self.inbox.decide("root", task_id, decision="approve", reason="ship it")
        self.assertEqual(res_t["source"], "task")
        self.assertEqual(res_t["status"], "assigned")
        t_after = self.delegation.get_task(task_id, caller_agent="root")
        self.assertEqual(t_after["status"], "assigned")

        # Root approves wallet request -> routed to WalletService & executes transfer
        res_w = self.inbox.decide("root", wallet_id, decision="approve")
        self.assertEqual(res_w["source"], "wallet")
        self.assertEqual(res_w["status"], "approved")
        self.assertIn("tx", res_w["result"])

        # Inbox is now empty
        self.assertEqual(self.inbox.list_pending("root"), [])

    def test_reject_across_all_three_sources(self) -> None:
        boundary_id, task_id, wallet_id = self._create_all_three_pending_items()

        res_b = self.inbox.decide("root", boundary_id, decision="reject", reason="unsafe mount")
        self.assertEqual(res_b["status"], "rejected")

        res_t = self.inbox.decide("root", task_id, decision="reject", reason="hold release")
        self.assertEqual(res_t["status"], "cancelled")

        res_w = self.inbox.decide("root", wallet_id, decision="reject", reason="over budget")
        self.assertEqual(res_w["status"], "rejected")

        self.assertEqual(self.inbox.list_pending("root"), [])

        with self.assertRaises(NotFoundError):
            self.inbox.decide("root", "nonexistent-id", decision="approve")

    def test_fallback_sql_atomic_double_decide_conflict(self) -> None:
        _, task_id, wallet_id = self._create_all_three_pending_items()

        # Construct fallback inbox with delegation=None and wallet=None
        fallback_inbox = ApprovalInbox(
            self.store,
            delegation=None,
            wallet=None,
            bus=self.bus,
            policy=self.policy,
        )

        # Capture stale rows BEFORE first decision to simulate a concurrent race
        stale_task_row = self.store.fetchone("SELECT * FROM tasks WHERE task_id = ?", (task_id,))
        stale_wallet_row = self.store.fetchone("SELECT * FROM approvals WHERE approval_id = ?", (wallet_id,))
        self.assertIsNotNone(stale_task_row)
        self.assertIsNotNone(stale_wallet_row)

        # First fallback task decision succeeds
        res_t = fallback_inbox.decide("root", task_id, decision="approve", reason="fallback approve")
        self.assertEqual(res_t["source"], "task")
        self.assertEqual(res_t["status"], "assigned")

        # Sequential double-decide raises ConflictError
        with self.assertRaises(ConflictError):
            fallback_inbox.decide("root", task_id, decision="reject")

        # Concurrent race with stale row also raises ConflictError via cur.rowcount != 1
        with self.assertRaises(ConflictError):
            fallback_inbox._decide_task(stale_task_row, "root", "reject", "race")

        # First fallback wallet rejection succeeds
        res_w = fallback_inbox.decide("root", wallet_id, decision="reject", reason="fallback reject")
        self.assertEqual(res_w["source"], "wallet")
        self.assertEqual(res_w["status"], "rejected")

        # Sequential double-decide raises ConflictError
        with self.assertRaises(ConflictError):
            fallback_inbox.decide("root", wallet_id, decision="reject")

        # Concurrent race with stale row also raises ConflictError via cur.rowcount != 1
        with self.assertRaises(ConflictError):
            fallback_inbox._decide_wallet(stale_wallet_row, "root", "reject", "race")


class TestProfileCommandsAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.store = SQLiteStore(self.cfg.db_path)
        self.policy = PolicyEngine(self.store)
        self.agents = AgentManager(self.store)
        self.agents.ensure_root()
        self.agents.register("a1", name="Agent One", role="worker")
        self.agents.register("a2", name="Agent Two", role="worker")
        self.policy.set_policy(
            AgentPolicy(
                agent_id="a1",
                capabilities=["profile.read", "profile.write", "approval.read", "approval.write"],
            )
        )
        self.policy.set_policy(
            AgentPolicy(
                agent_id="a2",
                capabilities=["memory.read"],
            )
        )
        self.bus = EventBus(self.store)
        self.registry = CommandRegistry()
        register_profile_commands(self.registry)

        self.ctx = KernelContext(
            config=self.cfg,
            store=self.store,
            agents=self.agents,
            policy=self.policy,
            memory=None,
            bus=self.bus,
            registry=self.registry,
        )
        self.dispatcher = CommandDispatcher(self.ctx)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_all_seven_commands_registered_and_dispatchable(self) -> None:
        expected_caps = {
            "profile.ls": "profile.read",
            "profile.show": "profile.read",
            "profile.set": "profile.write",
            "profile.evaluate": "profile.read",
            "approval.inbox": "approval.read",
            "approval.request": "approval.write",
            "approval.decide": "approval.write",
        }
        for cmd_name, expected_cap in expected_caps.items():
            spec = self.registry.get(cmd_name)
            self.assertIsNotNone(spec, f"Command '{cmd_name}' not registered")
            self.assertEqual(
                spec.required_capability,
                expected_cap,
                f"Expected required_capability={expected_cap} on {cmd_name}",
            )

        # Agent without required capabilities is denied by PolicyEngine
        r_denied_prof = self.dispatcher.dispatch("profile.ls", {}, agent_id="a2")
        self.assertFalse(r_denied_prof.ok)
        self.assertEqual(r_denied_prof.error.code, "ERR_POLICY_DENIED")

        r_denied_req = self.dispatcher.dispatch(
            "approval.request",
            {"action": "provider.rotate"},
            agent_id="a2",
        )
        self.assertFalse(r_denied_req.ok)
        self.assertEqual(r_denied_req.error.code, "ERR_POLICY_DENIED")

        # profile.set & profile.show
        r_set = self.dispatcher.dispatch("profile.set", {"agent_id": "a1", "profile": "operator"}, agent_id="root")
        self.assertTrue(r_set.ok)
        self.assertEqual(r_set.data["profile"], "operator")

        r_show = self.dispatcher.dispatch("profile.show", {"agent_id": "a1"}, agent_id="root")
        self.assertTrue(r_show.ok)
        self.assertEqual(r_show.data["profile"], "operator")

        r_ls = self.dispatcher.dispatch("profile.ls", {}, agent_id="root")
        self.assertTrue(r_ls.ok)
        self.assertEqual(r_ls.data["count"], 1)

        r_eval = self.dispatcher.dispatch(
            "profile.evaluate",
            {"agent_id": "a1", "action": "app.install", "scope": "in_box"},
            agent_id="root",
        )
        self.assertTrue(r_eval.ok)
        self.assertEqual(r_eval.data["decision"], "deny")

        # approval.request -> approval.inbox -> approval.decide
        r_req = self.dispatcher.dispatch(
            "approval.request",
            {"action": "provider.rotate", "target": "openai", "reason": "rotate key"},
            agent_id="a1",
        )
        self.assertTrue(r_req.ok)
        item_id = r_req.data["item_id"]

        r_inbox = self.dispatcher.dispatch("approval.inbox", {}, agent_id="root")
        self.assertTrue(r_inbox.ok)
        self.assertEqual(r_inbox.data["count"], 1)
        self.assertEqual(r_inbox.data["items"][0]["item_id"], item_id)

        r_dec = self.dispatcher.dispatch(
            "approval.decide",
            {"item_id": item_id, "decision": "approve", "reason": "ok"},
            agent_id="root",
        )
        self.assertTrue(r_dec.ok)
        self.assertEqual(r_dec.data["status"], "approved")

    def test_cli_payloads_match_pydantic_models(self) -> None:
        runner = CliRunner()
        captured: list[tuple[str, dict[str, Any]]] = []

        def _fake_invoke(click_ctx: Any, cmd_name: str, payload: dict[str, Any]) -> None:
            spec = self.registry.get(cmd_name)
            self.assertIsNotNone(spec, f"Command '{cmd_name}' not registered")
            # Validate payload against the exact Pydantic args_model
            validated = spec.args_model.model_validate(payload)
            captured.append((cmd_name, validated.model_dump()))

        with mock.patch("aios.cli.profile_cmd.invoke_command", side_effect=_fake_invoke):
            for group, args in (
                (profile_group, ["ls", "--agent-id", "a1"]),
                (profile_group, ["show", "a1"]),
                (profile_group, ["set", "a1", "operator"]),
                (profile_group, ["evaluate", "wallet.send", "--agent-id", "a1", "--scope", "boundary", "--tainted", "--has-host-mount"]),
                (inbox_group, ["ls", "--source", "boundary", "--agent-id", "a1"]),
                (inbox_group, ["approve", "bap_123", "--reason", "looks good"]),
                (inbox_group, ["reject", "bap_456", "--reason", "denied"]),
                (inbox_group, ["request", "--action", "box.mount", "--target", "/host:/mnt:rw", "--reason", "export build", "--tainted"]),
            ):
                res = runner.invoke(group, args)
                self.assertEqual(res.exit_code, 0, f"CLI failed for {args}: {res.output}")

        self.assertEqual(len(captured), 8)
        self.assertEqual(captured[2], ("profile.set", {"agent_id": "a1", "profile": "operator"}))
        self.assertEqual(
            captured[3],
            (
                "profile.evaluate",
                {
                    "action": "wallet.send",
                    "agent_id": "a1",
                    "scope": "boundary",
                    "tainted": True,
                    "has_host_mount": True,
                },
            ),
        )
        self.assertEqual(
            captured[5],
            ("approval.decide", {"item_id": "bap_123", "decision": "approve", "reason": "looks good"}),
        )
        self.assertEqual(
            captured[6],
            ("approval.decide", {"item_id": "bap_456", "decision": "reject", "reason": "denied"}),
        )
        self.assertEqual(
            captured[7],
            (
                "approval.request",
                {
                    "action": "box.mount",
                    "target": "/host:/mnt:rw",
                    "reason": "export build",
                    "tainted": True,
                    "agent_id": None,
                },
            ),
        )


if __name__ == "__main__":
    unittest.main()
