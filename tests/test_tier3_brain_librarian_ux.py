# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Tier 3 tests for Wave 1D: Brain Librarian Activity Feed & Lossless Undo Backend."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aios.brain.context_assembler import BrainContextAssembler
from aios.brain.librarian import BrainLibrarian
from aios.brain.manager import BrainManager
from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode, NotFoundError, PolicyDeniedError, UsageError
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy
from aios.store.sqlite_store import SQLiteStore


class TestBrainLibrarianUX(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_brain(self, subdir: str = "brain_ux") -> tuple[AIOSConfig, SQLiteStore, BrainManager]:
        cfg = AIOSConfig(home_dir=self.tmp_path / subdir)
        cfg.ensure_dirs()
        store = SQLiteStore(cfg.db_path)
        brain = BrainManager(config=cfg, store=store)
        return cfg, store, brain

    def test_run_pass_and_recent_activity_fields_and_conflict_flag(self) -> None:
        _cfg, store, brain = self._make_brain("activity_fields")
        try:
            assembler = BrainContextAssembler(brain)
            librarian = BrainLibrarian(brain)

            # Manual user note must NOT appear in librarian recent_activity
            brain.write_note(
                title="Human Architecture Note",
                body="Written manually by user without librarian provenance.",
                space="shared",
                tags=["architecture"],
                agent_id="root",
            )

            ev1 = assembler.capture_turn(
                agent_id="root",
                run_id="run_ux_1",
                role="user",
                content="api_endpoint: https://v1.example.local/api",
                space="shared",
            )
            res1 = librarian.run_pass()
            self.assertGreaterEqual(res1["notes_created"], 1)

            ev2 = assembler.capture_turn(
                agent_id="root",
                run_id="run_ux_1",
                role="user",
                content="Updated api_endpoint: https://v2.example.local/api",
                space="shared",
            )
            res2 = librarian.run_pass()
            self.assertEqual(res2["conflicts_detected"], 1)

            activity = librarian.recent_activity(limit=50, agent_id="root")
            self.assertGreaterEqual(len(activity), 3)

            node_ids = {item["node_id"] for item in activity}
            self.assertIn("shared/fact-api-endpoint", node_ids)
            self.assertIn("shared/source-run-run-ux-1", node_ids)
            self.assertNotIn("shared/human-architecture-note", node_ids)

            required_keys = {
                "node_id",
                "title",
                "space",
                "kind",
                "tags",
                "created_at",
                "updated_at",
                "provenance_event_id",
                "fact_key",
                "fact_value",
                "conflict_resolved",
                "snippet",
            }
            for item in activity:
                self.assertTrue(required_keys.issubset(item.keys()), f"Missing keys in {item}")
                self.assertTrue(item["snippet"])

            by_val = {
                item["fact_value"]: item
                for item in activity
                if item.get("kind") == "fact"
            }
            v1_item = by_val["https://v1.example.local/api"]
            v2_item = by_val["https://v2.example.local/api"]
            self.assertEqual(v1_item["fact_key"], "api_endpoint")
            self.assertEqual(v1_item["provenance_event_id"], ev1["event_id"])
            self.assertFalse(v1_item["conflict_resolved"])

            self.assertEqual(v2_item["fact_key"], "api_endpoint")
            self.assertEqual(v2_item["provenance_event_id"], ev2["event_id"])
            self.assertTrue(v2_item["conflict_resolved"])

            # Limit clamping: <=0 -> 1, >200 -> 200 (safe)
            clamped_low = librarian.recent_activity(limit=0, agent_id="root")
            self.assertEqual(len(clamped_low), 1)
            clamped_high = librarian.recent_activity(limit=999, agent_id="root")
            self.assertEqual(len(clamped_high), len(activity))
        finally:
            store.close()

    def test_recent_activity_private_space_acl_isolation(self) -> None:
        _cfg, store, brain = self._make_brain("activity_acl")
        try:
            assembler = BrainContextAssembler(brain)
            librarian = BrainLibrarian(brain)

            assembler.capture_turn(
                agent_id="alice",
                run_id="run_a",
                role="user",
                content="alice_secret: OMEGA-111",
            )
            assembler.capture_turn(
                agent_id="bob",
                run_id="run_b",
                role="user",
                content="bob_secret: BETA-222",
            )
            assembler.capture_turn(
                agent_id="alice",
                run_id="run_s",
                role="user",
                content="shared_status: nominal",
                space="shared",
            )

            librarian.run_pass()

            bob_items = librarian.recent_activity(limit=50, agent_id="bob")
            bob_spaces = {item["space"] for item in bob_items}
            self.assertIn("agent-bob", bob_spaces)
            self.assertIn("shared", bob_spaces)
            self.assertNotIn("agent-alice", bob_spaces)
            self.assertFalse(any("OMEGA-111" in (item.get("snippet") or "") for item in bob_items))

            # Explicit request for forbidden space must raise PolicyDeniedError
            with self.assertRaises(PolicyDeniedError):
                librarian.recent_activity(limit=20, agent_id="bob", space="agent-alice")

            # Alice can explicitly query her private space
            alice_only = librarian.recent_activity(limit=20, agent_id="alice", space="agent-alice")
            self.assertGreaterEqual(len(alice_only), 1)
            self.assertTrue(all(item["space"] == "agent-alice" for item in alice_only))
        finally:
            store.close()

    def test_undo_note_lossless_snapshot_and_full_cleanup(self) -> None:
        _cfg, store, brain = self._make_brain("undo_lossless")
        try:
            assembler = BrainContextAssembler(brain)
            librarian = BrainLibrarian(brain)

            raw_evt = assembler.capture_turn(
                agent_id="root",
                run_id="run_undo_1",
                role="user",
                content="recovery_pin: ALPHA-9999-SAFE",
                space="shared",
            )
            librarian.run_pass()

            fact_id = "shared/fact-recovery-pin"
            note_before = brain.read_note(fact_id, agent_id="root")
            disk_path = brain.vault.resolve_existing_note(note_before["path"])
            self.assertTrue(disk_path.is_file())
            self.assertGreater(
                store.fetchone("SELECT COUNT(*) AS c FROM brain_nodes WHERE node_id = ?", (fact_id,))["c"],
                0,
            )
            self.assertGreater(
                store.fetchone("SELECT COUNT(*) AS c FROM brain_chunks WHERE node_id = ?", (fact_id,))["c"],
                0,
            )
            self.assertGreater(
                store.fetchone("SELECT COUNT(*) AS c FROM brain_chunks_fts WHERE node_id = ?", (fact_id,))["c"],
                0,
            )
            self.assertGreater(
                store.fetchone(
                    "SELECT COUNT(*) AS c FROM brain_edges WHERE src = ? OR dst = ?",
                    (fact_id, fact_id),
                )["c"],
                0,
            )

            # Perform lossless undo
            undo_res = librarian.undo_note(fact_id, agent_id="root")
            self.assertTrue(undo_res["undone"])
            self.assertEqual(undo_res["node_id"], fact_id)
            self.assertEqual(undo_res["space"], "shared")
            self.assertEqual(undo_res["title"], note_before["title"])
            self.assertTrue(undo_res["undo_event_id"])

            # Disk file & all SQLite index/graph tables are cleanly removed
            self.assertFalse(disk_path.exists())
            self.assertEqual(
                store.fetchone("SELECT COUNT(*) AS c FROM brain_nodes WHERE node_id = ?", (fact_id,))["c"],
                0,
            )
            self.assertEqual(
                store.fetchone("SELECT COUNT(*) AS c FROM brain_chunks WHERE node_id = ?", (fact_id,))["c"],
                0,
            )
            self.assertEqual(
                store.fetchone("SELECT COUNT(*) AS c FROM brain_chunks_fts WHERE node_id = ?", (fact_id,))["c"],
                0,
            )
            self.assertEqual(
                store.fetchone(
                    "SELECT COUNT(*) AS c FROM brain_edges WHERE src = ? OR dst = ?",
                    (fact_id, fact_id),
                )["c"],
                0,
            )

            # Search no longer finds the undone note
            hits = brain.search("ALPHA-9999-SAFE", agent_id="root")
            self.assertFalse(any(h["node_id"] == fact_id for h in hits))

            # Lossless librarian.undo event exists in brain_events with full snapshot
            undo_events = brain.timeline(space="shared", kind="librarian.undo", agent_id="root")
            self.assertEqual(len(undo_events), 1)
            ev = undo_events[0]
            self.assertEqual(ev["event_id"], undo_res["undo_event_id"])
            payload = ev["payload"]
            self.assertEqual(payload["undone_node_id"], fact_id)
            self.assertEqual(payload["title"], note_before["title"])
            self.assertEqual(payload["kind"], "fact")
            self.assertIn("librarian", payload["tags"])
            self.assertEqual(payload["props"]["provenance_event_id"], raw_evt["event_id"])
            self.assertIn("ALPHA-9999-SAFE", payload["body"])

            # Hash chain stays valid & subsequent librarian pass does not re-create undone note
            self.assertTrue(brain.verify_event_chain()["valid"])
            pass_after = librarian.run_pass()
            self.assertEqual(pass_after["notes_created"], 0)
            self.assertFalse(
                any(item["node_id"] == fact_id for item in librarian.recent_activity(agent_id="root"))
            )
            self.assertEqual(librarian.undo_summary(agent_id="root")["undone_count"], 1)

            # Second undo on already-undone note raises NotFoundError
            with self.assertRaises(NotFoundError):
                librarian.undo_note(fact_id, agent_id="root")
        finally:
            store.close()

    def test_undo_note_guards_manual_notes_acl_and_ambiguity(self) -> None:
        _cfg, store, brain = self._make_brain("undo_guards")
        try:
            assembler = BrainContextAssembler(brain)
            librarian = BrainLibrarian(brain)

            # 1. Human-authored manual note cannot be undone via librarian.undo
            manual = brain.write_note(
                title="Manual Runbook",
                body="Operator written instructions.",
                space="shared",
                tags=["ops"],
                agent_id="root",
            )
            with self.assertRaises(UsageError) as ctx_err:
                librarian.undo_note(manual["node_id"], agent_id="root")
            self.assertIn("Only Librarian-generated notes", str(ctx_err.exception))
            self.assertEqual(brain.read_note(manual["node_id"])["title"], "Manual Runbook")

            # 2. Private librarian notes in agent-alice and duplicate slug in shared
            assembler.capture_turn(
                agent_id="alice",
                run_id="run_g_a",
                role="user",
                content="shared_token: ALICE-DUP",
            )
            assembler.capture_turn(
                agent_id="root",
                run_id="run_g_s",
                role="user",
                content="shared_token: SHARED-DUP",
                space="shared",
            )
            librarian.run_pass()

            # Bob cannot undo Alice's private note (by full node_id or explicit space)
            with self.assertRaises(PolicyDeniedError):
                librarian.undo_note("agent-alice/fact-shared-token", agent_id="bob")
            with self.assertRaises(PolicyDeniedError):
                librarian.undo_note("fact-shared-token", space="agent-alice", agent_id="bob")

            # Read-only grant is still insufficient to undo
            brain.set_acl(space="agent-alice", target_agent_id="bob", perm="read", caller="alice")
            with self.assertRaises(PolicyDeniedError):
                librarian.undo_note("agent-alice/fact-shared-token", agent_id="bob")

            # Ambiguous bare slug across two readable spaces raises UsageError without space
            with self.assertRaises(UsageError):
                librarian.undo_note("fact-shared-token", agent_id="alice")

            # Disambiguating with space succeeds on Alice's copy and preserves shared copy
            undone_alice = librarian.undo_note("fact-shared-token", space="agent-alice", agent_id="alice")
            self.assertEqual(undone_alice["node_id"], "agent-alice/fact-shared-token")
            self.assertEqual(brain.read_note("shared/fact-shared-token")["title"], "Fact: shared_token")

            # Path confinement check protects against tampered path escaping vault
            outside_file = self.tmp_path / "outside_protected.md"
            outside_file.write_text("# Do Not Delete\n", encoding="utf-8")
            tampered_note = brain.write_note(
                title="Tamper Target",
                body="Librarian tagged note.",
                space="shared",
                tags=["librarian"],
                agent_id="root",
            )
            with store.transaction(immediate=True):
                store.execute(
                    "UPDATE brain_nodes SET path = ? WHERE node_id = ?",
                    ("../../outside_protected.md", tampered_note["node_id"]),
                )
            with self.assertRaises(PolicyDeniedError):
                librarian.undo_note(tampered_note["node_id"], agent_id="root")
            self.assertTrue(outside_file.is_file())
        finally:
            store.close()

    def test_kernel_command_dispatcher_librarian_activity_and_undo(self) -> None:
        cfg = AIOSConfig(home_dir=self.tmp_path / "kernel_dispatch")
        ctx = build_kernel(cfg, enable_browser=False)
        try:
            ctx.agents.register(agent_id="alice", name="Alice", role="worker")
            ctx.policy.set_policy(AgentPolicy(agent_id="alice", capabilities=["brain.read", "brain.write"]))
            ctx.agents.register(agent_id="bob", name="Bob", role="worker")
            ctx.policy.set_policy(AgentPolicy(agent_id="bob", capabilities=["brain.read", "brain.write"]))
            ctx.agents.register(agent_id="reader", name="Reader", role="worker")
            ctx.policy.set_policy(AgentPolicy(agent_id="reader", capabilities=["brain.read"]))

            assembler = BrainContextAssembler(ctx.brain)
            assembler.capture_turn(
                agent_id="alice",
                run_id="run_k_a",
                role="user",
                content="alice_pin: SECRET-1234",
            )
            assembler.capture_turn(
                agent_id="bob",
                run_id="run_k_s",
                role="user",
                content="service_tier: gold",
                space="shared",
            )
            ctx.librarian.run_pass()

            dispatcher = CommandDispatcher(ctx)

            # 1. Activity command via dispatcher respects agent ACLs
            alice_act = dispatcher.dispatch(
                "brain.librarian.activity",
                {"limit": 30},
                agent_id="alice",
            )
            self.assertTrue(alice_act.ok, alice_act.error)
            alice_ids = {item["node_id"] for item in alice_act.data["activity"]}
            self.assertIn("agent-alice/fact-alice-pin", alice_ids)
            self.assertIn("shared/fact-service-tier", alice_ids)
            self.assertEqual(alice_act.data["undone_count"], 0)

            bob_act = dispatcher.dispatch(
                "brain.librarian.activity",
                {"limit": 30},
                agent_id="bob",
            )
            self.assertTrue(bob_act.ok, bob_act.error)
            bob_ids = {item["node_id"] for item in bob_act.data["activity"]}
            self.assertIn("shared/fact-service-tier", bob_ids)
            self.assertNotIn("agent-alice/fact-alice-pin", bob_ids)

            bob_forbid = dispatcher.dispatch(
                "brain.librarian.activity",
                {"space": "agent-alice", "limit": 30},
                agent_id="bob",
            )
            self.assertFalse(bob_forbid.ok)
            self.assertEqual(bob_forbid.exit_code, int(ExitCode.ERR_POLICY_DENIED))

            # Validation rejects out-of-range limit
            bad_limit = dispatcher.dispatch(
                "brain.librarian.activity",
                {"limit": 500},
                agent_id="alice",
            )
            self.assertFalse(bad_limit.ok)
            self.assertEqual(bad_limit.exit_code, int(ExitCode.ERR_USAGE))

            # 2. Undo command requires brain.write capability and space write ACL
            reader_undo = dispatcher.dispatch(
                "brain.librarian.undo",
                {"node_id": "shared/fact-service-tier"},
                agent_id="reader",
            )
            self.assertFalse(reader_undo.ok)
            self.assertEqual(reader_undo.exit_code, int(ExitCode.ERR_POLICY_DENIED))

            bob_cross_undo = dispatcher.dispatch(
                "brain.librarian.undo",
                {"node_id": "agent-alice/fact-alice-pin"},
                agent_id="bob",
            )
            self.assertFalse(bob_cross_undo.ok)
            self.assertEqual(bob_cross_undo.exit_code, int(ExitCode.ERR_POLICY_DENIED))

            alice_undo = dispatcher.dispatch(
                "brain.librarian.undo",
                {"node_id": "agent-alice/fact-alice-pin"},
                agent_id="alice",
            )
            self.assertTrue(alice_undo.ok, alice_undo.error)
            self.assertTrue(alice_undo.data["undone"])
            self.assertEqual(alice_undo.data["node_id"], "agent-alice/fact-alice-pin")

            # Alice sees undone_count == 1; Bob still sees undone_count == 0 (private space isolation)
            alice_after = dispatcher.dispatch(
                "brain.librarian.activity",
                {"limit": 30},
                agent_id="alice",
            )
            self.assertTrue(alice_after.ok)
            self.assertEqual(alice_after.data["undone_count"], 1)
            self.assertEqual(len(alice_after.data["recent_undos"]), 1)
            self.assertFalse(
                any(item["node_id"] == "agent-alice/fact-alice-pin" for item in alice_after.data["activity"])
            )

            bob_after = dispatcher.dispatch(
                "brain.librarian.activity",
                {"limit": 30},
                agent_id="bob",
            )
            self.assertTrue(bob_after.ok)
            self.assertEqual(bob_after.data["undone_count"], 0)
            self.assertEqual(bob_after.data["recent_undos"], [])

            self.assertTrue(ctx.brain.verify_event_chain()["valid"])
        finally:
            ctx.close()


if __name__ == "__main__":
    unittest.main()
