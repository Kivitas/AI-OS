# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Phase P2 (Brain at scale) tests: librarian scheduler, token budgeting, ACL isolation, and 5k-note benchmark."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from aios.brain.bench import MAX_BENCH_NOTES, MAX_BENCH_QUERIES, MAX_BENCH_TOP_K, run_brain_bench
from aios.brain.context_assembler import BrainContextAssembler, _clip_note_entry
from aios.brain.librarian import BrainLibrarian
from aios.brain.manager import BrainManager
from aios.brain.scheduler import DEFAULT_INTERVAL_S, LibrarianScheduler, resolve_librarian_interval
from aios.brain.tokens import CHARS_PER_TOKEN, estimate_tokens, truncate_to_tokens
from aios.cli.common import CLIState
from aios.cli.main import cli
from aios.core.config import AIOSConfig
from aios.daemon.server import create_app
from aios.store.sqlite_store import SQLiteStore


class TestP2BrainScale(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="aios-p2-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _make_brain(self, name: str) -> tuple[AIOSConfig, SQLiteStore, BrainManager]:
        home = self._tmp / name
        cfg = AIOSConfig(home_dir=home)
        cfg.ensure_dirs()
        store = SQLiteStore(cfg.db_path)
        brain = BrainManager(config=cfg, store=store)
        return cfg, store, brain

    # ------------------------------------------------------------------
    # 1. Librarian scheduler lifecycle & per-tenant safety
    # ------------------------------------------------------------------

    def test_resolve_librarian_interval(self) -> None:
        self.assertEqual(resolve_librarian_interval({}), DEFAULT_INTERVAL_S)
        self.assertEqual(resolve_librarian_interval({"AIOS_LIBRARIAN_INTERVAL": "12.5"}), 12.5)
        self.assertEqual(resolve_librarian_interval({"AIOS_LIBRARIAN_INTERVAL": "0"}), 0.0)
        self.assertEqual(resolve_librarian_interval({"AIOS_LIBRARIAN_INTERVAL": "-5"}), 0.0)
        self.assertEqual(resolve_librarian_interval({"AIOS_LIBRARIAN_INTERVAL": "bogus"}), DEFAULT_INTERVAL_S)

    def test_scheduler_per_tenant_and_error_isolation(self) -> None:
        _cfg, store, brain = self._make_brain("sched_tenants")
        try:
            librarian = BrainLibrarian(brain)
            brain.append_event(
                kind="turn.user",
                payload={"role": "user", "content": "remember fact alpha_key = ALPHA-101"},
                agent_id="alice",
                space="agent-alice",
            )
            brain.append_event(
                kind="turn.user",
                payload={"role": "user", "content": "remember fact beta_key = BETA-202"},
                agent_id="bob",
                space="agent-bob",
            )

            # Inject a transient failure for agent-alice only; agent-bob must still succeed.
            orig_run_pass = librarian.run_pass

            def flaky_run_pass(*, limit: int = 200, space: str | None = None) -> dict[str, Any]:
                if space == "agent-alice":
                    raise RuntimeError("simulated alice failure")
                return orig_run_pass(limit=limit, space=space)

            librarian.run_pass = flaky_run_pass  # type: ignore[method-assign]
            sched = LibrarianScheduler(librarian, interval_s=0.05)

            # Not due immediately upon init; due once interval elapses.
            self.assertIsNone(sched.maybe_run(now=sched._last_run + 0.01))
            summary = sched.maybe_run(now=sched._last_run + 0.1)
            self.assertIsNotNone(summary)
            assert summary is not None
            self.assertIn("agent-alice", summary["errors"])
            self.assertIn("agent-bob", summary["spaces"])
            self.assertGreaterEqual(summary["spaces"]["agent-bob"]["processed_events"], 1)
            self.assertEqual(librarian.get_last_event_seq("agent-alice"), 0)
            self.assertGreater(librarian.get_last_event_seq("agent-bob"), 0)

            # Restore and re-run: alice catches up cleanly.
            librarian.run_pass = orig_run_pass  # type: ignore[method-assign]
            summary2 = sched.run_once()
            self.assertIsNotNone(summary2)
            assert summary2 is not None
            self.assertEqual(summary2["errors"], {})
            self.assertIn("agent-alice", summary2["spaces"])
            self.assertGreater(librarian.get_last_event_seq("agent-alice"), 0)

            # Stop prevents further runs and returns idle=True.
            self.assertTrue(sched.stop(timeout=2.0))
            self.assertFalse(sched.enabled)
            self.assertIsNone(sched.run_once())
            self.assertIsNone(sched.maybe_run(now=time.monotonic() + 1000.0))
        finally:
            store.close()

    def test_daemon_lifespan_runs_librarian_and_stops_cleanly(self) -> None:
        home = self._tmp / "daemon_sched"
        cfg = AIOSConfig(home_dir=home)
        cfg.ensure_dirs()
        prev_env = os.environ.get("AIOS_LIBRARIAN_INTERVAL")
        os.environ["AIOS_LIBRARIAN_INTERVAL"] = "0.05"
        threads_before = set(threading.enumerate())
        try:
            app = create_app(config=cfg, token="test-token-p2")

            async def _exercise() -> None:
                async with app.router.lifespan_context(app):
                    sched = getattr(app.state, "librarian_scheduler", None)
                    self.assertIsNotNone(sched)
                    assert sched is not None
                    self.assertAlmostEqual(sched.interval_s, 0.05)

                    # Seed a pending event in agent-alice space and wait for the background scheduler tick.
                    app.state.ctx.brain.append_event(
                        kind="turn.user",
                        payload={"role": "user", "content": "remember fact daemon_key = DAEMON-99"},
                        agent_id="alice",
                        space="agent-alice",
                    )
                    deadline = time.monotonic() + 4.0
                    while time.monotonic() < deadline:
                        if app.state.ctx.librarian.get_last_event_seq("agent-alice") > 0:
                            break
                        await asyncio.sleep(0.05)
                    self.assertGreater(
                        app.state.ctx.librarian.get_last_event_seq("agent-alice"),
                        0,
                        "Background librarian scheduler did not process pending event before timeout",
                    )

            asyncio.run(_exercise())

            # After lifespan exit, scheduler must be stopped and no non-daemon orphan threads left.
            self.assertFalse(app.state.librarian_scheduler.enabled)
            time.sleep(0.05)
            new_non_daemon = [
                t for t in threading.enumerate() if t not in threads_before and t.is_alive() and not t.daemon
            ]
            self.assertEqual(new_non_daemon, [])
        finally:
            if prev_env is None:
                os.environ.pop("AIOS_LIBRARIAN_INTERVAL", None)
            else:
                os.environ["AIOS_LIBRARIAN_INTERVAL"] = prev_env

    # ------------------------------------------------------------------
    # 2. Token-based context budgeting (pluggable + max_chars compat)
    # ------------------------------------------------------------------

    def test_token_estimator_and_truncation(self) -> None:
        self.assertEqual(estimate_tokens(""), 0)
        ascii_text = "The quick brown fox jumps over the lazy dog!"
        est = estimate_tokens(ascii_text)
        self.assertGreaterEqual(est, -(-len(ascii_text) // CHARS_PER_TOKEN))
        cjk_text = "人工智能操作系统"
        self.assertGreaterEqual(estimate_tokens(cjk_text), len(cjk_text))

        clipped = truncate_to_tokens("word " * 200, budget=25)
        self.assertLessEqual(estimate_tokens(clipped), 25)
        self.assertGreater(len(clipped), 0)
        self.assertEqual(truncate_to_tokens("hello", budget=0), "")

    def test_context_assembler_token_budget_pluggable_and_compat(self) -> None:
        _cfg, store, brain = self._make_brain("ctx_tokens")
        try:
            brain.write_note(
                title="Pinned Architecture",
                body="Always enforce ACLs and never leak private spaces.",
                space="shared",
                pinned=True,
                agent_id="root",
            )
            assembler = BrainContextAssembler(brain)
            messages: list[dict[str, Any]] = [{"role": "system", "content": "You are a helpful assistant."}]
            for i in range(25):
                messages.append(
                    {"role": "user", "content": f"Turn {i}: " + ("context detail " * 30)}
                )

            # Token budget mode
            res_tok = assembler.assemble_context(
                agent_id="root",
                goal="architecture",
                recent_messages=messages,
                max_tokens=500,
            )
            self.assertEqual(res_tok["max_tokens"], 500)
            self.assertLessEqual(res_tok["token_count"], 500)
            self.assertGreater(res_tok["omitted_turns"], 0)
            self.assertIn("Lossless History Pointer", res_tok["system_context"])

            # Pluggable custom estimator (e.g., 1 token per whitespace word)
            word_est = lambda s: len(s.split()) if s else 0  # noqa: E731
            res_custom = assembler.assemble_context(
                agent_id="root",
                goal="architecture",
                recent_messages=messages,
                max_tokens=300,
                token_estimator=word_est,
            )
            self.assertLessEqual(res_custom["token_count"], 300)
            self.assertEqual(res_custom["max_tokens"], 300)

            # Legacy max_chars backward compatibility
            huge_msg = {"role": "user", "content": "Z" * 16000}
            res_chars = assembler.assemble_context(
                agent_id="root",
                goal="short",
                recent_messages=[{"role": "system", "content": "sys"}, huge_msg],
                max_chars=1200,
            )
            self.assertLessEqual(res_chars["char_count"], 1200)
            self.assertLessEqual(res_chars["token_count"], res_chars["max_tokens"])
            self.assertIn("brain_events", res_chars["recent_messages"][0]["content"])
        finally:
            store.close()

    # ------------------------------------------------------------------
    # 3. Small benchmark, CLI command, and ACL isolation
    # ------------------------------------------------------------------

    def test_small_benchmark_and_cli(self) -> None:
        res = run_brain_bench(notes=80, planted=10, queries=20, top_k=5, seed=42)
        self.assertEqual(res["notes"], 80)
        self.assertEqual(res["planted"], 10)
        self.assertEqual(res["queries"], 20)
        self.assertGreaterEqual(res["recall_at_5"], 0.9)
        self.assertLess(res["query_ms_p95"], 300.0)

        runner = CliRunner()
        out = runner.invoke(cli, ["brain", "bench", "--notes", "40", "--planted", "5", "--queries", "10", "--json"])
        self.assertEqual(out.exit_code, 0, msg=out.output)
        payload = json.loads(out.output)
        self.assertEqual(payload["notes"], 40)
        self.assertGreaterEqual(payload["recall_at_5"], 0.8)

    def test_acl_isolation_preserved_with_vector_prefilter_on_and_off(self) -> None:
        _cfg, store, brain = self._make_brain("acl_scale")
        try:
            # Write enough shared filler notes to trigger FTS candidate prefiltering (>24 chunks)
            for i in range(30):
                brain.write_note(
                    title=f"Shared Gateway Note {i}",
                    body=f"General gateway operations note number {i} with shared telemetry.",
                    space="shared",
                    agent_id="root",
                )
            # Private note in agent-alice and restricted custom space project-secret
            brain.write_note(
                title="Alice Private Gateway Secret",
                body="Alice private gateway activation code is QUANTUM-ALICE-777.",
                space="agent-alice",
                agent_id="alice",
            )
            brain.write_note(
                title="Project Secret Gateway",
                body="Project secret gateway code is TOPSECRET-PROJ-999.",
                space="project-secret",
                agent_id="root",
            )

            for prefilter in (True, False):
                brain.vector_prefilter = prefilter
                # Bob must NEVER see agent-alice or project-secret
                bob_hits = brain.search("gateway activation code QUANTUM-ALICE-777 TOPSECRET-PROJ-999", limit=20, agent_id="bob")
                bob_spaces = {h["space"] for h in bob_hits}
                self.assertNotIn("agent-alice", bob_spaces)
                self.assertNotIn("project-secret", bob_spaces)

                # Alice sees her own private note, not project-secret
                alice_hits = brain.search("QUANTUM-ALICE-777 gateway activation code", limit=10, agent_id="alice")
                alice_ids = [h["node_id"] for h in alice_hits]
                self.assertIn("agent-alice/alice-private-gateway-secret", alice_ids)
                self.assertNotIn("project-secret", {h["space"] for h in alice_hits})

            # Grant Bob read on project-secret; now Bob can find it
            brain.set_acl("project-secret", "bob", "read", caller="root")
            bob_after = brain.search("TOPSECRET-PROJ-999 gateway", limit=10, agent_id="bob")
            self.assertIn("project-secret/project-secret-gateway", [h["node_id"] for h in bob_after])
        finally:
            store.close()

    # ------------------------------------------------------------------
    # 4. Gated 5,000-note scale benchmark (AIOS_BENCH=1)
    # ------------------------------------------------------------------

    @unittest.skipUnless(
        os.environ.get("AIOS_BENCH") == "1",
        "Set AIOS_BENCH=1 to run the 5,000-note Brain scale benchmark.",
    )
    def test_5000_note_scale_benchmark(self) -> None:
        res = run_brain_bench(notes=5000, planted=50, queries=200, top_k=5, seed=1337)
        self.assertEqual(res["notes"], 5000)
        self.assertLess(
            res["query_ms_p95"],
            300.0,
            f"p95 query latency too high: {res['query_ms_p95']} ms (target < 300 ms)",
        )
        self.assertGreaterEqual(
            res["recall_at_5"],
            0.9,
            f"recall@5 too low: {res['recall_at_5']} (target >= 0.90)",
        )

    # ------------------------------------------------------------------
    # 5. Phase P2 Audit Remediations
    # ------------------------------------------------------------------

    def test_bench_refused_in_daemon_shell_and_live_or_nonempty_home(self) -> None:
        runner = CliRunner()

        # 1a. Refused when state.in_shell is True
        shell_state = CLIState(in_shell=True)
        out = runner.invoke(
            cli,
            ["brain", "bench", "--notes", "5", "--planted", "1", "--queries", "1"],
            obj=shell_state,
        )
        self.assertNotEqual(out.exit_code, 0)
        self.assertIn("brain bench is not permitted inside daemon shell", out.output)

        # 1b. Refused when state.shell_invoke_hook is set
        hook_state = CLIState(in_shell=False)
        setattr(hook_state, "shell_invoke_hook", lambda *_a, **_kw: None)
        out_hook = runner.invoke(
            cli,
            ["brain", "bench", "--notes", "5", "--planted", "1", "--queries", "1"],
            obj=hook_state,
        )
        self.assertNotEqual(out_hook.exit_code, 0)
        self.assertIn("brain bench is not permitted inside daemon shell", out_hook.output)

        # 1c. Refused when --bench-home points to live AIOS home
        live_home = self._tmp / "live_aios_home"
        live_home.mkdir()
        out_live = runner.invoke(
            cli,
            [
                "brain",
                "bench",
                "--home",
                str(live_home),
                "--bench-home",
                str(live_home),
                "--notes",
                "5",
                "--planted",
                "1",
                "--queries",
                "1",
            ],
        )
        self.assertNotEqual(out_live.exit_code, 0)
        self.assertIn("live AIOS home", out_live.output)

        # 1d. Refused when --bench-home points to an existing non-empty directory
        non_empty = self._tmp / "non_empty_bench"
        non_empty.mkdir()
        (non_empty / "keep.txt").write_text("important", encoding="utf-8")
        out_ne = runner.invoke(
            cli,
            [
                "brain",
                "bench",
                "--bench-home",
                str(non_empty),
                "--notes",
                "5",
                "--planted",
                "1",
                "--queries",
                "1",
            ],
        )
        self.assertNotEqual(out_ne.exit_code, 0)
        self.assertIn("must be empty", out_ne.output)
        self.assertTrue((non_empty / "keep.txt").exists())

    def test_bench_input_bounds_and_home_validation(self) -> None:
        # Negative and out-of-range bounds
        with self.assertRaises(ValueError):
            run_brain_bench(notes=-1, planted=0, queries=0, top_k=5)
        with self.assertRaises(ValueError):
            run_brain_bench(notes=MAX_BENCH_NOTES + 1, planted=0, queries=0, top_k=5)
        with self.assertRaises(ValueError):
            run_brain_bench(notes=10, planted=-1, queries=0, top_k=5)
        with self.assertRaises(ValueError):
            run_brain_bench(notes=10, planted=11, queries=0, top_k=5)
        with self.assertRaises(ValueError):
            run_brain_bench(notes=10, planted=1, queries=-1, top_k=5)
        with self.assertRaises(ValueError):
            run_brain_bench(notes=10, planted=1, queries=MAX_BENCH_QUERIES + 1, top_k=5)
        with self.assertRaises(ValueError):
            run_brain_bench(notes=10, planted=1, queries=1, top_k=0)
        with self.assertRaises(ValueError):
            run_brain_bench(notes=10, planted=1, queries=1, top_k=MAX_BENCH_TOP_K + 1)

        # Non-empty directory and AIOS home markers rejected by default
        dir_with_db = self._tmp / "has_db"
        dir_with_db.mkdir()
        (dir_with_db / "aios.db").write_bytes(b"")
        with self.assertRaises(ValueError):
            run_brain_bench(notes=5, planted=1, queries=1, home=dir_with_db)

        dir_with_brain = self._tmp / "has_brain"
        (dir_with_brain / "brain").mkdir(parents=True)
        with self.assertRaises(ValueError):
            run_brain_bench(notes=5, planted=1, queries=1, home=dir_with_brain)

        dir_nonempty = self._tmp / "has_file"
        dir_nonempty.mkdir()
        (dir_nonempty / "readme.txt").write_text("hi", encoding="utf-8")
        with self.assertRaises(ValueError):
            run_brain_bench(notes=5, planted=1, queries=1, home=dir_nonempty)

        # Empty directory succeeds and allow_existing=True succeeds
        empty_dir = self._tmp / "empty_bench_home"
        empty_dir.mkdir()
        res_empty = run_brain_bench(notes=5, planted=1, queries=2, top_k=3, home=empty_dir)
        self.assertEqual(res_empty["notes"], 5)
        res_existing = run_brain_bench(
            notes=5, planted=1, queries=2, top_k=3, home=empty_dir, allow_existing=True
        )
        self.assertEqual(res_existing["notes"], 5)

        # CLI surfaces ValueError cleanly as ClickException
        runner = CliRunner()
        out_neg = runner.invoke(cli, ["brain", "bench", "--notes", "-5", "--planted", "0", "--queries", "0"])
        self.assertNotEqual(out_neg.exit_code, 0)
        self.assertIn("notes must be between", out_neg.output)

    def test_scheduler_shutdown_toctou_and_tick_budget(self) -> None:
        _cfg, store, brain = self._make_brain("sched_toctou_budget")
        try:
            librarian = BrainLibrarian(brain)
            for idx in range(5):
                space = f"space-{idx:02d}"
                brain.append_event(
                    kind="turn.user",
                    payload={"role": "user", "content": f"remember fact key_{idx} = VAL-{idx}"},
                    agent_id="root",
                    space=space,
                )

            # 3a. TOCTOU test: _stop becomes set between initial check and acquiring _run_lock
            sched_toctou = LibrarianScheduler(librarian, interval_s=1.0)
            real_lock = sched_toctou._run_lock

            class _RacingLock:
                def acquire(self, blocking: bool = True, timeout: float = -1.0) -> bool:
                    got = real_lock.acquire(blocking=blocking) if timeout < 0 else real_lock.acquire(blocking=blocking, timeout=timeout)
                    if got:
                        # Simulate stop() setting _stop right as run_once() acquires the lock
                        sched_toctou._stop.set()
                    return got

                def release(self) -> None:
                    real_lock.release()

            sched_toctou._run_lock = _RacingLock()  # type: ignore[assignment]
            self.assertIsNone(sched_toctou.run_once())
            self.assertEqual(sched_toctou.runs, 0)
            self.assertEqual(librarian.get_last_event_seq("space-00"), 0)

            # 3b. Per-tick space budget with round-robin cursor across 5 pending spaces
            sched_rr = LibrarianScheduler(
                librarian,
                interval_s=1.0,
                max_spaces_per_tick=2,
                max_tick_seconds=10.0,
            )
            s1 = sched_rr.run_once()
            self.assertIsNotNone(s1)
            assert s1 is not None
            self.assertEqual(sorted(s1["spaces"].keys()), ["space-00", "space-01"])
            self.assertEqual(s1["deferred_spaces"], 3)

            s2 = sched_rr.run_once()
            self.assertIsNotNone(s2)
            assert s2 is not None
            self.assertEqual(sorted(s2["spaces"].keys()), ["space-02", "space-03"])
            self.assertEqual(s2["deferred_spaces"], 1)

            s3 = sched_rr.run_once()
            self.assertIsNotNone(s3)
            assert s3 is not None
            self.assertEqual(sorted(s3["spaces"].keys()), ["space-04"])
            self.assertEqual(s3["deferred_spaces"], 0)

            # 3c. Per-tick time budget stops early and resumes round-robin on next tick
            for idx in range(3):
                space = f"time-{idx:02d}"
                brain.append_event(
                    kind="turn.user",
                    payload={"role": "user", "content": f"remember fact tkey_{idx} = TVAL-{idx}"},
                    agent_id="root",
                    space=space,
                )

            orig_run_pass = librarian.run_pass

            def slow_run_pass(*, limit: int = 200, space: str | None = None) -> dict[str, Any]:
                time.sleep(0.03)
                return orig_run_pass(limit=limit, space=space)

            librarian.run_pass = slow_run_pass  # type: ignore[method-assign]
            sched_time = LibrarianScheduler(
                librarian,
                interval_s=1.0,
                max_spaces_per_tick=8,
                max_tick_seconds=0.02,
            )
            t1 = sched_time.run_once()
            self.assertIsNotNone(t1)
            assert t1 is not None
            self.assertEqual(list(t1["spaces"].keys()), ["time-00"])
            self.assertEqual(t1["deferred_spaces"], 2)

            t2 = sched_time.run_once()
            self.assertIsNotNone(t2)
            assert t2 is not None
            self.assertEqual(list(t2["spaces"].keys()), ["time-01"])
            self.assertEqual(t2["deferred_spaces"], 1)
        finally:
            store.close()

    def test_context_assembler_clipped_note_entry_respects_exact_token_cap(self) -> None:
        # 4a. Direct check on _clip_note_entry across tight budgets
        long_entry = "- Oversized Note (node_id=shared/oversized): " + ("alpha beta gamma delta " * 40)
        self.assertEqual(estimate_tokens("..."), 3)
        self.assertIsNone(_clip_note_entry(long_entry, 3, estimate_tokens))
        for avail in range(4, 40):
            clipped = _clip_note_entry(long_entry, avail, estimate_tokens)
            self.assertIsNotNone(clipped)
            assert clipped is not None
            self.assertTrue(clipped.endswith("..."))
            self.assertLessEqual(
                estimate_tokens(clipped),
                avail,
                f"Clipped entry exceeded avail={avail}: est={estimate_tokens(clipped)}",
            )

        # 4b. End-to-end assemble_context with oversized pinned and relevant notes under tight max_tokens
        _cfg, store, brain = self._make_brain("ctx_ellipsis_cap")
        try:
            brain.write_note(
                title="Oversized Pinned Note",
                body="quantum architecture directive " * 80,
                space="shared",
                pinned=True,
                agent_id="root",
            )
            brain.write_note(
                title="Oversized Relevant Note",
                body="quantum architecture telemetry " * 80,
                space="shared",
                pinned=False,
                agent_id="root",
            )
            assembler = BrainContextAssembler(brain)
            res = assembler.assemble_context(
                agent_id="root",
                goal="quantum architecture",
                recent_messages=[
                    {"role": "system", "content": "sys"},
                    {"role": "user", "content": "check quantum architecture"},
                ],
                max_tokens=360,
            )
            self.assertEqual(res["max_tokens"], 360)
            self.assertLessEqual(res["token_count"], 360)
            # Clipped pinned note must end with "..." and stay strictly within brain block budget
            self.assertIn("...", res["system_context"])
            brain_block_tokens = estimate_tokens(res["system_context"])
            remaining_after_sys = 360 - (estimate_tokens("system") + estimate_tokens("sys"))
            max_brain_block = int(remaining_after_sys * 0.40)
            self.assertLessEqual(brain_block_tokens, max_brain_block)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
