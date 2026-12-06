# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from aios.brain.git_sync import BrainGitSync, register_brain_git_commands
from aios.core.config import AIOSConfig
from aios.core.errors import PolicyDeniedError, UsageError
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy
from aios.security.eval_harness import AIOSEvalHarness, register_eval_commands


class TestBrainGitSync(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_waved_git_")
        self.home_dir = Path(self._tmp.name)
        self.vault_root = self.home_dir / "brain"
        self.vault_root.mkdir(parents=True, exist_ok=True)
        self.sync = BrainGitSync(self.vault_root, home_dir=self.home_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_refuses_home_dir_root_and_os_home_and_fs_root(self) -> None:
        with self.assertRaises(PolicyDeniedError):
            BrainGitSync(self.home_dir, home_dir=self.home_dir)

        with self.assertRaises(PolicyDeniedError):
            BrainGitSync(self.home_dir.parent, home_dir=self.home_dir)

        with self.assertRaises(PolicyDeniedError):
            BrainGitSync(Path.home())

        with self.assertRaises(PolicyDeniedError):
            BrainGitSync(Path("/"))

        # Also refuse heuristic AIOS home_dir root (contains aios.db + brain/)
        (self.home_dir / "aios.db").write_bytes(b"sqlite")
        with self.assertRaises(PolicyDeniedError):
            BrainGitSync(self.home_dir)

    def test_status_history_and_commit_before_init(self) -> None:
        st = self.sync.status()
        self.assertEqual(
            st,
            {"initialized": False, "dirty": False, "changed_files": []},
        )
        self.assertEqual(self.sync.history(), [])
        with self.assertRaises(UsageError):
            self.sync.commit_snapshot()

    def test_init_commit_history_status_and_aios_exclusion(self) -> None:
        init_res = self.sync.init_repo()
        self.assertTrue(init_res["initialized"])
        self.assertFalse(init_res["already_initialized"])
        self.assertTrue((self.vault_root / ".git").is_dir())
        self.assertTrue((self.vault_root / ".gitignore").is_file())

        # Idempotent re-init
        reinit = self.sync.init_repo()
        self.assertTrue(reinit["initialized"])
        self.assertTrue(reinit["already_initialized"])

        # Create clean Obsidian Markdown notes + internal .aios DB files + secrets
        note1 = self.vault_root / "spaces" / "shared" / "architecture.md"
        note1.parent.mkdir(parents=True, exist_ok=True)
        note1.write_text("# Architecture\n\nLossless Brain vault.\n", encoding="utf-8")

        aios_dir = self.vault_root / ".aios"
        aios_dir.mkdir(parents=True, exist_ok=True)
        (aios_dir / "brain.db").write_bytes(b"SQLite format 3\x00dummy")
        (aios_dir / "brain.db-wal").write_bytes(b"wal-bytes")
        (self.vault_root / ".env").write_text("OPENAI_API_KEY=sk-secret\n", encoding="utf-8")
        (self.vault_root / "private.key").write_text("PRIVATE KEY\n", encoding="utf-8")
        (self.vault_root / "scratch.txt").write_text("non-markdown file\n", encoding="utf-8")

        st_dirty = self.sync.status()
        self.assertTrue(st_dirty["initialized"])
        self.assertTrue(st_dirty["dirty"])
        # .aios/*.db*, .env, private.key must NOT appear as tracked/untracked changed files
        for ignored in (".aios/brain.db", ".aios/brain.db-wal", ".env", "private.key"):
            self.assertNotIn(ignored, st_dirty["changed_files"])
        self.assertIn("spaces/shared/architecture.md", st_dirty["changed_files"])

        snap1 = self.sync.commit_snapshot(
            message="Initial vault snapshot",
            author_name="AIOS Test",
            author_email="test@aios.local",
        )
        self.assertTrue(snap1["committed"])
        self.assertIsNotNone(snap1["commit_hash"])
        self.assertEqual(len(snap1["commit_hash"]), 40)
        self.assertGreaterEqual(snap1["files_changed"], 1)
        self.assertIn("spaces/shared/architecture.md", snap1["files"])
        # Non-markdown file & ignored secrets must NOT be committed
        self.assertNotIn("scratch.txt", snap1["files"])
        self.assertNotIn(".aios/brain.db", snap1["files"])
        self.assertNotIn(".env", snap1["files"])
        self.assertNotIn("private.key", snap1["files"])

        # Inspect git tree directly to verify only clean markdown + .gitignore are committed
        tree = subprocess.run(
            ["git", "ls-tree", "-r", "--name-only", "HEAD"],
            cwd=str(self.vault_root),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        self.assertIn("spaces/shared/architecture.md", tree)
        self.assertIn(".gitignore", tree)
        self.assertFalse(any(p.startswith(".aios/") for p in tree))
        self.assertNotIn(".env", tree)
        self.assertNotIn("private.key", tree)
        self.assertNotIn("scratch.txt", tree)

        # Clean snapshot returns committed=False
        snap_noop = self.sync.commit_snapshot(message="No changes")
        self.assertFalse(snap_noop["committed"])
        self.assertEqual(snap_noop["files_changed"], 0)
        self.assertEqual(snap_noop["commit_hash"], snap1["commit_hash"])

        # Modify note and add second note, then commit again
        note1.write_text("# Architecture\n\nUpdated with Git sync.\n", encoding="utf-8")
        note2 = self.vault_root / "daily" / "2026-12-03.md"
        note2.parent.mkdir(parents=True, exist_ok=True)
        note2.write_text("# Daily Log\n\nSnapshot verified.\n", encoding="utf-8")

        snap2 = self.sync.commit_snapshot(message="Second vault snapshot")
        self.assertTrue(snap2["committed"])
        self.assertEqual(snap2["files_changed"], 2)
        self.assertNotEqual(snap2["commit_hash"], snap1["commit_hash"])

        # Verify history ordering & fields
        hist = self.sync.history(limit=10)
        self.assertEqual(len(hist), 2)
        self.assertEqual(hist[0]["hash"], snap2["commit_hash"])
        self.assertEqual(hist[0]["message"], "Second vault snapshot")
        self.assertTrue(hist[0]["date"])
        self.assertEqual(hist[1]["hash"], snap1["commit_hash"])
        self.assertEqual(hist[1]["message"], "Initial vault snapshot")

        # Limit parameter works
        self.assertEqual(len(self.sync.history(limit=1)), 1)

    def test_brain_git_commands_restricted_to_root(self) -> None:
        cfg = AIOSConfig(home_dir=self.home_dir)
        ctx = build_kernel(cfg)
        try:
            register_brain_git_commands(ctx.registry)
            dispatcher = CommandDispatcher(ctx)

            # Register non-root agents even with brain.read / brain.write capabilities
            ctx.agents.register(agent_id="reader", name="reader", role="observer")
            ctx.policy.set_policy(AgentPolicy(agent_id="reader", capabilities=["brain.read"]))
            ctx.agents.register(agent_id="writer", name="writer", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(agent_id="writer", capabilities=["brain.read", "brain.write"])
            )

            # Non-root callers MUST be denied on all brain.git.* commands
            for cmd, payload in (
                ("brain.git.status", {}),
                ("brain.git.history", {"limit": 5}),
                ("brain.git.init", {}),
                ("brain.git.commit", {"message": "Non-root attempt"}),
            ):
                for caller in ("reader", "writer"):
                    res = dispatcher.dispatch(cmd, payload, agent_id=caller)
                    self.assertFalse(res.ok, f"{caller} should be denied on {cmd}")
                    self.assertEqual(res.error.code, "ERR_POLICY_DENIED")

            # Root succeeds on all brain.git.* commands
            st_env = dispatcher.dispatch("brain.git.status", {}, agent_id="root")
            self.assertTrue(st_env.ok, st_env.error)
            self.assertFalse(st_env.data["initialized"])

            init_env = dispatcher.dispatch("brain.git.init", {}, agent_id="root")
            self.assertTrue(init_env.ok, init_env.error)
            self.assertTrue(init_env.data["initialized"])

            ctx.brain.write_note(
                title="Git Command Test",
                body="Testing brain.git.commit via CommandDispatcher.",
                space="shared",
                agent_id="root",
            )

            commit_env = dispatcher.dispatch(
                "brain.git.commit",
                {"message": "Dispatcher snapshot"},
                agent_id="root",
            )
            self.assertTrue(commit_env.ok, commit_env.error)
            self.assertTrue(commit_env.data["committed"])
            self.assertGreaterEqual(commit_env.data["files_changed"], 1)

            hist_env = dispatcher.dispatch("brain.git.history", {"limit": 5}, agent_id="root")
            self.assertTrue(hist_env.ok, hist_env.error)
            self.assertEqual(hist_env.data["count"], 1)
            self.assertEqual(hist_env.data["commits"][0]["message"], "Dispatcher snapshot")
        finally:
            ctx.close()

    def test_rejects_symlinked_gitignore_and_prestaged_secrets_and_sets_literal_pathspecs(self) -> None:
        # GIT_LITERAL_PATHSPECS=1 must be set in git env
        env = self.sync._git_env()
        self.assertEqual(env.get("GIT_LITERAL_PATHSPECS"), "1")

        # Symlinked .gitignore must be rejected
        outside_target = self.home_dir / "outside_target.txt"
        outside_target.write_text("do not touch\n", encoding="utf-8")
        gitignore_link = self.vault_root / ".gitignore"
        gitignore_link.symlink_to(outside_target)
        with self.assertRaises(PolicyDeniedError):
            self.sync.init_repo()
        gitignore_link.unlink()

        # Normal init succeeds once symlink is removed
        self.sync.init_repo()

        # Pre-staged .env file must be refused before committing
        env_file = self.vault_root / ".env"
        env_file.write_text("SECRET_KEY=topsecret\n", encoding="utf-8")
        subprocess.run(
            ["git", "add", "-f", "--", ".env"],
            cwd=str(self.vault_root),
            check=True,
            capture_output=True,
        )
        with self.assertRaises(PolicyDeniedError):
            self.sync.commit_snapshot(message="Should refuse pre-staged .env")

        # Verify no commit was created containing .env
        self.assertEqual(self.sync.history(), [])


class TestAIOSEvalHarness(unittest.TestCase):
    def test_eval_harness_run_all_passes_100_percent_offline(self) -> None:
        harness = AIOSEvalHarness()
        report = harness.run_all(steps=100)

        self.assertTrue(report["all_passed"], f"Eval harness failures: {report}")
        self.assertEqual(report["total"], 4)
        self.assertEqual(report["passed"], 4)
        self.assertEqual(report["failed"], 0)
        self.assertGreaterEqual(report["total_latency_ms"], 0.0)

        by_name = {c["name"]: c for c in report["checks"]}
        self.assertEqual(
            set(by_name.keys()),
            {
                "zero_box_secrets",
                "brain_lossless_recall",
                "egress_boundaries",
                "provider_presets",
            },
        )
        for name, check in by_name.items():
            self.assertTrue(check["passed"], f"Check {name} failed: {check}")
            self.assertIsInstance(check["latency_ms"], float)
            self.assertGreaterEqual(check["latency_ms"], 0.0)

        # Spot-check detailed assertions from key evals
        recall_details = by_name["brain_lossless_recall"]["details"]
        self.assertEqual(recall_details["steps"], 100)
        self.assertTrue(recall_details["recalled_in_context"])
        self.assertTrue(recall_details["rebuild_parity"])
        self.assertEqual(recall_details["before_nodes"], recall_details["after_nodes"])
        self.assertEqual(recall_details["before_edges"], recall_details["after_edges"])

        preset_details = by_name["provider_presets"]["details"]
        self.assertEqual(preset_details["count"], 8)
        self.assertEqual(
            set(preset_details["actual"]),
            {"anthropic", "openai", "google", "qwen", "openrouter", "mistral", "nvidia", "custom"},
        )

    def test_eval_run_command_registration_and_capability(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aios_waved_evalcmd_") as tmp_dir:
            cfg = AIOSConfig(home_dir=Path(tmp_dir))
            ctx = build_kernel(cfg)
            try:
                register_eval_commands(ctx.registry)
                dispatcher = CommandDispatcher(ctx)

                ctx.agents.register(agent_id="no_sys", name="no_sys", role="worker")
                ctx.policy.set_policy(AgentPolicy(agent_id="no_sys", capabilities=["brain.read"]))

                denied = dispatcher.dispatch("eval.run", {"steps": 10}, agent_id="no_sys")
                self.assertFalse(denied.ok)

                ctx.agents.register(agent_id="auditor", name="auditor", role="observer")
                ctx.policy.set_policy(AgentPolicy(agent_id="auditor", capabilities=["system.read"]))

                allowed = dispatcher.dispatch("eval.run", {"steps": 10}, agent_id="auditor")
                self.assertTrue(allowed.ok, f"eval.run failed: {allowed}")
                self.assertTrue(allowed.data["all_passed"])
                self.assertEqual(allowed.data["passed"], 4)
            finally:
                ctx.close()

    def test_eval_zero_box_secrets_thread_safe_environ_restoration(self) -> None:
        harness = AIOSEvalHarness()
        canary_keys = (
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "DASHSCOPE_API_KEY",
            "OPENROUTER_API_KEY",
            "MISTRAL_API_KEY",
            "NVIDIA_API_KEY",
        )
        before = {k: os.environ.get(k) for k in canary_keys}
        results: list[dict] = []
        errors: list[Exception] = []

        def _worker() -> None:
            try:
                results.append(harness.eval_zero_box_secrets())
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 3)
        for res in results:
            self.assertTrue(res["passed"], f"Concurrent eval_zero_box_secrets failed: {res}")

        after = {k: os.environ.get(k) for k in canary_keys}
        self.assertEqual(after, before)


if __name__ == "__main__":
    unittest.main()
