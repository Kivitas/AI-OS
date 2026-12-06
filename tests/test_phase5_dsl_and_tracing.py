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
from pathlib import Path
from typing import Any

from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode
from aios.daemon.client import DaemonClient
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher

AIOS_BIN = "/home/antigravity/aios/bin/aios"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestPhase5DSLAndTracing(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.aios_home = Path(self.temp_dir.name) / "aios_home"
        self.aios_home.mkdir(parents=True, exist_ok=True)
        self.script_dir = Path(self.temp_dir.name) / "scripts"
        self.script_dir.mkdir(parents=True, exist_ok=True)

    def _run_cli(
        self,
        args: list[str],
        timeout: int = 30,
        env_extra: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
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
        return proc.returncode, proc.stdout, proc.stderr

    def test_shell_help_topic_pipelines_vars_and_chaining(self) -> None:
        script_path = self.script_dir / "phase5_dsl.aios"
        script_path.write_text(
            "\n".join(
                [
                    "# Phase 5B Shell DSL integration script",
                    "help wallet",
                    "agent register alpha --name Alpha --role worker --json",
                    "agent register beta --name Beta --role observer --json",
                    "json on",
                    "$first_id = agent list --json | pick .data.agents.0.agent_id",
                    "$worker_id = agent list --json | pick .data.agents | where role=worker | first | pick .agent_id",
                    "$agent_cnt = agent list --json | pick .data.agents | count",
                    "vars",
                    'memory set dsl_ns greeting "hello-$worker_id"',
                    "memory get dsl_ns greeting --json | pick .data.value | memory set dsl_ns copied --stdin",
                    "memory get dsl_ns copied --json | pick .data.value | assert-eq hello-alpha",
                    "agent list --json | pick .data.agents | count | assert-eq $agent_cnt",
                    "memory get dsl_ns copied --json | pick .data.value | assert-eq hello-alpha && memory set dsl_ns cond_ok yes",
                    "memory get dsl_ns nonexistent --json || memory set dsl_ns fallback_ok recovered",
                    "memory set dsl_ns seq1 one ; memory set dsl_ns seq2 two",
                    "exit",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        rc, stdout, stderr = self._run_cli(
            ["--standalone", "shell", "--stop-on-error", "--script", str(script_path)]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={stderr}\nstdout={stdout}")

        # Verify `help wallet` displayed wallet CLI help and did NOT fall through to unknown command
        self.assertIn("Wallet management and crypto/escrow operations", stdout)
        self.assertNotIn("No such command 'help'", stderr)

        # Verify `vars` printed stored variables
        self.assertIn('"first_id": "root"', stdout)
        self.assertIn('"worker_id": "alpha"', stdout)
        self.assertIn('"agent_cnt": 3', stdout)

        # Verify persisted side effects from piped --stdin, &&, ||, and ; chaining
        cfg = AIOSConfig.from_env(str(self.aios_home))
        kctx = build_kernel(cfg, enable_browser=False)
        try:
            self.assertEqual(kctx.memory.get_kv("dsl_ns", "copied")["value"], "hello-alpha")
            self.assertEqual(kctx.memory.get_kv("dsl_ns", "cond_ok")["value"], "yes")
            self.assertEqual(kctx.memory.get_kv("dsl_ns", "fallback_ok")["value"], "recovered")
            self.assertEqual(kctx.memory.get_kv("dsl_ns", "seq1")["value"], "one")
            self.assertEqual(kctx.memory.get_kv("dsl_ns", "seq2")["value"], "two")
        finally:
            kctx.store.close()

    def test_shell_dsl_assert_eq_failure_and_and_or_shortcircuit(self) -> None:
        # Line 1: failing assert-eq with && short-circuits RHS and returns exit code 1
        fail_script = self.script_dir / "phase5_fail_only.aios"
        fail_script.write_text(
            "\n".join(
                [
                    "memory set fail_ns k1 actual_val",
                    "memory get fail_ns k1 --json | pick .data.value | assert-eq wrong_val && memory set fail_ns should_not_exist bad",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        rc_fail, _, stderr_fail = self._run_cli(["--standalone", "shell", "--stop-on-error", "--script", str(fail_script)])
        self.assertEqual(rc_fail, 1)
        self.assertIn("assert-eq failed", stderr_fail)

        # Line 2: failing assert-eq with || executes fallback and succeeds (exit code 0)
        ok_script = self.script_dir / "phase5_or_recover.aios"
        ok_script.write_text(
            "\n".join(
                [
                    "memory get fail_ns k1 --json | pick .data.value | assert-eq wrong_val || memory set fail_ns recovered_from_assert ok",
                    "exit",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        rc, stdout, stderr = self._run_cli(["--standalone", "shell", "--stop-on-error", "--script", str(ok_script)])
        self.assertEqual(rc, ExitCode.OK, f"stderr={stderr}\nstdout={stdout}")
        self.assertIn("assert-eq failed", stderr)

        cfg = AIOSConfig.from_env(str(self.aios_home))
        kctx = build_kernel(cfg, enable_browser=False)
        try:
            with self.assertRaises(Exception):
                kctx.memory.get_kv("fail_ns", "should_not_exist")
            self.assertEqual(kctx.memory.get_kv("fail_ns", "recovered_from_assert")["value"], "ok")
        finally:
            kctx.store.close()

    def test_distributed_trace_tree_workflow_and_replay(self) -> None:
        cfg = AIOSConfig.from_env(str(self.aios_home))
        kctx = build_kernel(cfg, enable_browser=False)
        try:
            dispatcher = CommandDispatcher(kctx)

            # Execute a multi-step workflow to produce a hierarchical parent -> child span tree
            wf_res = dispatcher.dispatch(
                "workflow.run",
                {
                    "name": "traced-wf",
                    "inputs": {"greeting": "hi-trace"},
                    "steps": [
                        {
                            "id": "s1",
                            "command": "memory.set",
                            "args": {"namespace": "tr_ns", "key": "k1", "value": "${inputs.greeting}"},
                        },
                        {
                            "id": "s2",
                            "command": "memory.get",
                            "args": {"namespace": "tr_ns", "key": "k1"},
                            "depends_on": ["s1"],
                        },
                    ],
                },
                agent_id="root",
                trace_id="tr_workflow_test",
            )
            self.assertTrue(wf_res.ok, wf_res)
            self.assertEqual(wf_res.meta["trace_id"], "tr_workflow_test")
            root_span_id = wf_res.meta["span_id"]

            # Also test AIOS_TRACE_PARENT propagation for cross-process / subagent dispatch
            old_env = os.environ.get("AIOS_TRACE_PARENT")
            os.environ["AIOS_TRACE_PARENT"] = root_span_id
            try:
                child_res = dispatcher.dispatch(
                    "memory.set",
                    {"namespace": "tr_ns", "key": "from_subagent", "value": "linked"},
                    agent_id="root",
                    trace_id="tr_workflow_test",
                )
                self.assertTrue(child_res.ok)
                self.assertEqual(child_res.meta.get("parent_span_id"), root_span_id)
            finally:
                if old_env is None:
                    os.environ.pop("AIOS_TRACE_PARENT", None)
                else:
                    os.environ["AIOS_TRACE_PARENT"] = old_env

            # Inspect trace.list and trace.tree
            list_res = dispatcher.dispatch("trace.list", {"limit": 20}, agent_id="root")
            self.assertTrue(list_res.ok)
            trace_ids = [t["trace_id"] for t in list_res.data["traces"]]
            self.assertIn("tr_workflow_test", trace_ids)

            tree_res = dispatcher.dispatch("trace.tree", {"trace_id": "tr_workflow_test"}, agent_id="root")
            self.assertTrue(tree_res.ok, tree_res)
            tree = tree_res.data
            self.assertEqual(tree["trace_id"], "tr_workflow_test")
            self.assertEqual(tree["span_count"], 4)  # workflow.run + s1 + s2 + subagent memory.set
            self.assertEqual(len(tree["roots"]), 1)
            root_node = tree["roots"][0]
            self.assertEqual(root_node["command"], "workflow.run")
            child_cmds = [c["command"] for c in root_node["children"]]
            self.assertIn("memory.set", child_cmds)
            self.assertIn("memory.get", child_cmds)
            self.assertEqual(len(root_node["children"]), 3)

            # Verify sensitive args are redacted in trace spans
            secret_res = dispatcher.dispatch(
                "memory.set",
                {"namespace": "tr_ns", "key": "secret_holder", "value": {"token": "super-secret"}},
                agent_id="root",
                trace_id="tr_redact_test",
            )
            self.assertTrue(secret_res.ok)
            redact_tree = kctx.tracer.get_trace_tree("tr_redact_test")
            self.assertEqual(
                redact_tree["roots"][0]["args"]["value"]["token"],
                "[REDACTED]",
            )

            # Deterministic trace replay (dry_run=True)
            replay_res = dispatcher.dispatch(
                "trace.replay",
                {"trace_id": "tr_workflow_test", "dry_run": True},
                agent_id="root",
            )
            self.assertTrue(replay_res.ok, replay_res)
            replay_data = replay_res.data
            self.assertTrue(replay_data["dry_run"])
            self.assertEqual(replay_data["span_count"], 4)
            self.assertTrue(replay_data["all_matched"])
            for step in replay_data["steps"]:
                self.assertEqual(step["original_exit_code"], ExitCode.OK)
                self.assertEqual(step["replayed_exit_code"], ExitCode.OK)
                self.assertTrue(step["matched"])

            # Verify system.metrics command
            metrics_cmd = dispatcher.dispatch("system.metrics", {}, agent_id="root")
            self.assertTrue(metrics_cmd.ok)
            self.assertGreaterEqual(metrics_cmd.data["active_agents"], 1)
            self.assertIn("aios_commands_total", metrics_cmd.data["prometheus"])
        finally:
            kctx.store.close()

    def test_daemon_prometheus_metrics_endpoint(self) -> None:
        cfg = AIOSConfig.from_env(str(self.aios_home))
        http_port = _find_free_port()
        client = DaemonClient(cfg)
        info = client.start_background(
            http_host="127.0.0.1",
            http_port=http_port,
            wait_seconds=10.0,
            enable_browser=False,
        )
        self.addCleanup(client.stop)

        token = str(info["token"])
        metrics_url = f"http://127.0.0.1:{http_port}/v1/metrics"

        # Unauthorized request must be rejected with 401
        with self.assertRaises(urllib.error.HTTPError) as exc_ctx:
            urllib.request.urlopen(urllib.request.Request(metrics_url, method="GET"), timeout=5)
        self.assertEqual(exc_ctx.exception.code, 401)
        exc_ctx.exception.close()

        # Trigger normal commands and a policy denial via RPC
        ver_res = client.rpc("system.version", {}, agent_id="root")
        self.assertTrue(ver_res.ok)

        reg_res = client.rpc(
            "agent.register",
            {"agent_id": "obs", "name": "Observer", "role": "observer"},
            agent_id="root",
        )
        self.assertTrue(reg_res.ok)

        pol_res = client.rpc(
            "policy.set",
            {"agent_id": "obs", "capabilities": ["memory.read"]},
            agent_id="root",
        )
        self.assertTrue(pol_res.ok)

        denied_res = client.rpc(
            "memory.set",
            {"namespace": "ns", "key": "k", "value": "v"},
            agent_id="obs",
        )
        self.assertFalse(denied_res.ok)
        self.assertEqual(denied_res.exit_code, int(ExitCode.ERR_POLICY_DENIED))

        req = urllib.request.Request(
            metrics_url,
            headers={"X-AIOS-Token": token},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("text/plain", resp.headers.get("content-type", ""))
            body = resp.read().decode("utf-8")

        self.assertIn("# TYPE aios_commands_total counter", body)
        self.assertIn('aios_commands_total{command="system.version",exit_code="0"}', body)
        self.assertIn("# TYPE aios_command_duration_ms histogram", body)
        self.assertIn('aios_command_duration_ms_bucket{command="system.version",le="+Inf"}', body)
        self.assertIn("aios_policy_denials_total 1", body)
        self.assertIn("aios_active_agents 2", body)


if __name__ == "__main__":
    unittest.main()
