from __future__ import annotations

import asyncio
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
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
from aios.kernel.policy import AgentPolicy
from aios.kernel.registry import CommandSpec
from aios.mcp.schemas import normalize_json_schema
from aios.mcp.server import MCP_PROTOCOL_VERSION, MCPServer, serve_stdio
from pydantic import BaseModel, Field


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _NestedItem(BaseModel):
    label: str
    count: int = 1


class _SchemaArgs(BaseModel):
    item: _NestedItem
    note: str | None = Field(default=None, description="Optional note")


class TestPhase2MCPAndWorkflows(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self._old_home = os.environ.get("AIOS_HOME")
        os.environ["AIOS_HOME"] = self.temp_dir.name
        self.config = AIOSConfig.from_env(self.temp_dir.name)
        self.ctx = build_kernel(self.config, enable_browser=False)
        self.dispatcher = CommandDispatcher(self.ctx)

    def tearDown(self) -> None:
        try:
            if self.ctx.supervisor is not None:
                self.ctx.supervisor.shutdown_all()
        except Exception:
            pass
        try:
            if self.ctx.plugins is not None and hasattr(self.ctx.plugins, "shutdown"):
                self.ctx.plugins.shutdown()
        except Exception:
            pass
        try:
            self.ctx.store.close()
        except Exception:
            pass
        if self._old_home is None:
            os.environ.pop("AIOS_HOME", None)
        else:
            os.environ["AIOS_HOME"] = self._old_home

    def test_mcp_schema_normalization_and_stdio_protocol(self) -> None:
        raw_schema = _SchemaArgs.model_json_schema()
        self.assertIn("$defs", raw_schema)
        normalized = normalize_json_schema(raw_schema)
        self.assertNotIn("$defs", normalized)
        self.assertEqual(normalized["properties"]["item"]["type"], "object")
        self.assertEqual(normalized["properties"]["item"]["properties"]["label"]["type"], "string")
        self.assertEqual(normalized["properties"]["note"]["type"], "string")
        self.assertNotIn("anyOf", normalized["properties"]["note"])

        # Register a command with nested $defs to verify export_schemas(fmt="mcp")
        self.ctx.registry.register(
            CommandSpec(
                name="test.nested",
                description="Test nested schema command.",
                args_model=_SchemaArgs,
                read_only=True,
                handler=lambda ctx, args: {"ok": True, "label": args.item.label},
            )
        )
        mcp_tools = self.ctx.registry.export_schemas(fmt="mcp")
        nested_tool = next(t for t in mcp_tools if t["name"] == "aios_test_nested")
        self.assertNotIn("$defs", nested_tool["inputSchema"])
        self.assertEqual(
            nested_tool["annotations"],
            {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        )

        # Seed memory and events for resources/read tests
        self.ctx.memory.set_kv("team", "goal", {"target": "phase2"}, agent_id="root")
        self.ctx.bus.publish("test.mcp.event", {"hello": "world"}, agent_id="root")

        # Simulate MCP stdio line-delimited JSON-RPC 2.0 session
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "aios_memory_set",
                    "arguments": {"namespace": "mcp_ns", "key": "k1", "value": {"x": 42}},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "resources/read",
                "params": {"uri": "aios://memory/mcp_ns/k1"},
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "resources/read",
                "params": {"uri": "aios://status"},
            },
        ]
        stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout_buf = io.StringIO()

        rc = serve_stdio(self.config, stdin=stdin_buf, stdout=stdout_buf)
        self.assertEqual(rc, 0)

        responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
        # notifications/initialized produces no response -> 6 responses
        self.assertEqual(len(responses), 6)
        by_id = {r["id"]: r for r in responses}

        init_res = by_id[1]["result"]
        self.assertEqual(init_res["protocolVersion"], MCP_PROTOCOL_VERSION)
        self.assertEqual(init_res["serverInfo"], {"name": "aios", "version": "5.0.0"})
        self.assertTrue(init_res["capabilities"]["tools"]["listChanged"])

        self.assertEqual(by_id[2]["result"], {})

        listed_tools = by_id[3]["result"]["tools"]
        self.assertGreater(len(listed_tools), 10)
        for tool in listed_tools:
            self.assertNotIn("$defs", tool["inputSchema"])
            self.assertIn("annotations", tool)

        call_res = by_id[4]["result"]
        self.assertFalse(call_res["isError"])
        call_payload = json.loads(call_res["content"][0]["text"])
        self.assertTrue(call_payload["ok"])
        self.assertEqual(call_payload["data"]["value"], {"x": 42})

        mem_resource = json.loads(by_id[5]["result"]["contents"][0]["text"])
        self.assertEqual(mem_resource["value"], {"x": 42})

        status_resource = json.loads(by_id[6]["result"]["contents"][0]["text"])
        self.assertIn("commands_registered", status_resource)

    def test_mcp_http_daemon_endpoint_and_principal_enforcement(self) -> None:
        # Prepare a restricted agent and token before starting daemon
        self.ctx.agents.register("mcp_worker", name="MCP Worker", role="worker")
        self.ctx.policy.set_policy(
            AgentPolicy(
                agent_id="mcp_worker",
                capabilities=["memory.*", "agent.read", "system.*"],
            )
        )
        tok_info = self.ctx.auth.issue_token("mcp_worker", scopes=["*"])
        worker_token = tok_info["token"]

        http_port = _find_free_port()
        client = DaemonClient(self.config)
        info = client.start_background(
            http_host="127.0.0.1",
            http_port=http_port,
            wait_seconds=10.0,
            enable_browser=False,
        )
        self.addCleanup(client.stop)

        root_token = info["token"]
        mcp_url = f"http://127.0.0.1:{http_port}/mcp"

        def post_mcp(payload: Any, token: str) -> tuple[int, Any]:
            req = urllib.request.Request(
                mcp_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-AIOS-Token": token,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))

        # Unauthenticated request rejected with 401
        unauth_req = urllib.request.Request(
            mcp_url,
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as exc_ctx:
            urllib.request.urlopen(unauth_req, timeout=5)
        self.assertEqual(exc_ctx.exception.code, 401)
        exc_ctx.exception.close()

        # Batch request with root token: initialize + tools/list + resources/list
        status, batch_resp = post_mcp(
            [
                {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 12, "method": "resources/list"},
            ],
            root_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(batch_resp), 3)
        self.assertEqual(batch_resp[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)
        self.assertGreater(len(batch_resp[1]["result"]["tools"]), 10)
        resource_uris = {r["uri"] for r in batch_resp[2]["result"]["resources"]}
        self.assertIn("aios://status", resource_uris)
        self.assertIn("aios://agents", resource_uris)

        # Worker token calling tools/call executes as mcp_worker (not root)
        status, worker_call = post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "aios_memory_set",
                    "arguments": {"namespace": "worker_ns", "key": "item", "value": "from_mcp"},
                },
            },
            worker_token,
        )
        self.assertEqual(status, 200)
        tool_out = json.loads(worker_call["result"]["content"][0]["text"])
        self.assertTrue(tool_out["ok"])
        self.assertEqual(tool_out["agent_id"], "mcp_worker")
        self.assertEqual(tool_out["data"]["agent_id"], "mcp_worker")

        # Worker token trying to impersonate root via params.agent_id is blocked
        status, spoof_resp = post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "aios_system_status",
                    "agent_id": "root",
                    "arguments": {},
                },
            },
            worker_token,
        )
        self.assertEqual(status, 200)
        self.assertIn("error", spoof_resp)
        self.assertEqual(spoof_resp["error"]["code"], -32001)

        # Read resources/read over HTTP
        status, res_read = post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "resources/read",
                "params": {"uri": "aios://memory/worker_ns/item"},
            },
            worker_token,
        )
        self.assertEqual(status, 200)
        mem_data = json.loads(res_read["result"]["contents"][0]["text"])
        self.assertEqual(mem_data["value"], "from_mcp")

    def test_agent_rate_limit_and_supervisor_spawn_tree_watchdog_kill(self) -> None:
        # 1. Rate limit enforcement (max_rpm=2)
        self.ctx.agents.register(
            "throttled",
            name="Throttled Agent",
            role="worker",
            metadata={"max_rpm": 2},
        )
        self.ctx.policy.set_policy(
            AgentPolicy(agent_id="throttled", capabilities=["memory.*"])
        )

        r1 = self.dispatcher.dispatch(
            "memory.set",
            {"namespace": "rl", "key": "k1", "value": 1},
            agent_id="throttled",
        )
        r2 = self.dispatcher.dispatch(
            "memory.set",
            {"namespace": "rl", "key": "k2", "value": 2},
            agent_id="throttled",
        )
        r3 = self.dispatcher.dispatch(
            "memory.set",
            {"namespace": "rl", "key": "k3", "value": 3},
            agent_id="throttled",
        )
        self.assertTrue(r1.ok)
        self.assertTrue(r2.ok)
        self.assertFalse(r3.ok)
        self.assertEqual(r3.exit_code, ExitCode.ERR_POLICY_DENIED)
        self.assertIn("rate limit", r3.error.message.lower())

        # 2. Concurrency limit enforcement (max_concurrent=1)
        gate_entered = threading.Event()
        gate_release = threading.Event()

        def _slow_handler(ctx: Any, args: BaseModel) -> dict[str, Any]:
            gate_entered.set()
            gate_release.wait(timeout=5.0)
            return {"done": True}

        class _SlowArgs(BaseModel):
            pass

        self.ctx.registry.register(
            CommandSpec(
                name="test.slow",
                description="Slow command for concurrency test.",
                args_model=_SlowArgs,
                required_capability=None,
                handler=_slow_handler,
            )
        )
        self.ctx.agents.register(
            "conc_agent",
            name="Concurrency Agent",
            role="worker",
            metadata={"max_concurrent": 1},
        )
        first_res: list[Any] = []
        t = threading.Thread(
            target=lambda: first_res.append(
                self.dispatcher.dispatch("test.slow", {}, agent_id="conc_agent")
            ),
            daemon=True,
        )
        t.start()
        self.assertTrue(gate_entered.wait(timeout=3.0))
        second = self.dispatcher.dispatch("test.slow", {}, agent_id="conc_agent")
        self.assertFalse(second.ok)
        self.assertEqual(second.exit_code, ExitCode.ERR_POLICY_DENIED)
        self.assertIn("concurrency", second.error.message.lower())
        gate_release.set()
        t.join(timeout=3.0)
        self.assertTrue(first_res[0].ok)

        # 3. AgentSupervisor: agent.spawn -> agent.tree -> agent.kill
        spawn_res = self.dispatcher.dispatch(
            "agent.spawn",
            {
                "agent_id": "sub_worker",
                "name": "Sub Worker",
                "role": "worker",
                "cmd": [
                    sys.executable,
                    "-c",
                    "import os, time; assert os.environ['AIOS_AGENT_TOKEN'].startswith('aios_ag_'); print('started', flush=True); time.sleep(30)",
                ],
                "heartbeat_ttl_s": 0.2,
            },
            agent_id="root",
        )
        self.assertTrue(spawn_res.ok, f"spawn failed: {spawn_res.error}")
        self.assertGreater(spawn_res.data["pid"], 0)
        log_path = Path(spawn_res.data["log_path"])
        self.assertTrue(log_path.exists())

        # Wait briefly for child stdout to flush
        time.sleep(0.15)
        tree_res = self.dispatcher.dispatch("agent.tree", {}, agent_id="root")
        self.assertTrue(tree_res.ok)
        root_node = next(n for n in tree_res.data["tree"] if n["agent_id"] == "root")
        child_ids = [c["agent_id"] for c in root_node["children"]]
        self.assertIn("sub_worker", child_ids)
        sub_node = next(c for c in root_node["children"] if c["agent_id"] == "sub_worker")
        self.assertTrue(sub_node["process_alive"])

        # 4. Watchdog sweep pauses stale supervised agent and emits agent.heartbeat.missed
        time.sleep(0.25)
        sweep_res = self.dispatcher.dispatch("agent.watchdog.sweep", {}, agent_id="root")
        self.assertTrue(sweep_res.ok)
        self.assertIn("sub_worker", sweep_res.data["paused_agents"])
        self.assertEqual(self.ctx.agents.get("sub_worker").status, "paused")
        missed_events = self.ctx.bus.history(topic="agent.heartbeat.missed", limit=10)
        self.assertTrue(any(ev.payload.get("agent_id") == "sub_worker" for ev in missed_events))

        # 5. agent.kill terminates subprocess and marks terminated
        kill_res = self.dispatcher.dispatch(
            "agent.kill",
            {"agent_id": "sub_worker"},
            agent_id="root",
        )
        self.assertTrue(kill_res.ok)
        self.assertEqual(kill_res.data["status"], "terminated")
        self.assertIn("started", log_path.read_text(encoding="utf-8"))

    def test_jobs_timers_and_daemon_background_execution(self) -> None:
        # 1. In-process job submit + retry + completion
        attempts = {"count": 0}

        class _FlakyArgs(BaseModel):
            key: str

        def _flaky_handler(ctx: Any, args: _FlakyArgs) -> dict[str, Any]:
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise RuntimeError("transient error")
            ctx.memory.set_kv("jobs_test", args.key, "recovered", agent_id=ctx.agent_id)
            return {"attempts": attempts["count"]}

        self.ctx.registry.register(
            CommandSpec(
                name="test.flaky",
                description="Fails once then succeeds.",
                args_model=_FlakyArgs,
                handler=_flaky_handler,
            )
        )

        sub = self.dispatcher.dispatch(
            "job.submit",
            {"command": "test.flaky", "args": {"key": "retry_k"}, "max_attempts": 2},
            agent_id="root",
        )
        self.assertTrue(sub.ok)
        job_id = sub.data["job_id"]
        self.assertEqual(sub.data["status"], "queued")

        # First run fails -> re-queued with backoff
        self.dispatcher.dispatch("job.run_pending", {}, agent_id="root")
        j1 = self.dispatcher.dispatch("job.get", {"job_id": job_id}, agent_id="root").data
        self.assertEqual(j1["status"], "queued")
        self.assertEqual(j1["attempt"], 1)

        # Wait past 0.2s backoff and run again
        time.sleep(0.25)
        self.dispatcher.dispatch("job.run_pending", {}, agent_id="root")
        j2 = self.dispatcher.dispatch("job.get", {"job_id": job_id}, agent_id="root").data
        self.assertEqual(j2["status"], "completed")
        self.assertEqual(j2["result"]["data"]["attempts"], 2)
        self.assertEqual(self.ctx.memory.get_kv("jobs_test", "retry_k")["value"], "recovered")

        completed_events = self.ctx.bus.history(topic="job.completed", limit=10)
        self.assertTrue(any(ev.payload.get("job_id") == job_id for ev in completed_events))

        # 2. Timer creation + tick_timers
        t_res = self.dispatcher.dispatch(
            "timer.create",
            {
                "name": "heartbeat_mem",
                "interval_s": 0.1,
                "command": "memory.set",
                "args": {"namespace": "timers", "key": "ticked", "value": True},
                "start_immediately": True,
            },
            agent_id="root",
        )
        self.assertTrue(t_res.ok)
        timer_id = t_res.data["timer_id"]

        enqueued = self.ctx.jobs.tick_timers()
        self.assertEqual(len(enqueued), 1)
        run_res = self.dispatcher.dispatch("job.run_pending", {}, agent_id="root")
        self.assertTrue(run_res.ok)
        self.assertEqual(self.ctx.memory.get_kv("timers", "ticked")["value"], True)

        del_res = self.dispatcher.dispatch("timer.delete", {"timer_id": timer_id}, agent_id="root")
        self.assertTrue(del_res.ok)

        # 3. Daemon automatic background execution (0.25s worker loop)
        client = DaemonClient(self.config)
        client.start_background(wait_seconds=10.0, enable_browser=False)
        self.addCleanup(client.stop)

        bg_sub = client.rpc(
            "job.submit",
            {
                "command": "memory.set",
                "args": {"namespace": "daemon_jobs", "key": "auto", "value": "executed_by_daemon"},
            },
        )
        self.assertTrue(bg_sub.ok)
        bg_job_id = bg_sub.data["job_id"]

        deadline = time.monotonic() + 5.0
        final_job = None
        while time.monotonic() < deadline:
            res = client.rpc("job.get", {"job_id": bg_job_id})
            if res.ok and res.data["status"] == "completed":
                final_job = res.data
                break
            time.sleep(0.1)

        self.assertIsNotNone(final_job, "Daemon background worker did not complete job in time")
        mem_get = client.rpc("memory.get", {"namespace": "daemon_jobs", "key": "auto"})
        self.assertTrue(mem_get.ok)
        self.assertEqual(mem_get.data["value"], "executed_by_daemon")

    def test_parallel_dag_workflow_interpolation_and_compensation(self) -> None:
        # 1. Parallel wave DAG with ${inputs.*} and ${steps.s1.data.*} interpolation
        wf_res = asyncio.run(
            self.dispatcher.dispatch_async(
                "workflow.run",
                {
                    "name": "parallel_pipeline",
                    "inputs": {"greeting": "hello-dag"},
                    "steps": [
                        {
                            "id": "s1",
                            "command": "memory.set",
                            "args": {
                                "namespace": "wf",
                                "key": "step1",
                                "value": {"msg": "${inputs.greeting}", "num": 7},
                            },
                        },
                        {
                            "id": "s2",
                            "command": "memory.set",
                            "args": {
                                "namespace": "wf",
                                "key": "step2",
                                "value": "parallel-branch",
                            },
                        },
                        {
                            "id": "s3",
                            "depends_on": ["s1", "s2"],
                            "command": "memory.set",
                            "args": {
                                "namespace": "wf",
                                "key": "combined",
                                "value": {
                                    "from_s1": "${steps.s1.data.value.msg}",
                                    "num": "${steps.s1.data.value.num}",
                                    "from_s2": "${steps.s2.data.value}",
                                },
                            },
                        },
                        {
                            "id": "s4_skipped",
                            "depends_on": ["s3"],
                            "when": "${inputs.greeting} == 'nope'",
                            "command": "memory.set",
                            "args": {"namespace": "wf", "key": "never", "value": 1},
                        },
                    ],
                },
                agent_id="root",
            )
        )
        self.assertTrue(wf_res.ok, f"workflow.run failed: {wf_res.error}")
        self.assertEqual(wf_res.data["status"], "completed")
        results = wf_res.data["results"]
        self.assertEqual(results["s1"]["status"], "completed")
        self.assertEqual(results["s2"]["status"], "completed")
        self.assertEqual(results["s3"]["status"], "completed")
        self.assertEqual(results["s4_skipped"]["status"], "skipped")

        combined = self.ctx.memory.get_kv("wf", "combined")["value"]
        self.assertEqual(combined, {"from_s1": "hello-dag", "num": 7, "from_s2": "parallel-branch"})

        # Fetch via workflow.get & workflow.list
        run_id = wf_res.data["run_id"]
        got = self.dispatcher.dispatch("workflow.get", {"run_id": run_id}, agent_id="root")
        self.assertTrue(got.ok)
        self.assertEqual(got.data["run_id"], run_id)

        listed = self.dispatcher.dispatch("workflow.list", {}, agent_id="root")
        self.assertTrue(listed.ok)
        self.assertTrue(any(w["run_id"] == run_id for w in listed.data["workflows"]))

        # 2. Failure with retries and on_error compensation command
        fail_wf = asyncio.run(
            self.dispatcher.dispatch_async(
                "workflow.run",
                {
                    "name": "compensation_test",
                    "steps": [
                        {
                            "id": "boom",
                            "command": "memory.get",
                            "args": {"namespace": "wf", "key": "does_not_exist"},
                            "retries": 1,
                            "on_error_command": "memory.set",
                            "on_error_args": {
                                "namespace": "wf",
                                "key": "compensated",
                                "value": "rolled_back:${steps.boom.error.code}",
                            },
                        },
                        {
                            "id": "after_boom",
                            "depends_on": ["boom"],
                            "command": "memory.set",
                            "args": {"namespace": "wf", "key": "should_skip", "value": True},
                        },
                    ],
                },
                agent_id="root",
            )
        )
        self.assertTrue(fail_wf.ok)
        self.assertEqual(fail_wf.data["status"], "failed")
        boom_res = fail_wf.data["results"]["boom"]
        self.assertEqual(boom_res["status"], "failed")
        self.assertEqual(boom_res["attempts"], 2)
        self.assertTrue(boom_res["compensation"]["ok"])
        self.assertEqual(fail_wf.data["results"]["after_boom"]["status"], "skipped")
        self.assertEqual(
            self.ctx.memory.get_kv("wf", "compensated")["value"],
            "rolled_back:ERR_NOT_FOUND",
        )


if __name__ == "__main__":
    unittest.main()
