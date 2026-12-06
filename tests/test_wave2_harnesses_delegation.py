from __future__ import annotations

import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import uvicorn

from aios.core.config import AIOSConfig
from aios.core.errors import BudgetExceededError, ConflictError, PolicyDeniedError, UsageError
from aios.daemon.server import create_app
from aios.delegation.engine import _capabilities_are_subset
from aios.harnesses.base import HarnessProfile, scrub_provider_env
from aios.harnesses.cli_coders import CodexAdapter, GenericHarnessAdapter
from aios.harnesses.openclaw import OpenClawAdapter
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _MockOpenAIHandler(BaseHTTPRequestHandler):
    """Minimal offline OpenAI-compatible mock server."""

    reply_prefix: str = "Mock answer for:"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        if self.path.rstrip("/").endswith("/models"):
            body = json.dumps(
                {
                    "object": "list",
                    "data": [{"id": "mock-gpt", "object": "model"}],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            req = json.loads(raw.decode("utf-8"))
        except Exception:
            req = {}
        messages = req.get("messages") or []
        user_text = ""
        for m in reversed(messages):
            if isinstance(m, dict) and m.get("role") == "user":
                user_text = str(m.get("content") or "")
                break
        reply = f"{self.reply_prefix} {user_text}".strip()
        resp_obj = {
            "id": "chatcmpl-mock-1",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": req.get("model") or "mock-gpt",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": reply},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 50,
                "total_tokens": 150,
            },
        }
        body = json.dumps(resp_obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_mock_openai() -> tuple[ThreadingHTTPServer, str]:
    port = _free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), _MockOpenAIHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/v1"


def _http_get_json(url: str, token: str) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(body)
        except Exception:
            data = {"detail": body}
        return exc.code, data


class TestWave2HarnessesAndDelegation(unittest.TestCase):
    def test_hermes_and_openclaw_config_generation(self) -> None:
        orig_openai = os.environ.get("OPENAI_API_KEY")
        orig_anthropic = os.environ.get("ANTHROPIC_API_KEY")
        os.environ["OPENAI_API_KEY"] = "sk-raw-upstream-secret-NEVER-LEAK"
        os.environ["ANTHROPIC_API_KEY"] = "sk-ant-raw-secret-NEVER-LEAK"

        try:
            with tempfile.TemporaryDirectory() as td:
                cfg = AIOSConfig(home_dir=Path(td) / "aios_home")
                ctx = build_kernel(cfg, enable_browser=False)
                try:
                    detected = ctx.harnesses.detect_all()
                    kinds = {h["kind"] for h in detected["harnesses"]}
                    self.assertEqual(kinds, {"hermes", "openclaw", "claude_code", "codex", "aider", "generic"})
                    hermes_det = next(h for h in detected["harnesses"] if h["kind"] == "hermes")
                    self.assertIn("NousResearch/hermes-agent", hermes_det["install_instructions"])

                    # 1. Hermes harness
                    hermes = ctx.harnesses.add_harness(
                        harness_id="hermes_main",
                        kind="hermes",
                        name="Hermes Research",
                        model_spec="mock:mock-gpt",
                        gateway_url="http://127.0.0.1:8765/v1",
                    )
                    self.assertEqual(hermes["kind"], "hermes")
                    self.assertEqual(hermes["agent_id"], "hermes_main")
                    self.assertNotIn("aios_ag_", json.dumps(hermes))

                    h_dir = Path(hermes["config_dir"])
                    cfg_yaml = (h_dir / "config.yaml").read_text(encoding="utf-8")
                    self.assertIn("provider: custom", cfg_yaml)
                    self.assertIn("mock:mock-gpt", cfg_yaml)
                    self.assertIn("http://127.0.0.1:8765/v1", cfg_yaml)
                    self.assertIn("mcp_servers:", cfg_yaml)
                    self.assertIn("aios:", cfg_yaml)
                    self.assertNotIn("sk-raw-upstream-secret-NEVER-LEAK", cfg_yaml)

                    h_env_path = h_dir / ".env"
                    self.assertEqual(stat.S_IMODE(h_env_path.stat().st_mode), 0o600)
                    h_env_text = h_env_path.read_text(encoding="utf-8")
                    self.assertIn("OPENAI_BASE_URL=http://127.0.0.1:8765/v1", h_env_text)
                    self.assertIn("AIOS_AGENT_TOKEN=aios_ag_", h_env_text)
                    self.assertIn("OPENAI_API_KEY=aios_ag_", h_env_text)
                    self.assertNotIn("sk-raw-upstream-secret-NEVER-LEAK", h_env_text)

                    # 2. OpenClaw harness
                    openclaw = ctx.harnesses.add_harness(
                        harness_id="oc_agent",
                        kind="openclaw",
                        model_spec="mock:mock-gpt",
                        gateway_url="http://127.0.0.1:8765/v1",
                    )
                    oc_dir = Path(openclaw["config_dir"])
                    oc_json = json.loads((oc_dir / "openclaw.json").read_text(encoding="utf-8"))
                    self.assertIn("aios", oc_json["mcp"]["servers"])
                    self.assertTrue(oc_json["mcp"]["servers"]["aios"]["env"]["AIOS_AGENT_TOKEN"].startswith("aios_ag_"))
                    self.assertEqual(oc_json["models"]["providers"]["aios"]["models"][0]["id"], "mock:mock-gpt")
                    self.assertEqual(
                        oc_json["models"]["providers"]["aios"]["baseUrl"],
                        "http://127.0.0.1:8765/v1",
                    )

                    oc_env_path = oc_dir / ".env"
                    self.assertEqual(stat.S_IMODE(oc_env_path.stat().st_mode), 0o600)
                    oc_env_text = oc_env_path.read_text(encoding="utf-8")
                    self.assertIn("AIOS_AGENT_TOKEN=aios_ag_", oc_env_text)
                    self.assertIn("OPENAI_BASE_URL=http://127.0.0.1:8765/v1", oc_env_text)
                    self.assertNotIn("sk-raw-upstream-secret-NEVER-LEAK", oc_env_text)

                    # 3. Verify harness.list never leaks raw tokens
                    listed = ctx.harnesses.list_harnesses()
                    self.assertEqual(len(listed), 2)
                    self.assertNotIn("aios_ag_", json.dumps(listed))

                    # 4. Reconfigure updates config files
                    updated = ctx.harnesses.configure_harness(
                        "hermes_main",
                        model_spec="mock:gpt-v2",
                        gateway_url="http://127.0.0.1:9999/v1",
                    )
                    self.assertEqual(updated["model_spec"], "mock:gpt-v2")
                    new_yaml = (h_dir / "config.yaml").read_text(encoding="utf-8")
                    self.assertIn("mock:gpt-v2", new_yaml)
                    self.assertIn("http://127.0.0.1:9999/v1", new_yaml)
                finally:
                    ctx.harnesses.shutdown_all()
                    ctx.store.close()
        finally:
            if orig_openai is None:
                os.environ.pop("OPENAI_API_KEY", None)
            else:
                os.environ["OPENAI_API_KEY"] = orig_openai
            if orig_anthropic is None:
                os.environ.pop("ANTHROPIC_API_KEY", None)
            else:
                os.environ["ANTHROPIC_API_KEY"] = orig_anthropic

    def test_generic_harness_e2e_via_live_daemon_proxy(self) -> None:
        orig_openai = os.environ.get("OPENAI_API_KEY")
        os.environ["OPENAI_API_KEY"] = "sk-host-secret-must-be-scrubbed"
        mock_srv, mock_url = _start_mock_openai()
        daemon_port = _free_port()
        daemon_token = "root-test-token-wave2"

        try:
            with tempfile.TemporaryDirectory() as td:
                tmp_path = Path(td)
                cfg = AIOSConfig(home_dir=tmp_path / "daemon_home")
                shared_state: dict[str, Any] = {}
                app = create_app(cfg, token=daemon_token, enable_browser=False, shared_state=shared_state)

                uv_config = uvicorn.Config(app, host="127.0.0.1", port=daemon_port, log_level="error")
                uv_server = uvicorn.Server(uv_config)
                srv_thread = threading.Thread(target=uv_server.run, daemon=True)
                srv_thread.start()

                try:
                    deadline = time.monotonic() + 10.0
                    started_ok = False
                    while time.monotonic() < deadline:
                        try:
                            with urllib.request.urlopen(f"http://127.0.0.1:{daemon_port}/v1/health", timeout=1.0) as r:
                                if r.status == 200:
                                    started_ok = True
                                    break
                        except Exception:
                            time.sleep(0.05)
                    self.assertTrue(started_ok, "Daemon failed to start in time")

                    ctx = shared_state["ctx"]
                    ctx.providers.add_provider(
                        provider_id="mock",
                        kind="openai_compat",
                        name="Mock OpenAI",
                        base_url=mock_url,
                        requires_key=False,
                    )
                    ctx.store.execute(
                        """
                        INSERT OR REPLACE INTO models (
                            provider_id, model_id, display_name, context_window, modalities_json,
                            price_in_per_m, price_out_per_m, tools_supported, vision_supported, synced_at
                        ) VALUES ('mock', 'mock-gpt', 'Mock GPT', 128000, '["text"]', 10.0, 20.0, 1, 0, '2026-01-01T00:00:00Z')
                        """
                    )

                    harness_script = tmp_path / "fake_harness.py"
                    harness_script.write_text(
                        """
import json
import os
import urllib.request

base_url = os.environ["OPENAI_BASE_URL"].rstrip("/")
token = os.environ["AIOS_AGENT_TOKEN"]
api_key = os.environ.get("OPENAI_API_KEY", "")
assert token.startswith("aios_ag_"), f"Expected aios_ag_ token, got {token}"
assert api_key == token, "OPENAI_API_KEY must be the scoped AIOS token, not a raw provider key"
assert "sk-host-secret" not in api_key

payload = json.dumps({
    "model": "mock:mock-gpt",
    "messages": [{"role": "user", "content": os.environ.get("AIOS_TASK_PROMPT", "hello from harness")}],
}).encode("utf-8")

req = urllib.request.Request(
    f"{base_url}/chat/completions",
    data=payload,
    headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    },
    method="POST",
)
with urllib.request.urlopen(req, timeout=10.0) as resp:
    data = json.loads(resp.read().decode("utf-8"))
print("HARNESS_REPLY:", data["choices"][0]["message"]["content"])
""".lstrip(),
                        encoding="utf-8",
                    )

                    gateway_v1 = f"http://127.0.0.1:{daemon_port}/v1"
                    ctx.harnesses.add_harness(
                        harness_id="py_worker",
                        kind="generic",
                        name="Python Worker Harness",
                        command=sys.executable,
                        args=[str(harness_script)],
                        model_spec="mock:mock-gpt",
                        gateway_url=gateway_v1,
                    )

                    started = ctx.harnesses.start_harness(
                        "py_worker",
                        task_prompt="ping-gateway-check",
                        timeout_s=10.0,
                    )
                    self.assertEqual(started["exit_code"], 0)
                    self.assertEqual(started["status"], "stopped")

                    logs = ctx.harnesses.get_logs("py_worker", tail=50)
                    self.assertIn("HARNESS_REPLY: Mock answer for: ping-gateway-check", logs["text"])

                    usage_row = ctx.store.fetchone(
                        "SELECT agent_id, provider_id, model_id, tokens_in, tokens_out, cost_usd FROM llm_usage WHERE agent_id = ?",
                        ("py_worker",),
                    )
                    self.assertIsNotNone(usage_row)
                    assert usage_row is not None
                    self.assertEqual(usage_row["provider_id"], "mock")
                    self.assertEqual(usage_row["model_id"], "mock-gpt")
                    self.assertEqual(int(usage_row["tokens_in"]), 100)
                    self.assertEqual(int(usage_row["tokens_out"]), 50)
                    self.assertGreater(float(usage_row["cost_usd"]), 0.0)

                    # GET /v1/harnesses works for root and enforces tenant isolation for non-root
                    code, root_harnesses = _http_get_json(f"{gateway_v1}/harnesses", daemon_token)
                    self.assertEqual(code, 200)
                    self.assertTrue(any(h["harness_id"] == "py_worker" for h in root_harnesses["harnesses"]))
                    self.assertNotIn("aios_ag_", json.dumps(root_harnesses))

                    ctx.agents.register("other_agent", "Other Agent", role="worker")
                    ctx.policy.set_policy(
                        AgentPolicy(agent_id="other_agent", capabilities=["harness.read", "task.read"])
                    )
                    other_tok = ctx.auth.issue_token("other_agent", scopes=["harness.read", "task.read"])["token"]
                    code2, other_harnesses = _http_get_json(f"{gateway_v1}/harnesses", other_tok)
                    self.assertEqual(code2, 200)
                    self.assertEqual(other_harnesses["harnesses"], [])

                    # PolicyEngine.authorize enforced on GET /v1/harnesses & GET /v1/tasks even if token has scopes
                    ctx.agents.register("unauth_policy_agent", "Unauth Policy Agent", role="worker")
                    ctx.policy.set_policy(
                        AgentPolicy(agent_id="unauth_policy_agent", capabilities=["memory.read"])
                    )
                    unauth_tok = ctx.auth.issue_token(
                        "unauth_policy_agent",
                        scopes=["harness.read", "task.read"],
                    )["token"]
                    code_uh, _ = _http_get_json(f"{gateway_v1}/harnesses", unauth_tok)
                    self.assertEqual(code_uh, 403)
                    code_ut, _ = _http_get_json(f"{gateway_v1}/tasks", unauth_tok)
                    self.assertEqual(code_ut, 403)

                    # GET /v1/tasks tenant isolation over HTTP
                    root_task = ctx.delegation.create_task(goal="Root secret task", created_by="root")
                    other_task = ctx.delegation.create_task(
                        goal="Assigned to other",
                        created_by="root",
                        assignee_agent="other_agent",
                    )
                    code_rt, root_tasks = _http_get_json(f"{gateway_v1}/tasks", daemon_token)
                    self.assertEqual(code_rt, 200)
                    self.assertTrue(
                        {root_task["task_id"], other_task["task_id"]}.issubset(
                            {t["task_id"] for t in root_tasks["tasks"]}
                        )
                    )

                    code_ot, other_tasks = _http_get_json(f"{gateway_v1}/tasks", other_tok)
                    self.assertEqual(code_ot, 200)
                    visible_ids = {t["task_id"] for t in other_tasks["tasks"]}
                    self.assertIn(other_task["task_id"], visible_ids)
                    self.assertNotIn(root_task["task_id"], visible_ids)
                finally:
                    uv_server.should_exit = True
                    srv_thread.join(timeout=5.0)
        finally:
            mock_srv.shutdown()
            mock_srv.server_close()
            if orig_openai is None:
                os.environ.pop("OPENAI_API_KEY", None)
            else:
                os.environ["OPENAI_API_KEY"] = orig_openai

    def test_multi_agent_delegation_lifecycle_and_synthesis(self) -> None:
        mock_srv, mock_url = _start_mock_openai()
        try:
            with tempfile.TemporaryDirectory() as td:
                cfg = AIOSConfig(home_dir=Path(td) / "deleg_home")
                ctx = build_kernel(cfg, enable_browser=False)
                try:
                    ctx.providers.add_provider(
                        provider_id="mock",
                        kind="openai_compat",
                        name="Mock OpenAI",
                        base_url=mock_url,
                        requires_key=False,
                    )
                    ctx.store.execute(
                        """
                        INSERT OR REPLACE INTO models (
                            provider_id, model_id, display_name, context_window, modalities_json,
                            price_in_per_m, price_out_per_m, tools_supported, vision_supported, synced_at
                        ) VALUES ('mock', 'mock-gpt', 'Mock GPT', 128000, '["text"]', 10.0, 20.0, 1, 0, '2026-01-01T00:00:00Z')
                        """
                    )

                    ctx.agents.register("worker_a", "Worker A", role="worker")
                    ctx.agents.register("worker_b", "Worker B", role="worker")

                    parent = ctx.delegation.create_task(
                        goal="Ship Wave 2 report",
                        created_by="root",
                        model_spec="mock:mock-gpt",
                        budget_usd=1.0,
                    )
                    parent_id = parent["task_id"]

                    # Subtask 1: run via native runtime
                    sub1 = ctx.delegation.delegate_task(
                        parent_task_id=parent_id,
                        goal="Analyze subsystem A",
                        assignee_agent="worker_a",
                        budget_usd=0.4,
                        caller_agent="root",
                    )
                    self.assertEqual(sub1["depth"], 1)
                    self.assertEqual(sub1["root_task_id"], parent_id)

                    sub1_done = ctx.delegation.execute_task(sub1["task_id"], caller_agent="root")
                    self.assertEqual(sub1_done["status"], "done")
                    self.assertIn("Mock answer for: Analyze subsystem A", sub1_done["result_text"] or "")
                    self.assertGreater(sub1_done["spent_usd"], 0.0)
                    self.assertEqual(len(sub1_done["artifacts"]), 1)

                    # Subtask 2: ask_human -> awaiting_approval -> approve -> run
                    sub2 = ctx.delegation.delegate_task(
                        parent_task_id=parent_id,
                        goal="Audit subsystem B",
                        assignee_agent="worker_b",
                        budget_usd=0.4,
                        caller_agent="root",
                    )
                    sub2_wait = ctx.delegation.ask_human(
                        sub2["task_id"],
                        prompt="Confirm production audit scope?",
                        caller_agent="worker_b",
                    )
                    self.assertEqual(sub2_wait["status"], "awaiting_approval")
                    self.assertEqual(sub2_wait["approval_prompt"], "Confirm production audit scope?")

                    with self.assertRaises(ConflictError):
                        ctx.delegation.execute_task(sub2["task_id"], caller_agent="root")

                    sub2_approved = ctx.delegation.approve_task(
                        sub2["task_id"],
                        decision="approve",
                        note="Looks good",
                        decided_by="root",
                    )
                    self.assertEqual(sub2_approved["status"], "assigned")

                    sub2_done = ctx.delegation.execute_task(sub2["task_id"], caller_agent="worker_b")
                    self.assertEqual(sub2_done["status"], "done")
                    self.assertGreater(sub2_done["spent_usd"], 0.0)

                    # Synthesize parent
                    synthesized = ctx.delegation.synthesize_task(parent_id, caller_agent="root")
                    self.assertEqual(synthesized["status"], "done")
                    self.assertIn("Analyze subsystem A", synthesized["result_text"] or "")
                    self.assertIn("Audit subsystem B", synthesized["result_text"] or "")
                    expected_total = round(sub1_done["spent_usd"] + sub2_done["spent_usd"], 8)
                    self.assertAlmostEqual(synthesized["spent_usd"], expected_total, places=6)
                    self.assertEqual(synthesized["result_json"]["child_count"], 2)
                    self.assertEqual(len(synthesized["result_json"]["artifacts"]), 2)

                    tree = ctx.delegation.get_task_tree(parent_id, caller_agent="root")
                    self.assertEqual(tree["root_task_id"], parent_id)
                    self.assertEqual(len(tree["tree"]["children"]), 2)

                    # Dependency check
                    t_dep = ctx.delegation.create_task(goal="Step 1", created_by="root")
                    t_after = ctx.delegation.create_task(
                        goal="Step 2",
                        created_by="root",
                        depends_on=[t_dep["task_id"]],
                    )
                    with self.assertRaises(ConflictError):
                        ctx.delegation.execute_task(t_after["task_id"], caller_agent="root")
                finally:
                    ctx.harnesses.shutdown_all()
                    ctx.store.close()
        finally:
            mock_srv.shutdown()
            mock_srv.server_close()

    def test_delegation_security_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = AIOSConfig(home_dir=Path(td) / "sec_home")
            ctx = build_kernel(cfg, enable_browser=False)
            dispatcher = CommandDispatcher(ctx)
            try:
                ctx.agents.register("lead", "Lead Agent", role="lead")
                ctx.agents.register("junior", "Junior Agent", role="worker")
                ctx.agents.register("privileged", "Privileged Agent", role="admin")
                ctx.agents.register("outsider", "Outsider Agent", role="worker")

                ctx.policy.set_policy(AgentPolicy(agent_id="lead", capabilities=["task.*", "memory.read"]))
                ctx.policy.set_policy(AgentPolicy(agent_id="junior", capabilities=["task.read", "memory.read"]))
                ctx.policy.set_policy(
                    AgentPolicy(agent_id="privileged", capabilities=["task.*", "memory.*", "wallet.send"])
                )
                ctx.policy.set_policy(AgentPolicy(agent_id="outsider", capabilities=["task.*"]))

                # 1. Depth limit (< 4): 0 -> 1 -> 2 -> 3 allowed; 3 -> 4 denied
                d0 = ctx.delegation.create_task(goal="depth 0", created_by="root", budget_usd=1.0)
                d1 = ctx.delegation.delegate_task(d0["task_id"], goal="depth 1", budget_usd=0.5)
                d2 = ctx.delegation.delegate_task(d1["task_id"], goal="depth 2", budget_usd=0.3)
                d3 = ctx.delegation.delegate_task(d2["task_id"], goal="depth 3", budget_usd=0.1)
                self.assertEqual(d3["depth"], 3)
                with self.assertRaises(PolicyDeniedError):
                    ctx.delegation.delegate_task(d3["task_id"], goal="depth 4 illegal")

                # 2. Budget overflow rejected
                with self.assertRaises(BudgetExceededError):
                    ctx.delegation.delegate_task(d0["task_id"], goal="overflow budget", budget_usd=0.6)

                # 3. Capability subset enforcement
                lead_task = ctx.delegation.create_task(goal="Lead goal", created_by="lead")
                ok_sub = ctx.delegation.delegate_task(
                    lead_task["task_id"],
                    goal="Junior subtask",
                    assignee_agent="junior",
                    caller_agent="lead",
                )
                self.assertEqual(ok_sub["assignee_agent"], "junior")

                with self.assertRaises(PolicyDeniedError):
                    ctx.delegation.delegate_task(
                        lead_task["task_id"],
                        goal="Escalation attempt",
                        assignee_agent="privileged",
                        caller_agent="lead",
                    )

                # 4. Tenant isolation on task.show, task.kill, task.list
                show_denied = dispatcher.dispatch(
                    "task.show",
                    {"task_id": lead_task["task_id"]},
                    agent_id="outsider",
                )
                self.assertFalse(show_denied.ok)
                self.assertIsNotNone(show_denied.error)
                assert show_denied.error is not None
                self.assertEqual(show_denied.error.code, "ERR_POLICY_DENIED")

                kill_denied = dispatcher.dispatch(
                    "task.kill",
                    {"task_id": lead_task["task_id"]},
                    agent_id="outsider",
                )
                self.assertFalse(kill_denied.ok)
                self.assertIsNotNone(kill_denied.error)
                assert kill_denied.error is not None
                self.assertEqual(kill_denied.error.code, "ERR_POLICY_DENIED")

                list_res = dispatcher.dispatch("task.list", {}, agent_id="outsider")
                self.assertTrue(list_res.ok)
                self.assertEqual(list_res.data["tasks"], [])
            finally:
                ctx.harnesses.shutdown_all()
                ctx.store.close()

    def test_wave2_harness_security_remediations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            cfg = AIOSConfig(home_dir=tmp_path / "hsec_home")
            ctx = build_kernel(cfg, enable_browser=False)
            dispatcher = CommandDispatcher(ctx)
            try:
                # 1. Strict harness_id validation: reject root, ../escape, existing non-harness agent
                with self.assertRaises(UsageError):
                    ctx.harnesses.add_harness(harness_id="root", kind="hermes")
                with self.assertRaises(UsageError):
                    ctx.harnesses.add_harness(harness_id="../escape", kind="hermes")
                with self.assertRaises(UsageError):
                    ctx.harnesses.add_harness(harness_id=".", kind="hermes")

                ctx.agents.register("regular_agent", "Regular Agent", role="worker")
                with self.assertRaises(ConflictError):
                    ctx.harnesses.add_harness(harness_id="regular_agent", kind="hermes")

                # 2. Reject arbitrary config_dir outside harnesses/
                outside_dir = tmp_path / "outside_harnesses"
                with self.assertRaises(PolicyDeniedError):
                    ctx.harnesses.add_harness(
                        harness_id="bad_cfg_dir",
                        kind="hermes",
                        config_dir=str(outside_dir),
                    )
                with self.assertRaises(PolicyDeniedError):
                    ctx.harnesses.add_harness(
                        harness_id="trav_cfg_dir",
                        kind="hermes",
                        config_dir=str(cfg.home_dir / "harnesses" / ".." / "escaped"),
                    )

                # 3. Restrict meta["scopes"]: root cannot grant * or agent.impersonate
                with self.assertRaises(PolicyDeniedError):
                    ctx.harnesses.add_harness(
                        harness_id="star_scope",
                        kind="hermes",
                        meta={"scopes": ["*"]},
                    )
                with self.assertRaises(PolicyDeniedError):
                    ctx.harnesses.add_harness(
                        harness_id="imp_scope",
                        kind="hermes",
                        meta={"scopes": ["agent.impersonate"]},
                    )

                # Non-root caller: scopes ignored, minimal scopes intersected with caller capabilities
                ctx.agents.register("alice", "Alice", role="worker")
                ctx.agents.register("bob", "Bob", role="worker")
                ctx.policy.set_policy(
                    AgentPolicy(
                        agent_id="alice",
                        capabilities=["harness.*", "llm.chat", "memory.read", "task.*"],
                    )
                )
                ctx.policy.set_policy(
                    AgentPolicy(
                        agent_id="bob",
                        capabilities=["harness.*", "llm.chat", "task.*"],
                    )
                )
                alice_h = ctx.harnesses.add_harness(
                    harness_id="alice_hermes",
                    kind="hermes",
                    gateway_url="http://127.0.0.1:8765/v1",
                    meta={
                        "scopes": ["*", "wallet.send", "agent.impersonate"],
                        "nested": {"secret_key": "supersecret", "api_key": "rawkey"},
                    },
                    caller_agent="alice",
                )
                self.assertEqual(set(alice_h["meta"]["scopes"]), {"llm.chat", "memory.read", "task.read"})
                self.assertEqual(alice_h["meta"]["nested"]["secret_key"], "[REDACTED]")
                self.assertEqual(alice_h["meta"]["nested"]["api_key"], "[REDACTED]")
                self.assertEqual(alice_h["meta"]["created_by"], "alice")

                # 4. Reject shell override and non-loopback gateway_url for non-root callers
                with self.assertRaises(PolicyDeniedError):
                    ctx.harnesses.add_harness(
                        harness_id="alice_sh",
                        kind="hermes",
                        command="/bin/sh",
                        caller_agent="alice",
                    )
                with self.assertRaises(PolicyDeniedError):
                    ctx.harnesses.add_harness(
                        harness_id="alice_ssrf",
                        kind="hermes",
                        gateway_url="https://evil.example.com/v1",
                        caller_agent="alice",
                    )

                # 5. Cross-agent harness ownership enforcement on all harness.* commands
                for cmd_name, cmd_args in (
                    ("harness.configure", {"harness_id": "alice_hermes", "model_spec": "mock:x"}),
                    ("harness.start", {"harness_id": "alice_hermes"}),
                    ("harness.stop", {"harness_id": "alice_hermes"}),
                    ("harness.logs", {"harness_id": "alice_hermes"}),
                    ("harness.rm", {"harness_id": "alice_hermes"}),
                ):
                    res = dispatcher.dispatch(cmd_name, cmd_args, agent_id="bob")
                    self.assertFalse(res.ok, f"Expected {cmd_name} by bob on alice_hermes to fail")
                    assert res.error is not None
                    self.assertEqual(res.error.code, "ERR_POLICY_DENIED")

                # 6. Log redaction for aios_ag_*, sk-*, Bearer *, and *_API_KEY=...
                log_path = ctx.harnesses._log_path_for("alice_hermes")
                log_path.parent.mkdir(parents=True, exist_ok=True)
                log_path.write_text(
                    "line1 token=aios_ag_tok123.deadbeef99\n"
                    "line2 key=sk-live-secret12345\n"
                    "line3 Authorization: Bearer eyJhbGciOi.payload.sig\n"
                    "line4 OPENAI_API_KEY=raw_secret_val\n",
                    encoding="utf-8",
                )
                logs = ctx.harnesses.get_logs("alice_hermes", caller_agent="alice")
                self.assertNotIn("aios_ag_tok123", logs["text"])
                self.assertNotIn("deadbeef99", logs["text"])
                self.assertNotIn("sk-live-secret12345", logs["text"])
                self.assertNotIn("eyJhbGciOi", logs["text"])
                self.assertNotIn("raw_secret_val", logs["text"])
                self.assertIn("[REDACTED]", logs["text"])

                # 7. scrub_provider_env strips extra secrets & suffixes
                scrubbed = scrub_provider_env(
                    {
                        "PATH": "/usr/bin",
                        "AIOS_PROVIDER_PASSPHRASE": "pass",
                        "AIOS_DAEMON_TOKEN": "dtok",
                        "VLLM_API_KEY": "vkey",
                        "AWS_SECRET_ACCESS_KEY": "awssec",
                        "AWS_SESSION_TOKEN": "awssess",
                        "CUSTOM_SERVICE_TOKEN": "ctok",
                        "MY_APP_SECRET": "csec",
                        "SAFE_VAR": "keepme",
                    }
                )
                self.assertEqual(scrubbed.get("SAFE_VAR"), "keepme")
                for k in (
                    "AIOS_PROVIDER_PASSPHRASE",
                    "AIOS_DAEMON_TOKEN",
                    "VLLM_API_KEY",
                    "AWS_SECRET_ACCESS_KEY",
                    "AWS_SESSION_TOKEN",
                    "CUSTOM_SERVICE_TOKEN",
                    "MY_APP_SECRET",
                ):
                    self.assertNotIn(k, scrubbed)

                # 8. CLI flag injection guard (--) before positional task_prompt
                dummy_profile = HarnessProfile(
                    harness_id="p1",
                    kind="codex",
                    name="p1",
                    agent_id="p1",
                    config_dir=tmp_path,
                    gateway_url="http://127.0.0.1:8765/v1",
                    agent_token="aios_ag_test.1234",
                    command="codex",
                    args=[],
                    meta={"pass_prompt_arg": True},
                )
                codex_spec = CodexAdapter().build_launch_spec(dummy_profile, task_prompt="--dangerously-bypass")
                self.assertEqual(codex_spec.cmd[-2:], ["--", "--dangerously-bypass"])

                gen_spec = GenericHarnessAdapter().build_launch_spec(dummy_profile, task_prompt="-rf")
                self.assertEqual(gen_spec.cmd[-2:], ["--", "-rf"])

                oc_profile = HarnessProfile(
                    harness_id="oc1",
                    kind="openclaw",
                    name="oc1",
                    agent_id="oc1",
                    config_dir=tmp_path,
                    gateway_url="http://127.0.0.1:8765/v1",
                    agent_token="aios_ag_test.1234",
                    args=["run"],
                )
                oc_spec = OpenClawAdapter().build_launch_spec(oc_profile, task_prompt="--evil-flag")
                self.assertEqual(oc_spec.cmd[-2:], ["--", "--evil-flag"])
            finally:
                ctx.harnesses.shutdown_all()
                ctx.store.close()

    def test_wave2_delegation_security_remediations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = AIOSConfig(home_dir=Path(td) / "dsec_home")
            ctx = build_kernel(cfg, enable_browser=False)
            try:
                # 1. _capabilities_are_subset wildcard safety
                self.assertFalse(_capabilities_are_subset(["task.*"], ["task.read"]))
                self.assertFalse(_capabilities_are_subset(["a?b"], ["axb"]))
                self.assertTrue(_capabilities_are_subset(["a.b.*"], ["a.*"]))
                self.assertTrue(_capabilities_are_subset(["task.*"], ["task.*"]))
                self.assertTrue(_capabilities_are_subset(["task.read"], ["task.*"]))

                ctx.agents.register("manager", "Manager", role="lead")
                ctx.agents.register("worker", "Worker", role="worker")
                ctx.agents.register("paused_worker", "Paused Worker", role="worker")
                ctx.agents.set_status("paused_worker", "paused")
                ctx.agents.register("no_llm_worker", "No LLM Worker", role="worker")
                ctx.agents.register("attacker", "Attacker", role="worker")

                ctx.policy.set_policy(
                    AgentPolicy(agent_id="manager", capabilities=["task.*", "harness.*", "llm.chat", "memory.*"])
                )
                ctx.policy.set_policy(
                    AgentPolicy(agent_id="worker", capabilities=["task.*", "llm.chat", "memory.read"])
                )
                ctx.policy.set_policy(
                    AgentPolicy(agent_id="no_llm_worker", capabilities=["task.read", "memory.read"])
                )
                ctx.policy.set_policy(
                    AgentPolicy(agent_id="attacker", capabilities=["task.*", "harness.*", "llm.chat"])
                )

                # 2. Block self-approval in task.approve and self-review in task.review
                t_app = ctx.delegation.create_task(
                    goal="Sensitive deploy",
                    created_by="manager",
                    assignee_agent="worker",
                )
                ctx.delegation.ask_human(t_app["task_id"], prompt="Approve deploy?", caller_agent="worker")
                # Assignee cannot self-approve
                with self.assertRaises(PolicyDeniedError):
                    ctx.delegation.approve_task(t_app["task_id"], decision="approve", decided_by="worker")
                # Assignee cannot self-review
                with self.assertRaises(PolicyDeniedError):
                    ctx.delegation.review_task(t_app["task_id"], verdict="approve", reviewer="worker")
                # Creator who is also assignee cannot self-approve
                t_self = ctx.delegation.create_task(
                    goal="Self assigned",
                    created_by="manager",
                    assignee_agent="manager",
                )
                ctx.delegation.ask_human(t_self["task_id"], prompt="Self approve?", caller_agent="manager")
                with self.assertRaises(PolicyDeniedError):
                    ctx.delegation.approve_task(t_self["task_id"], decision="approve", decided_by="manager")
                # Creator (non-assignee) CAN approve worker's task
                approved = ctx.delegation.approve_task(t_app["task_id"], decision="approve", decided_by="manager")
                self.assertEqual(approved["status"], "assigned")

                # 3. Prevent budget_usd=None unlimited bypass under a capped parent
                capped_parent = ctx.delegation.create_task(
                    goal="Capped parent",
                    created_by="root",
                    budget_usd=1.0,
                )
                c1 = ctx.delegation.delegate_task(
                    capped_parent["task_id"],
                    goal="Child 1",
                    budget_usd=0.6,
                    caller_agent="root",
                )
                c_inherited = ctx.delegation.delegate_task(
                    capped_parent["task_id"],
                    goal="Child without explicit budget",
                    budget_usd=None,
                    caller_agent="root",
                )
                self.assertIsNotNone(c_inherited["budget_usd"])
                self.assertAlmostEqual(c_inherited["budget_usd"], 0.4, places=6)

                # 4. Cancelled child spend is NEVER erased from parent committed budget
                cancel_parent = ctx.delegation.create_task(
                    goal="Cancel spend parent",
                    created_by="root",
                    budget_usd=1.0,
                )
                c_spend = ctx.delegation.delegate_task(
                    cancel_parent["task_id"],
                    goal="Spent then cancelled",
                    budget_usd=0.8,
                    caller_agent="root",
                )
                # Simulate 0.4 spent on child + rolled up to parent, then cancel child
                with ctx.store.transaction(immediate=True) as conn:
                    conn.execute(
                        "UPDATE tasks SET spent_usd = 0.4 WHERE task_id = ?",
                        (c_spend["task_id"],),
                    )
                    conn.execute(
                        "UPDATE tasks SET spent_usd = 0.4 WHERE task_id = ?",
                        (cancel_parent["task_id"],),
                    )
                ctx.delegation.kill_task(c_spend["task_id"], caller_agent="root")
                # Remaining budget is 0.6 (1.0 - 0.4 spent), so 0.7 must fail!
                with self.assertRaises(BudgetExceededError):
                    ctx.delegation.delegate_task(
                        cancel_parent["task_id"],
                        goal="Should fail over cancelled spend",
                        budget_usd=0.7,
                        caller_agent="root",
                    )
                # 0.6 must succeed
                c_ok = ctx.delegation.delegate_task(
                    cancel_parent["task_id"],
                    goal="Fits remaining 0.6",
                    budget_usd=0.6,
                    caller_agent="root",
                )
                self.assertAlmostEqual(c_ok["budget_usd"], 0.6, places=6)

                # 5. Cross-agent harness takeover blocked in delegation
                ctx.harnesses.add_harness(
                    harness_id="mgr_harness",
                    kind="hermes",
                    gateway_url="http://127.0.0.1:8765/v1",
                    caller_agent="manager",
                )
                with self.assertRaises(PolicyDeniedError):
                    ctx.delegation.create_task(
                        goal="Hijack harness",
                        created_by="attacker",
                        harness_id="mgr_harness",
                    )
                atk_task = ctx.delegation.create_task(goal="Attacker task", created_by="attacker")
                with self.assertRaises(PolicyDeniedError):
                    ctx.delegation.handoff_task(
                        atk_task["task_id"],
                        to_agent="attacker",
                        harness_id="mgr_harness",
                        caller_agent="attacker",
                    )

                # 6. Active agent & capability check in execute_task
                t_paused = ctx.delegation.create_task(
                    goal="Run on paused",
                    created_by="root",
                    assignee_agent="paused_worker",
                )
                with self.assertRaises(PolicyDeniedError):
                    ctx.delegation.execute_task(t_paused["task_id"], caller_agent="root")

                t_no_llm = ctx.delegation.create_task(
                    goal="Run on no-llm",
                    created_by="root",
                    assignee_agent="no_llm_worker",
                )
                with self.assertRaises(PolicyDeniedError):
                    ctx.delegation.execute_task(t_no_llm["task_id"], caller_agent="root")

                # 7. Filter synthesize_task child visibility for non-root callers
                vis_parent = ctx.delegation.create_task(
                    goal="Shared parent",
                    created_by="root",
                    assignee_agent="worker",
                )
                ctx.delegation.delegate_task(
                    vis_parent["task_id"],
                    goal="Secret sibling",
                    assignee_agent="manager",
                    caller_agent="root",
                )
                ctx.delegation.delegate_task(
                    vis_parent["task_id"],
                    goal="Worker own child",
                    assignee_agent="worker",
                    caller_agent="root",
                )
                synth = ctx.delegation.synthesize_task(vis_parent["task_id"], caller_agent="worker")
                self.assertEqual(synth["result_json"]["child_count"], 1)
                self.assertNotIn("Secret sibling", synth["result_text"] or "")
                self.assertIn("Worker own child", synth["result_text"] or "")
            finally:
                ctx.harnesses.shutdown_all()
                ctx.store.close()


if __name__ == "__main__":
    unittest.main()
