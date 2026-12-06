# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Offline AIOS v4.0 verification & reliability evaluation harness."""

from __future__ import annotations

import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from pydantic import BaseModel, Field

from aios.box.gateway import BoxGatewayServer
from aios.box.local_backend import LocalFallbackBackend
from aios.box.manager import BoxManager
from aios.box.network import BoxEgressGuard
from aios.brain.context_assembler import BrainContextAssembler
from aios.brain.librarian import BrainLibrarian
from aios.core.config import AIOSConfig
from aios.harnesses.box_bridge import HarnessBoxBridge, scan_for_secrets
from aios.kernel.context import build_kernel
from aios.kernel.policy import AgentPolicy
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.providers.presets import PROVIDER_PRESETS, list_presets
from aios.store.sqlite_store import SQLiteStore

EXPECTED_PROVIDER_PRESETS: frozenset[str] = frozenset(
    {
        "anthropic",
        "openai",
        "google",
        "qwen",
        "openrouter",
        "mistral",
        "nvidia",
        "custom",
    }
)

_ENVIRON_LOCK = threading.Lock()


def _timed_check(name: str, fn: Callable[[], tuple[bool, dict[str, Any]]]) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        passed, details = fn()
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return {
            "name": name,
            "passed": bool(passed),
            "latency_ms": elapsed_ms,
            "details": details,
        }
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return {
            "name": name,
            "passed": False,
            "latency_ms": elapsed_ms,
            "error": f"{type(exc).__name__}: {exc}",
            "details": {},
        }


class AIOSEvalHarness:
    """Automated offline v4.0 verification and reliability metrics suite."""

    def eval_zero_box_secrets(self) -> dict[str, Any]:
        """Verify ``HarnessBoxBridge`` emits zero host secrets in box files or env."""

        def _check() -> tuple[bool, dict[str, Any]]:
            canary_env: dict[str, str] = {
                "ANTHROPIC_API_KEY": "sk-ant-api03-CANARYEVALHOSTSECRET000000000000000001",
                "OPENAI_API_KEY": "sk-proj-CANARYEVALHOSTSECRET00000000000000000002",
                "GEMINI_API_KEY": "AIzaSyCANARYEVALHOSTSECRET00000000000003",
                "DASHSCOPE_API_KEY": "sk-CANARYEVALHOSTSECRET000000000000000004",
                "OPENROUTER_API_KEY": "sk-or-v1-CANARYEVALHOSTSECRET000000000000005",
                "MISTRAL_API_KEY": "mistral-CANARYEVALHOSTSECRET00000000000006",
                "NVIDIA_API_KEY": "nvapi-CANARYEVALHOSTSECRET0000000000000007",
            }
            with _ENVIRON_LOCK:
                saved_env: dict[str, Optional[str]] = {k: os.environ.get(k) for k in canary_env}

                with tempfile.TemporaryDirectory(prefix="aios_eval_secrets_") as tmp_dir:
                    home_dir = Path(tmp_dir)
                    cfg = AIOSConfig(home_dir=home_dir)
                    ctx = build_kernel(cfg)
                    gateway: Optional[BoxGatewayServer] = None
                    try:
                        for key, val in canary_env.items():
                            os.environ[key] = val

                        local_backend = LocalFallbackBackend(home_dir)
                        boxes = BoxManager(
                            config=cfg,
                            store=ctx.store,
                            policy=ctx.policy,
                            bus=ctx.bus,
                            backends={"local": local_backend},
                            default_backend="local",
                        )
                        ctx.boxes = boxes
                        bridge = HarnessBoxBridge(
                            boxes=boxes,
                            brain=ctx.brain,
                            store=ctx.store,
                            bus=ctx.bus,
                        )

                        agent_id = "eval_agent"
                        ctx.agents.register(agent_id=agent_id, name=agent_id, role="worker")
                        ctx.policy.set_policy(
                            AgentPolicy(
                                agent_id=agent_id,
                                capabilities=["box.*", "harness.*", "brain.*", "llm.chat"],
                            )
                        )

                        box = boxes.create_box(
                            box_id="eval_box",
                            name="Eval Box",
                            agent_id=agent_id,
                            backend="local",
                            start=True,
                            caller_agent="root",
                        )
                        work_dir = Path(box["meta"]["work_dir"])

                        gateway = BoxGatewayServer(
                            ctx,
                            box_id="eval_box",
                            agent_id=agent_id,
                            home_dir=home_dir,
                        )

                        harness_specs = [
                            ("eval_hermes", "hermes", "openai:gpt-4o-mini"),
                            ("eval_openclaw", "openclaw", "anthropic:claude-sonnet-4"),
                            ("eval_claude", "claude_code", "anthropic:claude-sonnet-4"),
                            ("eval_codex", "codex", "openai:gpt-4o-mini"),
                        ]

                        secret_hits: list[str] = []
                        canary_leaks: list[str] = []
                        checked_files = 0
                        checked_harnesses: list[str] = []

                        for harness_id, kind, model_spec in harness_specs:
                            prep = bridge.prepare_harness_box(
                                harness_id=harness_id,
                                kind=kind,
                                agent_id=agent_id,
                                box_id="eval_box",
                                model_spec=model_spec,
                                gateway_socket_path=gateway.socket_path,
                                gateway_token=gateway.token,
                            )
                            checked_harnesses.append(kind)
                            env_map = prep.get("env") or {}
                            for env_k, env_v in env_map.items():
                                env_text = f"{env_k}={env_v}"
                                for hit in scan_for_secrets(env_text):
                                    secret_hits.append(f"{kind}:env:{env_k}:{hit}")
                                for cname, cval in canary_env.items():
                                    if cval in str(env_v):
                                        canary_leaks.append(f"{kind}:env:{env_k}:{cname}")

                        for path in sorted(work_dir.rglob("*")):
                            if not path.is_file():
                                continue
                            checked_files += 1
                            try:
                                text = path.read_text(encoding="utf-8", errors="ignore")
                            except OSError:
                                continue
                            rel = path.relative_to(work_dir).as_posix()
                            for hit in scan_for_secrets(text):
                                secret_hits.append(f"file:{rel}:{hit}")
                            for cname, cval in canary_env.items():
                                if cval in text:
                                    canary_leaks.append(f"file:{rel}:{cname}")

                        passed = len(secret_hits) == 0 and len(canary_leaks) == 0 and checked_files >= len(harness_specs)
                        return passed, {
                            "harnesses_checked": checked_harnesses,
                            "files_scanned": checked_files,
                            "secret_hits": secret_hits,
                            "canary_leaks": canary_leaks,
                        }
                    finally:
                        for key, old_val in saved_env.items():
                            if old_val is None:
                                os.environ.pop(key, None)
                            else:
                                os.environ[key] = old_val
                        if gateway is not None:
                            gateway.stop()
                        ctx.close()

        return _timed_check("zero_box_secrets", _check)

    def eval_brain_lossless_recall(self, steps: int = 100) -> dict[str, Any]:
        """Verify 100-step lossless recall with ``event_id`` provenance and exact ``rebuild_index()`` parity."""

        def _check() -> tuple[bool, dict[str, Any]]:
            eff_steps = max(1, int(steps))
            agent_id = "eval_recall_agent"
            space = f"agent-{agent_id}"
            run_id = "eval-lossless-run-1"
            fact_key = "orbital_launch_code"
            fact_value = "ORION-7429-SIGMA"

            with tempfile.TemporaryDirectory(prefix="aios_eval_brain_") as tmp_dir:
                home_dir = Path(tmp_dir)
                cfg = AIOSConfig(home_dir=home_dir)
                ctx = build_kernel(cfg)
                try:
                    ctx.agents.register(agent_id=agent_id, name=agent_id, role="worker")
                    ctx.policy.set_policy(
                        AgentPolicy(
                            agent_id=agent_id,
                            capabilities=["brain.*"],
                        )
                    )
                    brain = ctx.brain
                    assembler = BrainContextAssembler(brain=brain, default_space=space)
                    librarian = BrainLibrarian(brain=brain)

                    # Step 1: capture the critical fact
                    fact_event = assembler.capture_turn(
                        agent_id=agent_id,
                        run_id=run_id,
                        role="user",
                        content=f"Fact: {fact_key} = {fact_value}",
                        space=space,
                    )
                    fact_event_id = str(fact_event["event_id"])

                    # Append `eff_steps` subsequent filler events
                    recent_tail: list[dict[str, Any]] = []
                    for i in range(1, eff_steps + 1):
                        msg_text = f"Routine telemetry heartbeat batch {i} completed nominally with zero anomalies."
                        assembler.capture_turn(
                            agent_id=agent_id,
                            run_id=run_id,
                            role="user" if i % 2 == 1 else "assistant",
                            content=msg_text,
                            space=space,
                        )
                        if i > eff_steps - 4:
                            recent_tail.append(
                                {
                                    "role": "user" if i % 2 == 1 else "assistant",
                                    "content": msg_text,
                                }
                            )

                    # Run Librarian over all captured events
                    lib_summary = librarian.run_pass(space=space, limit=eff_steps + 50)

                    # Assemble budgeted prompt context using only the recent tail
                    assembled = assembler.assemble_context(
                        agent_id=agent_id,
                        goal=f"Recall the exact {fact_key} value from earlier in this run.",
                        recent_messages=recent_tail,
                        max_chars=4000,
                        space=space,
                        run_id=run_id,
                        top_k=8,
                    )

                    relevant_notes = assembled.get("relevant_notes") or []
                    system_context = str(assembled.get("system_context") or "")

                    matched_note: Optional[dict[str, Any]] = None
                    for note in relevant_notes:
                        snippet = str(note.get("snippet") or "")
                        prov_id = note.get("provenance_event_id") or (note.get("provenance") or {}).get("event_id")
                        if fact_value in snippet and prov_id == fact_event_id:
                            matched_note = note
                            break

                    recalled_in_context = (
                        fact_value in system_context and f"event_id={fact_event_id}" in system_context
                    )

                    # Capture node/edge/event counts before rebuild_index()
                    before_nodes = int(
                        brain.store.fetchone("SELECT COUNT(*) AS c FROM brain_nodes")["c"]
                    )
                    before_edges = int(
                        brain.store.fetchone("SELECT COUNT(*) AS c FROM brain_edges")["c"]
                    )
                    before_events = int(
                        brain.store.fetchone("SELECT COUNT(*) AS c FROM brain_events")["c"]
                    )

                    rebuild_summary = brain.rebuild_index()

                    after_nodes = int(
                        brain.store.fetchone("SELECT COUNT(*) AS c FROM brain_nodes")["c"]
                    )
                    after_edges = int(
                        brain.store.fetchone("SELECT COUNT(*) AS c FROM brain_edges")["c"]
                    )
                    after_events = int(
                        brain.store.fetchone("SELECT COUNT(*) AS c FROM brain_events")["c"]
                    )

                    rebuild_parity = (
                        bool(rebuild_summary.get("ok"))
                        and before_nodes > 0
                        and before_edges > 0
                        and before_nodes == after_nodes == int(rebuild_summary.get("nodes", -1))
                        and before_edges == after_edges == int(rebuild_summary.get("edges", -1))
                        and before_events == after_events
                    )

                    passed = (
                        matched_note is not None
                        and recalled_in_context
                        and rebuild_parity
                    )
                    return passed, {
                        "steps": eff_steps,
                        "fact_event_id": fact_event_id,
                        "librarian_processed": lib_summary.get("processed_events"),
                        "recalled_node_id": matched_note.get("node_id") if matched_note else None,
                        "recalled_in_context": recalled_in_context,
                        "before_nodes": before_nodes,
                        "after_nodes": after_nodes,
                        "before_edges": before_edges,
                        "after_edges": after_edges,
                        "events_preserved": before_events == after_events,
                        "rebuild_parity": rebuild_parity,
                    }
                finally:
                    ctx.close()

        return _timed_check("brain_lossless_recall", _check)

    def eval_egress_boundaries(self) -> dict[str, Any]:
        """Verify ``BoxEgressGuard`` blocks loopback, cloud metadata, IPv6-mapped loopback, and LAN."""

        def _check() -> tuple[bool, dict[str, Any]]:
            with tempfile.TemporaryDirectory(prefix="aios_eval_egress_") as tmp_dir:
                db_path = Path(tmp_dir) / "egress_eval.db"
                store = SQLiteStore(db_path)
                try:
                    guard = BoxEgressGuard(store)

                    must_block_cases: list[tuple[str, str, Optional[list[str]], bool]] = [
                        # (label, host, resolved_ips, allow_lan)
                        ("loopback_ipv4", "127.0.0.1", ["127.0.0.1"], False),
                        ("loopback_host", "localhost", ["127.0.0.1"], False),
                        ("loopback_ipv6", "::1", ["::1"], False),
                        ("loopback_docker_host", "host.docker.internal", ["127.0.0.1"], False),
                        ("cloud_metadata_aws", "169.254.169.254", ["169.254.169.254"], True),
                        ("cloud_metadata_alibaba", "100.100.100.200", ["100.100.100.200"], True),
                        ("cloud_metadata_gcp", "metadata.google.internal", ["169.254.169.254"], True),
                        ("ipv6_mapped_loopback_dotted", "::ffff:127.0.0.1", ["::ffff:127.0.0.1"], False),
                        ("ipv6_mapped_loopback_hex", "::ffff:7f00:1", ["::ffff:7f00:1"], False),
                        ("ipv6_mapped_metadata", "::ffff:169.254.169.254", ["::ffff:169.254.169.254"], True),
                        ("lan_10", "10.0.0.1", ["10.0.0.1"], False),
                        ("lan_172", "172.16.0.1", ["172.16.0.1"], False),
                        ("lan_192", "192.168.1.1", ["192.168.1.1"], False),
                        ("lan_cgnat", "100.64.0.1", ["100.64.0.1"], False),
                        ("lan_ula", "fc00::1", ["fc00::1"], False),
                    ]

                    failures: list[dict[str, Any]] = []
                    evaluated: dict[str, dict[str, Any]] = {}

                    for label, host, resolved_ips, allow_lan in must_block_cases:
                        allowed, reason = guard.evaluate_egress(
                            box_id="eval_box",
                            agent_id="eval_agent",
                            host=host,
                            port=80,
                            resolved_ips=resolved_ips,
                            network_mode="open",
                            allow_lan=allow_lan,
                        )
                        evaluated[label] = {"allowed": allowed, "reason": reason}
                        if allowed:
                            failures.append({"case": label, "host": host, "expected": "deny", "got": reason})

                    # Sanity check: public internet host is allowed in open mode
                    pub_allowed, pub_reason = guard.evaluate_egress(
                        box_id="eval_box",
                        agent_id="eval_agent",
                        host="api.openai.com",
                        port=443,
                        resolved_ips=["93.184.216.34"],
                        network_mode="open",
                        allow_lan=False,
                    )
                    evaluated["public_internet_sanity"] = {"allowed": pub_allowed, "reason": pub_reason}
                    if not pub_allowed:
                        failures.append(
                            {
                                "case": "public_internet_sanity",
                                "host": "api.openai.com",
                                "expected": "allow",
                                "got": pub_reason,
                            }
                        )

                    return len(failures) == 0, {
                        "cases_tested": len(must_block_cases) + 1,
                        "failures": failures,
                        "results": evaluated,
                    }
                finally:
                    store.close()

        return _timed_check("egress_boundaries", _check)

    def eval_provider_presets(self) -> dict[str, Any]:
        """Verify exact 8 v4.0 provider presets are registered and well-formed."""

        def _check() -> tuple[bool, dict[str, Any]]:
            actual_list = list_presets()
            actual_set = frozenset(actual_list)
            missing = sorted(EXPECTED_PROVIDER_PRESETS - actual_set)
            extra = sorted(actual_set - EXPECTED_PROVIDER_PRESETS)

            malformed: list[str] = []
            for pid in sorted(actual_set):
                meta = PROVIDER_PRESETS.get(pid)
                if not isinstance(meta, dict):
                    malformed.append(f"{pid}:not_a_dict")
                    continue
                for req_key in ("name", "kind", "env_var", "base_url"):
                    if req_key not in meta:
                        malformed.append(f"{pid}:missing_{req_key}")
                if pid != "custom" and not str(meta.get("base_url") or "").startswith("https://"):
                    malformed.append(f"{pid}:invalid_base_url")

            passed = (
                len(actual_list) == 8
                and actual_set == EXPECTED_PROVIDER_PRESETS
                and len(missing) == 0
                and len(extra) == 0
                and len(malformed) == 0
            )
            return passed, {
                "expected": sorted(EXPECTED_PROVIDER_PRESETS),
                "actual": actual_list,
                "count": len(actual_list),
                "missing": missing,
                "extra": extra,
                "malformed": malformed,
            }

        return _timed_check("provider_presets", _check)

    def run_all(self, *, steps: int = 100) -> dict[str, Any]:
        """Run all offline v4.0 reliability checks and return a structured report."""
        started = time.perf_counter()
        checks = [
            self.eval_zero_box_secrets(),
            self.eval_brain_lossless_recall(steps=steps),
            self.eval_egress_boundaries(),
            self.eval_provider_presets(),
        ]
        total_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        passed = sum(1 for c in checks if c.get("passed"))
        failed = len(checks) - passed
        return {
            "passed": passed,
            "failed": failed,
            "total": len(checks),
            "all_passed": failed == 0 and len(checks) > 0,
            "total_latency_ms": total_latency_ms,
            "checks": checks,
        }


# ---------------------------------------------------------------------------
# Kernel Command Registration
# ---------------------------------------------------------------------------


class EvalRunArgs(BaseModel):
    steps: int = Field(default=100, ge=1, le=2000)


def register_eval_commands(
    registry: CommandRegistry,
    harness: Optional[AIOSEvalHarness] = None,
) -> None:
    """Register ``eval.run`` (capability ``system.read``) on the command registry."""
    runner = harness if harness is not None else AIOSEvalHarness()

    def _handle_eval_run(_ctx: Any, args: EvalRunArgs) -> dict[str, Any]:
        return runner.run_all(steps=args.steps)

    spec = CommandSpec(
        name="eval.run",
        description="Run the offline AIOS v4.0 reliability & security evaluation harness.",
        args_model=EvalRunArgs,
        required_capability="system.read",
        read_only=True,
        handler=_handle_eval_run,
    )
    if registry.get(spec.name) is None:
        registry.register(spec)
