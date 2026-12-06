# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import os
import stat
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from aios.box.gateway import BoxGatewayServer
from aios.box.local_backend import LocalFallbackBackend
from aios.box.manager import BoxManager
from aios.core.config import AIOSConfig
from aios.core.errors import PolicyDeniedError, UsageError
from aios.harnesses.box_bridge import (
    HarnessBoxBridge,
    register_harness_box_commands,
    scan_for_secrets,
)
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy


class TestHarnessBoxBridge(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_wavec_hbox_")
        self.home_dir = Path(self._tmp.name)
        self.cfg = AIOSConfig(home_dir=self.home_dir)
        self.ctx = build_kernel(self.cfg)

        # Force LocalFallbackBackend so all tests run 100% offline without container runtime.
        self.local_backend = LocalFallbackBackend(self.home_dir)
        self.boxes = BoxManager(
            config=self.cfg,
            store=self.ctx.store,
            policy=self.ctx.policy,
            bus=self.ctx.bus,
            backends={"local": self.local_backend},
            default_backend="local",
        )
        self.ctx.boxes = self.boxes
        self.brain = self.ctx.brain
        self.bridge = HarnessBoxBridge(
            boxes=self.boxes,
            brain=self.brain,
            store=self.ctx.store,
            bus=self.ctx.bus,
        )
        self.ctx.harness_box_bridge = self.bridge
        register_harness_box_commands(self.ctx.registry, bridge=self.bridge)
        self.dispatcher = CommandDispatcher(self.ctx)

        # Register two distinct tenant agents with box/harness/brain capabilities.
        for agent_id in ("agent_alpha", "agent_beta"):
            self.ctx.agents.register(agent_id=agent_id, name=agent_id, role="worker")
            self.ctx.policy.set_policy(
                AgentPolicy(
                    agent_id=agent_id,
                    capabilities=[
                        "box.*",
                        "harness.*",
                        "brain.*",
                        "memory.*",
                        "llm.chat",
                    ],
                )
            )

        # Create a box for agent_alpha using LocalFallbackBackend.
        self.box_alpha = self.boxes.create_box(
            box_id="box_alpha",
            name="Alpha Box",
            agent_id="agent_alpha",
            backend="local",
            start=True,
            caller_agent="root",
        )
        self.work_alpha = Path(self.box_alpha["meta"]["work_dir"])

        # Create a box for agent_beta.
        self.box_beta = self.boxes.create_box(
            box_id="box_beta",
            name="Beta Box",
            agent_id="agent_beta",
            backend="local",
            start=True,
            caller_agent="root",
        )
        self.work_beta = Path(self.box_beta["meta"]["work_dir"])

        # Mint a real per-box scoped gateway token from BoxGatewayServer (no socket bind needed for config tests).
        self.gateway = BoxGatewayServer(
            self.ctx,
            box_id="box_alpha",
            agent_id="agent_alpha",
            home_dir=self.home_dir,
        )
        self.gateway_token = self.gateway.token
        self.gateway_socket = self.gateway.socket_path

    def tearDown(self) -> None:
        self.gateway.stop()
        self.ctx.close()
        self._tmp.cleanup()

    # ------------------------------------------------------------------ 1. Config generation
    def test_prepare_configs_for_all_harnesses_in_local_box(self) -> None:
        # 1. Hermes
        res_hermes = self.bridge.prepare_harness_box(
            harness_id="hermes_1",
            kind="hermes",
            agent_id="agent_alpha",
            box_id="box_alpha",
            model_spec="openai:gpt-4o-mini",
            gateway_socket_path=self.gateway_socket,
            gateway_token=self.gateway_token,
        )
        hermes_cfg_path = Path(res_hermes["config_path"])
        self.assertTrue(hermes_cfg_path.is_file())
        self.assertEqual(
            res_hermes["box_config_path"],
            "/work/.aios-harness/hermes_1/.hermes/config.yaml",
        )
        self.assertEqual(stat.S_IMODE(hermes_cfg_path.stat().st_mode), 0o600)
        hermes_yaml = hermes_cfg_path.read_text(encoding="utf-8")
        self.assertIn("provider: custom", hermes_yaml)
        self.assertIn("openai:gpt-4o-mini", hermes_yaml)
        self.assertIn("aios-brain", hermes_yaml)
        self.assertIn("AIOS_BOX_GATEWAY_TOKEN", hermes_yaml)
        self.assertEqual(
            res_hermes["env"]["HERMES_HOME"],
            "/work/.aios-harness/hermes_1/.hermes",
        )
        self.assertEqual(res_hermes["env"]["AIOS_BOX_GATEWAY_SOCKET"], str(self.gateway_socket))
        self.assertEqual(res_hermes["env"]["AIOS_BOX_GATEWAY_TOKEN"], self.gateway_token)

        # 2. OpenClaw
        res_oc = self.bridge.prepare_harness_box(
            harness_id="openclaw_1",
            kind="openclaw",
            agent_id="agent_alpha",
            box_id="box_alpha",
            model_spec="anthropic:claude-sonnet-4",
            gateway_socket_path=self.gateway_socket,
            gateway_token=self.gateway_token,
        )
        oc_cfg_path = Path(res_oc["config_path"])
        self.assertTrue(oc_cfg_path.is_file())
        self.assertEqual(
            res_oc["box_config_path"],
            "/work/.aios-harness/openclaw_1/.openclaw/openclaw.json",
        )
        oc_data = json.loads(oc_cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(oc_data["models"]["default"], "anthropic:claude-sonnet-4")
        self.assertEqual(
            oc_data["models"]["customProviders"]["aios-box"]["baseUrl"],
            res_oc["gateway_url"],
        )
        self.assertIn("aios-brain", oc_data["mcpServers"])
        self.assertEqual(
            oc_data["mcpServers"]["aios-brain"]["env"]["AIOS_AGENT_ID"],
            "agent_alpha",
        )
        self.assertEqual(
            res_oc["env"]["OPENCLAW_CONFIG_DIR"],
            "/work/.aios-harness/openclaw_1/.openclaw",
        )

        # 3. Claude Code
        res_claude = self.bridge.prepare_harness_box(
            harness_id="claude_1",
            kind="claude_code",
            agent_id="agent_alpha",
            box_id="box_alpha",
            model_spec="anthropic:claude-opus-4",
            gateway_socket_path=self.gateway_socket,
            gateway_token=self.gateway_token,
        )
        claude_cfg_path = Path(res_claude["config_path"])
        self.assertTrue(claude_cfg_path.is_file())
        self.assertEqual(
            res_claude["box_config_path"],
            "/work/.aios-harness/claude_1/.claude.json",
        )
        claude_data = json.loads(claude_cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(claude_data["apiBaseUrl"], res_claude["gateway_url"])
        self.assertIn("aios-brain", claude_data["mcpServers"])
        self.assertEqual(res_claude["env"]["ANTHROPIC_BASE_URL"], res_claude["gateway_url"])
        self.assertEqual(res_claude["env"]["ANTHROPIC_API_KEY"], self.gateway_token)

        # 4. Codex
        res_codex = self.bridge.prepare_harness_box(
            harness_id="codex_1",
            kind="codex",
            agent_id="agent_alpha",
            box_id="box_alpha",
            model_spec="openai:o4-mini",
            gateway_socket_path=self.gateway_socket,
            gateway_token=self.gateway_token,
        )
        codex_cfg_path = Path(res_codex["config_path"])
        self.assertTrue(codex_cfg_path.is_file())
        self.assertEqual(
            res_codex["box_config_path"],
            "/work/.aios-harness/codex_1/.codex/config.toml",
        )
        codex_data = tomllib.loads(codex_cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(codex_data["model"], "openai:o4-mini")
        self.assertEqual(codex_data["model_provider"], "aios-box")
        self.assertEqual(
            codex_data["model_providers"]["aios-box"]["base_url"],
            res_codex["gateway_url"],
        )
        self.assertIn("aios-brain", codex_data["mcp_servers"])
        self.assertEqual(
            res_codex["env"]["CODEX_HOME"],
            "/work/.aios-harness/codex_1/.codex",
        )

        # 5. Generic
        res_generic = self.bridge.prepare_harness_box(
            harness_id="generic_1",
            kind="generic",
            agent_id="agent_alpha",
            box_id="box_alpha",
            model_spec="default",
            gateway_socket_path=self.gateway_socket,
            gateway_token=self.gateway_token,
        )
        self.assertTrue(Path(res_generic["config_path"]).is_file())
        self.assertEqual(
            res_generic["box_config_path"],
            "/work/.aios-harness/generic_1/mcp_config.json",
        )

    # ------------------------------------------------------------------ 2. Zero-secret invariant
    def test_zero_secret_invariant_automated_scan(self) -> None:
        fake_host_secrets = {
            "OPENAI_API_KEY": "sk-proj-REAL_OPENAI_SECRET_KEY_9876543210",
            "ANTHROPIC_API_KEY": "sk-ant-REAL_ANTHROPIC_SECRET_KEY_1234567890",
            "GEMINI_API_KEY": "AIzaSyREAL_GEMINI_SECRET_KEY_1234567890",
            "AIOS_DAEMON_TOKEN": "aios_root_DAEMON_MASTER_TOKEN_ABCDEF123456",
            "AIOS_WALLET_PRIVATE_KEY": "0x" + ("de" * 32),
        }

        with patch.dict(os.environ, fake_host_secrets, clear=False):
            results = []
            for kind in ("hermes", "openclaw", "claude_code", "codex", "generic"):
                res = self.bridge.prepare_harness_box(
                    harness_id=f"sec_{kind}",
                    kind=kind,
                    agent_id="agent_alpha",
                    box_id="box_alpha",
                    model_spec="openai:gpt-4o",
                    gateway_socket_path=self.gateway_socket,
                    gateway_token=self.gateway_token,
                )
                results.append(res)

            forbidden_vals = list(fake_host_secrets.values())

            # Scan EVERY env var returned by prepare_harness_box
            for res in results:
                for k, v in res["env"].items():
                    findings = scan_for_secrets(f"{k}={v}", forbidden_values=forbidden_vals)
                    self.assertEqual(findings, [], f"Secret leaked in env {k} for {res['kind']}: {findings}")
                    for secret_val in forbidden_vals:
                        self.assertNotIn(secret_val, v)

            # Scan EVERY file inside the box workspace
            scanned_files = 0
            for root, _dirs, files in os.walk(self.work_alpha):
                for fname in files:
                    fpath = Path(root) / fname
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                    scanned_files += 1
                    findings = scan_for_secrets(content, forbidden_values=forbidden_vals)
                    self.assertEqual(findings, [], f"Secret leaked in {fpath}: {findings}")
                    for secret_val in forbidden_vals:
                        self.assertNotIn(secret_val, content)
            self.assertGreaterEqual(scanned_files, 10)

            # Negative check: attempting to pass a real provider API key or root token MUST be rejected
            for bad_token in (
                "sk-proj-REAL_OPENAI_SECRET_KEY_9876543210",
                "sk-ant-REAL_ANTHROPIC_SECRET_KEY_1234567890",
                "aios_root_DAEMON_MASTER_TOKEN_ABCDEF123456",
                "0x" + ("ab" * 32),
            ):
                with self.assertRaises(PolicyDeniedError):
                    self.bridge.prepare_harness_box(
                        harness_id="bad_tok_test",
                        kind="hermes",
                        agent_id="agent_alpha",
                        box_id="box_alpha",
                        model_spec="default",
                        gateway_socket_path=self.gateway_socket,
                        gateway_token=bad_token,
                    )

    # ------------------------------------------------------------------ 3. Bidirectional memory mirror
    def test_bidirectional_memory_mirror_and_acl_isolation(self) -> None:
        # Write OpenClaw workspace Markdown files inside agent_alpha's box
        ws_dir = self.work_alpha / "openclaw_ws"
        ws_dir.mkdir(parents=True, exist_ok=True)
        (ws_dir / "MEMORY.md").write_text(
            "# Alpha Memory\n\nQuantumFlux capacitor calibration code is QF-7742.\n",
            encoding="utf-8",
        )
        (ws_dir / "SOUL.md").write_text(
            "# Alpha Soul\n\nAlways prioritize deterministic verification.\n",
            encoding="utf-8",
        )
        (ws_dir / "NOTES.md").write_text(
            "# Session Notes\n\nReviewed box gateway socket transport.\n",
            encoding="utf-8",
        )
        # Non-markdown file should be ignored
        (ws_dir / "scratch.txt").write_text("ignored non-markdown", encoding="utf-8")

        # Mirror into Brain (defaults to agent-agent_alpha)
        sync1 = self.bridge.mirror_workspace_to_brain(
            agent_id="agent_alpha",
            box_id="box_alpha",
            harness_id="oc_alpha",
            workspace_subdir="openclaw_ws",
        )
        self.assertEqual(sync1["space"], "agent-agent_alpha")
        self.assertEqual(sync1["mirrored"], 3)
        self.assertEqual(sync1["skipped"], 0)
        self.assertEqual(len(sync1["node_ids"]), 3)

        # Searchable via brain.search as agent_alpha
        alpha_hits = self.brain.search("QuantumFlux QF-7742", agent_id="agent_alpha")
        self.assertGreaterEqual(len(alpha_hits), 1)
        self.assertEqual(alpha_hits[0]["space"], "agent-agent_alpha")

        # Invisible to agent_beta via brain.search (ACL enforced!)
        beta_hits = self.brain.search("QuantumFlux QF-7742", agent_id="agent_beta")
        self.assertEqual(beta_hits, [])

        # Direct read by agent_beta MUST raise PolicyDeniedError
        memory_node_id = alpha_hits[0]["node_id"]
        with self.assertRaises(PolicyDeniedError):
            self.brain.read_note(memory_node_id, agent_id="agent_beta")

        # Second sync with unchanged files skips all 3 (content-hash tracking)
        sync2 = self.bridge.mirror_workspace_to_brain(
            agent_id="agent_alpha",
            box_id="box_alpha",
            harness_id="oc_alpha",
            workspace_subdir="openclaw_ws",
        )
        self.assertEqual(sync2["mirrored"], 0)
        self.assertEqual(sync2["skipped"], 3)

        # Modify ONLY MEMORY.md -> only 1 file re-mirrored, 2 skipped
        (ws_dir / "MEMORY.md").write_text(
            "# Alpha Memory\n\nQuantumFlux updated calibration code is QF-9999.\n",
            encoding="utf-8",
        )
        sync3 = self.bridge.mirror_workspace_to_brain(
            agent_id="agent_alpha",
            box_id="box_alpha",
            harness_id="oc_alpha",
            workspace_subdir="openclaw_ws",
        )
        self.assertEqual(sync3["mirrored"], 1)
        self.assertEqual(sync3["skipped"], 2)
        self.assertEqual(sync3["mirrored_files"], ["openclaw_ws/MEMORY.md"])

        # Now test Brain -> Workspace export (read-only reference dir) with ACL isolation
        self.brain.write_note(
            title="Shared Architecture",
            body="All boxes communicate through Unix socket host gateways.",
            space="shared",
            agent_id="root",
        )
        self.brain.write_note(
            title="Beta Secret Plan",
            body="Top secret Beta-only token Zebra999.",
            space="agent-agent_beta",
            agent_id="agent_beta",
        )

        export_res = self.bridge.sync_brain_to_workspace(
            agent_id="agent_alpha",
            box_id="box_alpha",
            harness_id="oc_alpha",
            target_subdir="brain-ref",
        )
        self.assertTrue(export_res["read_only"])
        self.assertGreaterEqual(export_res["exported"], 4)  # 3 alpha notes + 1 shared note

        ref_dir = Path(export_res["target_dir"])
        # Shared note and alpha's own notes are present
        exported_rel = set(export_res["files"])
        self.assertTrue(any(p.startswith("shared/") for p in exported_rel))
        self.assertTrue(any(p.startswith("agent-agent_alpha/") for p in exported_rel))
        # Beta's private space MUST NOT be exported into alpha's box
        self.assertFalse(any(p.startswith("agent-agent_beta/") for p in exported_rel))

        # Every exported file is read-only (0o444)
        for rel_file in export_res["files"]:
            fpath = ref_dir / rel_file
            self.assertTrue(fpath.is_file())
            self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o444)

        # Re-exporting unchanged Brain notes skips them
        export_res2 = self.bridge.sync_brain_to_workspace(
            agent_id="agent_alpha",
            box_id="box_alpha",
            harness_id="oc_alpha",
            target_subdir="brain-ref",
        )
        self.assertEqual(export_res2["exported"], 0)
        self.assertGreaterEqual(export_res2["skipped"], 4)

    def test_path_traversal_rejected(self) -> None:
        with self.assertRaises(PolicyDeniedError):
            self.bridge.mirror_workspace_to_brain(
                agent_id="agent_alpha",
                box_id="box_alpha",
                harness_id="oc_alpha",
                workspace_subdir="../../etc",
            )
        with self.assertRaises(PolicyDeniedError):
            self.bridge.sync_brain_to_workspace(
                agent_id="agent_alpha",
                box_id="box_alpha",
                harness_id="oc_alpha",
                target_subdir="/etc/outside",
            )
        with self.assertRaises(UsageError):
            self.bridge.prepare_harness_box(
                harness_id="../bad",
                kind="hermes",
                agent_id="agent_alpha",
                box_id="box_alpha",
                model_spec="default",
                gateway_socket_path=self.gateway_socket,
                gateway_token=self.gateway_token,
            )

    # ------------------------------------------------------------------ 4. CommandDispatcher integration
    def test_command_dispatcher_integration(self) -> None:
        # 1. harness.box.prepare via CommandDispatcher as agent_alpha
        prep = self.dispatcher.dispatch(
            "harness.box.prepare",
            {
                "harness_id": "oc_disp",
                "kind": "openclaw",
                "box_id": "box_alpha",
                "model_spec": "openai:gpt-4o-mini",
                "gateway_socket_path": str(self.gateway_socket),
                "gateway_token": self.gateway_token,
            },
            agent_id="agent_alpha",
        )
        self.assertTrue(prep.ok, f"harness.box.prepare failed: {prep.error}")
        self.assertEqual(
            prep.data["box_config_path"],
            "/work/.aios-harness/oc_disp/.openclaw/openclaw.json",
        )

        # Write a Hermes skill & OpenClaw memory file inside box_alpha
        mem_dir = self.work_alpha / "memory"
        mem_dir.mkdir(parents=True, exist_ok=True)
        (mem_dir / "MEMORY.md").write_text(
            "# Dispatcher Memory\n\nHyperionRelay endpoint runs on unix socket.\n",
            encoding="utf-8",
        )

        # 2. harness.box.sync_memory via CommandDispatcher
        synced = self.dispatcher.dispatch(
            "harness.box.sync_memory",
            {
                "box_id": "box_alpha",
                "harness_id": "oc_disp",
                "workspace_subdir": "memory",
            },
            agent_id="agent_alpha",
        )
        self.assertTrue(synced.ok, f"harness.box.sync_memory failed: {synced.error}")
        self.assertEqual(synced.data["space"], "agent-agent_alpha")
        self.assertEqual(synced.data["mirrored"], 1)

        # Verify searchable via brain.search through CommandDispatcher
        search_alpha = self.dispatcher.dispatch(
            "brain.search",
            {"query": "HyperionRelay"},
            agent_id="agent_alpha",
        )
        self.assertTrue(search_alpha.ok)
        self.assertGreaterEqual(len(search_alpha.data["results"]), 1)

        search_beta = self.dispatcher.dispatch(
            "brain.search",
            {"query": "HyperionRelay"},
            agent_id="agent_beta",
        )
        self.assertTrue(search_beta.ok)
        self.assertEqual(search_beta.data["results"], [])

        # 3. harness.box.export_brain via CommandDispatcher
        exported = self.dispatcher.dispatch(
            "harness.box.export_brain",
            {
                "box_id": "box_alpha",
                "harness_id": "oc_disp",
                "target_subdir": "brain-export",
            },
            agent_id="agent_alpha",
        )
        self.assertTrue(exported.ok, f"harness.box.export_brain failed: {exported.error}")
        self.assertTrue(exported.data["read_only"])
        self.assertGreaterEqual(exported.data["exported"], 1)

        # 4. Cross-tenant denial: agent_beta cannot prepare/sync/export on agent_alpha's box
        denied = self.dispatcher.dispatch(
            "harness.box.prepare",
            {
                "harness_id": "hijack",
                "kind": "hermes",
                "box_id": "box_alpha",
                "gateway_token": self.gateway_token,
            },
            agent_id="agent_beta",
        )
        self.assertFalse(denied.ok)
        self.assertEqual(denied.error.code, "ERR_POLICY_DENIED")

        denied_sync = self.dispatcher.dispatch(
            "harness.box.sync_memory",
            {
                "box_id": "box_alpha",
                "harness_id": "oc_disp",
                "workspace_subdir": "memory",
            },
            agent_id="agent_beta",
        )
        self.assertFalse(denied_sync.ok)
        self.assertEqual(denied_sync.error.code, "ERR_POLICY_DENIED")

        denied_export = self.dispatcher.dispatch(
            "harness.box.export_brain",
            {
                "box_id": "box_alpha",
                "harness_id": "oc_disp",
                "target_subdir": "brain-export",
            },
            agent_id="agent_beta",
        )
        self.assertFalse(denied_export.ok)
        self.assertEqual(denied_export.error.code, "ERR_POLICY_DENIED")

    # ------------------------------------------------------------------ 5. Wave C audit regressions
    def test_prepare_command_spec_redacts_gateway_token(self) -> None:
        spec = self.ctx.registry.get("harness.box.prepare")
        self.assertIsNotNone(spec)
        assert spec is not None
        self.assertIn("gateway_token", spec.redact_fields)

    def test_gateway_token_prefix_enforced(self) -> None:
        with self.assertRaises(UsageError):
            self.bridge.prepare_harness_box(
                harness_id="bad_prefix",
                kind="hermes",
                agent_id="agent_alpha",
                box_id="box_alpha",
                model_spec="default",
                gateway_socket_path=self.gateway_socket,
                gateway_token="not_a_box_scoped_token_123456",
            )

    def test_sensitive_env_suffix_scanning_and_gateway_token_exclusion(self) -> None:
        custom_env = {
            "CUSTOM_SERVICE_API_KEY": "custom_api_key_value_99887766",
            "WEBHOOK_SIGNING_SECRET": "webhook_secret_value_55443322",
            "INTERNAL_AUTH_TOKEN": "internal_token_value_11223344",
            "KEYSTORE_PASSPHRASE": "keystore_passphrase_value_6677",
            "AIOS_BOX_GATEWAY_TOKEN": self.gateway_token,
        }
        with patch.dict(os.environ, custom_env, clear=False):
            for key in (
                "CUSTOM_SERVICE_API_KEY",
                "WEBHOOK_SIGNING_SECRET",
                "INTERNAL_AUTH_TOKEN",
                "KEYSTORE_PASSPHRASE",
            ):
                findings = scan_for_secrets(f"leaked={custom_env[key]}")
                self.assertIn("host_env_secret_leak", findings, f"Expected {key} to be flagged")

            # AIOS_BOX_GATEWAY_TOKEN is explicitly excluded from host secret scanning
            gw_findings = scan_for_secrets(f"AIOS_BOX_GATEWAY_TOKEN={self.gateway_token}")
            self.assertEqual(gw_findings, [])

    def test_resolve_bridge_checks_ctx_harness_box(self) -> None:
        from types import SimpleNamespace
        from aios.harnesses.box_bridge import _resolve_bridge

        fake_ctx = SimpleNamespace(harness_box=self.bridge)
        self.assertIs(_resolve_bridge(fake_ctx), self.bridge)

    def test_root_cross_tenant_box_agent_mismatch_guard(self) -> None:
        # box_alpha belongs to agent_alpha; root passing agent_id='agent_beta' must be denied by default
        with self.assertRaises(PolicyDeniedError):
            self.bridge.prepare_harness_box(
                harness_id="cross_1",
                kind="hermes",
                agent_id="agent_beta",
                box_id="box_alpha",
                gateway_socket_path=self.gateway_socket,
                gateway_token=self.gateway_token,
                caller_agent="root",
            )
        with self.assertRaises(PolicyDeniedError):
            self.bridge.mirror_workspace_to_brain(
                agent_id="agent_beta",
                box_id="box_alpha",
                harness_id="cross_1",
                caller_agent="root",
            )
        with self.assertRaises(PolicyDeniedError):
            self.bridge.sync_brain_to_workspace(
                agent_id="agent_beta",
                box_id="box_alpha",
                harness_id="cross_1",
                caller_agent="root",
            )

        # Explicit opt-in with allow_cross_tenant=True succeeds for root
        res = self.bridge.prepare_harness_box(
            harness_id="cross_ok",
            kind="hermes",
            agent_id="agent_beta",
            box_id="box_alpha",
            gateway_socket_path=self.gateway_socket,
            gateway_token=self.gateway_token,
            caller_agent="root",
            allow_cross_tenant=True,
        )
        self.assertEqual(res["box_id"], "box_alpha")
        self.assertEqual(res["agent_id"], "agent_beta")

    def test_mirror_workspace_rejects_symlinks_and_skip_walk_dirs(self) -> None:
        # Prepare a harness box to create /work/.aios-harness/sym_guard/.env
        prep = self.bridge.prepare_harness_box(
            harness_id="sym_guard",
            kind="hermes",
            agent_id="agent_alpha",
            box_id="box_alpha",
            gateway_socket_path=self.gateway_socket,
            gateway_token=self.gateway_token,
        )
        env_file = Path(prep["env_path"])
        self.assertTrue(env_file.is_file())

        notes_dir = self.work_alpha / "notes"
        notes_dir.mkdir(parents=True, exist_ok=True)
        real_md = notes_dir / "real.md"
        real_md.write_text("# Legit Note\n\nSafe workspace content.\n", encoding="utf-8")

        # 1. Symlink with .md extension pointing into .aios-harness/.env
        leak_symlink = notes_dir / "leak.md"
        leak_symlink.symlink_to(env_file)

        # 2. Symlink with .md extension pointing to another .md file
        md_symlink = notes_dir / "alias.md"
        md_symlink.symlink_to(real_md)

        # 3. Real .md file inside .aios-harness/ (a _SKIP_WALK_DIRS directory)
        hidden_md = env_file.parent / "secret.md"
        hidden_md.write_text("# Hidden\n\nShould never be mirrored.\n", encoding="utf-8")

        res = self.bridge.mirror_workspace_to_brain(
            agent_id="agent_alpha",
            box_id="box_alpha",
            harness_id="sym_guard",
            workspace_subdir="notes",
        )
        self.assertEqual(res["mirrored"], 1)
        self.assertEqual(res["mirrored_files"], ["notes/real.md"])

        # Direct single-file symlink subdir must also be skipped
        res_single = self.bridge.mirror_workspace_to_brain(
            agent_id="agent_alpha",
            box_id="box_alpha",
            harness_id="sym_guard",
            workspace_subdir="notes/leak.md",
        )
        self.assertEqual(res_single["mirrored"], 0)

        # Direct subdir inside _SKIP_WALK_DIRS must also be skipped
        res_skip_dir = self.bridge.mirror_workspace_to_brain(
            agent_id="agent_alpha",
            box_id="box_alpha",
            harness_id="sym_guard",
            workspace_subdir=".aios-harness/sym_guard",
        )
        self.assertEqual(res_skip_dir["mirrored"], 0)


if __name__ == "__main__":
    unittest.main()
