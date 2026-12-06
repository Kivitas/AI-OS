# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Phase P6A tests: Harnesses, MCP catalog, KVM probe, Multi-User RBAC, Observability & Costs."""

from __future__ import annotations

import json
import os
import tempfile
import tomllib
import unittest
from pathlib import Path

from click.testing import CliRunner

from aios.box.microvm_backend import probe_kvm_capabilities
from aios.cli.main import cli
from aios.core.config import AIOSConfig
from aios.core.costs import cost_summary
from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError
from aios.core.models import utc_now_iso
from aios.core.observability import _escape_prom_label, export_otlp_traces, render_prometheus_metrics
from aios.harnesses import AiderAdapter, ClaudeCodeAdapter, CodexAdapter, HarnessProfile
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.mcp.client_manager import MCP_SERVER_PRESETS


class TestP6AHarnessesAndMCPCatalog(unittest.TestCase):
    def test_claude_code_codex_and_aider_adapters(self) -> None:
        orig_openai = os.environ.get("OPENAI_API_KEY")
        orig_anthropic = os.environ.get("ANTHROPIC_API_KEY")
        os.environ["OPENAI_API_KEY"] = "sk-raw-secret-never-leak"
        os.environ["ANTHROPIC_API_KEY"] = "sk-ant-raw-secret-never-leak"
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                # 1. Claude Code
                cc_dir = root / "claude_cfg"
                cc_profile = HarnessProfile(
                    harness_id="cc1",
                    kind="claude_code",
                    name="Claude Code",
                    agent_id="cc1",
                    agent_token="aios_ag_token_cc1",
                    config_dir=cc_dir,
                    gateway_url="http://127.0.0.1:8765/v1",
                    mcp_url="http://127.0.0.1:8765/mcp",
                    model_spec="anthropic:claude-sonnet-4",
                )
                cc = ClaudeCodeAdapter()
                cc_cfg = cc.generate_config(cc_profile)
                self.assertTrue(Path(cc_cfg["config_path"]).is_file())
                mcp_json = json.loads((cc_dir / "mcp_config.json").read_text(encoding="utf-8"))
                self.assertIn("aios", mcp_json["mcpServers"])
                self.assertIn("aios_http", mcp_json["mcpServers"])
                cc_spec = cc.build_launch_spec(cc_profile, task_prompt="--dangerously-skip-permissions")
                self.assertEqual(cc_spec.cmd[-3:], ["-p", "--", "--dangerously-skip-permissions"])
                self.assertEqual(cc_spec.env["ANTHROPIC_API_KEY"], "aios_ag_token_cc1")
                self.assertNotIn("sk-ant-raw-secret", json.dumps(cc_spec.env))

                # 2. Codex
                cx_dir = root / "codex_cfg"
                cx_profile = HarnessProfile(
                    harness_id="cx1",
                    kind="codex",
                    name="Codex",
                    agent_id="cx1",
                    agent_token="aios_ag_token_cx1",
                    config_dir=cx_dir,
                    gateway_url="http://127.0.0.1:8765/v1",
                    mcp_url="http://127.0.0.1:8765/mcp",
                    model_spec="openai:o4-mini",
                )
                cx = CodexAdapter()
                cx_cfg = cx.generate_config(cx_profile)
                toml_data = tomllib.loads(Path(cx_cfg["config_path"]).read_text(encoding="utf-8"))
                self.assertEqual(toml_data["model"], "openai:o4-mini")
                self.assertEqual(toml_data["model_providers"]["aios"]["base_url"], "http://127.0.0.1:8765/v1")
                cx_spec = cx.build_launch_spec(cx_profile, task_prompt="--full-auto")
                self.assertEqual(cx_spec.cmd[-2:], ["--", "--full-auto"])
                self.assertEqual(cx_spec.env["OPENAI_API_KEY"], "aios_ag_token_cx1")

                # 3. Aider
                ai_dir = root / "aider_cfg"
                ai_profile = HarnessProfile(
                    harness_id="aider1",
                    kind="aider",
                    name="Aider",
                    agent_id="aider1",
                    agent_token="aios_ag_token_aider1",
                    config_dir=ai_dir,
                    gateway_url="http://127.0.0.1:8765/v1",
                    mcp_url="http://127.0.0.1:8765/mcp",
                    model_spec="openai/gpt-4o-mini",
                )
                aider = AiderAdapter()
                det = aider.detect()
                self.assertEqual(det["kind"], "aider")
                self.assertIn("aider-chat", det["install_instructions"])
                ai_cfg = aider.generate_config(ai_profile)
                conf_text = Path(ai_cfg["config_path"]).read_text(encoding="utf-8")
                self.assertIn("http://127.0.0.1:8765/v1", conf_text)
                self.assertIn("aios_ag_token_aider1", conf_text)
                self.assertTrue((ai_dir / "mcp_config.json").is_file())
                ai_spec = aider.build_launch_spec(ai_profile, task_prompt="--shell-cmd-injection")
                self.assertEqual(ai_spec.cmd[-1], "--message=--shell-cmd-injection")
                self.assertEqual(ai_spec.env["OPENAI_API_BASE"], "http://127.0.0.1:8765/v1")
                self.assertEqual(ai_spec.env["OPENAI_API_KEY"], "aios_ag_token_aider1")
                self.assertNotIn("sk-raw-secret", json.dumps(ai_spec.env))

                # 4. Manager registration of aider harness
                cfg = AIOSConfig(home_dir=root / "aios_home")
                ctx = build_kernel(cfg, enable_browser=False)
                try:
                    added = ctx.harnesses.add_harness(
                        harness_id="aider_main",
                        kind="aider",
                        model_spec="openai/gpt-4o-mini",
                        gateway_url="http://127.0.0.1:8765/v1",
                    )
                    self.assertEqual(added["kind"], "aider")
                    self.assertTrue((Path(added["config_dir"]) / ".aider.conf.yml").is_file())
                finally:
                    ctx.close()
        finally:
            if orig_openai is None:
                os.environ.pop("OPENAI_API_KEY", None)
            else:
                os.environ["OPENAI_API_KEY"] = orig_openai
            if orig_anthropic is None:
                os.environ.pop("ANTHROPIC_API_KEY", None)
            else:
                os.environ["ANTHROPIC_API_KEY"] = orig_anthropic

    def test_curated_mcp_catalog(self) -> None:
        required_servers = {
            "filesystem",
            "git",
            "github",
            "postgres",
            "sqlite",
            "fetch",
            "obsidian",
            "brave-search",
            "memory",
            "puppeteer",
        }
        self.assertTrue(required_servers.issubset(set(MCP_SERVER_PRESETS.keys())))

        shell_metachars = set(";|&$`")
        for name in required_servers:
            entry = MCP_SERVER_PRESETS[name]
            self.assertIn("description", entry)
            self.assertIn("category", entry)
            self.assertIn("command_template", entry)
            self.assertIsInstance(entry["command_template"], list)
            self.assertTrue(len(entry["command_template"]) >= 1)
            for token in entry["command_template"]:
                self.assertFalse(any(ch in token for ch in shell_metachars), f"Unsafe token in {name}: {token}")
            self.assertIn("required_env", entry)
            self.assertIn("schema_metadata", entry)
            meta = entry["schema_metadata"]
            self.assertIsInstance(meta.get("capabilities"), list)
            self.assertIn("read_only_default", meta)
            self.assertIn("requires_network", meta)

        # Verify env hints on servers that need credentials
        self.assertIn("GITHUB_PERSONAL_ACCESS_TOKEN", MCP_SERVER_PRESETS["github"]["env_keys"])
        self.assertIn("OBSIDIAN_API_KEY", MCP_SERVER_PRESETS["obsidian"]["env_keys"])
        self.assertIn("BRAVE_API_KEY", MCP_SERVER_PRESETS["brave-search"]["env_keys"])

        # Verify mcpclient.presets kernel command returns expanded catalog
        with tempfile.TemporaryDirectory() as td:
            cfg = AIOSConfig(home_dir=Path(td) / "aios_home")
            ctx = build_kernel(cfg, enable_browser=False)
            try:
                disp = CommandDispatcher(ctx)
                res = disp.dispatch("mcpclient.presets", {}, agent_id="root")
                self.assertTrue(res.ok)
                names = {p["name"] for p in res.data["presets"]}
                self.assertTrue(required_servers.issubset(names))
            finally:
                ctx.close()


class TestP6AMicroVMKvmProbe(unittest.TestCase):
    def test_probe_kvm_missing_warn_and_ready_states(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Case 1: /dev/kvm missing -> info, not ready
            res_missing = probe_kvm_capabilities(
                home_dir=root / "home1",
                kvm_device=root / "nonexistent_kvm",
                which_fn=lambda _b: None,
            )
            self.assertEqual(res_missing["status"], "info")
            self.assertFalse(res_missing["ready"])
            self.assertFalse(res_missing["kvm"]["exists"])
            self.assertTrue(len(res_missing["recommendations"]) >= 1)

            # Case 2: /dev/kvm exists & R/W, but no hypervisor/assets -> warn
            fake_kvm = root / "fake_kvm"
            fake_kvm.write_text("", encoding="utf-8")
            res_warn = probe_kvm_capabilities(
                home_dir=root / "home2",
                kvm_device=fake_kvm,
                which_fn=lambda b: "/usr/bin/qemu-system-x86_64" if b == "qemu-system-x86_64" else None,
                access_fn=lambda _p, _m: True,
            )
            self.assertEqual(res_warn["status"], "warn")
            self.assertFalse(res_warn["ready"])
            self.assertTrue(res_warn["kvm"]["rw_ready"])
            self.assertEqual(res_warn["hypervisors"]["preferred"], "qemu-system-x86_64")
            self.assertFalse(res_warn["assets"]["ready"])

            # Case 3: /dev/kvm R/W + firecracker + kernel & rootfs present -> ok
            home3 = root / "home3"
            assets_dir = home3 / "microvm"
            assets_dir.mkdir(parents=True, exist_ok=True)
            (assets_dir / "vmlinux").write_bytes(b"kernel")
            (assets_dir / "rootfs.ext4").write_bytes(b"rootfs")
            res_ok = probe_kvm_capabilities(
                home_dir=home3,
                kvm_device=fake_kvm,
                which_fn=lambda b: "/usr/bin/firecracker" if b == "firecracker" else None,
                access_fn=lambda _p, _m: True,
            )
            self.assertEqual(res_ok["status"], "ok")
            self.assertTrue(res_ok["ready"])
            self.assertTrue(res_ok["assets"]["ready"])
            self.assertEqual(res_ok["recommendations"], [])

    def test_doctor_cli_includes_microvm_kvm_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = str(Path(td) / "aios_home")
            runner = CliRunner()
            res = runner.invoke(cli, ["--home", home, "--json", "doctor"])
            self.assertEqual(res.exit_code, 0, res.output)
            payload = json.loads(res.output)
            self.assertTrue(payload["ok"])
            checks = {c["name"]: c for c in payload["data"]["checks"]}
            self.assertIn("microvm_kvm", checks)
            self.assertTrue(checks["microvm_kvm"]["ok"])
            self.assertIn(checks["microvm_kvm"]["status"], {"ok", "warn", "info"})


class TestP6AMultiUserRBAC(unittest.TestCase):
    def test_rbac_lifecycle_tenant_isolation_and_anti_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = AIOSConfig(home_dir=Path(td) / "aios_home")
            ctx = build_kernel(cfg, enable_browser=False)
            try:
                rbac = ctx.rbac
                # Built-in roles present
                role_names = {r["role_name"] for r in rbac.list_roles()}
                self.assertTrue({"admin", "operator", "developer", "viewer"}.issubset(role_names))

                # Cannot overwrite built-in role
                with self.assertRaises(ConflictError):
                    rbac.create_role("admin", ["*"])

                # Create users in separate tenants
                rbac.create_user("alice", tenant_id="acme", roles=["developer"])
                rbac.create_user("bob", tenant_id="globex", roles=["admin"])
                rbac.create_user("carol", tenant_id="acme", roles=["viewer"])

                # Developer allowed box.exec in own tenant, denied rbac.manage
                auth_ok = rbac.authorize("alice", "box.exec", tenant_id="acme")
                self.assertTrue(auth_ok["allowed"])
                self.assertEqual(auth_ok["matched_role"], "developer")

                auth_denied = rbac.authorize("alice", "rbac.manage", tenant_id="acme")
                self.assertFalse(auth_denied["allowed"])
                self.assertEqual(auth_denied["reason"], "permission_denied")

                # Strict tenant isolation: bob (admin in globex) denied in acme
                cross_tenant = rbac.authorize("bob", "box.exec", tenant_id="acme")
                self.assertFalse(cross_tenant["allowed"])
                self.assertEqual(cross_tenant["reason"], "tenant_mismatch")

                # Cross-tenant role binding denied even for root
                with self.assertRaises(PolicyDeniedError):
                    rbac.assign_role("alice", "developer", tenant_id="globex", caller="root")

                # Custom resource-scoped role in tenant acme
                rbac.create_role(
                    "box_runner",
                    permissions=["box.exec:box-prod-*"],
                    description="Execute only in prod boxes",
                    tenant_id="acme",
                    caller="root",
                )
                # Cannot assign acme-scoped role to globex user
                with self.assertRaises(PolicyDeniedError):
                    rbac.assign_role("bob", "box_runner", tenant_id="globex", caller="root")

                rbac.assign_role("carol", "box_runner", tenant_id="acme", caller="root")
                self.assertTrue(
                    rbac.authorize("carol", "box.exec", tenant_id="acme", resource="box-prod-1")["allowed"]
                )
                self.assertFalse(
                    rbac.authorize("carol", "box.exec", tenant_id="acme", resource="box-dev-1")["allowed"]
                )

                # Privilege escalation denial: alice (developer) cannot assign admin or create wildcard role
                with self.assertRaises(PolicyDeniedError):
                    rbac.assign_role("alice", "admin", tenant_id="acme", caller="alice")
                with self.assertRaises(PolicyDeniedError):
                    rbac.create_role("super_dev", ["*"], tenant_id="acme", caller="alice")

                # Audit log captured decisions
                audits = rbac.audit_entries(limit=50)
                self.assertTrue(len(audits) >= 5)
                self.assertTrue(any(a["reason"] == "tenant_mismatch" for a in audits))

                # Kernel command dispatch + non-root gating
                disp = CommandDispatcher(ctx)
                res_ls = disp.dispatch("rbac.role.ls", {}, agent_id="root")
                self.assertTrue(res_ls.ok)
                self.assertGreaterEqual(res_ls.data["count"], 5)

                res_chk = disp.dispatch(
                    "rbac.check",
                    {"user_id": "alice", "permission": "brain.search", "tenant_id": "acme"},
                    agent_id="root",
                )
                self.assertTrue(res_chk.ok)
                self.assertTrue(res_chk.data["allowed"])

                # Unprivileged agent blocked from rbac.user.create
                ctx.agents.register("lowpriv", "Low Priv")
                res_deny = disp.dispatch(
                    "rbac.user.create",
                    {"user_id": "eve", "tenant_id": "acme"},
                    agent_id="lowpriv",
                )
                self.assertFalse(res_deny.ok)
            finally:
                ctx.close()

    def test_rbac_cli_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = str(Path(td) / "aios_home")
            runner = CliRunner()

            r1 = runner.invoke(
                cli, ["--home", home, "--json", "rbac", "user", "create", "u1", "--tenant", "t1", "--role", "viewer"]
            )
            self.assertEqual(r1.exit_code, 0, r1.output)
            self.assertEqual(json.loads(r1.output)["data"]["user_id"], "u1")

            r2 = runner.invoke(
                cli,
                ["--home", home, "--json", "rbac", "role", "create", "auditor", "-p", "trace.*", "-p", "cost.summary"],
            )
            self.assertEqual(r2.exit_code, 0, r2.output)
            self.assertEqual(json.loads(r2.output)["data"]["role_name"], "auditor")

            r3 = runner.invoke(cli, ["--home", home, "--json", "rbac", "role", "assign", "u1", "auditor"])
            self.assertEqual(r3.exit_code, 0, r3.output)

            r4 = runner.invoke(
                cli, ["--home", home, "--json", "rbac", "check", "u1", "trace.list", "--tenant", "t1"]
            )
            self.assertEqual(r4.exit_code, 0, r4.output)
            self.assertTrue(json.loads(r4.output)["data"]["allowed"])

            r5 = runner.invoke(cli, ["--home", home, "--json", "rbac", "user", "ls", "--tenant", "t1"])
            self.assertEqual(r5.exit_code, 0, r5.output)
            self.assertEqual(json.loads(r5.output)["data"]["count"], 1)

    def test_rbac_security_audit_remediations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = AIOSConfig(home_dir=Path(td) / "aios_home")
            ctx = build_kernel(cfg, enable_browser=False)
            try:
                rbac = ctx.rbac
                # Finding 7b: rbac.check required_capability aligned with BUILTIN_ROLES
                chk_spec = ctx.registry.get("rbac.check")
                self.assertIsNotNone(chk_spec)
                self.assertEqual(chk_spec.required_capability, "rbac.check")

                # Seed tenants, users, and tenant-scoped roles
                rbac.create_user("acme_admin", tenant_id="acme", roles=["admin"])
                rbac.create_user("alice", tenant_id="acme", roles=["developer"])
                rbac.create_user("bob", tenant_id="globex", roles=["admin"])
                rbac.create_role("acme_only", permissions=["box.list"], tenant_id="acme", caller="root")
                rbac.create_role("globex_only", permissions=["box.list"], tenant_id="globex", caller="root")

                # Finding 3: non-root list_users / list_roles / authorize tenant clamping & cross-tenant rejection
                acme_users = rbac.list_users(caller="alice")
                self.assertEqual({u["user_id"] for u in acme_users}, {"acme_admin", "alice"})
                with self.assertRaises(PolicyDeniedError):
                    rbac.list_users(tenant_id="globex", caller="alice")

                acme_roles = {r["role_name"] for r in rbac.list_roles(caller="alice")}
                self.assertIn("acme_only", acme_roles)
                self.assertNotIn("globex_only", acme_roles)
                with self.assertRaises(PolicyDeniedError):
                    rbac.list_roles(tenant_id="globex", caller="alice")

                with self.assertRaises(PolicyDeniedError):
                    rbac.authorize("bob", "box.exec", caller="alice")
                with self.assertRaises(PolicyDeniedError):
                    rbac.authorize("alice", "box.exec", tenant_id="globex", caller="alice")

                # Verify dispatcher propagates caller into rbac.user.ls, rbac.role.ls, rbac.check
                ctx.agents.register("alice", "Alice")
                disp = CommandDispatcher(ctx)
                self.assertTrue(
                    disp.dispatch(
                        "policy.set",
                        {"agent_id": "alice", "capabilities": ["rbac.read", "rbac.check"]},
                        agent_id="root",
                    ).ok
                )

                res_u_ok = disp.dispatch("rbac.user.ls", {}, agent_id="alice")
                self.assertTrue(res_u_ok.ok)
                self.assertEqual({u["user_id"] for u in res_u_ok.data["users"]}, {"acme_admin", "alice"})

                res_u_deny = disp.dispatch("rbac.user.ls", {"tenant_id": "globex"}, agent_id="alice")
                self.assertFalse(res_u_deny.ok)

                res_r_ok = disp.dispatch("rbac.role.ls", {}, agent_id="alice")
                self.assertTrue(res_r_ok.ok)
                self.assertNotIn("globex_only", {r["role_name"] for r in res_r_ok.data["roles"]})

                res_c_deny = disp.dispatch(
                    "rbac.check",
                    {"user_id": "bob", "permission": "box.exec"},
                    agent_id="alice",
                )
                self.assertFalse(res_c_deny.ok)

                # Finding 5: assign_role authorizes caller BEFORE looking up target user/role
                # and does not disclose cross-tenant IDs in error messages
                with self.assertRaises(PolicyDeniedError):
                    rbac.assign_role("does_not_exist", "admin", caller="alice")

                with self.assertRaises(PolicyDeniedError) as cm:
                    rbac.assign_role("bob", "developer", caller="acme_admin")
                self.assertNotIn("globex", cm.exception.message)
                self.assertNotIn("globex", json.dumps(cm.exception.details))

                # Finding 7a: create_user with failing initial role is atomic (no orphan user)
                with self.assertRaises(NotFoundError):
                    rbac.create_user("orphan_u", tenant_id="acme", roles=["nonexistent_role"])
                with self.assertRaises(NotFoundError):
                    rbac.get_user("orphan_u")
            finally:
                ctx.close()


class TestP6AObservabilityAndCosts(unittest.TestCase):
    def test_prometheus_metrics_and_otlp_traces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = AIOSConfig(home_dir=Path(td) / "aios_home")
            ctx = build_kernel(cfg, enable_browser=False)
            try:
                disp = CommandDispatcher(ctx)
                # Generate real commands, traces, events, brain notes, and llm_usage rows
                r = disp.dispatch("system.status", {}, agent_id="root")
                self.assertTrue(r.ok)
                if ctx.bus is not None:
                    ctx.bus.publish(topic="p6a.test", agent_id="root", payload={"hello": "world"})
                now = utc_now_iso()
                ctx.store.execute(
                    """
                    INSERT INTO llm_usage (
                        ts, agent_id, provider_id, model_id, tokens_in, tokens_out, cost_usd, latency_ms, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ok')
                    """,
                    (now, "agent_a", "openai", "gpt-4o-mini", 1200, 300, 0.015, 120.0),
                )
                ctx.store.execute(
                    """
                    INSERT INTO llm_usage (
                        ts, agent_id, provider_id, model_id, tokens_in, tokens_out, cost_usd, latency_ms, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ok')
                    """,
                    (now, "agent_b", "anthropic", "claude-sonnet-4", 2000, 500, 0.045, 250.0),
                )

                prom = render_prometheus_metrics(ctx)
                for metric_name in (
                    "aios_commands_total",
                    "aios_events_total",
                    "aios_boxes_active",
                    "aios_brain_notes_total",
                    "aios_provider_spend_usd_total",
                    "aios_provider_tokens_total",
                ):
                    self.assertIn(metric_name, prom)
                self.assertIn('aios_commands_total{command="system.status",status="ok"} 1', prom)
                self.assertIn('aios_events_total{topic="p6a.test"} 1', prom)
                self.assertIn('aios_provider_spend_usd_total{provider="openai"} 0.01500000', prom)
                self.assertIn('aios_provider_tokens_total{provider="anthropic",direction="in"} 2000', prom)
                self.assertIn('aios_provider_tokens_total{provider="anthropic",direction="out"} 500', prom)

                otlp = export_otlp_traces(ctx, limit=50)
                self.assertIn("resourceSpans", otlp)
                self.assertEqual(len(otlp["resourceSpans"]), 1)
                scope_spans = otlp["resourceSpans"][0]["scopeSpans"]
                scopes_by_name = {s["scope"]["name"]: s["spans"] for s in scope_spans}
                self.assertIn("aios.kernel.tracing", scopes_by_name)
                self.assertGreaterEqual(len(scopes_by_name["aios.kernel.tracing"]), 1)
                span0 = scopes_by_name["aios.kernel.tracing"][0]
                self.assertEqual(len(span0["traceId"]), 32)
                self.assertEqual(len(span0["spanId"]), 16)
                self.assertIn("aios.kernel.bus", scopes_by_name)
                self.assertTrue(any(s["name"] == "event:p6a.test" for s in scopes_by_name["aios.kernel.bus"]))
            finally:
                ctx.close()

    def test_cost_summary_aggregation_and_cli_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "aios_home"
            cfg = AIOSConfig(home_dir=home)
            ctx = build_kernel(cfg, enable_browser=False)
            try:
                now = utc_now_iso()
                ctx.store.execute(
                    """
                    INSERT INTO llm_usage (
                        ts, agent_id, provider_id, model_id, tokens_in, tokens_out, cost_usd, latency_ms, status
                    ) VALUES
                        (?, 'agent_alpha', 'openai', 'gpt-4o-mini', 1000, 500, 0.25, 100.0, 'ok'),
                        (?, 'agent_alpha', 'openai', 'gpt-4o', 2000, 1000, 0.75, 200.0, 'ok'),
                        (?, 'agent_beta', 'anthropic', 'claude-sonnet-4', 3000, 1000, 1.00, 300.0, 'ok')
                    """,
                    (now, now, now),
                )
                ctx.store.execute(
                    """
                    INSERT INTO budgets (
                        scope_type, scope_id, max_usd_day, max_usd_total,
                        max_tokens_day, max_tokens_total, hard_stop, updated_at
                    ) VALUES ('agent', 'agent_alpha', 2.0, 10.0, 50000, 500000, 1, ?)
                    """,
                    (now,),
                )

                by_prov = cost_summary(ctx, days=30, group_by="provider")
                self.assertEqual(by_prov["totals"]["calls"], 3)
                self.assertEqual(by_prov["totals"]["total_tokens"], 8500)
                self.assertAlmostEqual(by_prov["totals"]["cost_usd"], 2.0, places=6)
                self.assertEqual(len(by_prov["breakdown"]), 2)
                self.assertEqual(by_prov["top_spenders"][0]["agent_id"], "agent_alpha")
                self.assertEqual(len(by_prov["budgets"]), 1)
                self.assertAlmostEqual(by_prov["budgets"][0]["usd_day_utilization_pct"], 50.0, places=2)

                by_model = cost_summary(ctx, days=30, group_by="model")
                self.assertEqual({b["key"] for b in by_model["breakdown"]}, {"gpt-4o-mini", "gpt-4o", "claude-sonnet-4"})

                by_agent = cost_summary(ctx, days=30, group_by="agent")
                self.assertEqual({b["key"] for b in by_agent["breakdown"]}, {"agent_alpha", "agent_beta"})

                by_day = cost_summary(ctx, days=30, group_by="day")
                self.assertEqual(len(by_day["breakdown"]), 1)

                # Kernel command parity
                disp = CommandDispatcher(ctx)
                kres = disp.dispatch("cost.summary", {"days": 7, "group_by": "agent"}, agent_id="root")
                self.assertTrue(kres.ok)
                self.assertEqual(kres.data["totals"]["calls"], 3)
            finally:
                ctx.close()

            # CLI parity
            runner = CliRunner()
            cli_res = runner.invoke(
                cli,
                ["--home", str(home), "--json", "cost", "summary", "--days", "30", "--group-by", "provider"],
            )
            self.assertEqual(cli_res.exit_code, 0, cli_res.output)
            parsed = json.loads(cli_res.output)
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["data"]["totals"]["calls"], 3)
            self.assertAlmostEqual(parsed["data"]["totals"]["cost_usd"], 2.0, places=6)

    def test_observability_and_cost_security_remediations(self) -> None:
        # Finding 6: _escape_prom_label escapes carriage returns
        self.assertEqual(_escape_prom_label('a\rb\nc"d\\e'), 'a\\rb\\nc\\"d\\\\e')

        with tempfile.TemporaryDirectory() as td:
            cfg = AIOSConfig(home_dir=Path(td) / "aios_home")
            ctx = build_kernel(cfg, enable_browser=False)
            try:
                disp = CommandDispatcher(ctx)
                ctx.agents.register("agent_alpha", "Alpha")
                ctx.agents.register("agent_beta", "Beta")
                self.assertTrue(
                    disp.dispatch(
                        "policy.set",
                        {
                            "agent_id": "agent_alpha",
                            "capabilities": ["usage.read", "system.status", "trace.read"],
                            "allowed_bus_topics": ["agent_alpha.*"],
                        },
                        agent_id="root",
                    ).ok
                )
                self.assertTrue(
                    disp.dispatch(
                        "policy.set",
                        {
                            "agent_id": "agent_beta",
                            "capabilities": ["usage.read", "system.status"],
                        },
                        agent_id="root",
                    ).ok
                )

                # Seed spans and bus events for root, agent_alpha, and agent_beta
                self.assertTrue(disp.dispatch("system.status", {}, agent_id="root").ok)
                self.assertTrue(disp.dispatch("system.status", {}, agent_id="agent_alpha").ok)
                self.assertTrue(disp.dispatch("system.status", {}, agent_id="agent_beta").ok)

                if ctx.bus is not None:
                    ctx.bus.publish(topic="agent_alpha.ok", agent_id="agent_alpha", payload={"ok": True})
                    ctx.bus.publish(topic="secret.internal", agent_id="agent_alpha", payload={"secret": 1})
                    ctx.bus.publish(topic="agent_beta.priv", agent_id="agent_beta", payload={"secret": 2})

                # Finding 2: export_otlp_traces filters by agent_id, enforces check_bus_topic, omits home_dir
                otlp_alpha = export_otlp_traces(ctx, limit=50, agent_id="agent_alpha", include_host_paths=False)
                res_attrs = {
                    a["key"]: a["value"] for a in otlp_alpha["resourceSpans"][0]["resource"]["attributes"]
                }
                self.assertNotIn("aios.home_dir", res_attrs)

                scopes = {
                    s["scope"]["name"]: s["spans"] for s in otlp_alpha["resourceSpans"][0]["scopeSpans"]
                }
                trace_spans = scopes.get("aios.kernel.tracing", [])
                self.assertGreaterEqual(len(trace_spans), 1)
                for sp in trace_spans:
                    sp_attrs = {a["key"]: a["value"].get("stringValue") for a in sp["attributes"]}
                    self.assertEqual(sp_attrs.get("aios.agent_id"), "agent_alpha")

                bus_spans = scopes.get("aios.kernel.bus", [])
                bus_names = {sp["name"] for sp in bus_spans}
                self.assertIn("event:agent_alpha.ok", bus_names)
                self.assertNotIn("event:secret.internal", bus_names)
                self.assertNotIn("event:agent_beta.priv", bus_names)

                # Root OTLP export includes aios.home_dir
                otlp_root = export_otlp_traces(ctx, limit=50)
                root_attrs = {
                    a["key"]: a["value"] for a in otlp_root["resourceSpans"][0]["resource"]["attributes"]
                }
                self.assertIn("aios.home_dir", root_attrs)

                # Finding 1: cost.summary kernel command scopes non-root callers to their own agent_id
                now = utc_now_iso()
                ctx.store.execute(
                    """
                    INSERT INTO llm_usage (
                        ts, agent_id, provider_id, model_id, tokens_in, tokens_out, cost_usd, latency_ms, status
                    ) VALUES
                        (?, 'agent_alpha', 'openai', 'gpt-4o-mini', 1000, 500, 0.25, 100.0, 'ok'),
                        (?, 'agent_beta', 'anthropic', 'claude-sonnet-4', 3000, 1000, 1.00, 300.0, 'ok')
                    """,
                    (now, now),
                )
                res_alpha = disp.dispatch("cost.summary", {"days": 30, "group_by": "agent"}, agent_id="agent_alpha")
                self.assertTrue(res_alpha.ok)
                self.assertEqual(res_alpha.data["totals"]["calls"], 1)
                self.assertAlmostEqual(res_alpha.data["totals"]["cost_usd"], 0.25, places=6)
                self.assertEqual(res_alpha.data.get("agent_id"), "agent_alpha")
                self.assertEqual({b["key"] for b in res_alpha.data["breakdown"]}, {"agent_alpha"})
            finally:
                ctx.close()


if __name__ == "__main__":
    unittest.main()
