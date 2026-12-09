# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import shutil
import click

from aios.cli.common import global_options, invoke_command


@click.command(name="status")
@global_options
def status_cmd() -> None:
    """Show AIOS kernel status and active subsystems."""
    invoke_command(click.get_current_context(), "system.status", {})


@click.command(name="version")
@global_options
def version_cmd() -> None:
    """Show AIOS version information."""
    invoke_command(click.get_current_context(), "system.version", {})


@click.command(name="doctor")
@global_options
def doctor_cmd() -> None:
    """Run enhanced diagnostic checks on the AIOS environment."""
    from aios.cli.common import _close_kernel, _error_result, emit_result, get_state
    from aios.core.config import AIOSConfig
    from aios.core.errors import PolicyDeniedError
    from aios.kernel.context import build_kernel
    from aios.kernel.dispatcher import CommandDispatcher

    ctx = click.get_current_context()
    state = get_state(ctx)

    if state.in_shell:
        principal = getattr(state, "shell_principal", None)
        if principal is None:
            try:
                from aios.daemon.routes_settings import _SHELL_PRINCIPAL

                principal = _SHELL_PRINCIPAL.get()
            except Exception:
                principal = None
        if principal is not None and not principal.get("is_root"):
            principal_agent = str(principal.get("agent_id") or "")
            if state.agent_id != principal_agent:
                err = PolicyDeniedError(
                    "Agent token cannot impersonate another agent",
                    details={
                        "authenticated_agent": principal_agent,
                        "requested_agent": state.agent_id,
                    },
                )
                emit_result(ctx, _error_result("system.doctor", state.agent_id, err), exit_on_finish=False)
                return
        invoke_command(ctx, "system.doctor", {}, exit_on_finish=False)
        return

    cfg = AIOSConfig.from_env(state.home)
    kctx = build_kernel(cfg, enable_browser=False)
    try:
        disp = CommandDispatcher(kctx)

        box_backends_list = []
        try:
            if kctx.boxes:
                box_backends_list = kctx.boxes.list_backends()
        except Exception:
            pass

        vault_path = ""
        node_count = 0
        try:
            if kctx.brain and kctx.brain.vault:
                vault_path = str(kctx.brain.vault.active_root)
            if kctx.brain and kctx.brain.store:
                row = kctx.brain.store.fetchone("SELECT COUNT(*) AS cnt FROM brain_nodes")
                if row:
                    node_count = row["cnt"]
        except Exception:
            pass

        from aios.box.microvm_backend import probe_kvm_capabilities

        kvm_probe = probe_kvm_capabilities(home_dir=cfg.home_dir)
        microvm_check = {
            "name": "microvm_kvm",
            "ok": True,
            "status": kvm_probe["status"],
            "detail": kvm_probe,
        }

        if state.as_json:
            res = disp.dispatch("system.doctor", {}, agent_id=state.agent_id, via="doctor")
            if res.ok and isinstance(res.data, dict):
                checks = res.data.get("checks", [])
                checks.append({
                    "name": "box_backends",
                    "ok": True,
                    "detail": box_backends_list,
                })
                checks.append({
                    "name": "brain_vault",
                    "ok": True,
                    "detail": {"path": vault_path, "node_count": node_count},
                })
                checks.append(microvm_check)
                res.data["checks"] = checks
            emit_result(ctx, res)
            return

        click.echo("Running AIOS Doctor Diagnostics...\n")
        res = disp.dispatch("system.doctor", {}, agent_id=state.agent_id, via="doctor")
        if res.ok and isinstance(res.data, dict):
            checks = res.data.get("checks", [])
            checks.append({
                "name": "box_backends",
                "ok": True,
                "detail": box_backends_list,
            })
            checks.append({
                "name": "brain_vault",
                "ok": True,
                "detail": {"path": vault_path, "node_count": node_count},
            })
            checks.append(microvm_check)
            res.data["checks"] = checks
        emit_result(ctx, res, exit_on_finish=False)

        def _safe_data(cmd: str) -> dict:
            try:
                res_cmd = disp.dispatch(cmd, {}, agent_id=state.agent_id, via="doctor")
                if res_cmd.ok and isinstance(res_cmd.data, dict):
                    return res_cmd.data
            except Exception:
                pass
            return {}

        prov_data = _safe_data("provider.list")
        providers = prov_data.get("providers") or []
        click.echo("\n--- LLM Providers & API Keys ---")
        if not providers:
            click.echo("  No providers configured (run `aios onboard` or `aios provider add`).")
        else:
            for p in providers:
                pid = p.get("provider_id", "?")
                hint = p.get("key_hint") or ("local/no-key" if not p.get("requires_key", True) else "missing")
                click.echo(f"  - {pid} ({p.get('kind', '?')}): key={hint} enabled={p.get('enabled', True)}")

        harness_data = _safe_data("harness.detect")
        detected_list = harness_data.get("harnesses") or []
        click.echo("\n--- External Harnesses ---")
        for h in detected_list:
            st = f"installed ({h.get('binary_path') or h.get('binary')})" if h.get("installed") else "not installed"
            click.echo(f"  - {h.get('kind', '?')}: {st}")

        mcp_data = _safe_data("mcpclient.list")
        skill_data = _safe_data("skill.list")
        click.echo("\n--- MCP Servers & Skills ---")
        click.echo(f"  - External MCP Servers: {len(mcp_data.get('servers') or [])}")
        click.echo(f"  - Installed Skills: {len(skill_data.get('skills') or [])}")

        chan_data = _safe_data("channel.list")
        trig_data = _safe_data("trigger.list")
        click.echo("\n--- Channels & Triggers ---")
        click.echo(f"  - Messaging Channels: {len(chan_data.get('channels') or [])}")
        click.echo(f"  - Triggers: {len(trig_data.get('triggers') or [])}")

        click.echo("\n--- Box Backends ---")
        if not box_backends_list:
            click.echo("  No box backends registered.")
        else:
            for b in box_backends_list:
                bkey = b.get("key", "?")
                bname = b.get("name", "?")
                biso = b.get("isolation_level", "?")
                bavail = "available" if b.get("available") else "unavailable (informational)"
                click.echo(f"  - {bkey} ({bname}): {bavail} [isolation: {biso}]")

        click.echo("\n--- MicroVM / KVM Readiness ---")
        click.echo(f"  - Status: {kvm_probe['status']} ({kvm_probe['summary']})")
        kvm_info = kvm_probe["kvm"]
        click.echo(
            f"  - KVM device ({kvm_info['device']}): "
            f"exists={kvm_info['exists']} read={kvm_info['readable']} write={kvm_info['writable']}"
        )
        hv_detected = kvm_probe["hypervisors"]["detected"]
        click.echo(f"  - Hypervisors detected: {', '.join(hv_detected) if hv_detected else 'none'}")
        assets_info = kvm_probe["assets"]
        click.echo(
            f"  - Kernel/Rootfs assets: kernel={'ready' if assets_info['kernel_ready'] else 'missing'}, "
            f"rootfs={'ready' if assets_info['rootfs_ready'] else 'missing'}"
        )
        for rec in kvm_probe["recommendations"]:
            click.echo(f"    * {rec}")

        click.echo("\n--- Brain Vault ---")
        click.echo(f"  - Active Vault Path: {vault_path or 'none'}")
        click.echo(f"  - Indexed Node Count: {node_count}")

    finally:
        _close_kernel(kctx)

    click.echo("\n--- OS Sandboxing ---")
    bwrap_path = shutil.which("bwrap")
    click.echo(
        f"  - Bubblewrap (bwrap): {'available at ' + bwrap_path if bwrap_path else 'not found (fallback rlimits active)'}"
    )
