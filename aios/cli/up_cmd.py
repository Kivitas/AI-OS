# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""One-command AIOS bootstrap launcher (`aios up`)."""

from __future__ import annotations

import atexit
import socket
import threading
import time
import urllib.parse
import webbrowser
from typing import Any, Optional, Sequence

import click

from aios.cli.common import _error_result, emit_result, get_state, global_options
from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode, InternalError, PolicyDeniedError, UsageError
from aios.core.models import CommandResult, new_id, utc_now_iso
from aios.daemon.client import DaemonClient
from aios.providers.local_detect import detect_env_provider_keys, detect_local_llm_endpoints
from aios.providers.presets import get_preset

_DETACHED_PROCS_LOCK = threading.Lock()
_DETACHED_PROCS: list[Any] = []


def _track_detached_proc(proc: Any) -> None:
    """Keep detached daemon Popen handles referenced until reaped to avoid spurious ResourceWarnings."""
    with _DETACHED_PROCS_LOCK:
        still_running: list[Any] = []
        for existing in _DETACHED_PROCS:
            try:
                if existing.poll() is None:
                    still_running.append(existing)
            except Exception:
                pass
        if proc is not None:
            try:
                if proc.poll() is None:
                    still_running.append(proc)
            except Exception:
                pass
        _DETACHED_PROCS[:] = still_running


def _release_detached_procs_at_exit() -> None:
    with _DETACHED_PROCS_LOCK:
        for proc in _DETACHED_PROCS:
            try:
                if proc.poll() is None and hasattr(proc, "_child_created"):
                    proc._child_created = False
            except Exception:
                pass
        _DETACHED_PROCS.clear()


atexit.register(_release_detached_procs_at_exit)


def _ok_result(
    command: str,
    agent_id: str,
    data: Any,
    started_monotonic: float,
) -> CommandResult:
    duration_ms = round((time.perf_counter() - started_monotonic) * 1000.0, 3)
    return CommandResult(
        ok=True,
        command=command,
        exit_code=int(ExitCode.OK),
        agent_id=agent_id,
        timestamp=utc_now_iso(),
        duration_ms=duration_ms,
        data=data,
        error=None,
        meta={"trace_id": new_id("tr"), "via": "cli"},
    )


def _scrub_secrets(text: str, secrets_to_scrub: Sequence[str]) -> str:
    cleaned = str(text or "")
    for secret in secrets_to_scrub:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _wait_http_ready(http_url: str, timeout_s: float = 2.0) -> None:
    """Wait briefly for the daemon's TCP HTTP listener after spawning a new daemon."""
    try:
        parsed = urllib.parse.urlparse(http_url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return
    if not host or not port:
        return

    connect_host = "127.0.0.1" if host == "0.0.0.0" else ("::1" if host == "::" else host)
    deadline = time.monotonic() + max(0.1, timeout_s)
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((connect_host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)


@click.command(name="up")
@click.option(
    "--host",
    default="127.0.0.1",
    show_default=True,
    help="HTTP bind host for the AIOS daemon and web control plane.",
)
@click.option(
    "--port",
    default=8420,
    type=int,
    show_default=True,
    help="HTTP bind port for the AIOS daemon and web control plane.",
)
@click.option(
    "--open/--no-open",
    "open_browser",
    default=False,
    show_default=True,
    help="Open the authenticated Control Plane URL in the default browser.",
)
@click.option(
    "--restart",
    is_flag=True,
    default=False,
    help="Restart an existing daemon so HTTP is enabled on the requested host/port.",
)
@click.option(
    "--no-box",
    is_flag=True,
    default=False,
    help="Skip creating/starting the default sandbox box.",
)
@click.option(
    "--no-autodetect",
    is_flag=True,
    default=False,
    help="Skip auto-detecting env API keys and local LLM runtimes.",
)
@click.option(
    "--no-browser",
    is_flag=True,
    default=False,
    help="Disable browser subsystem initialization in the daemon.",
)
@global_options
def up_cmd(
    host: str,
    port: int,
    open_browser: bool,
    restart: bool,
    no_box: bool,
    no_autodetect: bool,
    no_browser: bool,
) -> None:
    """Start AIOS, auto-detect LLM providers, provision a default box, and mint a UI login link."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    t0 = time.perf_counter()

    try:
        if getattr(state, "in_shell", False) or getattr(state, "shell_invoke_hook", None) is not None:
            raise PolicyDeniedError(
                "aios up is not permitted inside daemon shell",
                details={"in_shell": True},
            )

        if port <= 0 or port > 65535:
            raise UsageError(
                f"Invalid --port '{port}'; expected an integer in 1..65535.",
                details={"port": port},
            )

        cfg = AIOSConfig.from_env(state.home)
        cfg.ensure_dirs()

        client = DaemonClient(cfg, token=state.token)
        health = client.health()
        info = client.read_info() or {}
        daemon_action = "already_running"

        if health is None:
            info = client.start_background(
                http_host=host,
                http_port=port,
                enable_browser=not no_browser,
            )
            daemon_action = "started"
        else:
            existing_http = info.get("http_url")
            if not existing_http:
                if not restart:
                    raise UsageError(
                        "AIOS daemon is already running without HTTP enabled. "
                        "Re-run with `aios up --restart` to restart the daemon with HTTP enabled.",
                        details={"pid": health.get("pid", info.get("pid")), "uds": info.get("uds")},
                    )
                client.stop()
                info = client.start_background(
                    http_host=host,
                    http_port=port,
                    enable_browser=not no_browser,
                )
                daemon_action = "restarted"
            elif restart:
                client.stop()
                info = client.start_background(
                    http_host=host,
                    http_port=port,
                    enable_browser=not no_browser,
                )
                daemon_action = "restarted"
            else:
                info = {**info, **health}
                daemon_action = "already_running"

        spawned_proc = getattr(client, "_proc", None)
        _track_detached_proc(spawned_proc)
        refreshed_info = client.read_info() or {}
        if refreshed_info:
            info = {**info, **refreshed_info}

        info_token = info.get("token") if isinstance(info.get("token"), str) else None
        eff_token = state.token or info_token
        client = DaemonClient(cfg, token=eff_token)

        secret_values: list[str] = []
        if info_token:
            secret_values.append(info_token)
        if state.token:
            secret_values.append(state.token)

        base_url = str(info.get("http_url") or f"http://{host}:{port}").rstrip("/")
        if spawned_proc is not None:
            _wait_http_ready(base_url)

        warnings: list[str] = []
        configured_providers: list[dict[str, Any]] = []
        route_info: Optional[dict[str, Any]] = None

        if not no_autodetect:
            existing_ids: set[str] = set()
            try:
                plist_res = client.rpc("provider.list", {}, agent_id=state.agent_id)
                if plist_res.ok and isinstance(plist_res.data, dict):
                    for p in plist_res.data.get("providers") or []:
                        if isinstance(p, dict) and p.get("provider_id"):
                            pid = str(p["provider_id"]).strip().lower()
                            existing_ids.add(pid)
                            configured_providers.append(
                                {
                                    "provider_id": pid,
                                    "source": "existing",
                                    "local": bool(p.get("local", False)),
                                }
                            )
                elif not plist_res.ok:
                    err_msg = plist_res.error.message if plist_res.error else "provider.list failed"
                    warnings.append(f"provider.list failed: {_scrub_secrets(err_msg, secret_values)}")
            except Exception as exc:
                warnings.append(f"provider.list error: {_scrub_secrets(str(exc), secret_values)}")

            env_keys = detect_env_provider_keys()
            for entry in env_keys:
                secret_values.append(entry["api_key"])

            for entry in env_keys:
                pid = entry["provider_id"]
                env_var = entry["env_var"]
                api_key = entry["api_key"]
                if pid in existing_ids:
                    continue
                try:
                    add_args: dict[str, Any] = {
                        "provider_id": pid,
                        "api_key": api_key,
                        "preset": pid,
                    }
                    preset_cfg = get_preset(pid)
                    if preset_cfg and preset_cfg.get("base_url"):
                        add_args["base_url"] = preset_cfg["base_url"]
                    add_res = client.rpc("provider.add", add_args, agent_id=state.agent_id)
                    if add_res.ok:
                        existing_ids.add(pid)
                        configured_providers.append(
                            {
                                "provider_id": pid,
                                "source": "env",
                                "env_var": env_var,
                                "local": False,
                            }
                        )
                    else:
                        err_msg = add_res.error.message if add_res.error else "provider.add failed"
                        warnings.append(
                            f"Failed to configure provider '{pid}' from {env_var}: "
                            f"{_scrub_secrets(err_msg, secret_values)}"
                        )
                except Exception as exc:
                    warnings.append(
                        f"Error configuring provider '{pid}' from {env_var}: "
                        f"{_scrub_secrets(str(exc), secret_values)}"
                    )

            if len(existing_ids) == 0:
                try:
                    endpoints = detect_local_llm_endpoints()
                    reachable = [ep for ep in endpoints if ep.get("reachable")]
                    if reachable:
                        chosen = next((ep for ep in reachable if ep.get("models")), reachable[0])
                        runtime = str(chosen.get("runtime") or "local")
                        ep_base_url = str(chosen.get("base_url") or "")
                        ep_models = [str(m) for m in (chosen.get("models") or []) if str(m).strip()]

                        add_local_args: dict[str, Any] = {
                            "provider_id": "custom",
                            "kind": "openai_compat",
                            "base_url": ep_base_url,
                            "preset": "custom",
                            "meta": {
                                "local": True,
                                "preset": "custom",
                                "detected_runtime": runtime,
                            },
                        }
                        add_local_res = client.rpc("provider.add", add_local_args, agent_id=state.agent_id)
                        if add_local_res.ok:
                            existing_ids.add("custom")
                            configured_providers.append(
                                {
                                    "provider_id": "custom",
                                    "source": "local_detect",
                                    "runtime": runtime,
                                    "base_url": ep_base_url,
                                    "models": ep_models,
                                    "local": True,
                                }
                            )
                            route_args: dict[str, Any] = {
                                "agent_id": state.agent_id,
                                "local_only": True,
                            }
                            if ep_models:
                                route_args["default_model"] = f"custom:{ep_models[0]}"
                            route_res = client.rpc("route.set", route_args, agent_id=state.agent_id)
                            if route_res.ok:
                                rdata = route_res.data if isinstance(route_res.data, dict) else {}
                                route_info = {
                                    "agent_id": rdata.get("agent_id", state.agent_id),
                                    "default_model": rdata.get("default_model", route_args.get("default_model")),
                                    "local_only": bool(rdata.get("local_only", True)),
                                }
                            else:
                                err_msg = route_res.error.message if route_res.error else "route.set failed"
                                warnings.append(
                                    f"Failed to set default local route: {_scrub_secrets(err_msg, secret_values)}"
                                )
                        else:
                            err_msg = add_local_res.error.message if add_local_res.error else "provider.add failed"
                            warnings.append(
                                f"Failed to register detected {runtime} runtime: "
                                f"{_scrub_secrets(err_msg, secret_values)}"
                            )
                except Exception as exc:
                    warnings.append(
                        f"Local LLM auto-detection error: {_scrub_secrets(str(exc), secret_values)}"
                    )

        box_info: Optional[dict[str, Any]] = None
        if not no_box:
            try:
                box_ls_res = client.rpc("box.ls", {}, agent_id=state.agent_id)
                if box_ls_res.ok and isinstance(box_ls_res.data, dict):
                    boxes = box_ls_res.data.get("boxes") or []
                    if not boxes:
                        create_res = client.rpc(
                            "box.create",
                            {
                                "box_id": "default",
                                "backend": "local",
                                "network_mode": "logged",
                                "allow_lan": False,
                            },
                            agent_id=state.agent_id,
                        )
                        if create_res.ok:
                            start_res = client.rpc(
                                "box.start",
                                {"box_id": "default"},
                                agent_id=state.agent_id,
                            )
                            if start_res.ok and isinstance(start_res.data, dict):
                                box_info = {
                                    "box_id": start_res.data.get("box_id", "default"),
                                    "status": start_res.data.get("status", "running"),
                                    "backend": start_res.data.get("backend", "local"),
                                    "network_mode": start_res.data.get("network_mode", "logged"),
                                    "created": True,
                                }
                            else:
                                cdata = create_res.data if isinstance(create_res.data, dict) else {}
                                box_info = {
                                    "box_id": cdata.get("box_id", "default"),
                                    "status": cdata.get("status", "created"),
                                    "backend": cdata.get("backend", "local"),
                                    "network_mode": cdata.get("network_mode", "logged"),
                                    "created": True,
                                }
                                err_msg = start_res.error.message if start_res.error else "box.start failed"
                                warnings.append(
                                    f"Default box created but failed to start: "
                                    f"{_scrub_secrets(err_msg, secret_values)}"
                                )
                        else:
                            err_msg = create_res.error.message if create_res.error else "box.create failed"
                            warnings.append(
                                f"Could not provision default box: {_scrub_secrets(err_msg, secret_values)}"
                            )
                    else:
                        preferred = next(
                            (b for b in boxes if isinstance(b, dict) and b.get("box_id") == "default"),
                            boxes[0] if isinstance(boxes[0], dict) else {},
                        )
                        box_info = {
                            "box_id": preferred.get("box_id", "default"),
                            "status": preferred.get("status", "unknown"),
                            "backend": preferred.get("backend", "local"),
                            "network_mode": preferred.get("network_mode", "logged"),
                            "count": len(boxes),
                            "created": False,
                        }
                else:
                    err_msg = box_ls_res.error.message if box_ls_res.error else "box.ls failed"
                    warnings.append(f"box.ls failed: {_scrub_secrets(err_msg, secret_values)}")
            except Exception as exc:
                warnings.append(
                    f"Default box provisioning skipped: {_scrub_secrets(str(exc), secret_values)}"
                )

        ui_url = f"{base_url}/ui"
        status, ticket_data = client._request_json(
            "POST",
            "/v1/auth/ticket",
            body={},
            require_auth=True,
        )
        if status != 200 or not isinstance(ticket_data.get("code"), str) or not ticket_data["code"]:
            raise InternalError(
                f"Failed to mint UI auth ticket (HTTP {status})",
                details={"status": status, "response": ticket_data},
            )

        code = ticket_data["code"]
        expires_in_s = int(ticket_data.get("expires_in_s", 60))
        auth_url = f"{base_url}/v1/auth/exchange?code={code}"
        pid = info.get("pid")

        if open_browser:
            try:
                webbrowser.open(auth_url)
            except Exception:
                pass

        payload = {
            "ui_url": ui_url,
            "auth_url": auth_url,
            "pid": pid,
            "expires_in_s": expires_in_s,
            "daemon_action": daemon_action,
            "home_dir": str(cfg.home_dir),
            "browser_enabled": bool(info.get("browser_enabled", not no_browser)),
            "providers": configured_providers,
            "route": route_info,
            "box": box_info,
            "warnings": warnings,
        }
        result = _ok_result("system.up", state.agent_id, payload, t0)
    except Exception as exc:
        result = _error_result("system.up", state.agent_id, exc)
        emit_result(ctx, result, exit_on_finish=False)
        ctx.exit(result.exit_code)
        return

    if state.as_json:
        emit_result(ctx, result)
        return

    if state.quiet:
        click.echo(result.data["auth_url"])
    else:
        if configured_providers:
            prov_parts: list[str] = []
            for p in configured_providers:
                if p.get("env_var"):
                    prov_parts.append(f"{p['provider_id']} ({p['env_var']})")
                elif p.get("runtime"):
                    prov_parts.append(f"{p['provider_id']} ({p['runtime']})")
                else:
                    prov_parts.append(str(p.get("provider_id", "unknown")))
            providers_summary = ", ".join(prov_parts)
            if route_info and route_info.get("default_model"):
                providers_summary += f" [default={route_info['default_model']}]"
        elif no_autodetect:
            providers_summary = "skipped (--no-autodetect)"
        else:
            providers_summary = "none detected (run `aios onboard` or set an API key)"

        if no_box:
            box_summary = "skipped (--no-box)"
        elif box_info:
            box_summary = (
                f"{box_info.get('box_id', 'default')} "
                f"({box_info.get('status', 'unknown')}, "
                f"{box_info.get('backend', 'local')}, "
                f"{box_info.get('network_mode', 'logged')})"
            )
        else:
            box_summary = "unavailable (see warnings)"

        click.echo(f"AIOS is up (daemon pid={pid}, {daemon_action})")
        click.echo(f"  Login URL:  {auth_url} (one-time, expires in {expires_in_s}s)")
        click.echo(f"  UI URL:     {ui_url}")
        click.echo(f"  Providers:  {providers_summary}")
        click.echo(f"  Box:        {box_summary}")
        click.echo('  Next:       aios status | aios run "Hello AIOS" | aios daemon stop')
        for warn in warnings:
            click.echo(f"  Warning:    {warn}", err=True)

    if not state.in_shell:
        ctx.exit(int(ExitCode.OK))


__all__ = ["up_cmd"]
