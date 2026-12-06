from __future__ import annotations

import time
import webbrowser
from typing import Any

import click

from aios.cli.common import _error_result, emit_result, get_state, global_options
from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode, InternalError, UsageError
from aios.core.models import CommandResult, new_id, utc_now_iso
from aios.daemon.client import DaemonClient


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


@click.command(name="ui")
@click.option(
    "--host",
    default="127.0.0.1",
    show_default=True,
    help="HTTP bind host for the AIOS web control plane.",
)
@click.option(
    "--port",
    default=8420,
    type=int,
    show_default=True,
    help="HTTP bind port for the AIOS web control plane.",
)
@click.option(
    "--open",
    "open_browser",
    is_flag=True,
    default=False,
    help="Open the authenticated control plane URL in the default browser.",
)
@click.option(
    "--restart",
    is_flag=True,
    default=False,
    help="Restart an existing daemon so HTTP is enabled on the requested host/port.",
)
@global_options
def ui_cmd(host: str, port: int, open_browser: bool, restart: bool) -> None:
    """Launch the AIOS Web Control Plane and mint a one-time login link."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    cfg = AIOSConfig.from_env(state.home)
    t0 = time.perf_counter()

    try:
        client = DaemonClient(cfg, token=state.token)
        health = client.health()
        info = client.read_info() or {}

        if health is None:
            info = client.start_background(http_host=host, http_port=port)
        else:
            existing_http = info.get("http_url")
            if not existing_http:
                if not restart:
                    raise UsageError(
                        "AIOS daemon is already running without HTTP enabled. "
                        "Re-run with `aios ui --restart` to restart the daemon with HTTP enabled.",
                        details={"pid": health.get("pid", info.get("pid")), "uds": info.get("uds")},
                    )
                client.stop()
                info = client.start_background(http_host=host, http_port=port)
            elif restart:
                client.stop()
                info = client.start_background(http_host=host, http_port=port)
            else:
                info = {**info, **health}

        base_url = str(info.get("http_url") or f"http://{host}:{port}").rstrip("/")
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
        }
        result = _ok_result("ui.open", state.agent_id, payload, t0)
    except Exception as exc:
        result = _error_result("ui.open", state.agent_id, exc)
        emit_result(ctx, result)
        return

    if state.as_json:
        emit_result(ctx, result)
        return

    if state.quiet:
        click.echo(result.data["auth_url"])
    else:
        click.echo(f"AIOS Control Plane ready (daemon pid={result.data['pid']})")
        click.echo(
            f"  Login URL (one-time, expires in {result.data['expires_in_s']}s): "
            f"{result.data['auth_url']}"
        )
        click.echo(f"  Control Plane URL: {result.data['ui_url']}")
    if not state.in_shell:
        ctx.exit(int(ExitCode.OK))
