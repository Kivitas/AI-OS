from __future__ import annotations

import time
from typing import Any, Optional

import click

from aios.cli.common import _error_result, emit_result, get_state, global_options
from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode
from aios.core.models import CommandResult, new_id, utc_now_iso
from aios.daemon.client import DaemonClient
from aios.daemon.server import run_daemon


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


@click.group(name="daemon")
@global_options
def daemon() -> None:
    """Manage the AIOS kernel daemon."""
    pass


@daemon.command("start")
@click.option("--http-host", default=None, help="Optional HTTP bind host.")
@click.option("--http-port", default=None, type=int, help="Optional HTTP bind port.")
@click.option("--foreground", is_flag=True, help="Run the daemon in the foreground.")
@click.option("--no-browser", is_flag=True, help="Disable browser subsystem initialization.")
@global_options
def daemon_start(
    http_host: Optional[str],
    http_port: Optional[int],
    foreground: bool,
    no_browser: bool,
) -> None:
    """Start the AIOS kernel daemon."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    cfg = AIOSConfig.from_env(state.home)
    t0 = time.perf_counter()

    try:
        if foreground:
            run_daemon(
                config=cfg,
                http_host=http_host,
                http_port=http_port,
                enable_browser=not no_browser,
            )
            result = _ok_result(
                "daemon.start",
                state.agent_id,
                {"stopped": True, "foreground": True, "home_dir": str(cfg.home_dir)},
                t0,
            )
        else:
            client = DaemonClient(cfg)
            info = client.start_background(
                http_host=http_host,
                http_port=http_port,
                enable_browser=not no_browser,
            )
            sanitized = {k: v for k, v in info.items() if k != "token"}
            result = _ok_result("daemon.start", state.agent_id, sanitized, t0)
    except Exception as exc:
        result = _error_result("daemon.start", state.agent_id, exc)

    emit_result(ctx, result)


@daemon.command("stop")
@global_options
def daemon_stop() -> None:
    """Stop the running AIOS kernel daemon."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    cfg = AIOSConfig.from_env(state.home)
    t0 = time.perf_counter()

    try:
        client = DaemonClient(cfg)
        stopped = client.stop()
        result = _ok_result(
            "daemon.stop",
            state.agent_id,
            {"stopped": stopped, "home_dir": str(cfg.home_dir)},
            t0,
        )
    except Exception as exc:
        result = _error_result("daemon.stop", state.agent_id, exc)

    emit_result(ctx, result)


@daemon.command("restart")
@click.option("--http-host", default=None, help="Optional HTTP bind host.")
@click.option("--http-port", default=None, type=int, help="Optional HTTP bind port.")
@click.option("--no-browser", is_flag=True, help="Disable browser subsystem initialization.")
@global_options
def daemon_restart(
    http_host: Optional[str],
    http_port: Optional[int],
    no_browser: bool,
) -> None:
    """Restart the AIOS kernel daemon."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    cfg = AIOSConfig.from_env(state.home)
    t0 = time.perf_counter()

    try:
        client = DaemonClient(cfg)
        was_running = client.stop()
        info = client.start_background(
            http_host=http_host,
            http_port=http_port,
            enable_browser=not no_browser,
        )
        sanitized = {k: v for k, v in info.items() if k != "token"}
        sanitized["restarted_from_running"] = was_running
        result = _ok_result("daemon.restart", state.agent_id, sanitized, t0)
    except Exception as exc:
        result = _error_result("daemon.restart", state.agent_id, exc)

    emit_result(ctx, result)


@daemon.command("status")
@global_options
def daemon_status() -> None:
    """Check AIOS kernel daemon status."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    cfg = AIOSConfig.from_env(state.home)
    t0 = time.perf_counter()

    try:
        client = DaemonClient(cfg)
        health = client.health()
        info = client.read_info() or {}
        if health is not None:
            data = {
                "running": True,
                "pid": health.get("pid", info.get("pid")),
                "uptime_s": health.get("uptime_s"),
                "uds": info.get("uds", str(cfg.socket_path)),
                "http_url": info.get("http_url"),
                "home_dir": str(cfg.home_dir),
                "browser_enabled": health.get("browser_enabled", False),
                "wallet_unlocked": health.get("wallet_unlocked", False),
            }
        else:
            data = {
                "running": False,
                "uds": str(cfg.socket_path),
                "home_dir": str(cfg.home_dir),
            }
        result = _ok_result("daemon.status", state.agent_id, data, t0)
    except Exception as exc:
        result = _error_result("daemon.status", state.agent_id, exc)

    emit_result(ctx, result)


@daemon.command("logs")
@click.option("-n", "--lines", default=50, type=int, show_default=True, help="Number of trailing log lines to show.")
@global_options
def daemon_logs(lines: int) -> None:
    """View trailing lines from the AIOS daemon log."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    cfg = AIOSConfig.from_env(state.home)
    t0 = time.perf_counter()

    try:
        log_path = cfg.logs_dir / "daemon.log"
        if log_path.exists():
            all_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            tail = all_lines[-lines:] if lines > 0 else []
        else:
            tail = []
        data = {
            "log_path": str(log_path),
            "exists": log_path.exists(),
            "count": len(tail),
            "lines": tail,
        }
        result = _ok_result("daemon.logs", state.agent_id, data, t0)
    except Exception as exc:
        result = _error_result("daemon.logs", state.agent_id, exc)

    emit_result(ctx, result)
