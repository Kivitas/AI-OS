from __future__ import annotations

import asyncio
import functools
import inspect
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, TypeVar

import click

from aios.core.config import AIOSConfig
from aios.core.errors import AIOSError, ExitCode, InternalError
from aios.core.formatting import format_result
from aios.core.models import CommandError, CommandResult, new_id, utc_now_iso
from aios.daemon.client import DaemonClient
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher

F = TypeVar("F", bound=Callable[..., Any])


@dataclass
class CLIState:
    as_json: bool = False
    quiet: bool = False
    agent_id: str = field(default_factory=lambda: (os.environ.get("AIOS_AGENT_ID") or "root").strip() or "root")
    home: Optional[str] = None
    standalone: bool = False
    in_shell: bool = False
    dry_run: bool = False
    idempotency_key: Optional[str] = None
    token: Optional[str] = None


def get_state(ctx: click.Context) -> CLIState:
    return ctx.ensure_object(CLIState)


def _set_json_cb(ctx: click.Context, param: click.Parameter, value: bool) -> None:
    if value:
        get_state(ctx).as_json = True


def _set_quiet_cb(ctx: click.Context, param: click.Parameter, value: bool) -> None:
    if value:
        get_state(ctx).quiet = True


def _set_agent_cb(ctx: click.Context, param: click.Parameter, value: Optional[str]) -> None:
    if value is not None and value.strip() != "":
        get_state(ctx).agent_id = value.strip()


def _set_home_cb(ctx: click.Context, param: click.Parameter, value: Optional[str]) -> None:
    if value is not None and value.strip() != "":
        get_state(ctx).home = value.strip()


def _set_standalone_cb(ctx: click.Context, param: click.Parameter, value: bool) -> None:
    if value:
        get_state(ctx).standalone = True


def _set_dry_run_cb(ctx: click.Context, param: click.Parameter, value: bool) -> None:
    if value:
        get_state(ctx).dry_run = True


def _set_idempotency_key_cb(ctx: click.Context, param: click.Parameter, value: Optional[str]) -> None:
    if value is not None and value.strip() != "":
        get_state(ctx).idempotency_key = value.strip()


def _set_token_cb(ctx: click.Context, param: click.Parameter, value: Optional[str]) -> None:
    if value is not None and value.strip() != "":
        get_state(ctx).token = value.strip()


def global_options(f: F) -> F:
    """Click decorator adding global AIOS CLI options that update CLIState via callbacks."""
    sig = inspect.signature(f)
    wants_daemon_url = "daemon_url" in sig.parameters
    wants_output_json = "output_json" in sig.parameters

    if wants_daemon_url or wants_output_json:
        @functools.wraps(f)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx = click.get_current_context(silent=True)
            state = get_state(ctx) if ctx is not None else CLIState()
            if wants_daemon_url and "daemon_url" not in kwargs:
                kwargs["daemon_url"] = None
            if wants_output_json and "output_json" not in kwargs:
                kwargs["output_json"] = state.as_json
            return f(*args, **kwargs)
    else:
        wrapper = f

    options = [
        click.option(
            "--json",
            "as_json",
            is_flag=True,
            default=False,
            expose_value=False,
            callback=_set_json_cb,
            is_eager=False,
            help="Output structured JSON.",
        ),
        click.option(
            "-q",
            "--quiet",
            is_flag=True,
            default=False,
            expose_value=False,
            callback=_set_quiet_cb,
            is_eager=False,
            help="Minimal output.",
        ),
        click.option(
            "-a",
            "--agent",
            "_global_agent_id",
            default=None,
            expose_value=False,
            callback=_set_agent_cb,
            is_eager=False,
            help="Agent ID executing the command (default: root).",
        ),
        click.option(
            "--home",
            default=None,
            expose_value=False,
            callback=_set_home_cb,
            is_eager=False,
            help="Override AIOS home directory.",
        ),
        click.option(
            "--standalone",
            is_flag=True,
            default=False,
            expose_value=False,
            callback=_set_standalone_cb,
            is_eager=False,
            help="Execute in-process without routing through the daemon.",
        ),
        click.option(
            "--dry-run",
            is_flag=True,
            default=False,
            expose_value=False,
            callback=_set_dry_run_cb,
            is_eager=False,
            help="Validate and policy-check command without executing side effects.",
        ),
        click.option(
            "--idempotency-key",
            default=None,
            expose_value=False,
            callback=_set_idempotency_key_cb,
            is_eager=False,
            help="Optional idempotency key for deduplicating command execution.",
        ),
        click.option(
            "--token",
            default=None,
            expose_value=False,
            callback=_set_token_cb,
            is_eager=False,
            help="Override daemon/agent authentication token (defaults to AIOS_AGENT_TOKEN or daemon.json).",
        ),
    ]
    decorated: Any = wrapper
    for opt in reversed(options):
        decorated = opt(decorated)
    return decorated  # type: ignore[return-value]


def read_text_arg(
    value: Optional[str],
    use_stdin: bool = False,
    required: bool = True,
) -> Optional[str]:
    """Read a text argument directly or from stdin when use_stdin is True or value == '-'."""
    if use_stdin or value == "-":
        text = sys.stdin.read()
        if required and text == "":
            raise click.UsageError("Expected input from stdin, but received empty input.")
        return text
    if value is not None:
        return value
    if required:
        raise click.UsageError("Missing required text argument (or pass --stdin / '-').")
    return None


def parse_json_arg(
    raw: Optional[str],
    use_stdin: bool = False,
) -> dict[str, Any]:
    """Parse a JSON object string (or stdin) into a dictionary."""
    text = read_text_arg(raw, use_stdin=use_stdin, required=False)
    if text is None or text.strip() == "":
        return {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise click.UsageError(f"Invalid JSON input: {exc}") from exc
    if not isinstance(parsed, dict):
        raise click.UsageError("JSON input must be a JSON object.")
    return parsed


def _close_kernel(kctx: Any) -> None:
    if kctx is None:
        return
    close_fn = getattr(kctx, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass
    else:
        # Fallback for mock contexts or legacy objects
        plugins = getattr(kctx, "plugins", None)
        if plugins is not None:
            p_shutdown = getattr(plugins, "shutdown", None)
            if callable(p_shutdown):
                try:
                    p_shutdown()
                except Exception:
                    pass
        if getattr(kctx, "browser", None) is not None:
            b_close = getattr(kctx.browser, "close", None)
            if callable(b_close):
                try:
                    res = b_close()
                    if inspect.isawaitable(res):
                        try:
                            asyncio.run(res)
                        except Exception:
                            pass
                except Exception:
                    pass
        store = getattr(kctx, "store", None)
        if store is not None:
            try:
                store.close()
            except Exception:
                pass



def _error_result(
    command: str,
    agent_id: str,
    exc: Exception,
    via: str = "cli",
) -> CommandResult:
    if isinstance(exc, AIOSError):
        err = CommandError(
            code=exc.code,
            message=exc.message,
            details=exc.details,
            retryable=exc.retryable,
        )
        exit_code = int(exc.exit_code)
        data = exc.data
    else:
        err = CommandError(
            code="ERR_INTERNAL",
            message=str(exc) or exc.__class__.__name__,
            details={"exception_type": exc.__class__.__name__},
            retryable=False,
        )
        exit_code = int(ExitCode.ERR_INTERNAL)
        data = None
    return CommandResult(
        ok=False,
        command=command,
        exit_code=exit_code,
        agent_id=agent_id,
        timestamp=utc_now_iso(),
        duration_ms=0.0,
        data=data,
        error=err,
        meta={"trace_id": new_id("tr"), "via": via},
    )


def emit_result(
    click_ctx: click.Context,
    result: CommandResult,
    exit_on_finish: bool = True,
) -> CommandResult:
    """Format and echo a CommandResult, optionally exiting Click with result.exit_code."""
    state = get_state(click_ctx)
    rendered = format_result(result, as_json=state.as_json, quiet=state.quiet)
    if rendered != "" or state.as_json:
        click.echo(rendered, err=(not result.ok and not state.as_json))
    if exit_on_finish and not state.in_shell:
        click_ctx.exit(result.exit_code)
    return result


def invoke_command(
    click_ctx: click.Context,
    command: str,
    args: Optional[dict[str, Any]] = None,
    requires_daemon: bool = False,
    exit_on_finish: bool = True,
) -> CommandResult:
    """Invoke a kernel command via daemon RPC or in-process standalone kernel, format and output."""
    state = get_state(click_ctx)
    cfg = AIOSConfig.from_env(state.home)
    payload_args = args or {}

    result: CommandResult
    try:
        if not state.standalone:
            client = DaemonClient(cfg, token=state.token)
            if client.is_running():
                result = client.rpc(
                    command,
                    payload_args,
                    agent_id=state.agent_id,
                    dry_run=state.dry_run,
                    idempotency_key=state.idempotency_key,
                )
            elif requires_daemon:
                client.ensure_running()
                result = client.rpc(
                    command,
                    payload_args,
                    agent_id=state.agent_id,
                    dry_run=state.dry_run,
                    idempotency_key=state.idempotency_key,
                )
            else:
                kctx = build_kernel(cfg, enable_browser=False)
                try:
                    result = CommandDispatcher(kctx).dispatch(
                        command,
                        payload_args,
                        agent_id=state.agent_id,
                        via="standalone",
                        dry_run=state.dry_run,
                        idempotency_key=state.idempotency_key,
                    )
                finally:
                    _close_kernel(kctx)
        else:
            kctx = build_kernel(cfg, enable_browser=requires_daemon)
            try:
                result = CommandDispatcher(kctx).dispatch(
                    command,
                    payload_args,
                    agent_id=state.agent_id,
                    via="standalone",
                    dry_run=state.dry_run,
                    idempotency_key=state.idempotency_key,
                )
            finally:
                _close_kernel(kctx)
    except Exception as exc:
        result = _error_result(command, state.agent_id, exc)

    return emit_result(click_ctx, result, exit_on_finish=exit_on_finish)
