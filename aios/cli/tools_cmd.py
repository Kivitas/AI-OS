from __future__ import annotations

import json
from typing import Any, Optional

import click

from aios.cli.common import (
    _close_kernel,
    _error_result,
    emit_result,
    get_state,
    global_options,
    invoke_command,
    parse_json_arg,
)
from aios.core.config import AIOSConfig
from aios.core.errors import NotFoundError, PolicyDeniedError
from aios.core.models import CommandResult
from aios.daemon.client import DaemonClient
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher


def _get_shell_context(state: Any) -> tuple[Optional[dict[str, Any]], Optional[Any]]:
    principal = getattr(state, "shell_principal", None)
    shell_kctx = None
    try:
        from aios.daemon.routes_settings import _SHELL_KERNEL_CTX, _SHELL_PRINCIPAL

        if principal is None:
            principal = _SHELL_PRINCIPAL.get()
        shell_kctx = _SHELL_KERNEL_CTX.get()
    except Exception:
        pass
    return principal, shell_kctx


def _export_filtered_shell_schemas(
    kctx: Any,
    *,
    fmt: str,
    prefix: Optional[str],
    principal: Optional[dict[str, Any]],
    agent_id: str,
) -> list[dict[str, Any]]:
    from aios.daemon.auth import _is_scope_allowed

    is_root = bool(principal.get("is_root")) if principal is not None else (agent_id == "root")
    eff_agent = str(principal.get("agent_id") or agent_id) if principal is not None else agent_id

    allowed_names: set[str] = set()
    allowed_tool_names: set[str] = set()
    for spec in kctx.registry.list_specs(prefix=prefix):
        if principal is not None and not is_root:
            if not _is_scope_allowed(principal, spec.name, spec.required_capability):
                continue
        if not is_root and spec.required_capability:
            try:
                kctx.policy.authorize(eff_agent, spec.required_capability, resource=spec.name)
            except PolicyDeniedError:
                continue
        allowed_names.add(spec.name)
        allowed_tool_names.add(spec.tool_name)

    all_schemas = kctx.registry.export_schemas(fmt=fmt, prefix=prefix)
    if is_root:
        return all_schemas

    filtered: list[dict[str, Any]] = []
    for item in all_schemas:
        if fmt == "raw":
            if item.get("name") in allowed_names:
                filtered.append(item)
        elif fmt == "openai":
            fn = item.get("function")
            if isinstance(fn, dict) and fn.get("name") in allowed_tool_names:
                filtered.append(item)
        else:
            if item.get("name") in allowed_tool_names:
                filtered.append(item)
    return filtered


@click.group(name="tools")
@global_options
def tools() -> None:
    """Export AIOS tool schemas and invoke tools directly."""
    pass


@tools.command("schema")
@click.option(
    "-f",
    "--format",
    "fmt",
    default="openai",
    show_default=True,
    type=click.Choice(["openai", "mcp", "anthropic", "raw"], case_sensitive=False),
    help="Tool schema export format.",
)
@click.option("--prefix", default=None, help="Filter commands by name prefix (e.g., 'browser.').")
@global_options
def tools_schema(fmt: str, prefix: Optional[str]) -> None:
    """Export registered AIOS command schemas as JSON."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    cfg = AIOSConfig.from_env(state.home)

    try:
        schemas: list[dict]
        if state.in_shell:
            principal, shell_kctx = _get_shell_context(state)
            if shell_kctx is not None:
                schemas = _export_filtered_shell_schemas(
                    shell_kctx,
                    fmt=fmt.lower(),
                    prefix=prefix,
                    principal=principal,
                    agent_id=state.agent_id,
                )
            else:
                kctx = build_kernel(cfg, enable_browser=False)
                try:
                    schemas = _export_filtered_shell_schemas(
                        kctx,
                        fmt=fmt.lower(),
                        prefix=prefix,
                        principal=principal,
                        agent_id=state.agent_id,
                    )
                finally:
                    _close_kernel(kctx)
        elif not state.standalone:
            client = DaemonClient(cfg, token=state.token)
            if client.is_running():
                schemas = client.get_tools(fmt=fmt.lower(), prefix=prefix)
            else:
                kctx = build_kernel(cfg, enable_browser=False)
                try:
                    schemas = kctx.registry.export_schemas(fmt=fmt.lower(), prefix=prefix)
                finally:
                    _close_kernel(kctx)
        else:
            kctx = build_kernel(cfg, enable_browser=False)
            try:
                schemas = kctx.registry.export_schemas(fmt=fmt.lower(), prefix=prefix)
            finally:
                _close_kernel(kctx)
    except Exception as exc:
        result = _error_result("tools.schema", state.agent_id, exc)
        emit_result(ctx, result)
        return

    click.echo(json.dumps(schemas, indent=2))
    if not state.in_shell:
        ctx.exit(0)


@tools.command("call")
@click.argument("tool_name")
@click.option("--args", "args_json", default=None, help="Tool arguments as a JSON object string.")
@click.option("--stdin", is_flag=True, help="Read tool arguments JSON from stdin.")
@global_options
def tools_call(tool_name: str, args_json: Optional[str], stdin: bool) -> None:
    """Invoke a registered tool by tool name (e.g., aios_system_status)."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    cfg = AIOSConfig.from_env(state.home)

    try:
        parsed_args = parse_json_arg(args_json, use_stdin=stdin)
    except click.ClickException as exc:
        if state.in_shell:
            click.echo(f"Error: {exc.message}", err=True)
            return
        raise

    if state.in_shell:
        _, shell_kctx = _get_shell_context(state)
        spec = None
        if shell_kctx is not None:
            spec = shell_kctx.registry.get_by_tool_name(tool_name) or shell_kctx.registry.get(tool_name)
        else:
            kctx = build_kernel(cfg, enable_browser=False)
            try:
                spec = kctx.registry.get_by_tool_name(tool_name) or kctx.registry.get(tool_name)
            finally:
                _close_kernel(kctx)
        if spec is None:
            exc = NotFoundError(
                f"Unknown tool '{tool_name}'",
                details={"tool_name": tool_name},
            )
            emit_result(ctx, _error_result(tool_name, state.agent_id, exc))
            return
        invoke_command(
            ctx,
            spec.name,
            parsed_args,
            requires_daemon=bool(spec.requires_daemon),
        )
        return

    result: CommandResult
    try:
        if not state.standalone:
            client = DaemonClient(cfg, token=state.token)
            if client.is_running():
                result = client.call_tool(
                    tool_name,
                    parsed_args,
                    agent_id=state.agent_id,
                    dry_run=state.dry_run,
                    idempotency_key=state.idempotency_key,
                )
            else:
                result = _call_tool_local(
                    cfg,
                    tool_name,
                    parsed_args,
                    state.agent_id,
                    dry_run=state.dry_run,
                    idempotency_key=state.idempotency_key,
                    token=state.token,
                )
        else:
            result = _call_tool_local(
                cfg,
                tool_name,
                parsed_args,
                state.agent_id,
                dry_run=state.dry_run,
                idempotency_key=state.idempotency_key,
                token=state.token,
            )
    except Exception as exc:
        result = _error_result(tool_name, state.agent_id, exc)

    emit_result(ctx, result)


def _call_tool_local(
    cfg: AIOSConfig,
    tool_name: str,
    args: dict,
    agent_id: str,
    dry_run: bool = False,
    idempotency_key: Optional[str] = None,
    token: Optional[str] = None,
) -> CommandResult:
    kctx = build_kernel(cfg, enable_browser=False)
    try:
        spec = kctx.registry.get_by_tool_name(tool_name)
        if spec is None:
            raise NotFoundError(
                f"Unknown tool '{tool_name}'",
                details={"tool_name": tool_name},
            )
        if spec.requires_daemon:
            _close_kernel(kctx)
            client = DaemonClient(cfg, token=token)
            client.ensure_running()
            return client.call_tool(
                tool_name,
                args,
                agent_id=agent_id,
                dry_run=dry_run,
                idempotency_key=idempotency_key,
            )
        return CommandDispatcher(kctx).dispatch(
            spec.name,
            args,
            agent_id=agent_id,
            via="standalone",
            dry_run=dry_run,
            idempotency_key=idempotency_key,
        )
    finally:
        _close_kernel(kctx)
