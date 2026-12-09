"""UI bootstrap, browser frame, shell exec, settings/librarian, and static PWA routes."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import io
import json
import mimetypes
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

import click
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse

from aios import __version__
from aios.brain.scheduler import LibrarianScheduler, resolve_librarian_interval
from aios.core.errors import AIOSError, ExitCode, NotFoundError, PolicyDeniedError
from aios.core.models import CommandError, CommandResult, new_id
from aios.daemon.auth import (
    _is_scope_allowed,
    _principal_denied_result,
    _resolve_request_agent_id,
    require_principal,
)
from aios.daemon.schemas import LibrarianSettingsRequest, ShellExecRequest
from aios.kernel.context import KernelContext
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.tracing import render_prometheus_metrics

_UI_STATIC_DIR = (Path(__file__).resolve().parents[1] / "ui").resolve()

_SHELL_EXEC_HOOK: contextvars.ContextVar[Optional[Callable[..., CommandResult]]] = contextvars.ContextVar(
    "_aios_shell_exec_hook",
    default=None,
)
_SHELL_PRINCIPAL: contextvars.ContextVar[Optional[dict[str, Any]]] = contextvars.ContextVar(
    "_aios_shell_principal",
    default=None,
)
_SHELL_KERNEL_CTX: contextvars.ContextVar[Optional[KernelContext]] = contextvars.ContextVar(
    "_aios_shell_kernel_ctx",
    default=None,
)
_SHELL_DENIED_COMMANDS: frozenset[str] = frozenset(
    {
        "daemon",
        "shell",
        "ui",
        "mcp",
        "onboard",
        "restore",
        "service-file",
        "completion",
        "backup",
        "up",
    }
)
_SHELL_HOOK_INSTALLED = False
_SHELL_HOOK_INSTALL_LOCK = threading.Lock()
_SHELL_STDIO_LOCK = threading.Lock()


def _ensure_shell_invoke_hook() -> None:
    """Install a ContextVar-scoped wrapper around aios.cli.common.invoke_command once."""
    global _SHELL_HOOK_INSTALLED
    if _SHELL_HOOK_INSTALLED:
        return
    with _SHELL_HOOK_INSTALL_LOCK:
        if _SHELL_HOOK_INSTALLED:
            return
        import aios.cli.common as cli_common
        import aios.cli.main  # noqa: F401  # ensure all CLI submodules are imported

        orig_invoke = cli_common.invoke_command

        def _hooked_invoke_command(
            click_ctx: Any,
            command: str,
            args: Optional[dict[str, Any]] = None,
            requires_daemon: bool = False,
            exit_on_finish: bool = True,
        ) -> CommandResult:
            hook = _SHELL_EXEC_HOOK.get()
            if hook is not None:
                return hook(click_ctx, command, args, requires_daemon, exit_on_finish)
            return orig_invoke(
                click_ctx,
                command,
                args=args,
                requires_daemon=requires_daemon,
                exit_on_finish=exit_on_finish,
            )

        cli_common.invoke_command = _hooked_invoke_command  # type: ignore[assignment]
        for mod in list(sys.modules.values()):
            if mod is None:
                continue
            mod_name = getattr(mod, "__name__", "")
            if mod_name.startswith("aios.cli.") and getattr(mod, "invoke_command", None) is orig_invoke:
                setattr(mod, "invoke_command", _hooked_invoke_command)
        _SHELL_HOOK_INSTALLED = True


def _safe_sql_count(ctx: KernelContext, sql: str, params: tuple[Any, ...] = ()) -> int:
    try:
        row = ctx.store.fetchone(sql, params)
        if row is None:
            return 0
        return int(row[0])
    except Exception:
        return 0



def register_settings_and_ui_routes(app: FastAPI) -> None:
    """Register live UI backend, shell exec, settings, and static PWA routes."""

    @app.get("/v1/browser/frame")
    async def browser_frame(
        request: Request,
        session_id: str = Query(default="default"),
        tab_id: Optional[str] = Query(default=None),
        annotate: bool = Query(default=False),
        annotate_all: bool = Query(default=False),
        full_page: bool = Query(default=False),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> Response:
        if not _is_scope_allowed(principal, "browser.screenshot", "browser.read"):
            raise HTTPException(
                status_code=403,
                detail="Token scope does not allow browser.screenshot",
            )
        ctx: KernelContext = request.app.state.ctx
        if not principal.get("is_root"):
            try:
                ctx.policy.authorize(
                    str(principal.get("agent_id") or "root"),
                    "browser.read",
                    resource="/v1/browser/frame",
                )
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc

        if ctx.browser is None:
            raise HTTPException(status_code=503, detail="Browser subsystem is disabled")

        capture_fn = getattr(ctx.browser, "capture_frame", None)
        if not callable(capture_fn):
            raise HTTPException(status_code=503, detail="Browser frame capture is unavailable")

        set_agent_fn = getattr(ctx.browser, "set_active_agent", None)
        if callable(set_agent_fn):
            try:
                set_agent_fn(str(principal.get("agent_id") or "root"), session_id=session_id)
            except Exception:
                pass

        try:
            png_bytes, meta = await capture_fn(
                session_id=session_id,
                tab_id=tab_id,
                annotate=annotate,
                annotate_all=annotate_all,
                full_page=full_page,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.message) from exc
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=exc.message) from exc
        except AIOSError as exc:
            raise HTTPException(status_code=502, detail=exc.message) from exc

        annotated_refs = meta.get("annotated_refs", 0) if isinstance(meta, dict) else 0
        return Response(
            content=png_bytes,
            media_type="image/png",
            headers={
                "Cache-Control": "no-store",
                "X-AIOS-Annotated-Refs": str(annotated_refs),
            },
        )

    @app.get("/v1/ui/bootstrap")
    async def ui_bootstrap(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        started = float(getattr(request.app.state, "started_monotonic", time.monotonic()))
        uptime_s = round(max(0.0, time.monotonic() - started), 3)
        agent_id = str(principal.get("agent_id") or "root")

        wallet_unlocked = False
        if ctx.wallet is not None:
            is_unlocked_fn = getattr(ctx.wallet, "is_unlocked", None)
            if callable(is_unlocked_fn):
                try:
                    wallet_unlocked = bool(is_unlocked_fn())
                except Exception:
                    wallet_unlocked = False

        health_slice = {
            "pid": os.getpid(),
            "uptime_s": uptime_s,
            "home_dir": str(request.app.state.config.home_dir),
            "browser_enabled": ctx.browser is not None,
            "wallet_unlocked": wallet_unlocked,
            "version": __version__,
        }

        principal_slice = {
            "agent_id": agent_id,
            "is_root": bool(principal.get("is_root", False)),
            "scopes": list(principal.get("scopes") or []),
        }

        # System slice: call read-only kernel handlers directly to avoid polluting audit/trace tables
        sys_status_data: Any = None
        sys_doctor_data: Any = None
        status_spec = ctx.registry.get("system.status")
        if status_spec is not None:
            try:
                sys_status_data = status_spec.handler(ctx, status_spec.args_model())
            except Exception as exc:
                sys_status_data = {"error": str(exc)}
        doctor_spec = ctx.registry.get("system.doctor")
        if doctor_spec is not None:
            try:
                sys_doctor_data = doctor_spec.handler(ctx, doctor_spec.args_model())
            except Exception as exc:
                sys_doctor_data = {"error": str(exc)}

        if _is_scope_allowed(principal, "policy.audit.verify", "policy.read"):
            try:
                audit_verify_data: Any = ctx.policy.verify_audit_chain()
            except Exception as exc:
                audit_verify_data = {"valid": False, "error": str(exc)}
        else:
            audit_verify_data = {"forbidden": True}

        system_slice = {
            "status": sys_status_data,
            "doctor": sys_doctor_data,
            "audit_verify": audit_verify_data,
        }

        counts_slice = {
            "agents": _safe_sql_count(ctx, "SELECT COUNT(*) FROM agents"),
            "agents_active": _safe_sql_count(ctx, "SELECT COUNT(*) FROM agents WHERE status = 'active'"),
            "memory_kv": _safe_sql_count(ctx, "SELECT COUNT(*) FROM memory_kv"),
            "episodes": _safe_sql_count(ctx, "SELECT COUNT(*) FROM episodes"),
            "events": _safe_sql_count(ctx, "SELECT COUNT(*) FROM events"),
            "jobs": _safe_sql_count(ctx, "SELECT COUNT(*) FROM jobs"),
            "jobs_queued": _safe_sql_count(ctx, "SELECT COUNT(*) FROM jobs WHERE status = 'queued'"),
            "timers": _safe_sql_count(ctx, "SELECT COUNT(*) FROM timers"),
            "workflows": _safe_sql_count(ctx, "SELECT COUNT(*) FROM workflows"),
            "trace_spans": _safe_sql_count(ctx, "SELECT COUNT(*) FROM trace_spans"),
            "approvals_pending": _safe_sql_count(ctx, "SELECT COUNT(*) FROM approvals WHERE status = 'pending'"),
            "escrows_funded": _safe_sql_count(ctx, "SELECT COUNT(*) FROM sim_escrows WHERE status = 'funded'"),
            "sim_transactions": _safe_sql_count(ctx, "SELECT COUNT(*) FROM sim_transactions"),
            "audit_log": _safe_sql_count(ctx, "SELECT COUNT(*) FROM audit_log"),
        }

        tracer = getattr(ctx, "tracer", None)
        summary_data: dict[str, Any] = {}
        if tracer is not None and callable(getattr(tracer, "persisted_summary", None)):
            try:
                summary_data = dict(tracer.persisted_summary())
            except Exception:
                summary_data = {}
        try:
            prom_text = (
                tracer.render_prometheus_metrics(ctx)
                if tracer is not None and callable(getattr(tracer, "render_prometheus_metrics", None))
                else render_prometheus_metrics(ctx)
            )
        except Exception:
            prom_text = ""
        metrics_slice = {
            **summary_data,
            "summary": summary_data,
            "prometheus": prom_text,
        }

        # Wallet slice (scope-checked)
        if not _is_scope_allowed(principal, "wallet.status", "wallet.read"):
            wallet_slice: dict[str, Any] = {"forbidden": True}
        elif ctx.wallet is None:
            wallet_slice = {"available": False}
        else:
            try:
                w_status = ctx.wallet.status()
            except Exception as exc:
                w_status = {"error": str(exc)}
            accounts_out: list[dict[str, Any]] = []
            if wallet_unlocked:
                try:
                    raw_accounts = ctx.wallet.list_accounts()
                except Exception:
                    raw_accounts = []
                for acc in raw_accounts:
                    acc_dict = acc.model_dump(mode="json") if hasattr(acc, "model_dump") else dict(acc)
                    chain_type = str(acc_dict.get("chain_type") or "eth").lower()
                    sim_chain = "sim-sol" if chain_type == "sol" else "sim-eth"
                    try:
                        bal = ctx.wallet.balance(acc_dict["name"], chain=sim_chain, agent_id=agent_id)
                        acc_dict["balance"] = bal.model_dump(mode="json") if hasattr(bal, "model_dump") else bal
                    except Exception:
                        acc_dict["balance"] = None
                    accounts_out.append(acc_dict)

            try:
                approvals_out = [
                    a.model_dump(mode="json") if hasattr(a, "model_dump") else dict(a)
                    for a in ctx.wallet.list_approvals()
                ]
            except Exception:
                approvals_out = []
            try:
                escrows_out = [
                    e.model_dump(mode="json") if hasattr(e, "model_dump") else dict(e)
                    for e in ctx.wallet.list_escrows()
                ]
            except Exception:
                escrows_out = []
            try:
                txs_out = [
                    t.model_dump(mode="json") if hasattr(t, "model_dump") else dict(t)
                    for t in ctx.wallet.history(limit=20)
                ]
            except Exception:
                txs_out = []

            wallet_slice = {
                "status": w_status,
                "accounts": accounts_out,
                "approvals": approvals_out,
                "escrows": escrows_out,
                "transactions": txs_out,
            }

        # Browser slice (never cold-starts Chromium!)
        if ctx.browser is not None and callable(getattr(ctx.browser, "status_snapshot", None)):
            try:
                browser_slice = ctx.browser.status_snapshot()
            except Exception:
                browser_slice = {"running": False, "sessions_count": 0, "sessions": []}
        else:
            browser_slice = {"running": False, "sessions_count": 0, "sessions": []}

        # Agents slice
        if _is_scope_allowed(principal, "agent.list", "agent.read"):
            try:
                agents_list = [a.model_dump(mode="json") for a in ctx.agents.list_agents()]
            except Exception:
                agents_list = []
            try:
                agents_tree = ctx.supervisor.agent_tree() if ctx.supervisor is not None else []
            except Exception:
                agents_tree = []
            if ctx.auth is not None and _is_scope_allowed(principal, "agent.token.list", "agent.admin"):
                try:
                    tokens_list = ctx.auth.list_tokens()
                except Exception:
                    tokens_list = []
            else:
                tokens_list = []
            agents_slice: dict[str, Any] = {
                "list": agents_list,
                "tree": agents_tree,
                "tokens": tokens_list,
            }
        else:
            agents_slice = {"forbidden": True}

        # Recent slice (latest 20)
        recent_events: list[dict[str, Any]] = []
        if ctx.bus is not None and _is_scope_allowed(principal, "bus.history", "bus.read"):
            try:
                recent_events = [e.model_dump(mode="json") for e in ctx.bus.history(limit=20)]
            except Exception:
                recent_events = []

        recent_traces: list[dict[str, Any]] = []
        if tracer is not None and _is_scope_allowed(principal, "trace.list", "policy.read"):
            try:
                recent_traces = tracer.list_traces(limit=20)
            except Exception:
                recent_traces = []

        recent_jobs: list[dict[str, Any]] = []
        if ctx.jobs is not None and _is_scope_allowed(principal, "job.list", "job.read"):
            try:
                recent_jobs = ctx.jobs.list_jobs(limit=20)
            except Exception:
                recent_jobs = []

        recent_workflows: list[dict[str, Any]] = []
        if ctx.workflows is not None and _is_scope_allowed(principal, "workflow.list", "workflow.read"):
            try:
                recent_workflows = ctx.workflows.list_runs(limit=20)
            except Exception:
                recent_workflows = []

        return {
            "health": health_slice,
            "principal": principal_slice,
            "system": system_slice,
            "counts": counts_slice,
            "metrics": metrics_slice,
            "wallet": wallet_slice,
            "browser": browser_slice,
            "agents": agents_slice,
            "recent": {
                "events": recent_events,
                "traces": recent_traces,
                "jobs": recent_jobs,
                "workflows": recent_workflows,
            },
        }

    @app.post("/v1/shell/exec")
    async def shell_exec(
        body: ShellExecRequest,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        dispatcher: CommandDispatcher = request.app.state.dispatcher
        loop = asyncio.get_running_loop()
        t0 = time.perf_counter()
        principal_agent = str(principal.get("agent_id") or "root")
        last_trace_id: list[Optional[str]] = [None]

        def _run_shell_sync() -> tuple[int, str, dict[str, Any]]:
            _ensure_shell_invoke_hook()
            from aios.cli.common import CLIState, emit_result, get_state
            from aios.cli.dsl import ShellDSL, ShellEnv
            from aios.cli.main import cli as root_cli
            from aios.cli.shell import _run_tokens_captured

            def _daemon_shell_invoke(
                click_ctx: Any,
                command: str,
                args: Optional[dict[str, Any]] = None,
                requires_daemon: bool = False,
                exit_on_finish: bool = True,
            ) -> CommandResult:
                state = get_state(click_ctx)
                explicit_agent = state.agent_id != principal_agent
                eff_agent_id, deny_msg = _resolve_request_agent_id(
                    principal,
                    state.agent_id,
                    explicit_in_payload=explicit_agent,
                )
                if deny_msg is None and eff_agent_id is not None and not principal.get("is_root") and eff_agent_id != principal_agent:
                    try:
                        ctx.policy.authorize(
                            principal_agent,
                            "agent.impersonate",
                            resource=f"agent:{eff_agent_id}",
                        )
                    except PolicyDeniedError as exc:
                        deny_msg = exc.message
                if deny_msg is not None or eff_agent_id is None:
                    denied = CommandResult.model_validate(
                        _principal_denied_result(
                            command=command,
                            requested_agent_id=state.agent_id,
                            trace_id=None,
                            message=deny_msg or "Agent token cannot impersonate another agent",
                            details={
                                "authenticated_agent": principal_agent,
                                "requested_agent": state.agent_id,
                            },
                        )
                    )
                    return emit_result(click_ctx, denied, exit_on_finish=exit_on_finish)

                spec = ctx.registry.get(command)
                req_cap = spec.required_capability if spec is not None else None
                if not _is_scope_allowed(principal, command, req_cap):
                    denied = CommandResult.model_validate(
                        _principal_denied_result(
                            command=command,
                            requested_agent_id=eff_agent_id,
                            trace_id=None,
                            message=f"Token scope does not allow command '{command}'",
                            details={
                                "authenticated_agent": principal_agent,
                                "command": command,
                                "required_capability": req_cap,
                                "scopes": principal.get("scopes", []),
                            },
                        )
                    )
                    return emit_result(click_ctx, denied, exit_on_finish=exit_on_finish)

                fut = asyncio.run_coroutine_threadsafe(
                    dispatcher.dispatch_async(
                        command,
                        args or {},
                        agent_id=eff_agent_id,
                        via="daemon_shell",
                        dry_run=state.dry_run,
                        idempotency_key=state.idempotency_key,
                    ),
                    loop,
                )
                result = fut.result()
                if isinstance(result.meta, dict) and result.meta.get("trace_id"):
                    last_trace_id[0] = str(result.meta["trace_id"])
                return emit_result(click_ctx, result, exit_on_finish=exit_on_finish)

            session_state = CLIState(
                as_json=bool(body.as_json),
                agent_id=principal_agent,
                home=str(request.app.state.config.home_dir),
                in_shell=True,
            )
            setattr(session_state, "shell_principal", principal)
            dsl = ShellDSL(ShellEnv(vars=dict(body.vars or {})))

            def _check_impersonate(target_agent: str) -> Optional[str]:
                if principal.get("is_root") or target_agent == principal_agent:
                    return None
                _, deny_msg = _resolve_request_agent_id(
                    principal,
                    target_agent,
                    explicit_in_payload=True,
                )
                if deny_msg is not None:
                    return deny_msg
                try:
                    ctx.policy.authorize(
                        principal_agent,
                        "agent.impersonate",
                        resource=f"agent:{target_agent}",
                    )
                except PolicyDeniedError as exc:
                    return exc.message
                return None

            def _command_runner(tokens: list[str], stdin_text: Optional[str]) -> tuple[bool, int, str]:
                if not tokens:
                    return True, 0, ""
                scan = tokens[1:] if tokens[0].lower() == "aios" and len(tokens) > 1 else list(tokens)
                if not scan:
                    return True, 0, ""

                # Validate forbidden options and locate the subcommand head token.
                head: Optional[str] = None
                idx = 0
                while idx < len(scan):
                    tok = scan[idx]
                    if tok == "--":
                        if head is None and idx + 1 < len(scan):
                            head = scan[idx + 1].lower()
                        break
                    if (
                        tok == "--standalone"
                        or tok.startswith("--standalone=")
                        or tok == "--home"
                        or tok.startswith("--home=")
                        or tok == "--token"
                        or tok.startswith("--token=")
                    ):
                        click.echo(
                            f"Error: ERR_POLICY_DENIED: option '{tok.split('=', 1)[0]}' is not permitted in daemon shell",
                            err=True,
                        )
                        return True, int(ExitCode.ERR_POLICY_DENIED), ""
                    if tok in ("-a", "--agent"):
                        target_agent = scan[idx + 1].strip() if idx + 1 < len(scan) else ""
                        deny_msg = _check_impersonate(target_agent)
                        if deny_msg is not None:
                            click.echo(f"Error: ERR_POLICY_DENIED: {deny_msg}", err=True)
                            return True, int(ExitCode.ERR_POLICY_DENIED), ""
                        idx += 2
                        continue
                    if tok.startswith("--agent="):
                        target_agent = tok.split("=", 1)[1].strip()
                        deny_msg = _check_impersonate(target_agent)
                        if deny_msg is not None:
                            click.echo(f"Error: ERR_POLICY_DENIED: {deny_msg}", err=True)
                            return True, int(ExitCode.ERR_POLICY_DENIED), ""
                        idx += 1
                        continue
                    if tok.startswith("-a") and len(tok) > 2 and not tok.startswith("--"):
                        target_agent = tok[2:].strip()
                        deny_msg = _check_impersonate(target_agent)
                        if deny_msg is not None:
                            click.echo(f"Error: ERR_POLICY_DENIED: {deny_msg}", err=True)
                            return True, int(ExitCode.ERR_POLICY_DENIED), ""
                        idx += 1
                        continue
                    if tok == "--idempotency-key":
                        idx += 2
                        continue
                    if tok.startswith("-"):
                        idx += 1
                        continue
                    if head is None:
                        head = tok.lower()
                    idx += 1

                if head in _SHELL_DENIED_COMMANDS:
                    click.echo(
                        f"Error: ERR_POLICY_DENIED: command '{head}' is not permitted in daemon shell",
                        err=True,
                    )
                    return True, int(ExitCode.ERR_POLICY_DENIED), ""
                if head == "use" and len(scan) == 2:
                    target_agent = scan[1].strip()
                    deny_msg = _check_impersonate(target_agent)
                    if deny_msg is not None:
                        click.echo(f"Error: ERR_POLICY_DENIED: {deny_msg}", err=True)
                        return True, int(ExitCode.ERR_POLICY_DENIED), ""
                return _run_tokens_captured(
                    tokens,
                    stdin_text,
                    session_state=session_state,
                    root_cli=root_cli,
                )

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with _SHELL_STDIO_LOCK:
                hook_tok = _SHELL_EXEC_HOOK.set(_daemon_shell_invoke)
                principal_tok = _SHELL_PRINCIPAL.set(principal)
                kctx_tok = _SHELL_KERNEL_CTX.set(ctx)
                try:
                    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                        _, exit_code = dsl.execute_line(body.line, command_runner=_command_runner)
                finally:
                    _SHELL_KERNEL_CTX.reset(kctx_tok)
                    _SHELL_PRINCIPAL.reset(principal_tok)
                    _SHELL_EXEC_HOOK.reset(hook_tok)

            stdout_text = out_buf.getvalue()
            stderr_text = err_buf.getvalue()
            if stdout_text and stderr_text:
                sep = "" if stdout_text.endswith("\n") else "\n"
                combined_output = f"{stdout_text}{sep}{stderr_text}"
            else:
                combined_output = stdout_text or stderr_text
            return int(exit_code), combined_output, dict(dsl.env.vars)

        exit_code, output, updated_vars = await asyncio.to_thread(_run_shell_sync)
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "ok": exit_code == 0,
            "exit_code": exit_code,
            "output": output,
            "vars": updated_vars,
            "last_trace_id": last_trace_id[0],
            "duration_ms": duration_ms,
        }

    @app.get("/v1/settings")
    async def get_settings(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        started = float(getattr(request.app.state, "started_monotonic", time.monotonic()))
        uptime_s = round(max(0.0, time.monotonic() - started), 3)
        agent_id = str(principal.get("agent_id") or "root")
        is_root = bool(principal.get("is_root"))
        req_ctx = ctx.with_request(agent_id=agent_id, trace_id=new_id("tr"))

        def _can_read_slice(command: str, capability: str, resource: str) -> bool:
            if not _is_scope_allowed(principal, command, capability):
                return False
            if is_root:
                return True
            try:
                ctx.policy.authorize(agent_id, capability, resource=resource)
                return True
            except PolicyDeniedError:
                return False

        wallet_unlocked = False
        if ctx.wallet is not None:
            is_unlocked_fn = getattr(ctx.wallet, "is_unlocked", None)
            if callable(is_unlocked_fn):
                try:
                    wallet_unlocked = bool(is_unlocked_fn())
                except Exception:
                    wallet_unlocked = False

        # Brain & Obsidian status
        can_brain = _can_read_slice("brain.obsidian.status", "brain.read", "/v1/settings#brain")
        brain_obj = getattr(ctx, "brain", None)
        brain_slice: dict[str, Any]
        if can_brain:
            obsidian_status: dict[str, Any] = {"configured": False, "connected": False}
            notes_count = _safe_sql_count(ctx, "SELECT COUNT(*) FROM brain_nodes")
            vault_dir = ""
            if brain_obj is not None:
                vault_obj = getattr(brain_obj, "vault", None)
                active_root = getattr(vault_obj, "active_root", None) if vault_obj is not None else None
                vault_dir = str(
                    active_root
                    or getattr(brain_obj, "vault_dir", "")
                    or getattr(brain_obj, "root_dir", "")
                    or ""
                )
            obs_spec = ctx.registry.get("brain.obsidian.status")
            if obs_spec is not None:
                try:
                    raw_obs = dict(obs_spec.handler(req_ctx, obs_spec.args_model()))
                    connected = bool(raw_obs.get("connected", False))
                    obsidian_status = {
                        **raw_obs,
                        "connected": connected,
                        "configured": bool(raw_obs.get("configured", connected)),
                    }
                except Exception as exc:
                    obsidian_status = {"configured": False, "connected": False, "error": str(exc)}
            elif brain_obj is not None:
                obs_mgr = getattr(brain_obj, "obsidian", None)
                obs_fn = (
                    getattr(obs_mgr, "status", None)
                    if obs_mgr is not None
                    else getattr(brain_obj, "obsidian_status", None)
                )
                if callable(obs_fn):
                    try:
                        raw_obs = dict(obs_fn())
                        connected = bool(raw_obs.get("connected", False))
                        if not is_root:
                            obsidian_status = {
                                "connected": connected,
                                "configured": bool(raw_obs.get("configured", connected)),
                                "mode": raw_obs.get("mode"),
                            }
                        else:
                            obsidian_status = {
                                **raw_obs,
                                "connected": connected,
                                "configured": bool(raw_obs.get("configured", connected)),
                            }
                    except Exception as exc:
                        obsidian_status = {"configured": False, "connected": False, "error": str(exc)}
            brain_slice = {
                "available": brain_obj is not None,
                "notes_count": notes_count,
                "obsidian": obsidian_status,
            }
            if is_root:
                brain_slice["vault_dir"] = vault_dir
        else:
            brain_slice = {
                "available": False,
                "authorized": False,
            }

        # Librarian scheduler status
        can_librarian = _can_read_slice("brain.read", "brain.read", "/v1/settings#librarian")
        lib_sched = getattr(request.app.state, "librarian_scheduler", None)
        if can_librarian:
            librarian_info: dict[str, Any] = {
                "available": lib_sched is not None,
                "enabled": bool(lib_sched.enabled) if lib_sched is not None else False,
                "interval_s": float(lib_sched.interval_s) if lib_sched is not None else 0.0,
                "runs": int(lib_sched.runs) if lib_sched is not None else 0,
                "last_summary": dict(lib_sched.last_summary) if lib_sched is not None else {},
            }
        else:
            librarian_info = {
                "available": False,
                "enabled": False,
                "authorized": False,
            }

        # Providers
        providers_mgr = getattr(ctx, "providers", None)
        providers_list: list[dict[str, Any]] = []
        if providers_mgr is not None and _can_read_slice("provider.list", "provider.read", "/v1/settings#providers"):
            try:
                providers_list = list(providers_mgr.list_providers())
            except Exception:
                providers_list = []

        # Security Profiles
        profiles_list: list[dict[str, Any]] = []
        active_profile = ""
        if _can_read_slice("profile.ls", "profile.read", "/v1/settings#security"):
            active_profile = "autonomous"
            profiles_spec = ctx.registry.get("profile.ls")
            if profiles_spec is not None:
                try:
                    p_res = profiles_spec.handler(req_ctx, profiles_spec.args_model())
                    if isinstance(p_res, dict):
                        profiles_list = list(p_res.get("profiles") or [])
                except Exception:
                    pass
            show_spec = ctx.registry.get("profile.show")
            if show_spec is not None and _can_read_slice("profile.show", "profile.read", "/v1/settings#security"):
                try:
                    s_res = show_spec.handler(req_ctx, show_spec.args_model(agent_id=agent_id))
                    if isinstance(s_res, dict) and s_res.get("profile"):
                        active_profile = str(s_res["profile"])
                except Exception:
                    pass

        daemon_info: dict[str, Any] = {
            "pid": os.getpid(),
            "uptime_s": uptime_s,
            "browser_enabled": ctx.browser is not None,
            "wallet_unlocked": wallet_unlocked,
        }
        if is_root:
            daemon_info["home_dir"] = str(request.app.state.config.home_dir)

        return {
            "version": __version__,
            "daemon": daemon_info,
            "brain": brain_slice,
            "librarian": librarian_info,
            "providers": {
                "count": len(providers_list),
                "items": providers_list,
                "default_tier": "auto",
            },
            "security": {
                "agent_id": agent_id,
                "active_profile": active_profile,
                "profiles": profiles_list,
            },
        }

    @app.post("/v1/settings/librarian")
    async def update_librarian_settings(
        body: LibrarianSettingsRequest,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        kctx: KernelContext = request.app.state.ctx
        agent_id = str(principal.get("agent_id") or "root")
        if not principal.get("is_root"):
            if not _is_scope_allowed(principal, "brain.admin", "brain.admin"):
                raise HTTPException(
                    status_code=403,
                    detail="Insufficient permissions to configure librarian",
                )
            try:
                agent_rec = kctx.agents.get(agent_id)
            except NotFoundError as exc:
                raise HTTPException(status_code=403, detail=f"Agent '{agent_id}' not found") from exc
            if agent_rec.status != "active":
                raise HTTPException(
                    status_code=403,
                    detail=f"Agent '{agent_id}' is '{agent_rec.status}' and cannot configure librarian",
                )
            try:
                kctx.policy.authorize(agent_id, "brain.admin", resource="/v1/settings/librarian")
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc

        lib_sched = getattr(request.app.state, "librarian_scheduler", None)
        if lib_sched is None:
            if getattr(kctx, "librarian", None) is not None:
                lib_sched = LibrarianScheduler(kctx.librarian, interval_s=resolve_librarian_interval())
                request.app.state.librarian_scheduler = lib_sched
        if lib_sched is None:
            raise HTTPException(status_code=503, detail="Librarian subsystem is not available")

        if body.interval_s is not None:
            lib_sched.interval_s = max(0.0, float(body.interval_s))

        run_summary: Optional[dict[str, Any]] = None
        if body.run_now:
            run_summary = await asyncio.to_thread(lib_sched.run_once)

        return {
            "ok": True,
            "librarian": {
                "available": True,
                "enabled": bool(lib_sched.enabled),
                "interval_s": float(lib_sched.interval_s),
                "runs": int(lib_sched.runs),
                "last_summary": dict(lib_sched.last_summary),
            },
            "run_summary": run_summary,
        }

    @app.get("/")
    async def root_redirect() -> RedirectResponse:
        return RedirectResponse(url="/ui", status_code=303)

    @app.get("/sw.js")
    async def service_worker() -> FileResponse:
        sw_path = (_UI_STATIC_DIR / "sw.js").resolve()
        try:
            sw_path.relative_to(_UI_STATIC_DIR)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="Service worker not found") from exc
        if not sw_path.is_file():
            raise HTTPException(status_code=404, detail="Service worker not found")
        return FileResponse(
            sw_path,
            media_type="application/javascript; charset=utf-8",
            headers={
                "Service-Worker-Allowed": "/",
                "Cache-Control": "no-cache",
            },
        )

    @app.get("/manifest.json")
    async def root_manifest() -> FileResponse:
        manifest_path = (_UI_STATIC_DIR / "manifest.json").resolve()
        try:
            manifest_path.relative_to(_UI_STATIC_DIR)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="Manifest not found") from exc
        if not manifest_path.is_file():
            raise HTTPException(status_code=404, detail="Manifest not found")
        return FileResponse(
            manifest_path,
            media_type="application/manifest+json; charset=utf-8",
            headers={"Cache-Control": "no-cache"},
        )

    @app.get("/favicon.ico")
    async def favicon() -> Response:
        ico_path = (_UI_STATIC_DIR / "favicon.ico").resolve()
        try:
            ico_path.relative_to(_UI_STATIC_DIR)
            if ico_path.is_file():
                return FileResponse(ico_path, media_type="image/x-icon", headers={"Cache-Control": "public, max-age=86400"})
        except ValueError:
            pass
        return Response(status_code=204)

    @app.get("/ui")
    @app.get("/ui/")
    async def ui_index() -> FileResponse:
        index_path = (_UI_STATIC_DIR / "index.html").resolve()
        try:
            index_path.relative_to(_UI_STATIC_DIR)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="UI index not found") from exc
        if not index_path.is_file():
            raise HTTPException(status_code=404, detail="UI index not found")
        return FileResponse(
            index_path,
            media_type="text/html; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/ui/{asset_path:path}")
    async def ui_asset(asset_path: str) -> FileResponse:
        if not asset_path or asset_path.endswith("/"):
            target = (_UI_STATIC_DIR / asset_path / "index.html").resolve()
        else:
            target = (_UI_STATIC_DIR / asset_path).resolve()
        try:
            target.relative_to(_UI_STATIC_DIR)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="Asset not found") from exc
        if not target.is_file():
            raise HTTPException(status_code=404, detail="Asset not found")
        guessed_type, _ = mimetypes.guess_type(str(target))
        if target.suffix == ".js":
            media_type = "application/javascript; charset=utf-8"
        elif target.suffix == ".css":
            media_type = "text/css; charset=utf-8"
        elif target.suffix == ".html":
            media_type = "text/html; charset=utf-8"
        elif target.suffix == ".svg":
            media_type = "image/svg+xml"
        elif target.suffix == ".json":
            media_type = "application/json; charset=utf-8"
        else:
            media_type = guessed_type or "application/octet-stream"
        cache_ctrl = "no-store" if target.suffix == ".html" else "no-cache"
        return FileResponse(
            target,
            media_type=media_type,
            headers={"Cache-Control": cache_ctrl},
        )
