"""AIOS Kernel Daemon FastAPI application factory, lifespan, and runner."""

from __future__ import annotations

import argparse
import asyncio
import fcntl
import inspect
import json
import os
import secrets
import signal
import socket
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Optional

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse

from aios import __version__
from aios.brain.scheduler import LibrarianScheduler, resolve_librarian_interval
from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode, NotFoundError
from aios.core.models import CommandError, CommandResult, new_id, utc_now_iso
from aios.daemon.auth import (
    _AUTH_TICKET_TTL_S,
    _UI_SESSION_TTL_S,
    _WEBHOOK_MAX_BODY_BYTES,
    _authenticate_websocket,
    _check_csrf_same_origin,
    _dispatch_read_as_principal,
    _extract_presented_token,
    _is_scope_allowed,
    _principal_denied_result,
    _prune_expiring_map,
    _read_request_body_capped,
    _resolve_request_agent_id,
    _verify_token_to_principal,
    register_auth_routes,
    require_principal,
)
from aios.daemon.pty_ws import (
    _PTY_CONTAINER_REF_RE,
    _PTY_MAX_CONCURRENT_SESSIONS,
    _PTY_MAX_FRAME_BYTES,
    _build_pty_env,
    _handle_pty_websocket,
    _is_valid_container_ref,
    register_pty_routes,
)
from aios.daemon.routes_box_files import register_box_file_routes
from aios.daemon.routes_chat import register_chat_routes
from aios.daemon.routes_observability import (
    _authorize_observability_request,
    register_observability_routes,
)
from aios.daemon.routes_openai import register_openai_routes
from aios.daemon.routes_settings import (
    _SHELL_EXEC_HOOK,
    _SHELL_HOOK_INSTALLED,
    _SHELL_HOOK_INSTALL_LOCK,
    _SHELL_STDIO_LOCK,
    _UI_STATIC_DIR,
    _ensure_shell_invoke_hook,
    _safe_sql_count,
    register_settings_and_ui_routes,
)
from aios.daemon.routes_webhooks import register_webhook_routes
from aios.daemon.schemas import (
    ApprovalDecideRequest,
    AuthSessionRequest,
    ChatCompletionsRequest,
    LibrarianSettingsRequest,
    RpcRequest,
    ShellExecRequest,
    ToolCallRequest,
)
from aios.kernel.context import KernelContext, build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.tracing import render_prometheus_metrics
from aios.runtime.chat_threads import ChatThreadStore


def _is_unix_socket_alive(socket_path: Path) -> bool:
    if not socket_path.exists():
        return False
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(1.0)
    try:
        sock.connect(str(socket_path))
        return True
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        try:
            content = stat_path.read_text(encoding="utf-8", errors="replace")
            rparen = content.rfind(")")
            if rparen != -1:
                state = content[rparen + 2 : rparen + 3]
                if state == "Z":
                    return False
        except OSError:
            pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _cleanup_daemon_files(config: AIOSConfig) -> None:
    for path in (config.socket_path, config.pid_path, config.daemon_info_path):
        try:
            if path.exists() or path.is_symlink():
                path.unlink()
        except OSError:
            pass


async def _close_kernel_context(ctx: KernelContext) -> None:
    supervisor = getattr(ctx, "supervisor", None)
    if supervisor is not None:
        shutdown_fn = getattr(supervisor, "shutdown_all", None)
        if callable(shutdown_fn):
            try:
                shutdown_fn()
            except Exception:
                pass
    harnesses = getattr(ctx, "harnesses", None)
    if harnesses is not None:
        h_shutdown = getattr(harnesses, "shutdown_all", None)
        if callable(h_shutdown):
            try:
                h_shutdown()
            except Exception:
                pass
    mcp_client = getattr(ctx, "mcp_client", None)
    if mcp_client is not None:
        m_shutdown = getattr(mcp_client, "shutdown_all", None)
        if callable(m_shutdown):
            try:
                m_shutdown()
            except Exception:
                pass
    os_tools = getattr(ctx, "os_tools", None)
    if os_tools is not None:
        o_shutdown = getattr(os_tools, "shutdown_all", None)
        if callable(o_shutdown):
            try:
                o_shutdown()
            except Exception:
                pass
    plugins = getattr(ctx, "plugins", None)
    if plugins is not None:
        p_shutdown = getattr(plugins, "shutdown", None)
        if callable(p_shutdown):
            try:
                p_shutdown()
            except Exception:
                pass
    desktop = getattr(ctx, "desktop", None)
    if desktop is not None:
        d_shutdown = getattr(desktop, "shutdown_all", None) or getattr(desktop, "close", None)
        if callable(d_shutdown):
            try:
                d_shutdown()
            except Exception:
                pass
    boxes = getattr(ctx, "boxes", None)
    if boxes is not None:
        b_shutdown = getattr(boxes, "shutdown_all", None) or getattr(boxes, "close", None)
        if callable(b_shutdown):
            try:
                b_shutdown()
            except Exception:
                pass
        else:
            try:
                running = boxes.list_boxes(status="running", caller_agent="root")
                for box in running:
                    bid = box.get("box_id")
                    if bid:
                        try:
                            boxes.stop_box(str(bid), caller_agent="root")
                        except Exception:
                            pass
            except Exception:
                pass
    brain = getattr(ctx, "brain", None)
    if brain is not None:
        br_shutdown = getattr(brain, "close", None) or getattr(brain, "shutdown", None)
        if callable(br_shutdown):
            try:
                br_shutdown()
            except Exception:
                pass
    if ctx.browser is not None:
        close_fn = getattr(ctx.browser, "close", None)
        if callable(close_fn):
            try:
                res = close_fn()
                if inspect.isawaitable(res):
                    await res
            except Exception:
                pass
    try:
        ctx.store.close()
    except Exception:
        pass



def create_app(
    config: AIOSConfig,
    token: str,
    enable_browser: bool = True,
    shared_state: Optional[dict[str, Any]] = None,
) -> FastAPI:
    """Create the AIOS kernel daemon FastAPI application."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if shared_state is not None and "ctx" in shared_state and "dispatcher" in shared_state:
            app.state.ctx = shared_state["ctx"]
            app.state.dispatcher = shared_state["dispatcher"]
            app.state.started_monotonic = shared_state["started_monotonic"]
            app.state.stop_event = shared_state.get("stop_event")
            owns_ctx = False
        else:
            ctx = build_kernel(config, enable_browser=enable_browser)
            dispatcher = CommandDispatcher(ctx)
            started_monotonic = time.monotonic()
            stop_event = (
                shared_state.setdefault("stop_event", asyncio.Event())
                if shared_state is not None
                else asyncio.Event()
            )
            app.state.ctx = ctx
            app.state.dispatcher = dispatcher
            app.state.started_monotonic = started_monotonic
            app.state.stop_event = stop_event
            if shared_state is not None:
                shared_state["ctx"] = ctx
                shared_state["dispatcher"] = dispatcher
                shared_state["started_monotonic"] = started_monotonic
            owns_ctx = True

        kctx_init: KernelContext = app.state.ctx
        if shared_state is not None:
            if "librarian_scheduler" not in shared_state and getattr(kctx_init, "librarian", None) is not None:
                shared_state.setdefault(
                    "librarian_scheduler",
                    LibrarianScheduler(
                        kctx_init.librarian,
                        interval_s=resolve_librarian_interval(),
                    ),
                )
            if "chat_threads" not in shared_state:
                existing_ct = getattr(kctx_init, "chat_threads", None)
                shared_state.setdefault(
                    "chat_threads",
                    existing_ct if isinstance(existing_ct, ChatThreadStore) else ChatThreadStore(kctx_init.store),
                )
            app.state.librarian_scheduler = shared_state.get("librarian_scheduler")
            app.state.chat_threads = shared_state.get("chat_threads")
        else:
            if getattr(app.state, "librarian_scheduler", None) is None and getattr(kctx_init, "librarian", None) is not None:
                app.state.librarian_scheduler = LibrarianScheduler(
                    kctx_init.librarian,
                    interval_s=resolve_librarian_interval(),
                )
            elif not hasattr(app.state, "librarian_scheduler"):
                app.state.librarian_scheduler = None
            if getattr(app.state, "chat_threads", None) is None:
                existing_ct = getattr(kctx_init, "chat_threads", None)
                app.state.chat_threads = (
                    existing_ct if isinstance(existing_ct, ChatThreadStore) else ChatThreadStore(kctx_init.store)
                )

        worker_task: Optional[asyncio.Task[None]] = None
        if owns_ctx or (shared_state is not None and "worker_task" not in shared_state):

            async def _background_worker() -> None:
                stop_ev: asyncio.Event = app.state.stop_event
                last_watchdog = time.monotonic()
                last_trigger_poll = 0.0
                while not stop_ev.is_set():
                    try:
                        kctx: KernelContext = app.state.ctx
                        jobs_mgr = getattr(kctx, "jobs", None)
                        if jobs_mgr is not None:
                            jobs_mgr.tick_timers()
                            await jobs_mgr.process_pending_async(limit=10)
                        now_mono = time.monotonic()
                        if now_mono - last_trigger_poll >= 1.0:
                            last_trigger_poll = now_mono
                            triggers_mgr = getattr(kctx, "triggers", None)
                            if triggers_mgr is not None:
                                poll_fn = getattr(triggers_mgr, "poll_due_triggers", None)
                                if callable(poll_fn):
                                    await asyncio.to_thread(poll_fn)
                        if now_mono - last_watchdog >= 5.0:
                            last_watchdog = now_mono
                            sup = getattr(kctx, "supervisor", None)
                            if sup is not None:
                                sup.check_stale_heartbeats()
                        lib_sched = getattr(app.state, "librarian_scheduler", None)
                        if lib_sched is None and getattr(kctx, "librarian", None) is not None:
                            lib_sched = LibrarianScheduler(kctx.librarian, interval_s=resolve_librarian_interval())
                            app.state.librarian_scheduler = lib_sched
                            if shared_state is not None:
                                shared_state["librarian_scheduler"] = lib_sched
                        if lib_sched is not None and lib_sched.due():
                            await asyncio.to_thread(lib_sched.run_once)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(stop_ev.wait(), timeout=0.25)
                    except asyncio.TimeoutError:
                        continue

            worker_task = asyncio.create_task(_background_worker())
            if shared_state is not None:
                shared_state["worker_task"] = worker_task

        try:
            yield
        finally:
            if worker_task is not None:
                if app.state.stop_event is not None:
                    app.state.stop_event.set()
                worker_task.cancel()
                try:
                    await worker_task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    pass
            if owns_ctx:
                _lib_sched = (
                    shared_state.get("librarian_scheduler")
                    if shared_state is not None
                    else getattr(app.state, "librarian_scheduler", None)
                )
                if _lib_sched is not None:
                    await asyncio.to_thread(_lib_sched.stop)
                await _close_kernel_context(app.state.ctx)


    app = FastAPI(title="AIOS Kernel Daemon", version=__version__, lifespan=lifespan)

    if shared_state is not None:
        ui_sessions: dict[str, dict[str, Any]] = shared_state.setdefault("ui_sessions", {})
        auth_tickets: dict[str, dict[str, Any]] = shared_state.setdefault("auth_tickets", {})
        pty_state: dict[str, int] = shared_state.setdefault("pty_state", {"active": 0})
    else:
        ui_sessions = {}
        auth_tickets = {}
        pty_state = {"active": 0}
    app.state.config = config
    app.state.token = token
    app.state.ui_sessions = ui_sessions
    app.state.auth_tickets = auth_tickets
    app.state.pty_state = pty_state

    @app.get("/v1/health")
    async def health(request: Request) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        started = float(getattr(request.app.state, "started_monotonic", time.monotonic()))
        uptime_s = round(max(0.0, time.monotonic() - started), 3)
        wallet_unlocked = False
        if ctx.wallet is not None:
            is_unlocked_fn = getattr(ctx.wallet, "is_unlocked", None)
            if callable(is_unlocked_fn):
                try:
                    wallet_unlocked = bool(is_unlocked_fn())
                except Exception:
                    wallet_unlocked = False
        return {
            "status": "ok",
            "pid": os.getpid(),
            "uptime_s": uptime_s,
            "home_dir": str(config.home_dir),
            "browser_enabled": ctx.browser is not None,
            "wallet_unlocked": wallet_unlocked,
        }

    @app.get("/v1/metrics")
    async def metrics(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> PlainTextResponse:
        ctx: KernelContext = request.app.state.ctx
        _authorize_observability_request(
            ctx,
            principal,
            command="metrics.prometheus",
            allowed_scopes=("system.read", "metrics.read"),
            policy_capability="system.read",
            resource="/v1/metrics",
        )
        payload = render_prometheus_metrics(ctx)
        return PlainTextResponse(
            content=payload,
            media_type="text/plain; version=0.0.4",
        )

    @app.post("/v1/rpc")
    async def rpc(
        body: RpcRequest,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        explicit_agent = "agent_id" in body.model_fields_set
        eff_agent_id, deny_msg = _resolve_request_agent_id(
            principal, body.agent_id, explicit_in_payload=explicit_agent
        )
        if deny_msg is not None or eff_agent_id is None:
            return _principal_denied_result(
                command=body.command,
                requested_agent_id=str(body.agent_id or "root"),
                trace_id=body.trace_id,
                message=deny_msg or "Agent token cannot impersonate another agent",
                details={
                    "authenticated_agent": principal.get("agent_id"),
                    "requested_agent": body.agent_id,
                },
            )

        ctx: KernelContext = request.app.state.ctx
        spec = ctx.registry.get(body.command)
        req_cap = spec.required_capability if spec is not None else None
        if not _is_scope_allowed(principal, body.command, req_cap):
            return _principal_denied_result(
                command=body.command,
                requested_agent_id=eff_agent_id,
                trace_id=body.trace_id,
                message=f"Token scope does not allow command '{body.command}'",
                details={
                    "authenticated_agent": principal.get("agent_id"),
                    "command": body.command,
                    "required_capability": req_cap,
                    "scopes": principal.get("scopes", []),
                },
            )

        dispatcher: CommandDispatcher = request.app.state.dispatcher
        result = await dispatcher.dispatch_async(
            body.command,
            body.args,
            agent_id=eff_agent_id,
            via="daemon",
            trace_id=body.trace_id,
            dry_run=body.dry_run,
            idempotency_key=body.idempotency_key,
        )
        return result.model_dump(mode="json")

    @app.get("/v1/tools")
    async def list_tools(
        request: Request,
        format: str = Query(default="openai"),
        prefix: Optional[str] = Query(default=None),
        _: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        tools = ctx.registry.export_schemas(fmt=format, prefix=prefix)
        return {"tools": tools}

    @app.post("/v1/tools/{tool_name}")
    async def call_tool(
        tool_name: str,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        dispatcher: CommandDispatcher = request.app.state.dispatcher

        raw_body: Any = {}
        body_bytes = await _read_request_body_capped(request, _WEBHOOK_MAX_BODY_BYTES)
        if body_bytes.strip():
            try:
                raw_body = json.loads(body_bytes.decode("utf-8"))
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid JSON body: {exc}") from exc
            if not isinstance(raw_body, dict):
                raise HTTPException(status_code=400, detail="Request body must be a JSON object")

        if "args" in raw_body and isinstance(raw_body["args"], dict):
            parsed = ToolCallRequest.model_validate(raw_body)
            args = parsed.args
            raw_agent_id = parsed.agent_id
            explicit_agent = "agent_id" in parsed.model_fields_set
            trace_id = parsed.trace_id
            dry_run = parsed.dry_run
            idempotency_key = parsed.idempotency_key
        else:
            args = dict(raw_body)
            explicit_agent = "agent_id" in args
            raw_agent_val = args.pop("agent_id", "root")
            raw_agent_id = str(raw_agent_val) if raw_agent_val is not None else None
            raw_trace = args.pop("trace_id", None)
            trace_id = str(raw_trace) if raw_trace is not None else None
            dry_run = bool(args.pop("dry_run", False))
            raw_idem = args.pop("idempotency_key", None)
            idempotency_key = str(raw_idem) if raw_idem is not None else None

        eff_agent_id, deny_msg = _resolve_request_agent_id(
            principal, raw_agent_id, explicit_in_payload=explicit_agent
        )
        if deny_msg is not None or eff_agent_id is None:
            return _principal_denied_result(
                command=tool_name,
                requested_agent_id=str(raw_agent_id or "root"),
                trace_id=trace_id,
                message=deny_msg or "Agent token cannot impersonate another agent",
                details={
                    "authenticated_agent": principal.get("agent_id"),
                    "requested_agent": raw_agent_id,
                },
            )

        spec = ctx.registry.get_by_tool_name(tool_name)
        if spec is None:
            err = NotFoundError(
                f"Unknown tool '{tool_name}'",
                details={"tool_name": tool_name},
            )
            res = CommandResult(
                ok=False,
                command=tool_name,
                exit_code=int(ExitCode.ERR_NOT_FOUND),
                agent_id=eff_agent_id,
                timestamp=utc_now_iso(),
                duration_ms=0.0,
                data=None,
                error=CommandError(
                    code=err.code,
                    message=err.message,
                    details=err.details,
                    retryable=err.retryable,
                ),
                meta={"trace_id": trace_id or new_id("tr"), "via": "daemon"},
            )
            return res.model_dump(mode="json")

        if not _is_scope_allowed(principal, spec.name, spec.required_capability):
            return _principal_denied_result(
                command=spec.name,
                requested_agent_id=eff_agent_id,
                trace_id=trace_id,
                message=f"Token scope does not allow command '{spec.name}'",
                details={
                    "authenticated_agent": principal.get("agent_id"),
                    "command": spec.name,
                    "tool_name": tool_name,
                    "required_capability": spec.required_capability,
                    "scopes": principal.get("scopes", []),
                },
            )

        result = await dispatcher.dispatch_async(
            spec.name,
            args,
            agent_id=eff_agent_id,
            via="daemon",
            trace_id=trace_id,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
        )
        return result.model_dump(mode="json")

    register_openai_routes(app)
    register_observability_routes(app)
    register_webhook_routes(app)
    register_chat_routes(app)
    register_box_file_routes(app)
    register_auth_routes(app)
    register_settings_and_ui_routes(app)
    register_pty_routes(app)

    return app


def _write_daemon_metadata(
    config: AIOSConfig,
    token: str,
    http_host: Optional[str],
    http_port: Optional[int],
) -> None:
    http_url = f"http://{http_host}:{http_port}" if http_host and http_port else None
    info = {
        "pid": os.getpid(),
        "uds": str(config.socket_path),
        "http_url": http_url,
        "token": token,
        "started_at": utc_now_iso(),
    }
    config.daemon_info_path.write_text(json.dumps(info, indent=2), encoding="utf-8")
    os.chmod(config.daemon_info_path, 0o600)
    config.pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8")
    os.chmod(config.pid_path, 0o600)


async def _serve_daemon(
    config: AIOSConfig,
    token: str,
    http_host: Optional[str] = None,
    http_port: Optional[int] = None,
    enable_browser: bool = True,
) -> None:
    shared_state: dict[str, Any] = {"stop_event": asyncio.Event()}
    uds_app = create_app(
        config=config,
        token=token,
        enable_browser=enable_browser,
        shared_state=shared_state,
    )

    uds_config = uvicorn.Config(
        uds_app,
        uds=str(config.socket_path),
        log_level="warning",
        access_log=False,
        timeout_graceful_shutdown=2.0,
    )
    uds_server = uvicorn.Server(uds_config)
    servers: list[uvicorn.Server] = [uds_server]

    if http_host and http_port:
        http_app = create_app(
            config=config,
            token=token,
            enable_browser=enable_browser,
            shared_state=shared_state,
        )
        http_config = uvicorn.Config(
            http_app,
            host=http_host,
            port=int(http_port),
            log_level="warning",
            access_log=False,
            timeout_graceful_shutdown=2.0,
        )
        servers.append(uvicorn.Server(http_config))

    def _request_shutdown(*_args: Any) -> None:
        stop_event = shared_state.get("stop_event")
        if isinstance(stop_event, asyncio.Event):
            stop_event.set()
        for srv in servers:
            srv.should_exit = True

    loop = asyncio.get_running_loop()
    installed_signals: list[signal.Signals] = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_shutdown)
            installed_signals.append(sig)
        except (NotImplementedError, RuntimeError, ValueError):
            pass

    async def _run_server(srv: uvicorn.Server) -> None:
        await srv._serve()

    try:
        tasks = [asyncio.create_task(_run_server(srv)) for srv in servers]
        await asyncio.gather(*tasks)
    finally:
        for sig in installed_signals:
            try:
                loop.remove_signal_handler(sig)
            except Exception:
                pass
        ctx = shared_state.get("ctx")
        if ctx is not None:
            await _close_kernel_context(ctx)


def run_daemon(
    config: AIOSConfig,
    http_host: Optional[str] = None,
    http_port: Optional[int] = None,
    enable_browser: bool = True,
) -> None:
    """Start the AIOS kernel daemon on UDS (and optional TCP HTTP) until stopped."""
    config.ensure_dirs()

    lock_path = config.home_dir / "daemon.lock"
    lock_file = open(lock_path, "w+", encoding="utf-8")
    try:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError(f"AIOS daemon startup lock is already held on {lock_path}") from exc

        if _is_unix_socket_alive(config.socket_path):
            raise RuntimeError(f"AIOS daemon is already running on {config.socket_path}")

        if config.pid_path.exists():
            try:
                existing_pid = int(config.pid_path.read_text(encoding="utf-8").strip())
            except Exception:
                existing_pid = 0
            if existing_pid and _is_pid_alive(existing_pid) and _is_unix_socket_alive(config.socket_path):
                raise RuntimeError(f"AIOS daemon is already running (pid={existing_pid})")

        _cleanup_daemon_files(config)

        token = secrets.token_hex(32)
        _write_daemon_metadata(config, token=token, http_host=http_host, http_port=http_port)

        try:
            asyncio.run(
                _serve_daemon(
                    config=config,
                    token=token,
                    http_host=http_host,
                    http_port=http_port,
                    enable_browser=enable_browser,
                )
            )
        finally:
            _cleanup_daemon_files(config)
    finally:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        lock_file.close()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run the AIOS Kernel Daemon")
    parser.add_argument("--home", default=None, help="AIOS home directory (defaults to AIOS_HOME or ~/.aios)")
    parser.add_argument("--http-host", default=None, help="Optional HTTP bind host")
    parser.add_argument("--http-port", type=int, default=None, help="Optional HTTP bind port")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Disable browser subsystem initialization",
    )
    args = parser.parse_args(argv)

    config = AIOSConfig.from_env(home=args.home)
    run_daemon(
        config=config,
        http_host=args.http_host,
        http_port=args.http_port,
        enable_browser=not args.no_browser,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())


run_server = run_daemon
