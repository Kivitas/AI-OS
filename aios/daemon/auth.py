"""Authentication, authorization, CSRF, scope, and session helpers for AIOS Daemon."""

from __future__ import annotations

import fnmatch
import secrets
import time
from typing import Any, Optional
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, WebSocket
from fastapi.responses import JSONResponse, RedirectResponse

from aios.core.errors import ExitCode, PolicyDeniedError
from aios.core.models import CommandError, CommandResult, new_id, utc_now_iso
from aios.daemon.schemas import AuthSessionRequest
from aios.kernel.auth import AuthManager
from aios.kernel.context import KernelContext
from aios.kernel.dispatcher import CommandDispatcher

_UI_SESSION_TTL_S = 12 * 3600.0
_AUTH_TICKET_TTL_S = 60.0
_WEBHOOK_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB


async def _read_request_body_capped(
    request: Request,
    max_bytes: int = _WEBHOOK_MAX_BODY_BYTES,
) -> bytes:
    """Read request body with a strict byte cap, raising HTTP 413 if exceeded."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length.strip())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header") from exc
        if declared < 0:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header")
        if declared > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Request body exceeds maximum allowed size of {max_bytes} bytes",
            )

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Request body exceeds maximum allowed size of {max_bytes} bytes",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _prune_expiring_map(store: dict[str, dict[str, Any]], now: Optional[float] = None) -> None:
    cur = time.time() if now is None else now
    expired = [k for k, v in store.items() if float(v.get("expires_at", 0.0)) <= cur]
    for k in expired:
        store.pop(k, None)


def _check_csrf_same_origin(request: Request) -> None:
    """Reject cross-origin state-mutating requests authenticated via cookie."""
    if request.method.upper() not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    origin = (request.headers.get("origin") or "").strip()
    referer = (request.headers.get("referer") or "").strip()
    source_header = origin or referer
    if not source_header:
        return
    parsed = urlparse(source_header)
    source_host = (parsed.netloc or "").strip().lower()
    req_host = (request.headers.get("host") or "").strip().lower()
    if not source_host or not req_host or source_host != req_host:
        raise HTTPException(
            status_code=403,
            detail="Cross-origin request rejected by CSRF guard",
        )


def _extract_presented_token(
    x_aios_token: Optional[str],
    authorization: Optional[str],
) -> Optional[str]:
    if x_aios_token and x_aios_token.strip():
        return x_aios_token.strip()
    if authorization and authorization.strip():
        auth_val = authorization.strip()
        if auth_val.lower().startswith("bearer "):
            return auth_val[7:].strip()
        return auth_val
    return None


def _principal_denied_result(
    command: str,
    requested_agent_id: str,
    trace_id: Optional[str],
    message: str,
    details: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    err = PolicyDeniedError(message, details=details)
    res = CommandResult(
        ok=False,
        command=command,
        exit_code=int(err.exit_code),
        agent_id=requested_agent_id,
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


def _is_scope_allowed(
    principal: dict[str, Any],
    command: str,
    required_capability: Optional[str] = None,
) -> bool:
    if principal.get("is_root"):
        return True
    scopes = principal.get("scopes") or []
    for raw_pat in scopes:
        pat = str(raw_pat).strip()
        if not pat:
            continue
        if pat == "*":
            return True
        if fnmatch.fnmatchcase(command, pat):
            return True
        if required_capability and fnmatch.fnmatchcase(required_capability, pat):
            return True
    return False



def _verify_token_to_principal(
    presented: str,
    ctx: KernelContext,
    root_token: str,
) -> dict[str, Any]:
    if secrets.compare_digest(presented, root_token):
        return {"is_root": True, "agent_id": "root", "scopes": ["*"]}

    if presented.startswith("aios_ag_"):
        auth_mgr: AuthManager = getattr(ctx, "auth", None) or AuthManager(ctx.store)
        try:
            verified = auth_mgr.verify_token(presented)
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=401, detail=exc.message) from exc
        return {
            "is_root": False,
            "agent_id": verified["agent_id"],
            "token_id": verified["token_id"],
            "scopes": verified.get("scopes", ["*"]),
        }

    raise HTTPException(status_code=401, detail="Invalid or missing X-AIOS-Token")


def require_principal(
    request: Request,
    x_aios_token: Optional[str] = Header(default=None, alias="X-AIOS-Token"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    presented = _extract_presented_token(x_aios_token, authorization)
    if presented:
        ctx: KernelContext = request.app.state.ctx
        return _verify_token_to_principal(presented, ctx, request.app.state.token)

    sid = request.cookies.get("aios_session")
    if sid:
        sessions_map: dict[str, dict[str, Any]] = request.app.state.ui_sessions
        sess = sessions_map.get(sid)
        if sess is not None:
            if float(sess.get("expires_at", 0.0)) > time.time():
                principal = {**sess["principal"], "auth_via": "cookie"}
                _check_csrf_same_origin(request)
                return principal
            sessions_map.pop(sid, None)

    raise HTTPException(status_code=401, detail="Invalid or missing X-AIOS-Token")


def _resolve_request_agent_id(
    principal: dict[str, Any],
    requested_agent_id: Optional[str],
    explicit_in_payload: bool,
) -> tuple[Optional[str], Optional[str]]:
    if principal.get("is_root"):
        return (requested_agent_id or "root"), None

    verified_agent_id = str(principal["agent_id"])
    scopes = principal.get("scopes") or []
    can_impersonate = "agent.impersonate" in scopes

    if not explicit_in_payload or requested_agent_id in ("", None):
        return verified_agent_id, None

    if requested_agent_id == verified_agent_id or can_impersonate:
        return requested_agent_id, None

    return None, "Agent token cannot impersonate another agent"


def _authenticate_websocket(websocket: WebSocket) -> Optional[dict[str, Any]]:
    ctx: KernelContext = websocket.app.state.ctx
    x_tok = websocket.headers.get("x-aios-token")
    auth_hdr = websocket.headers.get("authorization")
    presented = _extract_presented_token(x_tok, auth_hdr)
    if presented:
        try:
            return _verify_token_to_principal(presented, ctx, websocket.app.state.token)
        except HTTPException:
            return None

    sid = websocket.cookies.get("aios_session")
    if sid:
        sessions_map: dict[str, dict[str, Any]] = websocket.app.state.ui_sessions
        sess = sessions_map.get(sid)
        if sess is not None:
            if float(sess.get("expires_at", 0.0)) > time.time():
                origin = (websocket.headers.get("origin") or "").strip()
                host = (websocket.headers.get("host") or "").strip()
                if not origin or origin.lower() == "null" or not host:
                    return None
                parsed = urlparse(origin)
                if parsed.scheme.lower() not in ("http", "https"):
                    return None
                if not parsed.netloc or parsed.netloc.lower() != host.lower():
                    return None
                return {**sess["principal"], "auth_via": "cookie"}
            sessions_map.pop(sid, None)
    return None


async def _dispatch_read_as_principal(
    request: Request,
    principal: dict[str, Any],
    command: str,
    required_cap: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    if not _is_scope_allowed(principal, command, required_cap):
        raise HTTPException(
            status_code=403,
            detail=f"Token scope does not allow {required_cap}",
        )
    caller_agent = "root" if principal.get("is_root") else str(principal["agent_id"])
    dispatcher: CommandDispatcher = request.app.state.dispatcher
    result = await dispatcher.dispatch_async(
        command,
        args,
        agent_id=caller_agent,
        via="daemon",
    )
    if not result.ok:
        code = result.error.code if result.error is not None else "ERR_INTERNAL"
        msg = result.error.message if result.error is not None else f"Command '{command}' failed"
        if code == "ERR_POLICY_DENIED":
            raise HTTPException(status_code=403, detail=msg)
        if code == "ERR_USAGE":
            raise HTTPException(status_code=400, detail=msg)
        if code == "ERR_NOT_FOUND":
            raise HTTPException(status_code=404, detail=msg)
        if code == "ERR_CONFLICT":
            raise HTTPException(status_code=409, detail=msg)
        raise HTTPException(status_code=500, detail=msg)
    return result.data if isinstance(result.data, dict) else {"data": result.data}



def register_auth_routes(app: FastAPI) -> None:
    """Register cookie + one-time ticket authentication endpoints."""

    @app.post("/v1/auth/ticket")
    async def create_auth_ticket(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        tickets_map: dict[str, dict[str, Any]] = request.app.state.auth_tickets
        now = time.time()
        _prune_expiring_map(tickets_map, now)
        code = "aios_ui_" + secrets.token_hex(24)
        stored_principal = {k: v for k, v in principal.items() if k != "auth_via"}
        tickets_map[code] = {
            "principal": stored_principal,
            "expires_at": now + _AUTH_TICKET_TTL_S,
        }
        return {"code": code, "expires_in_s": int(_AUTH_TICKET_TTL_S)}

    @app.get("/v1/auth/exchange")
    async def exchange_auth_ticket(
        request: Request,
        code: str = Query(..., min_length=1),
    ) -> RedirectResponse:
        tickets_map: dict[str, dict[str, Any]] = request.app.state.auth_tickets
        sessions_map: dict[str, dict[str, Any]] = request.app.state.ui_sessions
        now = time.time()
        entry = tickets_map.pop(code, None)
        if entry is None or float(entry.get("expires_at", 0.0)) <= now:
            raise HTTPException(status_code=401, detail="Invalid or expired auth ticket")

        _prune_expiring_map(sessions_map, now)
        sid = secrets.token_hex(32)
        sessions_map[sid] = {
            "principal": entry["principal"],
            "expires_at": now + _UI_SESSION_TTL_S,
        }
        resp = RedirectResponse(url="/ui", status_code=303)
        resp.set_cookie(
            key="aios_session",
            value=sid,
            max_age=int(_UI_SESSION_TTL_S),
            path="/",
            httponly=True,
            samesite="strict",
        )
        return resp

    @app.post("/v1/auth/session")
    async def create_auth_session(
        body: AuthSessionRequest,
        request: Request,
    ) -> JSONResponse:
        ctx: KernelContext = request.app.state.ctx
        principal = _verify_token_to_principal(body.token.strip(), ctx, request.app.state.token)
        sessions_map: dict[str, dict[str, Any]] = request.app.state.ui_sessions
        now = time.time()
        _prune_expiring_map(sessions_map, now)
        sid = secrets.token_hex(32)
        sessions_map[sid] = {
            "principal": principal,
            "expires_at": now + _UI_SESSION_TTL_S,
        }
        resp = JSONResponse(
            {
                "authenticated": True,
                "agent_id": principal.get("agent_id", "root"),
                "is_root": bool(principal.get("is_root", False)),
                "scopes": list(principal.get("scopes") or []),
            }
        )
        resp.set_cookie(
            key="aios_session",
            value=sid,
            max_age=int(_UI_SESSION_TTL_S),
            path="/",
            httponly=True,
            samesite="strict",
        )
        return resp

    @app.get("/v1/auth/session")
    async def get_auth_session(
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        return {
            "authenticated": True,
            "agent_id": principal.get("agent_id", "root"),
            "is_root": bool(principal.get("is_root", False)),
            "scopes": list(principal.get("scopes") or []),
        }

    @app.post("/v1/auth/logout")
    async def logout_auth_session(request: Request) -> JSONResponse:
        sid = request.cookies.get("aios_session")
        if sid:
            _check_csrf_same_origin(request)
            request.app.state.ui_sessions.pop(sid, None)
        resp = JSONResponse({"ok": True, "authenticated": False})
        resp.delete_cookie(key="aios_session", path="/", httponly=True, samesite="strict")
        return resp
