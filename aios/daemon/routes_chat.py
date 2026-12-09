# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Persistent chat thread, Brain context preview, and local LLM detection daemon routes."""

from __future__ import annotations

import asyncio
import inspect
import json
import math
from typing import Any, Optional

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.daemon.auth import (
    _is_scope_allowed,
    _read_request_body_capped,
    require_principal,
)
from aios.kernel.context import KernelContext
from aios.runtime.chat_threads import ChatThreadStore

try:
    from aios.providers.local_detect import detect_local_llm_endpoints as _imported_detect_local
except ImportError:
    _imported_detect_local = None

detect_local_llm_endpoints = _imported_detect_local

_ALLOWED_CHAT_MESSAGE_ROLES: frozenset[str] = frozenset({"user", "assistant", "error"})
_MAX_CHAT_CONTENT_BYTES = 256 * 1024  # 256 KiB
_MAX_CHAT_MESSAGE_BODY_BYTES = 1024 * 1024  # 1 MiB envelope cap


class ChatThreadCreateRequest(BaseModel):
    title: Optional[str] = Field(default=None, max_length=256)
    model_spec: Optional[str] = Field(default=None, max_length=256)
    box_id: Optional[str] = Field(default=None, max_length=128)
    agent_id: Optional[str] = Field(default=None, max_length=128)


class ChatThreadRenameRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=256)


class ChatContextPreviewRequest(BaseModel):
    query: str = ""
    space: Optional[str] = None
    limit: int = Field(default=6, ge=1, le=50)


def _authorize_chat_request(
    ctx: KernelContext,
    principal: dict[str, Any],
    *,
    command: str,
    allowed_scopes: tuple[str, ...],
    policy_capability: str,
    resource: str,
) -> str:
    """Verify active agent, token scope, and PolicyEngine authorization.

    Root principals are always permitted. Returns the effective caller agent_id.
    """
    if principal.get("is_root"):
        return "root"

    agent_id = str(principal.get("agent_id") or "").strip()
    if not agent_id:
        raise HTTPException(status_code=403, detail="Missing authenticated agent identity")

    try:
        agent_rec = ctx.agents.get(agent_id)
    except NotFoundError as exc:
        raise HTTPException(status_code=403, detail=f"Agent '{agent_id}' not found") from exc
    if agent_rec.status != "active":
        raise HTTPException(
            status_code=403,
            detail=f"Agent '{agent_id}' is '{agent_rec.status}' and cannot access '{resource}'",
        )

    if not any(_is_scope_allowed(principal, command, cap) for cap in allowed_scopes):
        raise HTTPException(
            status_code=403,
            detail=f"Token scope does not allow any of: {', '.join(allowed_scopes)}",
        )

    try:
        ctx.policy.authorize(agent_id, policy_capability, resource=resource)
    except PolicyDeniedError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    return agent_id


def _get_thread_store(request: Request) -> ChatThreadStore:
    ctx: KernelContext = request.app.state.ctx
    existing = getattr(ctx, "chat_threads", None)
    if isinstance(existing, ChatThreadStore):
        return existing
    cached = getattr(request.app.state, "chat_threads", None)
    if isinstance(cached, ChatThreadStore):
        return cached
    store = ChatThreadStore(ctx.store)
    try:
        request.app.state.chat_threads = store
    except Exception:
        pass
    return store


async def _run_local_detect() -> list[Any]:
    import importlib
    import sys

    fn = detect_local_llm_endpoints
    if fn is _imported_detect_local:
        mod = sys.modules.get("aios.providers.local_detect")
        if mod is None:
            try:
                mod = importlib.import_module("aios.providers.local_detect")
            except ImportError:
                mod = None
        if mod is not None:
            live_fn = getattr(mod, "detect_local_llm_endpoints", None)
            if callable(live_fn):
                fn = live_fn
    if fn is None:
        return []
    if inspect.iscoroutinefunction(fn):
        res = await fn()
    else:
        res = await asyncio.to_thread(fn)
        if inspect.isawaitable(res):
            res = await res
    if res is None:
        return []
    return list(res)


def register_chat_routes(app: FastAPI) -> None:
    """Register persistent chat threads, context preview, and local provider detect routes."""

    @app.get("/v1/chat/threads")
    async def list_chat_threads_endpoint(
        request: Request,
        limit: int = Query(default=50, ge=1, le=500),
        agent_id: Optional[str] = Query(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        caller = _authorize_chat_request(
            ctx,
            principal,
            command="runtime.runs.list",
            allowed_scopes=("runtime.read",),
            policy_capability="runtime.read",
            resource="/v1/chat/threads",
        )
        if not principal.get("is_root") and agent_id is not None and agent_id.strip() and agent_id.strip() != caller:
            raise HTTPException(status_code=403, detail="Cannot list chat threads for another agent")

        store = _get_thread_store(request)
        try:
            threads = await asyncio.to_thread(
                store.list_threads,
                agent_id=agent_id,
                limit=limit,
                caller_agent=caller,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.message) from exc
        return {"threads": threads, "count": len(threads)}

    @app.post("/v1/chat/threads", status_code=201)
    async def create_chat_thread_endpoint(
        request: Request,
        body: Optional[ChatThreadCreateRequest] = Body(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> JSONResponse:
        ctx: KernelContext = request.app.state.ctx
        caller = _authorize_chat_request(
            ctx,
            principal,
            command="runtime.chat",
            allowed_scopes=("runtime.execute",),
            policy_capability="runtime.execute",
            resource="/v1/chat/threads",
        )
        req = body or ChatThreadCreateRequest()
        if not principal.get("is_root") and req.agent_id is not None and req.agent_id.strip() and req.agent_id.strip() != caller:
            raise HTTPException(status_code=403, detail="Cannot create a chat thread for another agent")

        store = _get_thread_store(request)
        try:
            thread = await asyncio.to_thread(
                store.create_thread,
                agent_id=req.agent_id,
                title=req.title,
                model_spec=req.model_spec,
                box_id=req.box_id,
                caller_agent=caller,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.message) from exc
        except ConflictError as exc:
            raise HTTPException(status_code=409, detail=exc.message) from exc
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc
        return JSONResponse({"thread": thread}, status_code=201)

    @app.get("/v1/chat/threads/{thread_id}")
    async def get_chat_thread_endpoint(
        thread_id: str,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        caller = _authorize_chat_request(
            ctx,
            principal,
            command="runtime.runs.show",
            allowed_scopes=("runtime.read",),
            policy_capability="runtime.read",
            resource=f"/v1/chat/threads/{thread_id}",
        )
        store = _get_thread_store(request)
        try:
            thread = await asyncio.to_thread(store.get_thread, thread_id, caller_agent=caller)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=exc.message) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.message) from exc
        return {"thread": thread}

    @app.patch("/v1/chat/threads/{thread_id}")
    async def rename_chat_thread_endpoint(
        thread_id: str,
        body: ChatThreadRenameRequest,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        caller = _authorize_chat_request(
            ctx,
            principal,
            command="runtime.chat",
            allowed_scopes=("runtime.execute",),
            policy_capability="runtime.execute",
            resource=f"/v1/chat/threads/{thread_id}",
        )
        store = _get_thread_store(request)
        try:
            thread = await asyncio.to_thread(
                store.rename_thread,
                thread_id,
                body.title,
                caller_agent=caller,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=exc.message) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.message) from exc
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc
        return {"thread": thread}

    @app.delete("/v1/chat/threads/{thread_id}")
    async def delete_chat_thread_endpoint(
        thread_id: str,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        caller = _authorize_chat_request(
            ctx,
            principal,
            command="runtime.chat",
            allowed_scopes=("runtime.execute",),
            policy_capability="runtime.execute",
            resource=f"/v1/chat/threads/{thread_id}",
        )
        store = _get_thread_store(request)
        try:
            return await asyncio.to_thread(store.delete_thread, thread_id, caller_agent=caller)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=exc.message) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.message) from exc

    @app.post("/v1/chat/threads/{thread_id}/messages", status_code=201)
    async def append_chat_message_endpoint(
        thread_id: str,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> JSONResponse:
        ctx: KernelContext = request.app.state.ctx
        caller = _authorize_chat_request(
            ctx,
            principal,
            command="runtime.chat",
            allowed_scopes=("runtime.execute",),
            policy_capability="runtime.execute",
            resource=f"/v1/chat/threads/{thread_id}/messages",
        )

        raw_body = await _read_request_body_capped(request, _MAX_CHAT_MESSAGE_BODY_BYTES)
        if not raw_body.strip():
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")

        role = payload.get("role")
        if not isinstance(role, str) or role.strip().lower() not in _ALLOWED_CHAT_MESSAGE_ROLES:
            raise HTTPException(
                status_code=400,
                detail="role must be one of: user, assistant, error",
            )
        clean_role = role.strip().lower()

        content = payload.get("content")
        if not isinstance(content, str):
            raise HTTPException(status_code=400, detail="content must be a string")
        if len(content.encode("utf-8")) > _MAX_CHAT_CONTENT_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Message content exceeds maximum size of {_MAX_CHAT_CONTENT_BYTES} bytes",
            )

        cost_usd = payload.get("cost_usd")
        if cost_usd is not None:
            try:
                cost_val = float(cost_usd)
            except (TypeError, ValueError) as exc:
                raise HTTPException(status_code=400, detail="cost_usd must be numeric") from exc
            if not math.isfinite(cost_val) or cost_val < 0.0:
                raise HTTPException(status_code=400, detail="cost_usd must be non-negative and finite")
        else:
            cost_val = None

        for list_field in ("tool_calls", "recalled_notes", "attachments"):
            val = payload.get(list_field)
            if val is not None and not isinstance(val, list):
                raise HTTPException(status_code=400, detail=f"{list_field} must be a list")

        model = payload.get("model")
        if model is not None and not isinstance(model, str):
            raise HTTPException(status_code=400, detail="model must be a string")
        tier = payload.get("tier")
        if tier is not None and not isinstance(tier, str):
            raise HTTPException(status_code=400, detail="tier must be a string")
        run_id = payload.get("run_id")
        if run_id is not None and not isinstance(run_id, str):
            raise HTTPException(status_code=400, detail="run_id must be a string")

        store = _get_thread_store(request)
        try:
            msg = await asyncio.to_thread(
                store.append_message,
                thread_id,
                clean_role,
                content,
                model=model,
                tier=tier,
                cost_usd=cost_val,
                run_id=run_id,
                tool_calls=payload.get("tool_calls"),
                recalled_notes=payload.get("recalled_notes"),
                attachments=payload.get("attachments"),
                caller_agent=caller,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=exc.message) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.message) from exc
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc

        return JSONResponse({"message": msg}, status_code=201)

    @app.post("/v1/chat/context-preview")
    async def chat_context_preview_endpoint(
        body: ChatContextPreviewRequest,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        caller = _authorize_chat_request(
            ctx,
            principal,
            command="brain.search",
            allowed_scopes=("brain.read",),
            policy_capability="brain.read",
            resource="/v1/chat/context-preview",
        )
        clean_query = (body.query or "").strip()
        if not clean_query:
            return {"notes": []}

        brain = getattr(ctx, "brain", None)
        if brain is None:
            return {"notes": []}

        clean_space = body.space.strip() if isinstance(body.space, str) and body.space.strip() else None
        try:
            hits = await asyncio.to_thread(
                brain.search,
                query=clean_query,
                space=clean_space,
                limit=body.limit,
                agent_id=caller,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.message) from exc
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc

        notes = [
            {
                "node_id": str(h.get("node_id") or ""),
                "title": str(h.get("title") or ""),
                "space": str(h.get("space") or ""),
                "kind": str(h.get("kind") or "note"),
                "score": float(h.get("score") or 0.0),
                "snippet": str(h.get("snippet") or ""),
            }
            for h in (hits or [])
        ]
        return {"notes": notes}

    @app.get("/v1/providers/local-detect")
    async def providers_local_detect_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        _authorize_chat_request(
            ctx,
            principal,
            command="provider.list",
            allowed_scopes=("provider.read",),
            policy_capability="provider.read",
            resource="/v1/providers/local-detect",
        )
        endpoints = await _run_local_detect()
        return {"endpoints": endpoints}
