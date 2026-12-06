"""OpenAI-compatible chat completions and provider/runtime/harness/task REST routes."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, AsyncIterator, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from aios.core.errors import BudgetExceededError, NotFoundError, PolicyDeniedError, ProviderError, UsageError
from aios.core.models import new_id
from aios.daemon.auth import _is_scope_allowed, _resolve_request_agent_id, require_principal
from aios.daemon.schemas import ChatCompletionsRequest
from aios.kernel.context import KernelContext


def register_openai_routes(app: FastAPI) -> None:
    """Register OpenAI-compatible chat and provider/model/usage/runtime/harness endpoints."""

    async def _handle_chat_completions(
        body: ChatCompletionsRequest,
        request: Request,
        principal: dict[str, Any],
    ) -> Response:
        explicit_agent = "agent_id" in body.model_fields_set and body.agent_id not in (None, "")
        eff_agent_id, deny_msg = _resolve_request_agent_id(
            principal, body.agent_id, explicit_in_payload=explicit_agent
        )
        if deny_msg is not None or eff_agent_id is None:
            return JSONResponse(
                {"error": {"message": deny_msg or "Forbidden", "type": "permission_error", "code": "ERR_POLICY_DENIED"}},
                status_code=403,
            )

        if not _is_scope_allowed(principal, "llm.chat", "runtime.execute"):
            return JSONResponse(
                {
                    "error": {
                        "message": "Token scope does not allow llm.chat",
                        "type": "permission_error",
                        "code": "ERR_POLICY_DENIED",
                    }
                },
                status_code=403,
            )

        ctx: KernelContext = request.app.state.ctx
        if eff_agent_id != "root":
            try:
                agent_rec = ctx.agents.get(eff_agent_id)
            except NotFoundError:
                return JSONResponse(
                    {
                        "error": {
                            "message": f"Agent '{eff_agent_id}' not found",
                            "type": "permission_error",
                            "code": "ERR_POLICY_DENIED",
                        }
                    },
                    status_code=403,
                )
            if agent_rec.status != "active":
                return JSONResponse(
                    {
                        "error": {
                            "message": f"Agent '{eff_agent_id}' is '{agent_rec.status}' and cannot call LLM endpoints",
                            "type": "permission_error",
                            "code": "ERR_POLICY_DENIED",
                        }
                    },
                    status_code=403,
                )

        try:
            ctx.policy.authorize(eff_agent_id, "llm.chat", resource="/v1/chat/completions")
        except PolicyDeniedError as exc:
            return JSONResponse(
                {"error": {"message": exc.message, "type": "permission_error", "code": exc.code}},
                status_code=403,
            )

        eff_run_id = body.run_id
        eff_task_id = body.task_id
        if not principal.get("is_root"):
            if eff_run_id:
                run_row = ctx.store.fetchone(
                    "SELECT agent_id FROM agent_runs WHERE run_id = ?",
                    (eff_run_id,),
                )
                if run_row is None or str(run_row["agent_id"]) != eff_agent_id:
                    return JSONResponse(
                        {
                            "error": {
                                "message": f"Run '{eff_run_id}' does not belong to agent '{eff_agent_id}'",
                                "type": "permission_error",
                                "code": "ERR_POLICY_DENIED",
                            }
                        },
                        status_code=403,
                    )
            if eff_task_id and not eff_task_id.startswith(f"{eff_agent_id}:"):
                eff_task_id = f"{eff_agent_id}:{eff_task_id}"

        router = getattr(ctx, "router", None)
        if router is None:
            return JSONResponse(
                {"error": {"message": "Model router is not initialized", "type": "server_error", "code": "ERR_INTERNAL"}},
                status_code=503,
            )

        if body.stream:
            try:
                raw_stream = await asyncio.to_thread(
                    router.chat,
                    agent_id=eff_agent_id,
                    messages=body.messages,
                    model_spec=body.model,
                    tier=body.tier,
                    tools=body.tools,
                    tool_choice=body.tool_choice,
                    temperature=body.temperature,
                    max_tokens=body.max_tokens,
                    stream=True,
                    run_id=eff_run_id,
                    task_id=eff_task_id,
                    local_only=body.local_only,
                )
                stream_iter = iter(raw_stream)  # type: ignore[arg-type]
            except BudgetExceededError as exc:
                return JSONResponse(
                    {"error": {"message": exc.message, "type": "budget_exceeded", "code": exc.code}},
                    status_code=429,
                )
            except ProviderError as exc:
                return JSONResponse(
                    {"error": {"message": exc.message, "type": "provider_error", "code": exc.code}},
                    status_code=502,
                )
            except UsageError as exc:
                return JSONResponse(
                    {"error": {"message": exc.message, "type": "invalid_request_error", "code": exc.code}},
                    status_code=400,
                )
            except NotFoundError as exc:
                return JSONResponse(
                    {"error": {"message": exc.message, "type": "not_found_error", "code": exc.code}},
                    status_code=404,
                )

            cmpl_id = f"chatcmpl-{new_id('cmpl')}"
            created = int(time.time())
            model_label = body.model or body.tier or "aios-router"
            stream_end = object()

            async def _sse_generator() -> AsyncIterator[str]:
                try:
                    while True:
                        chunk: Any = await asyncio.to_thread(next, stream_iter, stream_end)
                        if chunk is stream_end:
                            break
                        delta: dict[str, Any] = {}
                        if chunk.delta_content:
                            delta["content"] = chunk.delta_content
                        if chunk.delta_tool_calls:
                            delta["tool_calls"] = chunk.delta_tool_calls
                        evt: dict[str, Any] = {
                            "id": cmpl_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model_label,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": delta,
                                    "finish_reason": chunk.finish_reason,
                                }
                            ],
                        }
                        if chunk.usage is not None:
                            evt["usage"] = {
                                "prompt_tokens": chunk.usage.tokens_in,
                                "completion_tokens": chunk.usage.tokens_out,
                                "total_tokens": chunk.usage.total_tokens,
                                "cost_usd": round(chunk.usage.cost_usd, 8),
                            }
                        yield f"data: {json.dumps(evt, separators=(',', ':'))}\n\n"
                    yield "data: [DONE]\n\n"
                except Exception as exc:
                    err_msg = getattr(exc, "message", None) or str(exc) or exc.__class__.__name__
                    err_code = getattr(exc, "code", "ERR_PROVIDER")
                    err_evt = {"error": {"message": err_msg, "type": "stream_error", "code": err_code}}
                    yield f"event: error\ndata: {json.dumps(err_evt, separators=(',', ':'))}\n\n"

            return StreamingResponse(
                _sse_generator(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "Connection": "keep-alive",
                    "X-Accel-Buffering": "no",
                },
            )

        try:
            resp = await asyncio.to_thread(
                router.chat,
                agent_id=eff_agent_id,
                messages=body.messages,
                model_spec=body.model,
                tier=body.tier,
                tools=body.tools,
                tool_choice=body.tool_choice,
                temperature=body.temperature,
                max_tokens=body.max_tokens,
                stream=False,
                run_id=eff_run_id,
                task_id=eff_task_id,
                local_only=body.local_only,
            )
        except BudgetExceededError as exc:
            return JSONResponse(
                {"error": {"message": exc.message, "type": "budget_exceeded", "code": exc.code}},
                status_code=429,
            )
        except ProviderError as exc:
            return JSONResponse(
                {"error": {"message": exc.message, "type": "provider_error", "code": exc.code}},
                status_code=502,
            )
        except UsageError as exc:
            return JSONResponse(
                {"error": {"message": exc.message, "type": "invalid_request_error", "code": exc.code}},
                status_code=400,
            )
        except NotFoundError as exc:
            return JSONResponse(
                {"error": {"message": exc.message, "type": "not_found_error", "code": exc.code}},
                status_code=404,
            )

        message_obj: dict[str, Any] = {"role": "assistant", "content": resp.content}
        if resp.tool_calls:
            message_obj["tool_calls"] = [tc.to_openai_dict() for tc in resp.tool_calls]

        return JSONResponse(
            {
                "id": f"chatcmpl-{new_id('cmpl')}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": f"{resp.provider_id}:{resp.model_id}",
                "choices": [
                    {
                        "index": 0,
                        "message": message_obj,
                        "finish_reason": resp.finish_reason,
                    }
                ],
                "usage": {
                    "prompt_tokens": resp.usage.tokens_in,
                    "completion_tokens": resp.usage.tokens_out,
                    "total_tokens": resp.usage.total_tokens,
                    "cost_usd": round(resp.usage.cost_usd, 8),
                },
            }
        )

    @app.post("/v1/chat/completions")
    async def chat_completions(
        body: ChatCompletionsRequest,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> Response:
        return await _handle_chat_completions(body, request, principal)

    @app.post("/v1/llm/chat")
    async def llm_chat_alias(
        body: ChatCompletionsRequest,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> Response:
        return await _handle_chat_completions(body, request, principal)

    @app.get("/v1/providers")
    async def list_providers_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not _is_scope_allowed(principal, "provider.list", "provider.read"):
            raise HTTPException(status_code=403, detail="Token scope does not allow provider.read")
        ctx: KernelContext = request.app.state.ctx
        providers_mgr = getattr(ctx, "providers", None)
        if providers_mgr is None:
            return {"providers": []}
        return {"providers": providers_mgr.list_providers()}

    @app.get("/v1/models")
    async def list_models_endpoint(
        request: Request,
        provider_id: Optional[str] = Query(default=None),
        tools_only: bool = Query(default=False),
        vision_only: bool = Query(default=False),
        local_only: bool = Query(default=False),
        embeddings_only: Optional[bool] = Query(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not (
            _is_scope_allowed(principal, "model.list", "model.read")
            or _is_scope_allowed(principal, "model.list", "provider.read")
        ):
            raise HTTPException(status_code=403, detail="Token scope does not allow model.read")
        ctx: KernelContext = request.app.state.ctx
        providers_mgr = getattr(ctx, "providers", None)
        if providers_mgr is None:
            return {"models": []}
        return {
            "models": providers_mgr.list_models(
                provider_id=provider_id,
                tools_only=tools_only,
                vision_only=vision_only,
                local_only=local_only,
                embeddings_only=bool(embeddings_only) if embeddings_only is not None else False,
            )
        }

    @app.get("/v1/usage")
    async def usage_endpoint(
        request: Request,
        by: str = Query(default="model"),
        agent_id: Optional[str] = Query(default=None),
        since: Optional[str] = Query(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not (
            _is_scope_allowed(principal, "usage.summary", "usage.read")
            or _is_scope_allowed(principal, "usage.summary", "provider.read")
        ):
            raise HTTPException(status_code=403, detail="Token scope does not allow usage.read")
        eff_agent_id = agent_id
        if not principal.get("is_root"):
            principal_agent = str(principal["agent_id"])
            if agent_id is not None and agent_id != "" and agent_id != principal_agent:
                raise HTTPException(status_code=403, detail="Cannot query usage for another agent")
            eff_agent_id = principal_agent
        ctx: KernelContext = request.app.state.ctx
        providers_mgr = getattr(ctx, "providers", None)
        if providers_mgr is None:
            return {"by": by, "totals": {"calls": 0, "tokens_in": 0, "tokens_out": 0, "total_tokens": 0, "cost_usd": 0.0}, "groups": []}
        try:
            return providers_mgr.usage_summary(by=by, agent_id=eff_agent_id, since=since)
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc

    @app.get("/v1/runs")
    async def list_runs_endpoint(
        request: Request,
        agent_id: Optional[str] = Query(default=None),
        status: Optional[str] = Query(default=None),
        limit: int = Query(default=50),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not _is_scope_allowed(principal, "runtime.runs.list", "runtime.read"):
            raise HTTPException(status_code=403, detail="Token scope does not allow runtime.read")
        eff_agent_id = agent_id
        if not principal.get("is_root"):
            principal_agent = str(principal["agent_id"])
            if agent_id is not None and agent_id != "" and agent_id != principal_agent:
                raise HTTPException(status_code=403, detail="Cannot list runs for another agent")
            eff_agent_id = principal_agent
        ctx: KernelContext = request.app.state.ctx
        runtime_mgr = getattr(ctx, "runtime", None)
        if runtime_mgr is None:
            return {"runs": []}
        return {"runs": runtime_mgr.list_runs(agent_id=eff_agent_id, status=status, limit=limit)}

    @app.get("/v1/harnesses")
    async def list_harnesses_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not _is_scope_allowed(principal, "harness.list", "harness.read"):
            raise HTTPException(status_code=403, detail="Token scope does not allow harness.read")
        ctx: KernelContext = request.app.state.ctx
        if not principal.get("is_root"):
            try:
                ctx.policy.authorize(str(principal["agent_id"]), "harness.read", resource="/v1/harnesses")
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc
        harnesses_mgr = getattr(ctx, "harnesses", None)
        if harnesses_mgr is None:
            return {"harnesses": []}
        agent_filter: Optional[str] = None
        if not principal.get("is_root"):
            agent_filter = str(principal["agent_id"])
        return {"harnesses": harnesses_mgr.list_harnesses(agent_id=agent_filter)}

    @app.get("/v1/tasks")
    async def list_tasks_endpoint(
        request: Request,
        status: Optional[str] = Query(default=None),
        assignee_agent: Optional[str] = Query(default=None),
        parent_id: Optional[str] = Query(default=None),
        limit: int = Query(default=100),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not _is_scope_allowed(principal, "task.list", "task.read"):
            raise HTTPException(status_code=403, detail="Token scope does not allow task.read")
        ctx: KernelContext = request.app.state.ctx
        if not principal.get("is_root"):
            try:
                ctx.policy.authorize(str(principal["agent_id"]), "task.read", resource="/v1/tasks")
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc
        delegation_mgr = getattr(ctx, "delegation", None)
        if delegation_mgr is None:
            return {"tasks": []}
        caller_agent = "root" if principal.get("is_root") else str(principal["agent_id"])
        try:
            tasks = delegation_mgr.list_tasks(
                status=status,
                assignee_agent=assignee_agent,
                parent_id=parent_id,
                caller_agent=caller_agent,
                limit=limit,
            )
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc
        return {"tasks": tasks}

    @app.get("/v1/mcp/servers")
    async def list_mcp_servers_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not _is_scope_allowed(principal, "mcpclient.list", "mcpclient.read"):
            raise HTTPException(status_code=403, detail="Token scope does not allow mcpclient.read")
        ctx: KernelContext = request.app.state.ctx
        if not principal.get("is_root"):
            try:
                ctx.policy.authorize(str(principal["agent_id"]), "mcpclient.read", resource="/v1/mcp/servers")
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc
        mcp_mgr = getattr(ctx, "mcp_client", None)
        if mcp_mgr is None:
            return {"servers": []}
        agent_filter: Optional[str] = None if principal.get("is_root") else str(principal["agent_id"])
        return {"servers": mcp_mgr.list_servers(agent_id=agent_filter)}

    @app.get("/v1/skills")
    async def list_skills_endpoint(
        request: Request,
        enabled_only: bool = Query(default=False),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not _is_scope_allowed(principal, "skill.list", "skill.read"):
            raise HTTPException(status_code=403, detail="Token scope does not allow skill.read")
        ctx: KernelContext = request.app.state.ctx
        if not principal.get("is_root"):
            try:
                ctx.policy.authorize(str(principal["agent_id"]), "skill.read", resource="/v1/skills")
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc
        skills_mgr = getattr(ctx, "skills", None)
        if skills_mgr is None:
            return {"skills": []}
        agent_filter: Optional[str] = None if principal.get("is_root") else str(principal["agent_id"])
        return {"skills": skills_mgr.list_skills(agent_id=agent_filter, enabled_only=enabled_only)}

    @app.get("/v1/channels")
    async def list_channels_endpoint(
        request: Request,
        agent_id: Optional[str] = Query(default=None),
        kind: Optional[str] = Query(default=None),
        enabled_only: bool = Query(default=False),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not _is_scope_allowed(principal, "channel.list", "channel.read"):
            raise HTTPException(status_code=403, detail="Token scope does not allow channel.read")
        ctx: KernelContext = request.app.state.ctx
        if not principal.get("is_root"):
            try:
                ctx.policy.authorize(str(principal["agent_id"]), "channel.read", resource="/v1/channels")
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc
        channels_mgr = getattr(ctx, "channels", None)
        if channels_mgr is None:
            return {"channels": []}
        caller_agent = "root" if principal.get("is_root") else str(principal["agent_id"])
        try:
            items = channels_mgr.list_channels(
                agent_id=agent_id,
                kind=kind,
                enabled_only=enabled_only,
                caller_agent=caller_agent,
            )
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc
        return {"channels": items}

    @app.get("/v1/triggers")
    async def list_triggers_endpoint(
        request: Request,
        agent_id: Optional[str] = Query(default=None),
        kind: Optional[str] = Query(default=None),
        enabled_only: bool = Query(default=False),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not _is_scope_allowed(principal, "trigger.list", "trigger.read"):
            raise HTTPException(status_code=403, detail="Token scope does not allow trigger.read")
        ctx: KernelContext = request.app.state.ctx
        if not principal.get("is_root"):
            try:
                ctx.policy.authorize(str(principal["agent_id"]), "trigger.read", resource="/v1/triggers")
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc
        triggers_mgr = getattr(ctx, "triggers", None)
        if triggers_mgr is None:
            return {"triggers": []}
        caller_agent = "root" if principal.get("is_root") else str(principal["agent_id"])
        try:
            items = triggers_mgr.list_triggers(
                agent_id=agent_id,
                kind=kind,
                enabled_only=enabled_only,
                caller_agent=caller_agent,
            )
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc
        return {"triggers": items}
