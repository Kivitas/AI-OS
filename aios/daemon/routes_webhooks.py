"""Box, Brain, App, Approval, Profile, Webhook, SSE Event Stream, and MCP routes."""

from __future__ import annotations

import asyncio
import json
from typing import Any, AsyncIterator, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from aios.box.network import list_egress_logs
from aios.core.errors import AIOSError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import KernelEvent
from aios.daemon.auth import (
    _WEBHOOK_MAX_BODY_BYTES,
    _dispatch_read_as_principal,
    _is_scope_allowed,
    _principal_denied_result,
    _read_request_body_capped,
    require_principal,
)
from aios.daemon.schemas import ApprovalDecideRequest
from aios.kernel.context import KernelContext
from aios.kernel.dispatcher import CommandDispatcher
from aios.mcp.server import MCPServer, _jsonrpc_error


def register_webhook_routes(app: FastAPI) -> None:
    """Register v4 resource, webhook, SSE stream, and MCP endpoints."""

    @app.get("/v1/boxes")
    async def list_boxes_endpoint(
        request: Request,
        agent_id: Optional[str] = Query(default=None),
        status: Optional[str] = Query(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not principal.get("is_root"):
            caller = str(principal["agent_id"])
            if agent_id is not None and agent_id != "" and agent_id != caller:
                raise HTTPException(status_code=403, detail="Cannot list boxes for another agent")
        args: dict[str, Any] = {}
        if agent_id is not None:
            args["agent_id"] = agent_id
        if status is not None:
            args["status"] = status
        return await _dispatch_read_as_principal(request, principal, "box.ls", "box.read", args)

    @app.get("/v1/brain/search")
    async def brain_search_endpoint(
        request: Request,
        q: str = Query(..., min_length=1),
        space: Optional[str] = Query(default=None),
        kind: Optional[str] = Query(default=None),
        tag: Optional[str] = Query(default=None),
        limit: int = Query(default=10, ge=1, le=200),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        args: dict[str, Any] = {"query": q, "limit": limit}
        if space is not None:
            args["space"] = space
        if kind is not None:
            args["kind"] = kind
        if tag is not None:
            args["tag"] = tag
        return await _dispatch_read_as_principal(request, principal, "brain.search", "brain.read", args)

    @app.get("/v1/brain/recent")
    async def brain_recent_endpoint(
        request: Request,
        space: Optional[str] = Query(default=None),
        limit: int = Query(default=20, ge=0, le=200),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        args: dict[str, Any] = {"limit": limit}
        if space is not None:
            args["space"] = space
        return await _dispatch_read_as_principal(request, principal, "brain.recent", "brain.read", args)

    @app.get("/v1/brain/obsidian")
    async def brain_obsidian_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        return await _dispatch_read_as_principal(
            request, principal, "brain.obsidian.status", "brain.read", {}
        )

    @app.get("/v1/brain/librarian/activity")
    async def brain_librarian_activity_endpoint(
        request: Request,
        space: Optional[str] = Query(default=None),
        limit: int = Query(default=30, ge=1, le=200),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        args: dict[str, Any] = {"limit": limit}
        if space is not None:
            args["space"] = space
        return await _dispatch_read_as_principal(
            request, principal, "brain.librarian.activity", "brain.read", args
        )

    @app.post("/v1/brain/librarian/undo")
    async def brain_librarian_undo_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not _is_scope_allowed(principal, "brain.librarian.undo", "brain.write"):
            raise HTTPException(
                status_code=403,
                detail="Token scope does not allow brain.write",
            )
        raw_body = await _read_request_body_capped(request, _WEBHOOK_MAX_BODY_BYTES)
        if not raw_body.strip():
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")

        raw_node_id = payload.get("node_id")
        if not isinstance(raw_node_id, str) or not raw_node_id.strip():
            raise HTTPException(status_code=400, detail="node_id must be a non-empty string")

        args: dict[str, Any] = {"node_id": raw_node_id.strip()}
        if "space" in payload and payload["space"] is not None:
            raw_space = payload["space"]
            if not isinstance(raw_space, str):
                raise HTTPException(status_code=400, detail="space must be a string")
            if raw_space.strip():
                args["space"] = raw_space.strip()
        return await _dispatch_read_as_principal(
            request, principal, "brain.librarian.undo", "brain.write", args
        )

    @app.get("/v1/apps")
    async def list_apps_endpoint(
        request: Request,
        box_id: Optional[str] = Query(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        args: dict[str, Any] = {}
        if box_id is not None:
            args["box_id"] = box_id
        return await _dispatch_read_as_principal(request, principal, "app.ls", "app.read", args)

    @app.get("/v1/apps/catalog")
    async def list_apps_catalog_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        return await _dispatch_read_as_principal(request, principal, "app.catalog", "app.read", {})

    @app.get("/v1/approvals/inbox")
    async def approvals_inbox_endpoint(
        request: Request,
        source: Optional[str] = Query(default=None),
        agent_id: Optional[str] = Query(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not principal.get("is_root"):
            caller = str(principal["agent_id"])
            if agent_id is not None and agent_id != "" and agent_id != caller:
                raise HTTPException(status_code=403, detail="Cannot view approval inbox for another agent")
        args: dict[str, Any] = {}
        if source is not None:
            args["source"] = source
        if agent_id is not None:
            args["agent_id"] = agent_id
        return await _dispatch_read_as_principal(
            request, principal, "approval.inbox", "approval.read", args
        )

    @app.post("/v1/approvals/decide")
    async def approvals_decide_endpoint(
        body: ApprovalDecideRequest,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        args: dict[str, Any] = {
            "item_id": body.item_id,
            "decision": body.decision,
            "reason": body.reason,
        }
        return await _dispatch_read_as_principal(
            request, principal, "approval.decide", "approval.write", args
        )

    @app.get("/v1/profiles")
    async def list_profiles_endpoint(
        request: Request,
        agent_id: Optional[str] = Query(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        if not principal.get("is_root"):
            caller = str(principal["agent_id"])
            if agent_id is not None and agent_id != "" and agent_id != caller:
                raise HTTPException(status_code=403, detail="Cannot list profiles for another agent")
        args: dict[str, Any] = {}
        if agent_id is not None:
            args["agent_id"] = agent_id
        return await _dispatch_read_as_principal(
            request, principal, "profile.ls", "profile.read", args
        )

    @app.get("/v1/boxes/{box_id}/egress")
    async def box_egress_logs_endpoint(
        box_id: str,
        request: Request,
        limit: int = Query(default=100, ge=1, le=1000),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        # Verify token scope, policy, existence (404), and tenant box ownership (403)
        await _dispatch_read_as_principal(
            request, principal, "box.inspect", "box.read", {"box_id": box_id}
        )
        ctx: KernelContext = request.app.state.ctx
        logs = await asyncio.to_thread(
            list_egress_logs,
            ctx.store,
            box_id=box_id,
            limit=limit,
        )
        return {"box_id": box_id, "logs": logs, "count": len(logs)}

    @app.post("/v1/brain/mcp")
    async def brain_mcp_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> Response:
        ctx: KernelContext = request.app.state.ctx
        brain_mcp = getattr(ctx, "brain_mcp", None)
        if brain_mcp is None:
            raise HTTPException(status_code=503, detail="BrainMCPServer is not initialized")

        body_bytes = await _read_request_body_capped(request, _WEBHOOK_MAX_BODY_BYTES)
        if not body_bytes.strip():
            return JSONResponse(
                _jsonrpc_error(None, -32700, "Parse error: empty body"),
                status_code=400,
            )
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except Exception as exc:
            return JSONResponse(
                _jsonrpc_error(None, -32700, f"Parse error: {exc}"),
                status_code=400,
            )

        caller_agent = "root" if principal.get("is_root") else str(principal["agent_id"])
        if not principal.get("is_root"):
            try:
                agent_rec = ctx.agents.get(caller_agent)
            except NotFoundError as exc:
                raise HTTPException(
                    status_code=403,
                    detail=f"Agent '{caller_agent}' not found",
                ) from exc
            if agent_rec.status != "active":
                raise HTTPException(
                    status_code=403,
                    detail=f"Agent '{caller_agent}' is '{agent_rec.status}' and cannot call Brain MCP",
                )

        _write_tools = {"brain.write", "brain.link", "brain.pin"}

        def _authorize_brain_mcp(req_cap: str) -> None:
            try:
                ctx.policy.authorize(caller_agent, req_cap, resource="/v1/brain/mcp")
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc

        def _check_brain_mcp_scope(item: Any) -> None:
            if not isinstance(item, dict):
                return
            method = item.get("method")
            if not isinstance(method, str):
                return
            if method == "tools/call":
                params = item.get("params")
                raw_name = params.get("name") if isinstance(params, dict) else None
                if isinstance(raw_name, str) and raw_name:
                    canonical = raw_name.replace("__", ".").replace("_", ".")
                    req_cap = "brain.write" if canonical in _write_tools else "brain.read"
                    if not _is_scope_allowed(principal, canonical, req_cap):
                        raise HTTPException(
                            status_code=403,
                            detail=f"Token scope does not allow {req_cap} for tool '{canonical}'",
                        )
                    _authorize_brain_mcp(req_cap)
                    return
            if not _is_scope_allowed(principal, "brain.read", "brain.read"):
                raise HTTPException(
                    status_code=403,
                    detail="Token scope does not allow brain.read",
                )
            _authorize_brain_mcp("brain.read")

        if isinstance(payload, list):
            if len(payload) > 50:
                return JSONResponse(
                    _jsonrpc_error(None, -32600, "Invalid Request: batch size exceeds maximum of 50"),
                    status_code=400,
                )
            for item in payload:
                _check_brain_mcp_scope(item)
        else:
            _check_brain_mcp_scope(payload)

        resp = await asyncio.to_thread(brain_mcp.handle_request, payload, caller_agent)
        if resp is None:
            return Response(status_code=204)
        return JSONResponse(resp)

    @app.post("/v1/channels/webhook/{channel_id}")
    async def channel_webhook_endpoint(
        channel_id: str,
        request: Request,
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        channels_mgr = getattr(ctx, "channels", None)
        if channels_mgr is None:
            raise HTTPException(status_code=503, detail="ChannelManager is not initialized")

        raw_body = await _read_request_body_capped(request, _WEBHOOK_MAX_BODY_BYTES)
        headers = {str(k): str(v) for k, v in request.headers.items()}

        try:
            verified = channels_mgr.verify_inbound_request(
                channel_id=channel_id,
                headers=headers,
                raw_body=raw_body,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=exc.message) from exc
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc

        if not verified:
            raise HTTPException(status_code=403, detail="Inbound webhook signature verification failed")

        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object")

        sender_id = ""
        text = ""
        if isinstance(payload.get("callback_query"), dict):
            cb = payload["callback_query"]
            sender_id = str((cb.get("from") or {}).get("id") or "")
            text = str(cb.get("data") or "")
        elif isinstance(payload.get("message"), dict):
            msg = payload["message"]
            sender_id = str((msg.get("from") or {}).get("id") or (msg.get("chat") or {}).get("id") or "")
            text = str(msg.get("text") or "")
        elif isinstance(payload.get("event"), dict) and ("user" in payload["event"] or "text" in payload["event"]):
            ev = payload["event"]
            sender_id = str(ev.get("user") or "")
            text = str(ev.get("text") or "")
        else:
            sender_id = str(
                payload.get("sender_id")
                or payload.get("sender")
                or payload.get("from")
                or payload.get("user_id")
                or ""
            )
            text = str(
                payload.get("text")
                or payload.get("message")
                or payload.get("content")
                or ""
            )

        try:
            return await asyncio.to_thread(
                channels_mgr.handle_inbound,
                channel_id=channel_id,
                sender_id=sender_id,
                text=text,
                raw_body=raw_body,
                headers=headers,
                verified=True,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=exc.message) from exc
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=exc.message) from exc
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc

    @app.get("/v1/events/stream")
    async def events_stream(
        request: Request,
        topic: str = Query(default="*"),
        since_id: Optional[int] = Query(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> StreamingResponse:
        ctx: KernelContext = request.app.state.ctx
        bus = ctx.bus
        if not principal.get("is_root"):
            agent_id_str = str(principal["agent_id"])
            if not _is_scope_allowed(principal, "bus.history", "bus.read"):
                raise HTTPException(status_code=403, detail="Token scope does not allow bus.read")
            try:
                ctx.policy.authorize(agent_id_str, "bus.read", resource="/v1/events/stream")
                if not any(ch in topic for ch in ("*", "?", "[")):
                    ctx.policy.check_bus_topic(agent_id_str, topic)
            except PolicyDeniedError as exc:
                raise HTTPException(status_code=403, detail=exc.message) from exc

        def _format_sse(ev: KernelEvent) -> str:
            ev_id = ev.id if ev.id is not None else ""
            payload = json.dumps(ev.model_dump(mode="json"))
            return f"id: {ev_id}\nevent: {ev.topic}\ndata: {payload}\n\n"

        async def _event_generator() -> AsyncIterator[str]:
            if bus is None:
                return

            last_sent_id: Optional[int] = since_id
            sub = bus.subscribe(topic)
            async with sub:
                if since_id is not None:
                    historical = bus.history(topic=topic, since_id=since_id, limit=500)
                    for ev in historical:
                        if not principal.get("is_root"):
                            try:
                                ctx.policy.check_bus_topic(str(principal["agent_id"]), ev.topic)
                            except PolicyDeniedError:
                                continue
                        if ev.id is not None:
                            last_sent_id = max(last_sent_id or 0, ev.id)
                        yield _format_sse(ev)

                while True:
                    stop_event: Optional[asyncio.Event] = getattr(request.app.state, "stop_event", None)
                    if (stop_event is not None and stop_event.is_set()) or await request.is_disconnected():
                        break
                    try:
                        ev = await asyncio.wait_for(sub.__anext__(), timeout=0.5)
                    except asyncio.TimeoutError:
                        continue
                    except StopAsyncIteration:
                        break
                    if not principal.get("is_root"):
                        try:
                            ctx.policy.check_bus_topic(str(principal["agent_id"]), ev.topic)
                        except PolicyDeniedError:
                            continue
                    if last_sent_id is not None and ev.id is not None and ev.id <= last_sent_id:
                        continue
                    if ev.id is not None:
                        last_sent_id = ev.id
                    yield _format_sse(ev)

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/mcp")
    async def mcp_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> Response:
        ctx: KernelContext = request.app.state.ctx
        dispatcher: CommandDispatcher = request.app.state.dispatcher
        body_bytes = await _read_request_body_capped(request, _WEBHOOK_MAX_BODY_BYTES)
        if not body_bytes.strip():
            return JSONResponse(_jsonrpc_error(None, -32700, "Parse error: empty body"), status_code=400)
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except Exception as exc:
            return JSONResponse(_jsonrpc_error(None, -32700, f"Parse error: {exc}"), status_code=400)

        mcp_server = MCPServer(ctx, dispatcher)
        principal_agent = str(principal.get("agent_id") or "root")
        is_root = bool(principal.get("is_root"))
        scopes = principal.get("scopes") or []
        can_impersonate = is_root or ("agent.impersonate" in scopes)

        def _mcp_resource_capability(uri: str) -> tuple[str, str]:
            if uri == "aios://agents":
                return ("agent.read", "agent.read")
            if uri == "aios://wallet/accounts":
                return ("wallet.read", "wallet.read")
            if uri == "aios://events/recent":
                return ("bus.read", "bus.read")
            if uri.startswith("aios://memory/"):
                return ("memory.read", "memory.read")
            if uri == "aios://status":
                return ("system.status", "system.read")
            return ("system.read", "system.read")

        async def _dispatch_mcp_item(item: Any) -> Optional[dict[str, Any]]:
            if isinstance(item, dict):
                method = item.get("method")
                params = item.get("params")
                req_id = item.get("id")
                is_notif = "id" not in item or req_id is None

                if method == "tools/call":
                    if isinstance(params, dict) and "agent_id" in params and params["agent_id"] not in (None, ""):
                        req_agent = str(params["agent_id"])
                        if not can_impersonate and req_agent != principal_agent:
                            if is_notif:
                                return None
                            return _jsonrpc_error(
                                req_id,
                                -32001,
                                "Agent token cannot impersonate another agent",
                                data={"authenticated_agent": principal_agent, "requested_agent": req_agent},
                            )
                    if isinstance(params, dict) and isinstance(params.get("name"), str) and params["name"]:
                        tname = params["name"]
                        spec = ctx.registry.get_by_tool_name(tname) or ctx.registry.get(tname)
                        if spec is not None and not _is_scope_allowed(principal, spec.name, spec.required_capability):
                            if is_notif:
                                return None
                            eff_agent = (
                                str(params["agent_id"]).strip()
                                if (can_impersonate and isinstance(params.get("agent_id"), str) and params["agent_id"].strip())
                                else principal_agent
                            )
                            denied_payload = _principal_denied_result(
                                command=spec.name,
                                requested_agent_id=eff_agent,
                                trace_id=None,
                                message=f"Token scope does not allow command '{spec.name}'",
                                details={
                                    "authenticated_agent": principal_agent,
                                    "command": spec.name,
                                    "tool_name": tname,
                                    "required_capability": spec.required_capability,
                                    "scopes": scopes,
                                },
                            )
                            from aios.mcp.server import _jsonrpc_result

                            return _jsonrpc_result(
                                req_id,
                                {
                                    "content": [{"type": "text", "text": json.dumps(denied_payload, default=str)}],
                                    "isError": True,
                                },
                            )

                elif method == "resources/read":
                    if isinstance(params, dict) and isinstance(params.get("uri"), str) and params["uri"]:
                        uri = params["uri"]
                        res_cmd, req_cap = _mcp_resource_capability(uri)
                        if not _is_scope_allowed(principal, res_cmd, req_cap):
                            if is_notif:
                                return None
                            return _jsonrpc_error(
                                req_id,
                                -32001,
                                f"Token scope does not allow resource '{uri}'",
                                data={
                                    "authenticated_agent": principal_agent,
                                    "uri": uri,
                                    "required_capability": req_cap,
                                    "scopes": scopes,
                                },
                            )
                        if not is_root:
                            try:
                                ctx.policy.authorize(principal_agent, req_cap, resource=uri)
                            except PolicyDeniedError as exc:
                                if is_notif:
                                    return None
                                return _jsonrpc_error(req_id, -32001, exc.message, data=exc.details)

                elif method == "tools/list" and not is_root:
                    if not scopes:
                        return None if is_notif else _jsonrpc_error(req_id, -32001, "Token has no permitted scopes")
                    resp = await mcp_server._handle_single_async(
                        item,
                        agent_id=principal_agent,
                        via="mcp_http",
                        allow_agent_override=can_impersonate,
                    )
                    if resp is not None and isinstance(resp.get("result"), dict):
                        tools_list = resp["result"].get("tools")
                        if isinstance(tools_list, list):
                            filtered_tools = []
                            for tool in tools_list:
                                tname = str(tool.get("name") or "") if isinstance(tool, dict) else ""
                                spec = ctx.registry.get_by_tool_name(tname) or ctx.registry.get(tname)
                                if spec is None or _is_scope_allowed(principal, spec.name, spec.required_capability):
                                    filtered_tools.append(tool)
                            resp["result"]["tools"] = filtered_tools
                    return resp

                elif method == "resources/list" and not is_root:
                    if not scopes:
                        return None if is_notif else _jsonrpc_error(req_id, -32001, "Token has no permitted scopes")
                    resp = await mcp_server._handle_single_async(
                        item,
                        agent_id=principal_agent,
                        via="mcp_http",
                        allow_agent_override=can_impersonate,
                    )
                    if resp is not None and isinstance(resp.get("result"), dict):
                        res_list = resp["result"].get("resources")
                        if isinstance(res_list, list):
                            resp["result"]["resources"] = [
                                r
                                for r in res_list
                                if isinstance(r, dict)
                                and _is_scope_allowed(principal, *_mcp_resource_capability(str(r.get("uri") or "")))
                            ]
                        tpl_list = resp["result"].get("resourceTemplates")
                        if isinstance(tpl_list, list):
                            filtered_tpls = []
                            for tpl in tpl_list:
                                if not isinstance(tpl, dict):
                                    continue
                                uri_tpl = str(tpl.get("uriTemplate") or "")
                                if uri_tpl.startswith("aios://memory/"):
                                    if _is_scope_allowed(principal, "memory.read", "memory.read"):
                                        filtered_tpls.append(tpl)
                                else:
                                    if _is_scope_allowed(principal, "system.read", "system.read"):
                                        filtered_tpls.append(tpl)
                            resp["result"]["resourceTemplates"] = filtered_tpls
                    return resp

            return await mcp_server._handle_single_async(
                item,
                agent_id=principal_agent,
                via="mcp_http",
                allow_agent_override=can_impersonate,
            )

        if isinstance(payload, list):
            if not payload:
                return JSONResponse(_jsonrpc_error(None, -32600, "Invalid Request: empty batch"), status_code=400)
            if len(payload) > 50:
                return JSONResponse(
                    _jsonrpc_error(None, -32600, "Invalid Request: batch size exceeds maximum of 50"),
                    status_code=400,
                )
            responses: list[dict[str, Any]] = []
            for item in payload:
                resp = await _dispatch_mcp_item(item)
                if resp is not None:
                    responses.append(resp)
            if not responses:
                return Response(status_code=204)
            return JSONResponse(responses)

        resp = await _dispatch_mcp_item(payload)
        if resp is None:
            return Response(status_code=204)
        return JSONResponse(resp)
