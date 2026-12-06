# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Observability, Prometheus metrics, OTLP traces, and cost analytics daemon routes."""

from __future__ import annotations

from typing import Any, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse

from aios.core.costs import cost_summary
from aios.core.errors import NotFoundError, PolicyDeniedError, UsageError
from aios.core.observability import export_otlp_traces, render_prometheus_metrics
from aios.daemon.auth import _is_scope_allowed, require_principal
from aios.kernel.context import KernelContext


def _authorize_observability_request(
    ctx: KernelContext,
    principal: dict[str, Any],
    *,
    command: str,
    allowed_scopes: tuple[str, ...],
    policy_capability: str,
    resource: str,
) -> str:
    """Enforce active-agent check, token scope, and PolicyEngine authorization.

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


def register_observability_routes(app: FastAPI) -> None:
    """Register Prometheus metrics, OTLP trace export, and cost analytics endpoints."""

    @app.get("/v1/metrics/prometheus")
    async def prometheus_metrics_endpoint(
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> PlainTextResponse:
        ctx: KernelContext = request.app.state.ctx
        _authorize_observability_request(
            ctx,
            principal,
            command="metrics.prometheus",
            allowed_scopes=("system.admin",),
            policy_capability="system.admin",
            resource="/v1/metrics/prometheus",
        )
        payload = render_prometheus_metrics(ctx)
        return PlainTextResponse(
            content=payload,
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/v1/traces/otlp")
    async def otlp_traces_endpoint(
        request: Request,
        limit: int = Query(default=100, ge=1, le=1000),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        is_root = bool(principal.get("is_root"))
        caller_agent = _authorize_observability_request(
            ctx,
            principal,
            command="trace.export",
            allowed_scopes=("trace.read", "system.read"),
            policy_capability="trace.read",
            resource="/v1/traces/otlp",
        )
        return export_otlp_traces(
            ctx,
            limit=limit,
            agent_id=None if is_root else caller_agent,
            include_host_paths=is_root,
        )

    @app.get("/v1/costs")
    async def costs_endpoint(
        request: Request,
        days: int = Query(default=30, ge=1, le=365),
        group_by: Literal["provider", "model", "agent", "day"] = Query(default="provider"),
        top_n: int = Query(default=10, ge=1, le=100),
        agent_id: Optional[str] = Query(default=None),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        caller_agent = _authorize_observability_request(
            ctx,
            principal,
            command="cost.summary",
            allowed_scopes=("cost.read", "usage.read", "provider.read"),
            policy_capability="usage.read",
            resource="/v1/costs",
        )

        eff_agent_id: Optional[str] = agent_id
        if not principal.get("is_root"):
            if agent_id is not None and agent_id != "" and agent_id != caller_agent:
                raise HTTPException(status_code=403, detail="Cannot query costs for another agent")
            eff_agent_id = caller_agent
        elif eff_agent_id == "":
            eff_agent_id = None

        try:
            return cost_summary(
                ctx,
                days=days,
                group_by=group_by,
                top_n=top_n,
                agent_id=eff_agent_id,
            )
        except UsageError as exc:
            raise HTTPException(status_code=400, detail=exc.message) from exc
