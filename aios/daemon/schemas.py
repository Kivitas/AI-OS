"""Pydantic request schemas for the AIOS Kernel Daemon HTTP API."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class RpcRequest(BaseModel):
    command: str
    args: dict[str, Any] = Field(default_factory=dict)
    agent_id: Optional[str] = "root"
    trace_id: Optional[str] = None
    dry_run: bool = False
    idempotency_key: Optional[str] = None


class ToolCallRequest(BaseModel):
    args: dict[str, Any] = Field(default_factory=dict)
    agent_id: Optional[str] = "root"
    trace_id: Optional[str] = None
    dry_run: bool = False
    idempotency_key: Optional[str] = None


class AuthSessionRequest(BaseModel):
    token: str = Field(..., min_length=1)


class ShellExecRequest(BaseModel):
    line: str
    vars: dict[str, Any] = Field(default_factory=dict)
    as_json: bool = False


class LibrarianSettingsRequest(BaseModel):
    interval_s: Optional[float] = Field(default=None, ge=0.0, le=86400.0)
    run_now: bool = False


class ChatCompletionsRequest(BaseModel):
    model: Optional[str] = None
    messages: list[dict[str, Any]]
    tools: Optional[list[dict[str, Any]]] = None
    tool_choice: Optional[Any] = None
    temperature: Optional[float] = None
    max_tokens: Optional[int] = None
    stream: bool = False
    tier: Optional[str] = None
    run_id: Optional[str] = None
    task_id: Optional[str] = None
    agent_id: Optional[str] = None
    local_only: Optional[bool] = None


class ApprovalDecideRequest(BaseModel):
    item_id: str = Field(..., min_length=1)
    decision: str = Field(..., min_length=1)
    reason: str = ""

