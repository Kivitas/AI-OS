import uuid
from datetime import datetime, timezone
from typing import Any, Optional
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str = "") -> str:
    uid = uuid.uuid4().hex[:12]
    return f"{prefix}_{uid}" if prefix else uid


class CommandError(BaseModel):
    code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    retryable: bool = False


class CommandResult(BaseModel):
    ok: bool
    command: str
    exit_code: int
    agent_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    duration_ms: float
    data: Any = None
    error: Optional[CommandError] = None
    meta: dict[str, Any] = Field(default_factory=dict)


class KernelEvent(BaseModel):
    id: Optional[int] = None
    topic: str
    agent_id: str
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=utc_now_iso)


class AuditEntry(BaseModel):
    id: Optional[int] = None
    trace_id: str
    agent_id: str
    command: str
    args_json: str
    ok: bool
    exit_code: int
    duration_ms: float
    error_code: Optional[str] = None
    prev_hash: Optional[str] = None
    entry_hash: Optional[str] = None
    timestamp: str = Field(default_factory=utc_now_iso)
