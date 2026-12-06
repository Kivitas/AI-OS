from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class ToolCall:
    """Normalized representation of a model-requested tool/function call."""

    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "arguments": dict(self.arguments),
        }

    def to_openai_dict(self) -> dict[str, Any]:
        import json

        return {
            "id": self.id,
            "type": "function",
            "function": {
                "name": self.name,
                "arguments": json.dumps(self.arguments, separators=(",", ":")),
            },
        }


@dataclass
class ChatMessage:
    """Normalized chat message across all LLM providers."""

    role: str
    content: Optional[str] = None
    name: Optional[str] = None
    tool_call_id: Optional[str] = None
    tool_calls: list[ToolCall] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"role": self.role}
        if self.content is not None:
            out["content"] = self.content
        if self.name is not None:
            out["name"] = self.name
        if self.tool_call_id is not None:
            out["tool_call_id"] = self.tool_call_id
        if self.tool_calls:
            out["tool_calls"] = [tc.to_dict() for tc in self.tool_calls]
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ChatMessage":
        import json

        raw_tcs = data.get("tool_calls") or []
        tool_calls: list[ToolCall] = []
        for idx, tc in enumerate(raw_tcs):
            if isinstance(tc, ToolCall):
                tool_calls.append(tc)
            elif isinstance(tc, dict):
                if "function" in tc and isinstance(tc["function"], dict):
                    fn = tc["function"]
                    raw_args = fn.get("arguments", {})
                    if isinstance(raw_args, str):
                        try:
                            parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                        except ValueError:
                            parsed_args = {"_raw": raw_args}
                    elif isinstance(raw_args, dict):
                        parsed_args = raw_args
                    else:
                        parsed_args = {}
                    tool_calls.append(
                        ToolCall(
                            id=str(tc.get("id") or f"call_{idx}"),
                            name=str(fn.get("name") or ""),
                            arguments=parsed_args,
                        )
                    )
                else:
                    raw_args = tc.get("arguments", {})
                    if isinstance(raw_args, str):
                        try:
                            parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                        except ValueError:
                            parsed_args = {"_raw": raw_args}
                    elif isinstance(raw_args, dict):
                        parsed_args = raw_args
                    else:
                        parsed_args = {}
                    tool_calls.append(
                        ToolCall(
                            id=str(tc.get("id") or f"call_{idx}"),
                            name=str(tc.get("name") or ""),
                            arguments=parsed_args,
                        )
                    )
        return cls(
            role=str(data.get("role") or "user"),
            content=data.get("content"),
            name=data.get("name"),
            tool_call_id=data.get("tool_call_id"),
            tool_calls=tool_calls,
        )


@dataclass
class UsageStats:
    """Token and cost usage statistics for a single LLM call."""

    tokens_in: int = 0
    tokens_out: int = 0
    total_tokens: int = 0
    cost_usd: float = 0.0

    def __post_init__(self) -> None:
        self.tokens_in = max(0, int(self.tokens_in))
        self.tokens_out = max(0, int(self.tokens_out))
        if self.total_tokens <= 0:
            self.total_tokens = self.tokens_in + self.tokens_out
        self.cost_usd = float(self.cost_usd)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "total_tokens": self.total_tokens,
            "cost_usd": round(self.cost_usd, 8),
        }


@dataclass
class ChatResponse:
    """Normalized non-streaming chat completion response."""

    provider_id: str
    model_id: str
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: UsageStats = field(default_factory=UsageStats)
    finish_reason: str = "stop"
    latency_ms: float = 0.0
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, include_raw: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "provider_id": self.provider_id,
            "model_id": self.model_id,
            "content": self.content,
            "tool_calls": [tc.to_dict() for tc in self.tool_calls],
            "usage": self.usage.to_dict(),
            "finish_reason": self.finish_reason,
            "latency_ms": round(self.latency_ms, 2),
        }
        if include_raw:
            out["raw"] = self.raw
        return out


@dataclass
class StreamChunk:
    """Normalized incremental chunk yielded by streaming chat completions."""

    delta_content: str = ""
    delta_tool_calls: list[dict[str, Any]] = field(default_factory=list)
    finish_reason: Optional[str] = None
    usage: Optional[UsageStats] = None
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "delta_content": self.delta_content,
            "delta_tool_calls": list(self.delta_tool_calls),
            "finish_reason": self.finish_reason,
        }
        if self.usage is not None:
            out["usage"] = self.usage.to_dict()
        return out
