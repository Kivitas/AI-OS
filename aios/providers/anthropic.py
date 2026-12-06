from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Iterator, Optional, Sequence

from aios.core.errors import ProviderError
from aios.providers.base import ProviderAdapter, normalize_messages, sanitize_url
from aios.providers.models import ChatMessage, ChatResponse, StreamChunk, ToolCall, UsageStats
from aios.providers.presets import infer_model_capabilities

_ANTHROPIC_VERSION = "2023-06-01"
_DEFAULT_MAX_TOKENS = 4096


class AnthropicAdapter(ProviderAdapter):
    """Pure-stdlib HTTP adapter for the Anthropic Messages API (/v1/messages)."""

    def _endpoint(self, path: str) -> str:
        base = self.base_url.rstrip("/")
        if base.endswith("/v1") and path.startswith("/v1/"):
            return f"{base}{path[3:]}"
        return f"{base}{path}"

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "anthropic-version": _ANTHROPIC_VERSION,
        }
        if self.api_key:
            headers["x-api-key"] = self.api_key
        headers.update(self.extra_headers)
        return headers

    @staticmethod
    def _translate_messages(
        messages: Sequence[ChatMessage | dict[str, Any]],
    ) -> tuple[Optional[str], list[dict[str, Any]]]:
        norm_msgs = normalize_messages(messages)
        system_parts: list[str] = []
        out_msgs: list[dict[str, Any]] = []

        for msg in norm_msgs:
            if msg.role == "system":
                if msg.content:
                    system_parts.append(msg.content)
                continue

            if msg.role == "tool":
                block = {
                    "type": "tool_result",
                    "tool_use_id": msg.tool_call_id or "tool_call",
                    "content": msg.content if msg.content is not None else "",
                }
                if (
                    out_msgs
                    and out_msgs[-1]["role"] == "user"
                    and isinstance(out_msgs[-1]["content"], list)
                    and out_msgs[-1]["content"]
                    and out_msgs[-1]["content"][0].get("type") == "tool_result"
                ):
                    out_msgs[-1]["content"].append(block)
                else:
                    out_msgs.append({"role": "user", "content": [block]})
                continue

            if msg.role == "assistant":
                blocks: list[dict[str, Any]] = []
                if msg.content:
                    blocks.append({"type": "text", "text": msg.content})
                for tc in msg.tool_calls:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.arguments,
                        }
                    )
                if not blocks:
                    continue
                out_msgs.append({"role": "assistant", "content": blocks})
                continue

            # Default: user message
            out_msgs.append(
                {
                    "role": "user",
                    "content": msg.content if msg.content is not None else "",
                }
            )

        system_prompt = "\n\n".join(system_parts) if system_parts else None
        return system_prompt, out_msgs

    @staticmethod
    def _translate_tools(tools: Optional[list[dict[str, Any]]]) -> list[dict[str, Any]]:
        if not tools:
            return []
        translated: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
                fn = tool["function"]
                translated.append(
                    {
                        "name": str(fn.get("name", "")),
                        "description": str(fn.get("description", "")),
                        "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
                    }
                )
            elif "name" in tool and "input_schema" in tool:
                translated.append(tool)
        return translated

    @staticmethod
    def _translate_tool_choice(tool_choice: Any) -> Optional[dict[str, Any]]:
        if tool_choice is None:
            return None
        if isinstance(tool_choice, str):
            low = tool_choice.lower()
            if low == "auto":
                return {"type": "auto"}
            if low in ("required", "any"):
                return {"type": "any"}
            if low == "none":
                return None
            return {"type": "tool", "name": tool_choice}
        if isinstance(tool_choice, dict):
            if tool_choice.get("type") == "function" and isinstance(tool_choice.get("function"), dict):
                return {"type": "tool", "name": str(tool_choice["function"].get("name", ""))}
            return tool_choice
        return None

    def _build_payload(
        self,
        model_id: str,
        messages: Sequence[ChatMessage | dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        stream: bool = False,
    ) -> dict[str, Any]:
        system_prompt, anthropic_msgs = self._translate_messages(messages)
        payload: dict[str, Any] = {
            "model": model_id,
            "messages": anthropic_msgs,
            "max_tokens": int(max_tokens) if max_tokens is not None else _DEFAULT_MAX_TOKENS,
        }
        if system_prompt:
            payload["system"] = system_prompt
        if temperature is not None:
            payload["temperature"] = float(temperature)
        translated_tools = self._translate_tools(tools)
        if translated_tools:
            payload["tools"] = translated_tools
            tc = self._translate_tool_choice(tool_choice)
            if tc is not None:
                payload["tool_choice"] = tc
        if stream:
            payload["stream"] = True
        return payload

    def chat(
        self,
        model_id: str,
        messages: Sequence[ChatMessage | dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> ChatResponse:
        t0 = time.perf_counter()
        url = self._endpoint("/v1/messages")
        payload = self._build_payload(
            model_id=model_id,
            messages=messages,
            tools=tools,
            tool_choice=tool_choice,
            temperature=temperature,
            max_tokens=max_tokens,
            stream=False,
        )
        data = self._http_json("POST", url, self._headers(), payload)
        latency_ms = (time.perf_counter() - t0) * 1000.0

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for idx, block in enumerate(data.get("content") or []):
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "text":
                text_parts.append(str(block.get("text") or ""))
            elif btype == "tool_use":
                raw_input = block.get("input")
                args = raw_input if isinstance(raw_input, dict) else {}
                tool_calls.append(
                    ToolCall(
                        id=str(block.get("id") or f"toolu_{idx}"),
                        name=str(block.get("name") or ""),
                        arguments=args,
                    )
                )

        raw_usage = data.get("usage") or {}
        usage = UsageStats(
            tokens_in=int(raw_usage.get("input_tokens") or 0),
            tokens_out=int(raw_usage.get("output_tokens") or 0),
        )
        stop_reason = str(data.get("stop_reason") or "end_turn")
        if stop_reason == "tool_use":
            finish_reason = "tool_calls"
        elif stop_reason == "end_turn":
            finish_reason = "stop"
        elif stop_reason == "max_tokens":
            finish_reason = "length"
        else:
            finish_reason = stop_reason

        return ChatResponse(
            provider_id=self.provider_id,
            model_id=str(data.get("model") or model_id),
            content="".join(text_parts),
            tool_calls=tool_calls,
            usage=usage,
            finish_reason=finish_reason,
            latency_ms=latency_ms,
            raw=data,
        )

    def chat_stream(
        self,
        model_id: str,
        messages: Sequence[ChatMessage | dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> Iterator[StreamChunk]:
        self.circuit_breaker.check(self.provider_id)
        url = self._endpoint("/v1/messages")
        payload = self._build_payload(
            model_id=model_id,
            messages=messages,
            tools=tools,
            tool_choice=tool_choice,
            temperature=temperature,
            max_tokens=max_tokens,
            stream=True,
        )
        headers = self._headers()
        headers["Accept"] = "text/event-stream"
        data_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        req = urllib.request.Request(url=url, data=data_bytes, headers=headers, method="POST")
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout_s)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                err_body = ""
            if status >= 500 or status == 429:
                self.circuit_breaker.record_failure()
            err_msg = self._extract_http_error_message(status, err_body)
            raise ProviderError(
                f"Provider '{self.provider_id}' stream HTTP {status}: {err_msg}",
                retryable=(status == 429 or 500 <= status < 600),
                details={"provider_id": self.provider_id, "status_code": status},
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            self.circuit_breaker.record_failure()
            raise ProviderError(
                f"Provider '{self.provider_id}' stream network error: {exc}",
                retryable=True,
                details={"provider_id": self.provider_id, "url": sanitize_url(url)},
            ) from exc

        tokens_in = 0
        tokens_out = 0
        try:
            with resp:
                for raw_line in resp:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line or not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    try:
                        event = json.loads(data_str)
                    except ValueError:
                        continue
                    if not isinstance(event, dict):
                        continue

                    etype = event.get("type")
                    if etype == "message_start":
                        msg_usage = (event.get("message") or {}).get("usage") or {}
                        tokens_in = int(msg_usage.get("input_tokens") or 0)
                    elif etype == "content_block_start":
                        block = event.get("content_block") or {}
                        if block.get("type") == "tool_use":
                            yield StreamChunk(
                                delta_tool_calls=[
                                    {
                                        "index": event.get("index", 0),
                                        "id": block.get("id", ""),
                                        "type": "function",
                                        "function": {
                                            "name": block.get("name", ""),
                                            "arguments": "",
                                        },
                                    }
                                ],
                                raw=event,
                            )
                    elif etype == "content_block_delta":
                        delta = event.get("delta") or {}
                        if delta.get("type") == "text_delta":
                            yield StreamChunk(
                                delta_content=str(delta.get("text") or ""),
                                raw=event,
                            )
                        elif delta.get("type") == "input_json_delta":
                            yield StreamChunk(
                                delta_tool_calls=[
                                    {
                                        "index": event.get("index", 0),
                                        "function": {
                                            "arguments": str(delta.get("partial_json") or ""),
                                        },
                                    }
                                ],
                                raw=event,
                            )
                    elif etype == "message_delta":
                        delta = event.get("delta") or {}
                        usage_obj = event.get("usage") or {}
                        if "output_tokens" in usage_obj:
                            tokens_out = int(usage_obj.get("output_tokens") or 0)
                        stop_reason = delta.get("stop_reason")
                        if stop_reason == "tool_use":
                            finish_reason: Optional[str] = "tool_calls"
                        elif stop_reason == "end_turn":
                            finish_reason = "stop"
                        elif stop_reason == "max_tokens":
                            finish_reason = "length"
                        elif stop_reason is not None:
                            finish_reason = str(stop_reason)
                        else:
                            finish_reason = None
                        yield StreamChunk(
                            finish_reason=finish_reason,
                            usage=UsageStats(tokens_in=tokens_in, tokens_out=tokens_out),
                            raw=event,
                        )
                    elif etype == "message_stop":
                        break
            self.circuit_breaker.record_success()
        except ProviderError:
            raise
        except Exception as exc:
            self.circuit_breaker.record_failure()
            raise ProviderError(
                f"Provider '{self.provider_id}' stream interrupted: {exc}",
                retryable=True,
                details={"provider_id": self.provider_id},
            ) from exc

    def embed(self, texts: Sequence[str], model: str) -> list[list[float]]:
        """Anthropic does not expose a native embeddings endpoint."""
        raise ProviderError(
            f"Provider '{self.provider_id}' (Anthropic) does not provide a native embeddings API. "
            "Configure an OpenAI-compatible or Google Gemini provider for the 'embed' tier.",
            retryable=False,
            details={"provider_id": self.provider_id, "model": model},
        )

    def list_models(self) -> list[dict[str, Any]]:
        url = self._endpoint("/v1/models")
        data = self._http_json("GET", url, self._headers(), None)
        raw_items = data.get("data") if isinstance(data.get("data"), list) else []
        models: list[dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            model_id = str(item.get("id") or "").strip()
            if not model_id:
                continue
            caps = infer_model_capabilities(model_id, self.provider_id, item)
            models.append(
                {
                    "model_id": model_id,
                    "display_name": str(item.get("display_name") or model_id),
                    "context_window": caps["context_window"],
                    "modalities": caps["modalities"],
                    "price_in_per_m": caps["price_in_per_m"],
                    "price_out_per_m": caps["price_out_per_m"],
                    "tools_supported": caps["tools_supported"],
                    "vision_supported": caps["vision_supported"],
                    "supports_embeddings": False,
                }
            )
        return models

    def health(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            models = self.list_models()
            return {
                "ok": True,
                "provider_id": self.provider_id,
                "models_count": len(models),
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "circuit_state": self.circuit_breaker.state,
            }
        except Exception as exc:
            return {
                "ok": False,
                "provider_id": self.provider_id,
                "error": str(exc),
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "circuit_state": self.circuit_breaker.state,
            }
