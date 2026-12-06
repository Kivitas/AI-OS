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


class OpenAICompatAdapter(ProviderAdapter):
    """Pure-stdlib OpenAI-compatible HTTP adapter.

    Supports OpenAI, Qwen (DashScope), OpenRouter, Mistral, NVIDIA NIM,
    and Custom OpenAI-compatible endpoints (Ollama, vLLM, LM Studio, Hermes, etc.).
    """

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        headers.update(self.extra_headers)
        return headers

    @staticmethod
    def _serialize_message(msg: ChatMessage) -> dict[str, Any]:
        payload: dict[str, Any] = {"role": msg.role}
        if msg.content is not None:
            payload["content"] = msg.content
        elif not msg.tool_calls:
            payload["content"] = ""
        if msg.name is not None:
            payload["name"] = msg.name
        if msg.tool_call_id is not None:
            payload["tool_call_id"] = msg.tool_call_id
        if msg.tool_calls:
            payload["tool_calls"] = [tc.to_openai_dict() for tc in msg.tool_calls]
        return payload

    def _build_payload(
        self,
        model_id: str,
        messages: Sequence[ChatMessage | dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        stream: bool = False,
        include_stream_options: bool = True,
    ) -> dict[str, Any]:
        norm_msgs = normalize_messages(messages)
        payload: dict[str, Any] = {
            "model": model_id,
            "messages": [self._serialize_message(m) for m in norm_msgs],
        }
        if tools:
            payload["tools"] = tools
            if tool_choice is not None:
                payload["tool_choice"] = tool_choice
        if temperature is not None:
            payload["temperature"] = float(temperature)
        if max_tokens is not None:
            payload["max_tokens"] = int(max_tokens)
        if stream:
            payload["stream"] = True
            if include_stream_options:
                payload["stream_options"] = {"include_usage": True}
        return payload

    @staticmethod
    def _parse_tool_calls(raw_tool_calls: Any) -> list[ToolCall]:
        if not isinstance(raw_tool_calls, list):
            return []
        result: list[ToolCall] = []
        for idx, tc in enumerate(raw_tool_calls):
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function") or {}
            name = str(fn.get("name") or tc.get("name") or "")
            raw_args = fn.get("arguments", tc.get("arguments", {}))
            if isinstance(raw_args, str):
                try:
                    args = json.loads(raw_args) if raw_args.strip() else {}
                except ValueError:
                    args = {"_raw": raw_args}
            elif isinstance(raw_args, dict):
                args = raw_args
            else:
                args = {}
            result.append(
                ToolCall(
                    id=str(tc.get("id") or f"call_{idx}"),
                    name=name,
                    arguments=args,
                )
            )
        return result

    @staticmethod
    def _parse_usage(raw_usage: Any) -> UsageStats:
        if not isinstance(raw_usage, dict):
            return UsageStats()
        tokens_in = int(raw_usage.get("prompt_tokens") or raw_usage.get("input_tokens") or 0)
        tokens_out = int(raw_usage.get("completion_tokens") or raw_usage.get("output_tokens") or 0)
        total = int(raw_usage.get("total_tokens") or (tokens_in + tokens_out))
        return UsageStats(tokens_in=tokens_in, tokens_out=tokens_out, total_tokens=total)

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
        url = f"{self.base_url}/chat/completions"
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

        choices = data.get("choices") or []
        content = ""
        tool_calls: list[ToolCall] = []
        finish_reason = "stop"
        if choices and isinstance(choices[0], dict):
            choice = choices[0]
            msg = choice.get("message") or {}
            raw_content = msg.get("content")
            if isinstance(raw_content, str):
                content = raw_content
            elif isinstance(raw_content, list):
                content = "".join(
                    str(part.get("text", ""))
                    for part in raw_content
                    if isinstance(part, dict)
                )
            tool_calls = self._parse_tool_calls(msg.get("tool_calls"))
            finish_reason = str(choice.get("finish_reason") or ("tool_calls" if tool_calls else "stop"))

        usage = self._parse_usage(data.get("usage"))
        return ChatResponse(
            provider_id=self.provider_id,
            model_id=str(data.get("model") or model_id),
            content=content,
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
        url = f"{self.base_url}/chat/completions"
        payload = self._build_payload(
            model_id=model_id,
            messages=messages,
            tools=tools,
            tool_choice=tool_choice,
            temperature=temperature,
            max_tokens=max_tokens,
            stream=True,
            include_stream_options=True,
        )
        headers = self._headers()
        headers["Accept"] = "text/event-stream"

        resp = None
        for include_opts in (True, False):
            if not include_opts:
                payload = self._build_payload(
                    model_id=model_id,
                    messages=messages,
                    tools=tools,
                    tool_choice=tool_choice,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    stream=True,
                    include_stream_options=False,
                )
            data_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            req = urllib.request.Request(url=url, data=data_bytes, headers=headers, method="POST")
            try:
                resp = urllib.request.urlopen(req, timeout=self.timeout_s)
                break
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    err_body = ""
                if include_opts and status in (400, 422):
                    continue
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
        assert resp is not None

        try:
            with resp:
                for raw_line in resp:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line or line.startswith(":"):
                        continue
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        event = json.loads(data_str)
                    except ValueError:
                        continue
                    if not isinstance(event, dict):
                        continue

                    delta_content = ""
                    delta_tool_calls: list[dict[str, Any]] = []
                    finish_reason: Optional[str] = None
                    choices = event.get("choices") or []
                    if choices and isinstance(choices[0], dict):
                        choice = choices[0]
                        delta = choice.get("delta") or {}
                        if isinstance(delta.get("content"), str):
                            delta_content = delta["content"]
                        if isinstance(delta.get("tool_calls"), list):
                            delta_tool_calls = delta["tool_calls"]
                        if choice.get("finish_reason") is not None:
                            finish_reason = str(choice["finish_reason"])

                    usage = self._parse_usage(event["usage"]) if event.get("usage") else None
                    yield StreamChunk(
                        delta_content=delta_content,
                        delta_tool_calls=delta_tool_calls,
                        finish_reason=finish_reason,
                        usage=usage,
                        raw=event,
                    )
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
        """Generate dense vector embeddings via POST /embeddings (OpenAI-compatible format)."""
        input_list = [str(t) for t in texts]
        if not input_list:
            return []
        url = f"{self.base_url}/embeddings"
        payload: dict[str, Any] = {
            "model": model,
            "input": input_list,
        }
        data = self._http_json("POST", url, self._headers(), payload)
        raw_items = data.get("data")
        if not isinstance(raw_items, list) or not raw_items:
            raise ProviderError(
                f"Provider '{self.provider_id}' returned invalid embeddings payload (missing 'data').",
                retryable=False,
                details={"provider_id": self.provider_id, "model": model},
            )
        indexed: list[tuple[int, list[float]]] = []
        for pos, item in enumerate(raw_items):
            if not isinstance(item, dict) or not isinstance(item.get("embedding"), list):
                raise ProviderError(
                    f"Provider '{self.provider_id}' returned malformed embedding entry at index {pos}.",
                    retryable=False,
                    details={"provider_id": self.provider_id, "model": model},
                )
            idx = int(item.get("index", pos))
            vec = [float(v) for v in item["embedding"]]
            indexed.append((idx, vec))
        indexed.sort(key=lambda pair: pair[0])
        vectors = [vec for _, vec in indexed]
        if len(vectors) != len(input_list):
            raise ProviderError(
                f"Provider '{self.provider_id}' returned {len(vectors)} embeddings for {len(input_list)} inputs.",
                retryable=False,
                details={"provider_id": self.provider_id, "model": model},
            )
        return vectors

    def list_models(self) -> list[dict[str, Any]]:
        url = f"{self.base_url}/models"
        data = self._http_json("GET", url, self._headers(), None)
        raw_items = data.get("data")
        if not isinstance(raw_items, list):
            raw_items = data.get("models") if isinstance(data.get("models"), list) else []
        models: list[dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            model_id = str(item.get("id") or item.get("name") or "").strip()
            if not model_id:
                continue
            caps = infer_model_capabilities(model_id, self.provider_id, item)
            models.append(
                {
                    "model_id": model_id,
                    "display_name": str(item.get("name") or model_id),
                    "context_window": caps["context_window"],
                    "modalities": caps["modalities"],
                    "price_in_per_m": caps["price_in_per_m"],
                    "price_out_per_m": caps["price_out_per_m"],
                    "tools_supported": caps["tools_supported"],
                    "vision_supported": caps["vision_supported"],
                    "supports_embeddings": caps["supports_embeddings"],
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
