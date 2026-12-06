from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterator, Optional, Sequence

from aios.core.errors import ProviderError
from aios.providers.base import ProviderAdapter, normalize_messages, sanitize_url
from aios.providers.models import ChatMessage, ChatResponse, StreamChunk, ToolCall, UsageStats
from aios.providers.presets import infer_model_capabilities

_GEMINI_DISALLOWED_SCHEMA_KEYS = frozenset(
    {"$schema", "additionalProperties", "title", "default", "$defs", "definitions", "$ref"}
)
_GEMINI_SAFETY_REASONS = frozenset(
    {"SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY"}
)


def _resolve_ref(ref: str, defs: dict[str, Any]) -> Optional[dict[str, Any]]:
    if not isinstance(ref, str):
        return None
    for prefix in ("#/$defs/", "#/definitions/"):
        if ref.startswith(prefix):
            name = ref[len(prefix) :]
            target = defs.get(name)
            if isinstance(target, dict):
                return target
    return None


def _sanitize_gemini_schema(
    schema: Any,
    defs: Optional[dict[str, Any]] = None,
    seen_refs: frozenset[str] = frozenset(),
) -> Any:
    """Recursively strip JSON Schema fields unsupported by Gemini functionDeclarations.

    Preserves property names inside ``properties`` mappings (even if named ``title`` or ``default``)
    and resolves ``$ref``/``$defs`` safely without leaving dangling ``$ref`` pointers.
    """
    if isinstance(schema, list):
        return [_sanitize_gemini_schema(item, defs=defs, seen_refs=seen_refs) for item in schema]
    if not isinstance(schema, dict):
        return schema

    merged_defs: dict[str, Any] = dict(defs or {})
    for def_key in ("$defs", "definitions"):
        raw_defs = schema.get(def_key)
        if isinstance(raw_defs, dict):
            merged_defs.update(raw_defs)

    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in seen_refs:
            return {"type": "object"}
        target = _resolve_ref(ref, merged_defs)
        if target is None:
            return {"type": "object"}
        resolved = _sanitize_gemini_schema(target, defs=merged_defs, seen_refs=seen_refs | {ref})
        if isinstance(resolved, dict):
            # Merge any sibling non-disallowed fields (e.g. description)
            for k, v in schema.items():
                if k in _GEMINI_DISALLOWED_SCHEMA_KEYS:
                    continue
                if k == "properties" and isinstance(v, dict):
                    resolved["properties"] = {
                        prop_name: _sanitize_gemini_schema(prop_schema, defs=merged_defs, seen_refs=seen_refs | {ref})
                        for prop_name, prop_schema in v.items()
                    }
                else:
                    resolved[k] = _sanitize_gemini_schema(v, defs=merged_defs, seen_refs=seen_refs | {ref})
        return resolved

    cleaned: dict[str, Any] = {}
    for k, v in schema.items():
        if k in _GEMINI_DISALLOWED_SCHEMA_KEYS:
            continue
        if k == "properties" and isinstance(v, dict):
            cleaned["properties"] = {
                prop_name: _sanitize_gemini_schema(prop_schema, defs=merged_defs, seen_refs=seen_refs)
                for prop_name, prop_schema in v.items()
            }
        else:
            cleaned[k] = _sanitize_gemini_schema(v, defs=merged_defs, seen_refs=seen_refs)
    return cleaned


def _normalize_gemini_finish_reason(raw_reason: Optional[str], has_tool_calls: bool) -> Optional[str]:
    if has_tool_calls:
        return "tool_calls"
    if not raw_reason:
        return None
    up = str(raw_reason).upper()
    if up == "STOP":
        return "stop"
    if up == "MAX_TOKENS":
        return "length"
    if up in _GEMINI_SAFETY_REASONS:
        return "content_filter"
    return up.lower()


class GeminiAdapter(ProviderAdapter):
    """Pure-stdlib HTTP adapter for the Google Gemini API (/v1beta/models/...)."""

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.api_key:
            headers["x-goog-api-key"] = self.api_key
        headers.update(self.extra_headers)
        return headers

    def _url(self, path: str, query: Optional[dict[str, str]] = None) -> str:
        base = self.base_url.rstrip("/")
        if base.endswith("/v1beta") and path.startswith("/v1beta/"):
            full = f"{base}{path[7:]}"
        else:
            full = f"{base}{path}"
        params = dict(query or {})
        if params:
            return f"{full}?{urllib.parse.urlencode(params)}"
        return full

    @staticmethod
    def _translate_messages(
        messages: Sequence[ChatMessage | dict[str, Any]],
    ) -> tuple[Optional[dict[str, Any]], list[dict[str, Any]]]:
        norm_msgs = normalize_messages(messages)
        system_parts: list[str] = []
        contents: list[dict[str, Any]] = []
        call_id_to_name: dict[str, str] = {}

        for msg in norm_msgs:
            if msg.role == "system":
                if msg.content:
                    system_parts.append(msg.content)
                continue

            if msg.role == "assistant":
                parts: list[dict[str, Any]] = []
                if msg.content:
                    parts.append({"text": msg.content})
                for tc in msg.tool_calls:
                    call_id_to_name[tc.id] = tc.name
                    parts.append(
                        {
                            "functionCall": {
                                "name": tc.name,
                                "args": tc.arguments,
                            }
                        }
                    )
                if not parts:
                    parts.append({"text": ""})
                contents.append({"role": "model", "parts": parts})
                continue

            if msg.role == "tool":
                fn_name = msg.name or (
                    call_id_to_name.get(msg.tool_call_id or "", "") if msg.tool_call_id else ""
                ) or "tool"
                raw_content = msg.content if msg.content is not None else ""
                try:
                    parsed = json.loads(raw_content) if isinstance(raw_content, str) and raw_content.strip() else raw_content
                except ValueError:
                    parsed = raw_content
                response_obj = parsed if isinstance(parsed, dict) else {"result": parsed}
                part = {
                    "functionResponse": {
                        "name": fn_name,
                        "response": response_obj,
                    }
                }
                if (
                    contents
                    and contents[-1]["role"] == "user"
                    and contents[-1]["parts"]
                    and "functionResponse" in contents[-1]["parts"][0]
                ):
                    contents[-1]["parts"].append(part)
                else:
                    contents.append({"role": "user", "parts": [part]})
                continue

            contents.append(
                {
                    "role": "user",
                    "parts": [{"text": msg.content if msg.content is not None else ""}],
                }
            )

        system_instruction = (
            {"parts": [{"text": "\n\n".join(system_parts)}]} if system_parts else None
        )
        return system_instruction, contents

    @staticmethod
    def _translate_tools(tools: Optional[list[dict[str, Any]]]) -> list[dict[str, Any]]:
        if not tools:
            return []
        declarations: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
                fn = tool["function"]
                decl: dict[str, Any] = {
                    "name": str(fn.get("name", "")),
                    "description": str(fn.get("description", "")),
                }
                params = fn.get("parameters")
                if isinstance(params, dict):
                    decl["parameters"] = _sanitize_gemini_schema(params)
                declarations.append(decl)
            elif "name" in tool:
                decl = {
                    "name": str(tool["name"]),
                    "description": str(tool.get("description", "")),
                }
                params = tool.get("parameters") or tool.get("input_schema")
                if isinstance(params, dict):
                    decl["parameters"] = _sanitize_gemini_schema(params)
                declarations.append(decl)
        return [{"functionDeclarations": declarations}] if declarations else []

    def _build_payload(
        self,
        messages: Sequence[ChatMessage | dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> dict[str, Any]:
        system_instruction, contents = self._translate_messages(messages)
        payload: dict[str, Any] = {"contents": contents}
        if system_instruction is not None:
            payload["systemInstruction"] = system_instruction

        translated_tools = self._translate_tools(tools)
        if translated_tools:
            payload["tools"] = translated_tools
            if tool_choice is not None:
                if tool_choice == "auto":
                    payload["toolConfig"] = {"functionCallingConfig": {"mode": "AUTO"}}
                elif tool_choice in ("required", "any"):
                    payload["toolConfig"] = {"functionCallingConfig": {"mode": "ANY"}}
                elif tool_choice == "none":
                    payload["toolConfig"] = {"functionCallingConfig": {"mode": "NONE"}}

        gen_cfg: dict[str, Any] = {}
        if temperature is not None:
            gen_cfg["temperature"] = float(temperature)
        if max_tokens is not None:
            gen_cfg["maxOutputTokens"] = int(max_tokens)
        if gen_cfg:
            payload["generationConfig"] = gen_cfg

        return payload

    @staticmethod
    def _parse_parts(parts: Any) -> tuple[str, list[ToolCall]]:
        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        if not isinstance(parts, list):
            return "", []
        for idx, part in enumerate(parts):
            if not isinstance(part, dict):
                continue
            if "text" in part and part["text"] is not None:
                text_parts.append(str(part["text"]))
            if "functionCall" in part and isinstance(part["functionCall"], dict):
                fc = part["functionCall"]
                args = fc.get("args") if isinstance(fc.get("args"), dict) else {}
                tool_calls.append(
                    ToolCall(
                        id=f"gemini_call_{idx}",
                        name=str(fc.get("name") or ""),
                        arguments=args,
                    )
                )
        return "".join(text_parts), tool_calls

    @staticmethod
    def _parse_usage(raw_meta: Any) -> UsageStats:
        if not isinstance(raw_meta, dict):
            return UsageStats()
        tokens_in = int(raw_meta.get("promptTokenCount") or 0)
        tokens_out = int(raw_meta.get("candidatesTokenCount") or 0)
        total = int(raw_meta.get("totalTokenCount") or (tokens_in + tokens_out))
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
        clean_model = model_id[7:] if model_id.startswith("models/") else model_id
        url = self._url(f"/v1beta/models/{urllib.parse.quote(clean_model, safe='')}:generateContent")
        payload = self._build_payload(
            messages=messages,
            tools=tools,
            tool_choice=tool_choice,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        data = self._http_json("POST", url, self._headers(), payload)
        latency_ms = (time.perf_counter() - t0) * 1000.0

        candidates = data.get("candidates") or []
        content = ""
        tool_calls: list[ToolCall] = []
        finish_reason = "stop"
        if candidates and isinstance(candidates[0], dict):
            cand = candidates[0]
            parts = (cand.get("content") or {}).get("parts") or []
            content, tool_calls = self._parse_parts(parts)
            finish_reason = (
                _normalize_gemini_finish_reason(cand.get("finishReason") or "STOP", bool(tool_calls))
                or "stop"
            )
        else:
            prompt_feedback = data.get("promptFeedback")
            if isinstance(prompt_feedback, dict) and prompt_feedback.get("blockReason"):
                finish_reason = "content_filter"

        usage = self._parse_usage(data.get("usageMetadata"))
        return ChatResponse(
            provider_id=self.provider_id,
            model_id=clean_model,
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
        clean_model = model_id[7:] if model_id.startswith("models/") else model_id
        url = self._url(
            f"/v1beta/models/{urllib.parse.quote(clean_model, safe='')}:streamGenerateContent",
            query={"alt": "sse"},
        )
        payload = self._build_payload(
            messages=messages,
            tools=tools,
            tool_choice=tool_choice,
            temperature=temperature,
            max_tokens=max_tokens,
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

                    candidates = event.get("candidates") or []
                    delta_content = ""
                    delta_tool_calls: list[dict[str, Any]] = []
                    finish_reason: Optional[str] = None
                    if candidates and isinstance(candidates[0], dict):
                        cand = candidates[0]
                        parts = (cand.get("content") or {}).get("parts") or []
                        delta_content, tcs = self._parse_parts(parts)
                        if tcs:
                            delta_tool_calls = [tc.to_openai_dict() for tc in tcs]
                        if cand.get("finishReason") or tcs:
                            finish_reason = _normalize_gemini_finish_reason(
                                cand.get("finishReason"), bool(tcs)
                            )
                    else:
                        prompt_feedback = event.get("promptFeedback")
                        if isinstance(prompt_feedback, dict) and prompt_feedback.get("blockReason"):
                            finish_reason = "content_filter"

                    usage = (
                        self._parse_usage(event["usageMetadata"])
                        if event.get("usageMetadata")
                        else None
                    )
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
        """Generate dense vector embeddings via Gemini embedContent / batchEmbedContents."""
        input_list = [str(t) for t in texts]
        if not input_list:
            return []
        clean_model = model[7:] if model.startswith("models/") else model
        encoded_model = urllib.parse.quote(clean_model, safe="")
        model_resource = f"models/{clean_model}"

        if len(input_list) == 1:
            url = self._url(f"/v1beta/models/{encoded_model}:embedContent")
            payload: dict[str, Any] = {
                "model": model_resource,
                "content": {"parts": [{"text": input_list[0]}]},
            }
            data = self._http_json("POST", url, self._headers(), payload)
            emb = data.get("embedding")
            if isinstance(emb, dict) and isinstance(emb.get("values"), list):
                return [[float(v) for v in emb["values"]]]
            embs = data.get("embeddings")
            if isinstance(embs, list) and embs and isinstance(embs[0], dict) and isinstance(embs[0].get("values"), list):
                return [[float(v) for v in embs[0]["values"]]]
            raise ProviderError(
                f"Provider '{self.provider_id}' returned invalid Gemini embedContent payload.",
                retryable=False,
                details={"provider_id": self.provider_id, "model": clean_model},
            )

        url = self._url(f"/v1beta/models/{encoded_model}:batchEmbedContents")
        payload = {
            "requests": [
                {
                    "model": model_resource,
                    "content": {"parts": [{"text": text}]},
                }
                for text in input_list
            ]
        }
        data = self._http_json("POST", url, self._headers(), payload)
        raw_embs = data.get("embeddings")
        if not isinstance(raw_embs, list) or len(raw_embs) != len(input_list):
            raise ProviderError(
                f"Provider '{self.provider_id}' returned invalid Gemini batchEmbedContents payload.",
                retryable=False,
                details={"provider_id": self.provider_id, "model": clean_model},
            )
        vectors: list[list[float]] = []
        for pos, item in enumerate(raw_embs):
            if not isinstance(item, dict) or not isinstance(item.get("values"), list):
                raise ProviderError(
                    f"Provider '{self.provider_id}' returned malformed Gemini embedding at index {pos}.",
                    retryable=False,
                    details={"provider_id": self.provider_id, "model": clean_model},
                )
            vectors.append([float(v) for v in item["values"]])
        return vectors

    def list_models(self) -> list[dict[str, Any]]:
        url = self._url("/v1beta/models")
        data = self._http_json("GET", url, self._headers(), None)
        raw_items = data.get("models") if isinstance(data.get("models"), list) else []
        models: list[dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            raw_name = str(item.get("name") or "").strip()
            if not raw_name:
                continue
            model_id = raw_name[7:] if raw_name.startswith("models/") else raw_name
            caps = infer_model_capabilities(model_id, self.provider_id, item)
            models.append(
                {
                    "model_id": model_id,
                    "display_name": str(item.get("displayName") or model_id),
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
