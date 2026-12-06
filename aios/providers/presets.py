# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import urllib.parse
from typing import Any, Optional

# Consolidated v4.0 provider presets: 7 named frontier/inference providers + 1 Custom OpenAI-compatible endpoint.
# Live `/models` sync via each adapter's `list_models()` is the primary model catalog source;
# this module provides endpoint configuration plus lightweight capability/pricing inference helpers.
PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "anthropic": {
        "name": "Anthropic",
        "kind": "anthropic",
        "base_url": "https://api.anthropic.com",
        "requires_key": True,
        "env_var": "ANTHROPIC_API_KEY",
        "is_local": False,
        "local": False,
        "supports_embeddings": False,
        "description": "Anthropic native Messages API (Claude models).",
    },
    "openai": {
        "name": "OpenAI",
        "kind": "openai_compat",
        "base_url": "https://api.openai.com/v1",
        "requires_key": True,
        "env_var": "OPENAI_API_KEY",
        "is_local": False,
        "local": False,
        "supports_embeddings": True,
        "description": "OpenAI API (chat, reasoning, vision, tools, and embeddings).",
    },
    "google": {
        "name": "Google Gemini",
        "kind": "gemini",
        "base_url": "https://generativelanguage.googleapis.com",
        "requires_key": True,
        "env_var": "GEMINI_API_KEY",
        "is_local": False,
        "local": False,
        "supports_embeddings": True,
        "description": "Google Gemini native Generative Language API (chat, multimodal, and embeddings).",
    },
    "qwen": {
        "name": "Qwen (Alibaba DashScope)",
        "kind": "openai_compat",
        "base_url": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        "requires_key": True,
        "env_var": "DASHSCOPE_API_KEY",
        "is_local": False,
        "local": False,
        "supports_embeddings": True,
        "alt_base_urls": {
            "china": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        },
        "description": (
            "Alibaba Qwen via DashScope International OpenAI-compatible API. "
            "For China region, set base_url to https://dashscope.aliyuncs.com/compatible-mode/v1."
        ),
    },
    "openrouter": {
        "name": "OpenRouter",
        "kind": "openai_compat",
        "base_url": "https://openrouter.ai/api/v1",
        "requires_key": True,
        "env_var": "OPENROUTER_API_KEY",
        "is_local": False,
        "local": False,
        "supports_embeddings": True,
        "description": "OpenRouter unified OpenAI-compatible gateway across frontier and open models.",
    },
    "mistral": {
        "name": "Mistral AI",
        "kind": "openai_compat",
        "base_url": "https://api.mistral.ai/v1",
        "requires_key": True,
        "env_var": "MISTRAL_API_KEY",
        "is_local": False,
        "local": False,
        "supports_embeddings": True,
        "description": "Mistral AI OpenAI-compatible API (chat, code, vision, and embeddings).",
    },
    "nvidia": {
        "name": "NVIDIA NIM",
        "kind": "openai_compat",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "requires_key": True,
        "env_var": "NVIDIA_API_KEY",
        "is_local": False,
        "local": False,
        "supports_embeddings": True,
        "description": "NVIDIA NIM OpenAI-compatible inference and embedding endpoints.",
    },
    "custom": {
        "name": "Custom (OpenAI-Compatible)",
        "kind": "openai_compat",
        "base_url": "",
        "requires_key": False,
        "env_var": "CUSTOM_API_KEY",
        "is_local": False,
        "local": False,
        "supports_embeddings": True,
        "description": (
            "Generic OpenAI-compatible endpoint for local servers "
            "(Ollama, vLLM, LM Studio, llama.cpp), Hermes, or self-hosted gateways."
        ),
    },
}

# Lightweight pricing hints (USD per 1M input/output tokens) by model-id prefix.
# Used to enrich live-synced models when upstream `/models` does not return pricing.
_PRICING_HINTS: tuple[tuple[str, float, float], ...] = (
    ("gpt-4o-mini", 0.15, 0.60),
    ("gpt-4o", 5.0, 15.0),
    ("text-embedding-3-small", 0.02, 0.0),
    ("text-embedding-3-large", 0.13, 0.0),
    ("text-embedding-ada-002", 0.10, 0.0),
    ("claude-3-5-haiku", 0.80, 4.0),
    ("claude-3-5-sonnet", 3.0, 15.0),
    ("claude-sonnet", 3.0, 15.0),
    ("claude-haiku", 0.80, 4.0),
    ("claude-opus", 15.0, 75.0),
    ("gemini-1.5-flash", 0.075, 0.30),
    ("gemini-2.0-flash", 0.10, 0.40),
    ("gemini-1.5-pro", 1.25, 5.0),
    ("gemini-2.5-pro", 1.25, 10.0),
    ("mistral-embed", 0.10, 0.0),
    ("text-embedding-v", 0.05, 0.0),
)

_EMBEDDING_MARKERS: tuple[str, ...] = (
    "embed",
    "embedding",
    "bge-",
    "e5-",
    "nv-embed",
    "snowflake-arctic-embed",
    "nomic-embed",
    "mxbai-embed",
    "gte-",
)

_VISION_MARKERS: tuple[str, ...] = (
    "gpt-4o",
    "gpt-4.1",
    "gpt-4-vision",
    "claude-3",
    "claude-4",
    "claude-sonnet",
    "claude-opus",
    "gemini-",
    "pixtral",
    "qwen-vl",
    "qwen2-vl",
    "qwen2.5-vl",
    "vision",
    "-vl",
)


def get_preset(provider_id: str) -> Optional[dict[str, Any]]:
    return PROVIDER_PRESETS.get((provider_id or "").strip().lower())


def list_presets() -> list[str]:
    return list(PROVIDER_PRESETS.keys())


_LOCAL_HOSTNAMES: frozenset[str] = frozenset({"127.0.0.1", "localhost", "0.0.0.0", "::1"})


def is_local_provider(provider_id: str, base_url: str = "") -> bool:
    preset = get_preset(provider_id)
    if preset and (preset.get("is_local") or preset.get("local")):
        return True
    raw = (base_url or "").strip()
    if not raw:
        return False
    try:
        parsed = urllib.parse.urlsplit(raw)
        host = (parsed.hostname or "").strip().lower()
        return host in _LOCAL_HOSTNAMES
    except ValueError:
        return False


def is_embedding_model(model_id: str, raw_item: Optional[dict[str, Any]] = None) -> bool:
    """Detect whether a model ID or live `/models` payload represents an embeddings model."""
    if isinstance(raw_item, dict):
        if raw_item.get("supports_embeddings") is True:
            return True
        methods = raw_item.get("supportedGenerationMethods")
        if isinstance(methods, list) and any(
            str(m) in ("embedContent", "batchEmbedContents", "embedText") for m in methods
        ):
            return True
        obj_type = str(raw_item.get("type") or raw_item.get("task") or "").lower()
        if "embed" in obj_type:
            return True
        caps = raw_item.get("capabilities")
        if isinstance(caps, dict) and caps.get("embeddings"):
            return True
    low = (model_id or "").strip().lower()
    if not low:
        return False
    # Strip namespace prefix like "openai/" or "nvidia/"
    short = low.rsplit("/", 1)[-1]
    return any(marker in short or marker in low for marker in _EMBEDDING_MARKERS)


def estimate_model_pricing(model_id: str, provider_id: str = "") -> tuple[float, float]:
    """Return estimated (price_in_per_m, price_out_per_m) in USD for a model_id."""
    low = (model_id or "").strip().lower()
    if not low:
        return 0.0, 0.0
    short = low.rsplit("/", 1)[-1]
    for prefix, p_in, p_out in _PRICING_HINTS:
        if short.startswith(prefix) or low.startswith(prefix):
            return p_in, p_out
    return 0.0, 0.0


def infer_model_capabilities(
    model_id: str,
    provider_id: str = "",
    raw_item: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Infer lightweight capability and pricing metadata for a live-synced model entry."""
    low = (model_id or "").strip().lower()
    short = low.rsplit("/", 1)[-1]
    supports_embeddings = is_embedding_model(model_id, raw_item)

    if supports_embeddings:
        modalities = ["embeddings"]
        vision_supported = False
        tools_supported = False
    else:
        vision_supported = any(marker in short or marker in low for marker in _VISION_MARKERS)
        modalities = ["text", "vision"] if vision_supported else ["text"]
        tools_supported = True

    default_ctx = 128000
    if "claude-" in short:
        default_ctx = 200000
    elif "gemini-" in short:
        default_ctx = 1000000
    elif supports_embeddings:
        default_ctx = 8192

    ctx_window = default_ctx
    if isinstance(raw_item, dict):
        raw_ctx = (
            raw_item.get("context_length")
            or raw_item.get("context_window")
            or raw_item.get("inputTokenLimit")
            or raw_item.get("max_context_length")
        )
        if raw_ctx:
            try:
                ctx_window = int(raw_ctx)
            except (TypeError, ValueError):
                ctx_window = default_ctx

    price_in, price_out = estimate_model_pricing(model_id, provider_id)
    if isinstance(raw_item, dict):
        pricing = raw_item.get("pricing")
        if isinstance(pricing, dict):
            try:
                if pricing.get("prompt") is not None:
                    price_in = float(pricing["prompt"]) * 1_000_000.0
                if pricing.get("completion") is not None:
                    price_out = float(pricing["completion"]) * 1_000_000.0
            except (TypeError, ValueError):
                pass

    return {
        "context_window": ctx_window,
        "modalities": modalities,
        "price_in_per_m": price_in,
        "price_out_per_m": price_out,
        "tools_supported": tools_supported,
        "vision_supported": vision_supported,
        "supports_embeddings": supports_embeddings,
    }
