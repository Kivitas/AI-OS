#!/usr/bin/env python3
# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Live provider smoke test runner for AIOS.

Covers all 7 named providers (anthropic, openai, google, qwen, openrouter,
mistral, nvidia) plus custom OpenAI-compatible endpoints.

Providers whose API key env var (or ``CUSTOM_BASE_URL`` for ``custom``) is
unset are skipped cleanly. Running without any keys set exits with code 0.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote, quote_plus, urlsplit, urlunsplit

# Allow running directly as `python3 scripts/live_smoke.py` from repo root.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from aios.providers.anthropic import AnthropicAdapter
from aios.providers.base import ProviderAdapter
from aios.providers.gemini import GeminiAdapter
from aios.providers.openai_compat import OpenAICompatAdapter
from aios.providers.presets import PROVIDER_PRESETS, is_embedding_model

ALL_PROVIDERS: tuple[str, ...] = (
    "anthropic",
    "openai",
    "google",
    "qwen",
    "openrouter",
    "mistral",
    "nvidia",
    "custom",
)

DEFAULT_SMOKE_MODELS: dict[str, str] = {
    "anthropic": "claude-3-5-haiku-latest",
    "openai": "gpt-4o-mini",
    "google": "gemini-2.0-flash",
    "qwen": "qwen-turbo",
    "openrouter": "openai/gpt-4o-mini",
    "mistral": "mistral-small-latest",
    "nvidia": "meta/llama-3.1-8b-instruct",
    "custom": "default",
}


@dataclass
class ProviderSmokeResult:
    provider: str
    status: str  # "PASS" | "FAIL" | "SKIP"
    env_var: str
    base_url: str
    model: Optional[str] = None
    models_discovered: int = 0
    response_preview: Optional[str] = None
    latency_ms: float = 0.0
    reason: Optional[str] = None


def _sanitize_base_url(url: str) -> str:
    """Strip embedded credentials, query parameters, and fragments from a URL before display."""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw.split("?", 1)[0].split("#", 1)[0]
    if not parts.scheme or not parts.hostname:
        return raw.split("?", 1)[0].split("#", 1)[0]
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _redact_secret(text: str, secret: str) -> str:
    """Redact raw and URL-encoded forms of a secret from error strings."""
    if not secret or not text:
        return text
    redacted = text
    candidates = {secret, quote(secret, safe=""), quote_plus(secret)}
    for candidate in sorted(candidates, key=len, reverse=True):
        if candidate:
            redacted = redacted.replace(candidate, "[REDACTED]")
    return redacted


def _build_adapter(
    provider_id: str,
    kind: str,
    base_url: str,
    api_key: Optional[str],
    timeout_s: float,
) -> ProviderAdapter:
    if kind == "anthropic":
        return AnthropicAdapter(
            provider_id=provider_id,
            base_url=base_url,
            api_key=api_key,
            timeout_s=timeout_s,
            max_retries=1,
        )
    if kind == "gemini":
        return GeminiAdapter(
            provider_id=provider_id,
            base_url=base_url,
            api_key=api_key,
            timeout_s=timeout_s,
            max_retries=1,
        )
    return OpenAICompatAdapter(
        provider_id=provider_id,
        base_url=base_url,
        api_key=api_key,
        timeout_s=timeout_s,
        max_retries=1,
    )


def _pick_model(
    provider_id: str,
    discovered: list[dict[str, Any]],
) -> str:
    env_override = os.environ.get(f"{provider_id.upper()}_MODEL", "").strip()
    if env_override:
        return env_override

    preferred = DEFAULT_SMOKE_MODELS.get(provider_id, "default")
    ids = [
        str(m.get("id") or m.get("model_id") or "").strip()
        for m in discovered
        if isinstance(m, dict)
    ]
    ids = [mid for mid in ids if mid]
    if preferred in ids:
        return preferred
    for mid in ids:
        if not is_embedding_model(mid):
            return mid
    return preferred


def smoke_provider(
    provider_id: str,
    *,
    timeout_s: float = 30.0,
    skip_chat: bool = False,
) -> ProviderSmokeResult:
    preset = PROVIDER_PRESETS.get(provider_id)
    if preset is None:
        return ProviderSmokeResult(
            provider=provider_id,
            status="FAIL",
            env_var="",
            base_url="",
            reason=f"Unknown provider preset '{provider_id}'.",
        )

    env_var = str(preset.get("env_var") or "")
    base_url_override = os.environ.get(f"{provider_id.upper()}_BASE_URL", "").strip()
    base_url = base_url_override or str(preset.get("base_url") or "")
    safe_base_url = _sanitize_base_url(base_url)
    api_key = os.environ.get(env_var, "").strip() if env_var else ""

    if provider_id == "custom":
        if not base_url:
            return ProviderSmokeResult(
                provider=provider_id,
                status="SKIP",
                env_var="CUSTOM_BASE_URL",
                base_url="",
                reason="CUSTOM_BASE_URL is not set",
            )
    else:
        if preset.get("requires_key", True) and not api_key:
            return ProviderSmokeResult(
                provider=provider_id,
                status="SKIP",
                env_var=env_var,
                base_url=safe_base_url,
                reason=f"{env_var} is not set",
            )

    adapter = _build_adapter(
        provider_id=provider_id,
        kind=str(preset.get("kind") or "openai_compat"),
        base_url=base_url,
        api_key=api_key or None,
        timeout_s=timeout_s,
    )

    t0 = time.monotonic()
    try:
        discovered = adapter.list_models()
        model_id = _pick_model(provider_id, discovered)
        preview: Optional[str] = None
        if not skip_chat:
            resp = adapter.chat(
                model_id=model_id,
                messages=[{"role": "user", "content": "Reply with exactly: PONG"}],
                temperature=0.0,
                max_tokens=16,
            )
            preview = (resp.content or "").strip()[:80]
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return ProviderSmokeResult(
            provider=provider_id,
            status="PASS",
            env_var=env_var or "CUSTOM_BASE_URL",
            base_url=safe_base_url,
            model=model_id,
            models_discovered=len(discovered),
            response_preview=preview,
            latency_ms=elapsed_ms,
        )
    except Exception as exc:
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        msg = _redact_secret(str(exc), api_key)
        if base_url and safe_base_url and base_url != safe_base_url:
            msg = msg.replace(base_url, safe_base_url)
        return ProviderSmokeResult(
            provider=provider_id,
            status="FAIL",
            env_var=env_var or "CUSTOM_BASE_URL",
            base_url=safe_base_url,
            latency_ms=elapsed_ms,
            reason=f"{type(exc).__name__}: {msg}",
        )


def run_smoke(
    providers: Optional[list[str]] = None,
    *,
    timeout_s: float = 30.0,
    skip_chat: bool = False,
) -> list[ProviderSmokeResult]:
    targets = providers if providers else list(ALL_PROVIDERS)
    return [
        smoke_provider(pid, timeout_s=timeout_s, skip_chat=skip_chat)
        for pid in targets
    ]


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run live smoke tests against configured AIOS LLM providers."
    )
    parser.add_argument(
        "--provider",
        action="append",
        choices=list(ALL_PROVIDERS),
        help="Provider(s) to test (default: all 7 named providers + custom).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-request HTTP timeout in seconds (default: 30).",
    )
    parser.add_argument(
        "--skip-chat",
        action="store_true",
        help="Only test live /models discovery; skip chat completion.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output machine-readable JSON.",
    )
    args = parser.parse_args(argv)

    results = run_smoke(
        providers=args.provider,
        timeout_s=args.timeout,
        skip_chat=args.skip_chat,
    )

    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    skipped = sum(1 for r in results if r.status == "SKIP")

    if args.as_json:
        print(
            json.dumps(
                {
                    "ok": failed == 0,
                    "summary": {"passed": passed, "failed": failed, "skipped": skipped},
                    "results": [asdict(r) for r in results],
                },
                indent=2,
            )
        )
    else:
        print(f"{'PROVIDER':<12} {'STATUS':<6} {'MODELS':>6} {'LATENCY':>9}  DETAILS")
        print("-" * 76)
        for r in results:
            lat = f"{r.latency_ms:.0f}ms" if r.latency_ms else "-"
            detail = (
                f"model={r.model} reply={r.response_preview!r}"
                if r.status == "PASS"
                else (r.reason or "")
            )
            print(
                f"{r.provider:<12} {r.status:<6} {r.models_discovered:>6} {lat:>9}  {detail}"
            )
        print("-" * 76)
        print(f"Summary: {passed} passed, {failed} failed, {skipped} skipped")

    return 1 if failed > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
