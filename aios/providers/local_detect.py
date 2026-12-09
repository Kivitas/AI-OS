# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Strict loopback auto-detection for local LLM runtimes and env provider API keys."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping, Optional

from aios.core.errors import UsageError

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024

_DEFAULT_LOCAL_TARGETS: tuple[dict[str, str], ...] = (
    {
        "runtime": "ollama",
        "probe_url": "http://127.0.0.1:11434/api/tags",
        "base_url": "http://127.0.0.1:11434/v1",
    },
    {
        "runtime": "lmstudio",
        "probe_url": "http://127.0.0.1:1234/v1/models",
        "base_url": "http://127.0.0.1:1234/v1",
    },
)

_ENV_KEY_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("anthropic", ("ANTHROPIC_API_KEY",)),
    ("openai", ("OPENAI_API_KEY",)),
    ("google", ("GEMINI_API_KEY", "GOOGLE_API_KEY")),
    ("qwen", ("DASHSCOPE_API_KEY", "QWEN_API_KEY")),
    ("openrouter", ("OPENROUTER_API_KEY",)),
    ("mistral", ("MISTRAL_API_KEY",)),
    ("nvidia", ("NVIDIA_API_KEY",)),
)


class NonLoopbackTargetError(UsageError, ValueError):
    """Raised when a local detection target is not a strict loopback HTTP(S) URL."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP redirects so local loopback probes never follow external redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        raise urllib.error.URLError("Redirects are disabled for local endpoint probing")


_LOOPBACK_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def _validate_loopback_url(raw_url: str, *, field_name: str = "probe_url") -> urllib.parse.ParseResult:
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise NonLoopbackTargetError(
            f"{field_name} must not be empty.",
            details={"field": field_name},
        )
    try:
        parsed = urllib.parse.urlparse(cleaned)
    except ValueError as exc:
        raise NonLoopbackTargetError(
            f"Invalid {field_name} '{cleaned}': {exc}",
            details={"field": field_name},
        ) from exc

    scheme = (parsed.scheme or "").strip().lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise NonLoopbackTargetError(
            f"Unsupported URL scheme '{scheme or '<none>'}' in {field_name}; only http/https allowed.",
            details={"field": field_name, "scheme": scheme},
        )

    if parsed.username is not None or parsed.password is not None:
        raise NonLoopbackTargetError(
            f"Credentials/userinfo are not permitted in {field_name}.",
            details={"field": field_name},
        )

    hostname = (parsed.hostname or "").strip().lower()
    if hostname not in _LOOPBACK_HOSTS:
        raise NonLoopbackTargetError(
            f"Refusing non-loopback local LLM target host '{hostname or '<empty>'}' in {field_name}; "
            "only 127.0.0.1, localhost, or ::1 are allowed.",
            details={"field": field_name, "hostname": hostname},
        )
    return parsed


def _derive_base_url(
    parsed_probe: urllib.parse.ParseResult,
    runtime: str,
    explicit_base_url: Optional[str],
) -> str:
    if explicit_base_url is not None and str(explicit_base_url).strip():
        cleaned = str(explicit_base_url).strip().rstrip("/")
        _validate_loopback_url(cleaned, field_name="base_url")
        return cleaned

    origin = f"{parsed_probe.scheme.lower()}://{parsed_probe.netloc}"
    path = (parsed_probe.path or "").rstrip("/")
    if runtime == "ollama" or path.endswith("/api/tags"):
        return f"{origin}/v1"
    if path.endswith("/v1/models"):
        return f"{origin}{path[: -len('/models')]}"
    if path.endswith("/v1"):
        return f"{origin}{path}"
    return f"{origin}/v1"


def _extract_models(payload: Any, runtime: str, probe_path: str) -> list[str]:
    if not isinstance(payload, dict):
        return []
    is_ollama = runtime == "ollama" or probe_path.rstrip("/").endswith("/api/tags")
    models: list[str] = []
    seen: set[str] = set()

    def _add(raw_name: Any) -> None:
        if isinstance(raw_name, str):
            cleaned = raw_name.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                models.append(cleaned)

    if is_ollama:
        raw_models = payload.get("models")
        if isinstance(raw_models, list):
            for item in raw_models:
                if isinstance(item, dict):
                    _add(item.get("name") or item.get("model"))
        if not models and isinstance(payload.get("data"), list):
            for item in payload["data"]:
                if isinstance(item, dict):
                    _add(item.get("id"))
    else:
        raw_data = payload.get("data")
        if isinstance(raw_data, list):
            for item in raw_data:
                if isinstance(item, dict):
                    _add(item.get("id"))
        if not models and isinstance(payload.get("models"), list):
            for item in payload["models"]:
                if isinstance(item, dict):
                    _add(item.get("name") or item.get("model") or item.get("id"))

    return models


def _probe_endpoint(probe_url: str, runtime: str, probe_path: str, timeout_s: float) -> tuple[bool, list[str]]:
    req = urllib.request.Request(
        probe_url,
        method="GET",
        headers={"Accept": "application/json"},
    )
    try:
        with _LOOPBACK_OPENER.open(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = resp.getcode()
            if status != 200:
                return False, []
            raw_bytes = resp.read(_MAX_RESPONSE_BYTES)
            payload = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(payload, dict):
                return False, []
            return True, _extract_models(payload, runtime, probe_path)
    except (
        urllib.error.URLError,
        urllib.error.HTTPError,
        TimeoutError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ):
        return False, []


def detect_local_llm_endpoints(
    timeout_s: float = 0.4,
    targets: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    """Probe strict loopback local LLM endpoints (Ollama / LM Studio by default).

    Validates that every target URL resolves to strict loopback (127.0.0.1, localhost,
    or ::1) before any network I/O, enforces ``timeout_s``, and disables redirects and proxies.
    """
    eff_timeout = float(timeout_s)
    if eff_timeout <= 0:
        raise UsageError("timeout_s must be positive.", details={"timeout_s": timeout_s})

    raw_targets: list[dict[str, Any]]
    if targets is None:
        raw_targets = [dict(t) for t in _DEFAULT_LOCAL_TARGETS]
    else:
        raw_targets = list(targets)

    validated_targets: list[tuple[str, str, str, str]] = []
    for item in raw_targets:
        if not isinstance(item, dict):
            raise NonLoopbackTargetError(
                "Each custom local LLM target must be a dictionary.",
                details={"target_type": type(item).__name__},
            )
        raw_probe = str(item.get("probe_url") or item.get("url") or "").strip()
        parsed_probe = _validate_loopback_url(raw_probe, field_name="probe_url")
        runtime = str(item.get("runtime") or "").strip().lower()
        if not runtime:
            runtime = "ollama" if parsed_probe.path.rstrip("/").endswith("/api/tags") else "openai_compat"
        base_url = _derive_base_url(parsed_probe, runtime, item.get("base_url"))
        validated_targets.append((runtime, raw_probe, base_url, parsed_probe.path))

    results: list[dict[str, Any]] = []
    for runtime, probe_url, base_url, probe_path in validated_targets:
        reachable, models = _probe_endpoint(probe_url, runtime, probe_path, eff_timeout)
        results.append(
            {
                "runtime": runtime,
                "probe_url": probe_url,
                "base_url": base_url,
                "models": models,
                "reachable": reachable,
            }
        )
    return results


def detect_env_provider_keys(env: Optional[Mapping[str, str]] = None) -> list[dict[str, str]]:
    """Detect non-empty known LLM provider API keys from environment variables.

    Callers must never log or expose the returned ``api_key`` values in user/CLI output.
    """
    source_env: Mapping[str, str] = os.environ if env is None else env
    detected: list[dict[str, str]] = []
    for provider_id, var_names in _ENV_KEY_SPECS:
        for env_var in var_names:
            raw_val = source_env.get(env_var)
            if raw_val is None:
                continue
            cleaned = str(raw_val).strip()
            if cleaned:
                detected.append(
                    {
                        "provider_id": provider_id,
                        "env_var": env_var,
                        "api_key": cleaned,
                    }
                )
                break
    return detected


__all__ = [
    "NonLoopbackTargetError",
    "detect_env_provider_keys",
    "detect_local_llm_endpoints",
]
