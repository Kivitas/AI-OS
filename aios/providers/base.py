from __future__ import annotations

import ipaddress
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from typing import Any, Iterator, Optional, Sequence

from aios.core.errors import ProviderError
from aios.providers.models import ChatMessage, ChatResponse, StreamChunk


def sanitize_url(url: str) -> str:
    """Strip query parameters, fragments, and userinfo from a URL before logging/errors."""
    if not url:
        return ""
    try:
        parts = urllib.parse.urlsplit(url)
        netloc = parts.netloc
        if "@" in netloc:
            netloc = netloc.rsplit("@", 1)[-1]
        return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    except Exception:
        return url.split("?", 1)[0]


_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
    }
)


def _is_blocked_metadata_host(host: str) -> bool:
    norm = (host or "").strip().lower()
    if not norm:
        return False
    if norm in _BLOCKED_METADATA_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(norm)
        if str(ip) in _BLOCKED_METADATA_HOSTS:
            return True
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None and str(mapped) in _BLOCKED_METADATA_HOSTS:
            return True
    except ValueError:
        pass
    return False


class _BlockedRedirectError(urllib.error.URLError):
    """Raised when an HTTP redirect targets a disallowed scheme, host, or metadata IP."""


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks cross-host redirects, non-HTTP(S) redirects, and cloud metadata IP redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        orig_parts = urllib.parse.urlsplit(req.full_url)
        target_url = urllib.parse.urljoin(req.full_url, newurl)
        new_parts = urllib.parse.urlsplit(target_url)

        scheme = (new_parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise _BlockedRedirectError(
                f"Blocked redirect to disallowed scheme '{scheme}'."
            )

        orig_host = (orig_parts.hostname or "").strip().lower()
        new_host = (new_parts.hostname or "").strip().lower()
        if not new_host or _is_blocked_metadata_host(new_host):
            raise _BlockedRedirectError(
                f"Blocked redirect to disallowed host '{new_host}'."
            )

        if orig_host and new_host != orig_host:
            raise _BlockedRedirectError(
                f"Blocked cross-host redirect from '{orig_host}' to '{new_host}'."
            )

        return super().redirect_request(req, fp, code, msg, headers, target_url)


_SAFE_URL_OPENER = urllib.request.build_opener(_SafeRedirectHandler())


class CircuitBreaker:
    """Simple thread-safe circuit breaker for provider HTTP calls.

    Opens after ``failure_threshold`` consecutive failures for ``recovery_timeout_s`` seconds,
    then allows a probe request and resets completely on success.
    """

    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout_s: float = 30.0,
    ) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_timeout_s = max(0.1, float(recovery_timeout_s))
        self._lock = threading.Lock()
        self._failure_count = 0
        self._opened_at: Optional[float] = None

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failure_count

    def is_open(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return False
            elapsed = time.monotonic() - self._opened_at
            if elapsed >= self.recovery_timeout_s:
                return False
            return True

    @property
    def state(self) -> str:
        with self._lock:
            if self._opened_at is None:
                return "closed"
            if (time.monotonic() - self._opened_at) >= self.recovery_timeout_s:
                return "half_open"
            return "open"

    def check(self, provider_id: str = "") -> None:
        with self._lock:
            if self._opened_at is not None:
                elapsed = time.monotonic() - self._opened_at
                if elapsed < self.recovery_timeout_s:
                    remaining = round(self.recovery_timeout_s - elapsed, 2)
                    raise ProviderError(
                        f"Circuit breaker is open for provider '{provider_id}' "
                        f"({remaining}s remaining).",
                        retryable=True,
                        details={
                            "provider_id": provider_id,
                            "state": "open",
                            "remaining_s": remaining,
                            "failure_count": self._failure_count,
                        },
                    )

    def record_success(self) -> None:
        with self._lock:
            self._failure_count = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failure_count += 1
            if self._failure_count >= self.failure_threshold:
                self._opened_at = time.monotonic()


def normalize_messages(messages: Sequence[ChatMessage | dict[str, Any]]) -> list[ChatMessage]:
    result: list[ChatMessage] = []
    for msg in messages:
        if isinstance(msg, ChatMessage):
            result.append(msg)
        elif isinstance(msg, dict):
            result.append(ChatMessage.from_dict(msg))
        else:
            raise ProviderError(
                f"Invalid message type '{type(msg).__name__}'. Expected ChatMessage or dict.",
                retryable=False,
            )
    return result


class ProviderAdapter(ABC):
    """Abstract base class for LLM provider adapters."""

    def __init__(
        self,
        provider_id: str,
        base_url: str,
        api_key: Optional[str] = None,
        timeout_s: float = 60.0,
        max_retries: int = 2,
        extra_headers: Optional[dict[str, str]] = None,
        circuit_breaker: Optional[CircuitBreaker] = None,
    ) -> None:
        self.provider_id = provider_id
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_s = float(timeout_s)
        self.max_retries = max(0, int(max_retries))
        self.extra_headers = dict(extra_headers or {})
        self.circuit_breaker = circuit_breaker or CircuitBreaker()

    @abstractmethod
    def chat(
        self,
        model_id: str,
        messages: Sequence[ChatMessage | dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> ChatResponse:
        """Execute a non-streaming chat completion request."""

    @abstractmethod
    def chat_stream(
        self,
        model_id: str,
        messages: Sequence[ChatMessage | dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> Iterator[StreamChunk]:
        """Execute a streaming chat completion request yielding StreamChunks."""

    @abstractmethod
    def list_models(self) -> list[dict[str, Any]]:
        """List available models from the provider."""

    @abstractmethod
    def health(self) -> dict[str, Any]:
        """Perform a lightweight health check against the provider."""

    def _redact_secret(self, text: str) -> str:
        if not text or not self.api_key:
            return text
        redacted = text.replace(self.api_key, "[REDACTED]")
        quoted = urllib.parse.quote(self.api_key, safe="")
        if quoted and quoted != self.api_key:
            redacted = redacted.replace(quoted, "[REDACTED]")
        return redacted

    def _http_json(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        payload: Optional[dict[str, Any]] = None,
        *,
        use_circuit_breaker: bool = True,
    ) -> dict[str, Any]:
        """Execute an HTTP JSON request with retry/backoff on 429/5xx and circuit breaker."""
        if use_circuit_breaker:
            self.circuit_breaker.check(self.provider_id)

        data_bytes = (
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
            if payload is not None
            else None
        )

        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(
                url=url,
                data=data_bytes,
                headers=headers,
                method=method.upper(),
            )
            try:
                with _SAFE_URL_OPENER.open(req, timeout=self.timeout_s) as resp:
                    raw_body = resp.read().decode("utf-8", errors="replace")
                parsed = json.loads(raw_body) if raw_body.strip() else {}
                if use_circuit_breaker:
                    self.circuit_breaker.record_success()
                return parsed if isinstance(parsed, dict) else {"data": parsed}
            except _BlockedRedirectError as exc:
                reason = self._redact_secret(str(exc.reason))
                raise ProviderError(
                    f"Provider '{self.provider_id}' redirect blocked: {reason}",
                    retryable=False,
                    details={"provider_id": self.provider_id, "url": sanitize_url(url)},
                ) from exc
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    err_body = ""
                err_body = self._redact_secret(err_body)
                retryable = status == 429 or 500 <= status < 600
                err_msg = self._redact_secret(self._extract_http_error_message(status, err_body))
                last_exc = ProviderError(
                    f"Provider '{self.provider_id}' HTTP {status}: {err_msg}",
                    retryable=retryable,
                    details={
                        "provider_id": self.provider_id,
                        "status_code": status,
                        "body": err_body[:500],
                    },
                )
                if retryable and attempt < self.max_retries:
                    time.sleep(min(4.0, 0.5 * (2**attempt)))
                    continue
                if use_circuit_breaker and (status >= 500 or status == 429):
                    self.circuit_breaker.record_failure()
                raise last_exc from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                safe_exc = self._redact_secret(str(exc))
                last_exc = ProviderError(
                    f"Provider '{self.provider_id}' network error: {safe_exc}",
                    retryable=True,
                    details={"provider_id": self.provider_id, "url": sanitize_url(url)},
                )
                if attempt < self.max_retries:
                    time.sleep(min(4.0, 0.5 * (2**attempt)))
                    continue
                if use_circuit_breaker:
                    self.circuit_breaker.record_failure()
                raise last_exc from exc
            except ValueError as exc:
                safe_exc = self._redact_secret(str(exc))
                raise ProviderError(
                    f"Provider '{self.provider_id}' returned invalid JSON: {safe_exc}",
                    retryable=False,
                    details={"provider_id": self.provider_id},
                ) from exc

        if last_exc is not None:
            raise last_exc
        raise ProviderError(f"Provider '{self.provider_id}' request failed.", retryable=True)

    @staticmethod
    def _extract_http_error_message(status: int, body: str) -> str:
        if not body:
            return f"HTTP {status}"
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                err = parsed.get("error")
                if isinstance(err, dict):
                    return str(err.get("message") or err.get("type") or body[:200])
                if isinstance(err, str):
                    return err
                if "message" in parsed:
                    return str(parsed["message"])
        except ValueError:
            pass
        return body[:200]
