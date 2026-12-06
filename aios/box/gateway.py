# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""AIOS Box Unix-Socket Host Gateway Server.

Exposes a per-box ``AF_UNIX`` HTTP gateway at ``<home_dir>/boxes/<box_id>/gateway.sock``
authenticated with a host-minted, per-box scoped bearer token. Never exposes
provider API keys, wallet private keys, or the daemon root token to the box.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import socketserver
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence
from urllib.parse import urlsplit

from aios.box.backend import validate_box_id
from aios.core.errors import (
    BudgetExceededError,
    NotFoundError,
    PolicyDeniedError,
    ProviderError,
    UsageError,
)
from aios.core.models import CommandResult, new_id, utc_now_iso
from aios.kernel.dispatcher import CommandDispatcher

MAX_BODY_BYTES: int = 1024 * 1024  # 1 MiB
DEFAULT_SOCKET_TIMEOUT_SECONDS: float = 30.0

# Explicit allowlist of safe box-callable commands over /v1/rpc.
GATEWAY_RPC_ALLOWED_COMMANDS: frozenset[str] = frozenset(
    {
        "brain.search",
        "brain.read",
        "brain.write",
        "brain.link",
        "brain.backlinks",
        "brain.neighbors",
        "brain.timeline",
        "brain.query",
        "brain.recent",
        "brain.pin",
        "task.create",
        "task.list",
        "task.show",
        "task.delegate",
        "task.tree",
        "task.result",
        "wallet.balance",
        "wallet.address",
        "wallet.tx.list",
        "wallet.request",
    }
)

# Explicitly denied commands and prefixes (defense-in-depth).
GATEWAY_RPC_DENIED_COMMANDS: frozenset[str] = frozenset(
    {
        "wallet.export",
        "wallet.unlock",
        "wallet.approve",
    }
)

GATEWAY_RPC_DENIED_PREFIXES: tuple[str, ...] = (
    "wallet.policy.",
    "brain.acl.",
    "brain.obsidian.",
    "provider.",
    "security.",
    "system.",
)

# Default scopes granted to a per-box gateway token.
DEFAULT_BOX_GATEWAY_SCOPES: tuple[str, ...] = (
    "llm.chat",
    *sorted(GATEWAY_RPC_ALLOWED_COMMANDS),
)

_SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "authorization",
        "daemon_token",
        "keystore",
        "mnemonic",
        "passphrase",
        "password",
        "private_key",
        "private_key_hex",
        "refresh_token",
        "root_token",
        "secret",
        "secret_key",
        "seed",
        "token",
        "x-aios-token",
        "x-api-key",
        "x-goog-api-key",
    }
)

_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{6,}")
_API_KEY_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{8,}"
    r"|aios_box_[A-Za-z0-9_\-]{8,}"
    r"|aios_[A-Za-z0-9_\-]{12,}"
    r"|AIza[A-Za-z0-9_\-]{16,}"
    r"|ghp_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,})"
)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _scope_matches(scope: str, target: str) -> bool:
    s = (scope or "").strip()
    t = (target or "").strip()
    if not s or not t:
        return False
    if s == t:
        return True
    if s.endswith(".*"):
        return t.startswith(s[:-1])
    if s.endswith("*"):
        return t.startswith(s[:-1])
    return False


def _scopes_allow(allowed_scopes: Iterable[str], target: str) -> bool:
    for scope in allowed_scopes:
        if _scope_matches(scope, target):
            return True
    return False


def _is_rpc_command_allowlisted(command: str) -> bool:
    cmd = (command or "").strip()
    if not cmd:
        return False
    if cmd in GATEWAY_RPC_DENIED_COMMANDS:
        return False
    if any(cmd.startswith(prefix) for prefix in GATEWAY_RPC_DENIED_PREFIXES):
        return False
    return cmd in GATEWAY_RPC_ALLOWED_COMMANDS


def _scrub_sensitive_string(value: str) -> str:
    scrubbed = _BEARER_TOKEN_RE.sub("Bearer [REDACTED]", value)
    scrubbed = _API_KEY_TOKEN_RE.sub("[REDACTED]", scrubbed)
    return scrubbed


def _sanitize_payload(obj: Any) -> Any:
    """Recursively strip sensitive keys and scrub bearer/API-key strings from gateway responses."""
    if isinstance(obj, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and k.strip().lower() in _SENSITIVE_FIELD_NAMES:
                continue
            cleaned[k] = _sanitize_payload(v)
        return cleaned
    if isinstance(obj, list):
        return [_sanitize_payload(item) for item in obj]
    if isinstance(obj, tuple):
        return [_sanitize_payload(item) for item in obj]
    if isinstance(obj, str):
        return _scrub_sensitive_string(obj)
    return obj


def _http_status_for_error_code(code: Optional[str]) -> int:
    mapping = {
        "ERR_POLICY_DENIED": 403,
        "ERR_APPROVAL_REQUIRED": 403,
        "ERR_AUTH": 401,
        "ERR_NOT_FOUND": 404,
        "ERR_USAGE": 400,
        "ERR_VALIDATION": 400,
        "ERR_CONFLICT": 409,
        "ERR_BUDGET_EXCEEDED": 429,
        "ERR_RATE_LIMITED": 429,
        "ERR_PROVIDER": 502,
    }
    return mapping.get((code or "").strip(), 500)


@dataclass(frozen=True)
class BoxGatewayToken:
    """Host-only metadata record for a per-box scoped gateway bearer token."""

    token_hash: str
    box_id: str
    agent_id: str
    allowed_scopes: frozenset[str]
    created_at: str


class _ThreadingUnixHTTPServer(socketserver.ThreadingUnixStreamServer):
    allow_reuse_address = True
    daemon_threads = True
    timeout = DEFAULT_SOCKET_TIMEOUT_SECONDS

    def __init__(
        self,
        server_address: str,
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        gateway: "BoxGatewayServer",
        *,
        request_timeout: float = DEFAULT_SOCKET_TIMEOUT_SECONDS,
    ) -> None:
        self.gateway = gateway
        self.request_timeout = max(0.1, float(request_timeout))
        self.timeout = self.request_timeout
        super().__init__(server_address, handler_cls)
        self.socket.settimeout(self.request_timeout)


class _BoxGatewayRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = DEFAULT_SOCKET_TIMEOUT_SECONDS

    def setup(self) -> None:
        self.timeout = getattr(self.server, "request_timeout", DEFAULT_SOCKET_TIMEOUT_SECONDS)
        super().setup()

    def address_string(self) -> str:
        return "unix"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress noisy stdlib stderr logging.
        return

    @property
    def _gateway(self) -> "BoxGatewayServer":
        return self.server.gateway  # type: ignore[attr-defined]

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        safe = _sanitize_payload(payload)
        body = json.dumps(safe, separators=(",", ":"), default=str).encode("utf-8")
        self.close_connection = True
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def _send_error_json(self, status_code: int, code: str, message: str, details: Optional[dict[str, Any]] = None) -> None:
        err: dict[str, Any] = {"code": code, "message": message}
        if details:
            err["details"] = details
        self._send_json(status_code, {"ok": False, "error": err})

    def _authenticate(self) -> Optional[BoxGatewayToken]:
        auth_header = self.headers.get("Authorization", "").strip()
        if not auth_header.startswith("Bearer "):
            self._send_error_json(401, "ERR_AUTH", "Missing or invalid Authorization Bearer token.")
            return None
        raw_token = auth_header[7:].strip()
        principal = self._gateway.verify_token(raw_token)
        if principal is None:
            self._send_error_json(401, "ERR_AUTH", "Invalid or revoked box gateway token.")
            return None
        return principal

    def _read_json_body(self) -> Optional[dict[str, Any]]:
        max_bytes = self._gateway.max_body_bytes
        raw_cl = self.headers.get("Content-Length")
        transfer_encoding = (self.headers.get("Transfer-Encoding") or "").lower()

        if "chunked" in transfer_encoding:
            buf = bytearray()
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    break
                size_str = line.split(b";", 1)[0].strip()
                try:
                    chunk_size = int(size_str, 16)
                except ValueError:
                    self._send_error_json(400, "ERR_USAGE", "Malformed chunked request body.")
                    return None
                if chunk_size < 0:
                    self._send_error_json(400, "ERR_USAGE", "Negative chunk size in chunked request body.")
                    return None
                if chunk_size == 0:
                    self.rfile.readline(65536)
                    break
                if len(buf) + chunk_size > max_bytes:
                    self._send_error_json(
                        413,
                        "ERR_PAYLOAD_TOO_LARGE",
                        f"Request body exceeds maximum allowed size of {max_bytes} bytes.",
                    )
                    return None
                buf.extend(self.rfile.read(chunk_size))
                self.rfile.read(2)  # trailing CRLF
            raw_bytes = bytes(buf)
        elif raw_cl is not None:
            try:
                content_length = int(raw_cl.strip())
            except ValueError:
                self._send_error_json(400, "ERR_USAGE", "Invalid Content-Length header.")
                return None
            if content_length < 0:
                self._send_error_json(400, "ERR_USAGE", "Negative Content-Length header.")
                return None
            if content_length > max_bytes:
                self._send_error_json(
                    413,
                    "ERR_PAYLOAD_TOO_LARGE",
                    f"Request body exceeds maximum allowed size of {max_bytes} bytes.",
                )
                return None
            raw_bytes = self.rfile.read(content_length) if content_length > 0 else b""
        else:
            raw_bytes = b""

        if not raw_bytes:
            return {}
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_error_json(400, "ERR_USAGE", f"Invalid JSON body: {exc}")
            return None
        if not isinstance(parsed, dict):
            self._send_error_json(400, "ERR_USAGE", "Request JSON body must be an object.")
            return None
        return parsed

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "box_id": self._gateway.box_id,
                    "agent_id": self._gateway.agent_id,
                },
            )
            return
        self._send_error_json(404, "ERR_NOT_FOUND", f"Unknown gateway route: GET {path}")

    def do_POST(self) -> None:  # noqa: N802
        try:
            path = urlsplit(self.path).path

            # Check Content-Length cap even before parsing, after auth check
            principal = self._authenticate()
            if principal is None:
                return

            body = self._read_json_body()
            if body is None:
                return

            if path == "/v1/chat/completions":
                self._handle_chat_completions(principal, body)
                return

            brain_routes = {
                "/v1/brain/search": "brain.search",
                "/v1/brain/read": "brain.read",
                "/v1/brain/write": "brain.write",
            }
            if path in brain_routes:
                cmd = brain_routes[path]
                self._handle_dispatched_command(principal, cmd, body)
                return

            if path == "/v1/rpc":
                self._handle_rpc(principal, body)
                return

            self._send_error_json(404, "ERR_NOT_FOUND", f"Unknown gateway route: POST {path}")
        except Exception:
            self._send_error_json(500, "ERR_INTERNAL", "Internal host gateway error")

    def _handle_dispatched_command(
        self,
        principal: BoxGatewayToken,
        command: str,
        args: dict[str, Any],
    ) -> None:
        if not _scopes_allow(principal.allowed_scopes, command):
            self._send_error_json(
                403,
                "ERR_POLICY_DENIED",
                f"Box token scope does not permit command '{command}'.",
                details={"command": command, "box_id": principal.box_id},
            )
            return

        result: CommandResult = self._gateway.dispatcher.dispatch(
            command=command,
            raw_args=args,
            agent_id=principal.agent_id,
            via="box_gateway",
        )
        if result.ok:
            self._send_json(
                200,
                {
                    "ok": True,
                    "command": command,
                    "agent_id": principal.agent_id,
                    "box_id": principal.box_id,
                    "data": result.data,
                },
            )
            return

        err = result.error
        code = err.code if err is not None else "ERR_INTERNAL"
        msg = err.message if err is not None else "Command execution failed."
        details = err.details if err is not None else {}
        self._send_error_json(_http_status_for_error_code(code), code, msg, details=details)

    def _handle_rpc(self, principal: BoxGatewayToken, body: dict[str, Any]) -> None:
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            self._send_error_json(400, "ERR_USAGE", "Missing required string field 'command'.")
            return
        cmd = command.strip()

        if not _is_rpc_command_allowlisted(cmd):
            self._send_error_json(
                403,
                "ERR_POLICY_DENIED",
                f"Command '{cmd}' is not permitted through the box host gateway.",
                details={"command": cmd, "box_id": principal.box_id},
            )
            return

        raw_args = body.get("args")
        if raw_args is None:
            raw_args = body.get("params")
        if raw_args is None:
            args_dict: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args_dict = raw_args
        else:
            self._send_error_json(400, "ERR_USAGE", "Field 'args' must be a JSON object.")
            return

        self._handle_dispatched_command(principal, cmd, args_dict)

    def _handle_chat_completions(self, principal: BoxGatewayToken, body: dict[str, Any]) -> None:
        if not _scopes_allow(principal.allowed_scopes, "llm.chat"):
            self._send_error_json(
                403,
                "ERR_POLICY_DENIED",
                "Box token scope does not permit llm.chat.",
                details={"box_id": principal.box_id},
            )
            return

        messages = body.get("messages")
        if not isinstance(messages, list) or not messages:
            self._send_error_json(400, "ERR_USAGE", "Field 'messages' must be a non-empty list.")
            return

        ctx = self._gateway.ctx
        policy = getattr(ctx, "policy", None)
        if policy is not None and hasattr(policy, "authorize"):
            try:
                policy.authorize(principal.agent_id, "llm.chat", resource="/v1/chat/completions")
            except PolicyDeniedError as exc:
                self._send_error_json(403, exc.code, exc.message, details=exc.details)
                return

        router = getattr(ctx, "router", None)
        providers = getattr(ctx, "providers", None)
        if router is None and providers is None:
            self._send_error_json(503, "ERR_INTERNAL", "Host LLM router is not initialized.")
            return

        model_spec = body.get("model")
        tier = body.get("tier")
        tools = body.get("tools")
        tool_choice = body.get("tool_choice")
        temperature = body.get("temperature")
        max_tokens = body.get("max_tokens")
        local_only = body.get("local_only")
        run_id = body.get("run_id")
        task_id = body.get("task_id")

        try:
            if router is not None:
                resp = router.chat(
                    agent_id=principal.agent_id,
                    messages=messages,
                    model_spec=model_spec,
                    tier=tier,
                    tools=tools,
                    tool_choice=tool_choice,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    stream=False,
                    run_id=run_id,
                    task_id=task_id,
                    local_only=local_only,
                )
            else:
                budgets = getattr(ctx, "budgets", None)
                if budgets is not None and hasattr(budgets, "check_budget"):
                    budgets.check_budget(agent_id=principal.agent_id, task_id=task_id)
                pid, mid = (
                    model_spec.split(":", 1)
                    if isinstance(model_spec, str) and ":" in model_spec
                    else ("default", str(model_spec or "default"))
                )
                resp = providers.chat(
                    provider_id=pid,
                    model_id=mid,
                    messages=messages,
                    tools=tools,
                    tool_choice=tool_choice,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    stream=False,
                    agent_id=principal.agent_id,
                    run_id=run_id,
                    task_id=task_id,
                )
        except BudgetExceededError as exc:
            self._send_error_json(429, exc.code, exc.message, details=exc.details)
            return
        except PolicyDeniedError as exc:
            self._send_error_json(403, exc.code, exc.message, details=exc.details)
            return
        except UsageError as exc:
            self._send_error_json(400, exc.code, exc.message, details=exc.details)
            return
        except NotFoundError as exc:
            self._send_error_json(404, exc.code, exc.message, details=exc.details)
            return
        except ProviderError as exc:
            self._send_error_json(502, exc.code, exc.message, details=exc.details)
            return
        except Exception:
            self._send_error_json(500, "ERR_INTERNAL", "Internal host gateway error")
            return

        # Format OpenAI-compatible response without ever including raw provider credentials
        if isinstance(resp, dict):
            content = str(resp.get("content", ""))
            provider_id = str(resp.get("provider_id", "host"))
            model_id = str(resp.get("model_id", model_spec or "default"))
            finish_reason = str(resp.get("finish_reason", "stop"))
            tool_calls = resp.get("tool_calls") or []
            usage_raw = resp.get("usage") if isinstance(resp.get("usage"), dict) else {}
            prompt_tokens = int(usage_raw.get("tokens_in", usage_raw.get("prompt_tokens", 0)))
            completion_tokens = int(usage_raw.get("tokens_out", usage_raw.get("completion_tokens", 0)))
            total_tokens = int(usage_raw.get("total_tokens", prompt_tokens + completion_tokens))
            cost_usd = float(usage_raw.get("cost_usd", 0.0))
        else:
            content = getattr(resp, "content", "") or ""
            provider_id = str(getattr(resp, "provider_id", "host"))
            model_id = str(getattr(resp, "model_id", model_spec or "default"))
            finish_reason = str(getattr(resp, "finish_reason", "stop"))
            raw_tcs = getattr(resp, "tool_calls", None) or []
            tool_calls = [
                tc.to_openai_dict() if hasattr(tc, "to_openai_dict") else tc
                for tc in raw_tcs
            ]
            usage_obj = getattr(resp, "usage", None)
            prompt_tokens = int(getattr(usage_obj, "tokens_in", 0)) if usage_obj is not None else 0
            completion_tokens = int(getattr(usage_obj, "tokens_out", 0)) if usage_obj is not None else 0
            total_tokens = int(getattr(usage_obj, "total_tokens", prompt_tokens + completion_tokens)) if usage_obj is not None else 0
            cost_usd = float(getattr(usage_obj, "cost_usd", 0.0)) if usage_obj is not None else 0.0

        message_obj: dict[str, Any] = {"role": "assistant", "content": content}
        if tool_calls:
            message_obj["tool_calls"] = tool_calls

        self._send_json(
            200,
            {
                "id": f"chatcmpl-{new_id('cmpl')}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": f"{provider_id}:{model_id}",
                "choices": [
                    {
                        "index": 0,
                        "message": message_obj,
                        "finish_reason": finish_reason,
                    }
                ],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": total_tokens,
                    "cost_usd": round(cost_usd, 8),
                },
            },
        )


class BoxGatewayServer:
    """Per-box Unix-socket HTTP gateway server with scoped bearer token auth."""

    def __init__(
        self,
        ctx: Any,
        box_id: str,
        agent_id: str,
        *,
        dispatcher: Optional[CommandDispatcher] = None,
        home_dir: Optional[Path | str] = None,
        socket_path: Optional[Path | str] = None,
        allowed_scopes: Optional[Sequence[str]] = None,
        max_body_bytes: int = MAX_BODY_BYTES,
        request_timeout: float = DEFAULT_SOCKET_TIMEOUT_SECONDS,
    ) -> None:
        self.ctx = ctx
        self.box_id = validate_box_id(box_id)
        self.agent_id = (agent_id or "").strip()
        if not self.agent_id:
            raise UsageError("BoxGatewayServer requires a non-empty agent_id.")

        self.dispatcher = dispatcher if dispatcher is not None else CommandDispatcher(ctx)
        self.max_body_bytes = max(1024, int(max_body_bytes))
        self.request_timeout = max(0.1, float(request_timeout))

        if socket_path is not None:
            self.socket_path = Path(socket_path).expanduser()
        else:
            base_home = (
                Path(home_dir).expanduser()
                if home_dir is not None
                else Path(ctx.config.home_dir).expanduser()
            )
            self.socket_path = base_home / "boxes" / self.box_id / "gateway.sock"

        scopes = frozenset(
            allowed_scopes if allowed_scopes is not None else DEFAULT_BOX_GATEWAY_SCOPES
        )
        self._lock = threading.RLock()
        self._tokens: dict[str, BoxGatewayToken] = {}
        self.token: str = self.mint_token(allowed_scopes=scopes)

        self._server: Optional[_ThreadingUnixHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def mint_token(self, allowed_scopes: Optional[Iterable[str]] = None) -> str:
        """Mint a new host-only scoped bearer token bound to this (box_id, agent_id)."""
        raw_token = f"aios_box_{secrets.token_urlsafe(32)}"
        token_hash = _hash_token(raw_token)
        scopes = frozenset(
            allowed_scopes if allowed_scopes is not None else DEFAULT_BOX_GATEWAY_SCOPES
        )
        record = BoxGatewayToken(
            token_hash=token_hash,
            box_id=self.box_id,
            agent_id=self.agent_id,
            allowed_scopes=scopes,
            created_at=utc_now_iso(),
        )
        with self._lock:
            self._tokens[token_hash] = record
        return raw_token

    def revoke_token(self, raw_token: str) -> bool:
        """Revoke a previously minted per-box bearer token."""
        token_hash = _hash_token(raw_token)
        with self._lock:
            return self._tokens.pop(token_hash, None) is not None

    def verify_token(self, raw_token: str) -> Optional[BoxGatewayToken]:
        """Verify a bearer token in constant time and return its host metadata record."""
        if not raw_token:
            return None
        candidate_hash = _hash_token(raw_token)
        with self._lock:
            for stored_hash, rec in self._tokens.items():
                if hmac.compare_digest(stored_hash, candidate_hash):
                    return rec
        return None

    @property
    def is_running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def start(self) -> Path:
        """Bind the Unix domain socket (mode 0600) and start serving in a background thread."""
        with self._lock:
            if self._server is not None:
                return self.socket_path

            self.socket_path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(self.socket_path.parent, 0o700)
            if self.socket_path.exists() or self.socket_path.is_symlink():
                self.socket_path.unlink()

            server = _ThreadingUnixHTTPServer(
                str(self.socket_path),
                _BoxGatewayRequestHandler,
                self,
                request_timeout=self.request_timeout,
            )
            os.chmod(self.socket_path, 0o600)

            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.05},
                name=f"aios-box-gateway-{self.box_id}",
                daemon=True,
            )
            self._server = server
            self._thread = thread
            thread.start()
            return self.socket_path

    def stop(self) -> None:
        """Shut down the gateway server, join its thread, and unlink the Unix socket file."""
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None

        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass

        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)

        try:
            if self.socket_path.exists() or self.socket_path.is_symlink():
                self.socket_path.unlink()
        except OSError:
            pass

    def __enter__(self) -> "BoxGatewayServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
