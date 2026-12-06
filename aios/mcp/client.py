"""External MCP client transports.

Implements the *client* side of the Model Context Protocol (protocol version
``2025-03-26``) so AIOS can consume third-party MCP servers:

* :class:`McpStdioClient` - spawns a subprocess and speaks newline-delimited
  JSON-RPC 2.0 over its stdin/stdout, with a reader thread for request-id
  correlation, per-call timeouts, graceful shutdown, auto-restart with
  exponential backoff and stderr capture to a log file.
* :class:`McpHttpClient` - Streamable HTTP transport (POST JSON-RPC, handles
  ``application/json`` and ``text/event-stream`` replies and ``Mcp-Session-Id``).
  Connections are DNS-pinned and validated through the AIOS NetworkGuard so a
  hostile MCP URL cannot be used for SSRF.

Everything coming back from an external server is untrusted data; callers
(see :mod:`aios.mcp.client_manager`) are responsible for flagging it.
"""

from __future__ import annotations

import abc
import http.client
import io
import itertools
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

import aios
from aios.core.errors import AIOSError, AIOSTimeoutError, ExitCode, NotFoundError, UsageError
from aios.harnesses.base import scrub_provider_env
from aios.kernel.network_guard import (
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    validate_url_and_resolve,
)

MCP_CLIENT_PROTOCOL_VERSION = "2025-03-26"

DEFAULT_REQUEST_TIMEOUT = 30.0
DEFAULT_STARTUP_TIMEOUT = 20.0
MAX_MESSAGE_BYTES = 8 * 1024 * 1024
MAX_LIST_PAGES = 100
_MAX_STDERR_LOG_BYTES = 1024 * 1024
_READ_ONLY_METHODS = frozenset(
    {"ping", "tools/list", "resources/list", "resources/read", "resources/templates/list"}
)

NotificationCallback = Callable[[str, dict[str, Any]], None]


class McpClientError(AIOSError):
    """Raised for transport failures and JSON-RPC errors returned by external MCP servers."""

    def __init__(
        self,
        message: str,
        details: Optional[dict[str, Any]] = None,
        retryable: bool = False,
        data: Any = None,
    ) -> None:
        super().__init__("ERR_MCP_CLIENT", ExitCode.ERR_INTERNAL, message, details, retryable, data)


class _Pending:
    __slots__ = ("event", "message", "error")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.message: Optional[dict[str, Any]] = None
        self.error: Optional[str] = None


class McpClientBase(abc.ABC):
    """Shared JSON-RPC helpers; subclasses implement transport specifics."""

    transport: str = ""

    def __init__(self, request_timeout: float = DEFAULT_REQUEST_TIMEOUT) -> None:
        self.request_timeout = float(request_timeout)
        self.server_info: dict[str, Any] = {}
        self.server_capabilities: dict[str, Any] = {}
        self.negotiated_protocol: str = ""
        self.on_notification: Optional[NotificationCallback] = None
        self._ids = itertools.count(1)

    # -- transport contract -------------------------------------------------
    @abc.abstractmethod
    def start(self) -> None:
        """Connect and complete the MCP ``initialize`` handshake."""

    @abc.abstractmethod
    def stop(self) -> None:
        """Gracefully terminate the connection."""

    @abc.abstractmethod
    def is_alive(self) -> bool:
        """Whether the transport is currently usable."""

    @abc.abstractmethod
    def request(
        self, method: str, params: Optional[dict[str, Any]] = None, timeout: Optional[float] = None
    ) -> Any:
        """Send a JSON-RPC request and return its ``result``."""

    @abc.abstractmethod
    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        """Send a JSON-RPC notification."""

    # -- shared protocol helpers -------------------------------------------
    def _next_id(self) -> int:
        return next(self._ids)

    @staticmethod
    def _build_request(req_id: int, method: str, params: Optional[dict[str, Any]]) -> dict[str, Any]:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        return msg

    @staticmethod
    def _unwrap(message: dict[str, Any], method: str) -> Any:
        err = message.get("error")
        if err is not None:
            if isinstance(err, dict):
                raise McpClientError(
                    f"MCP server error for '{method}': {err.get('message', 'unknown error')}",
                    details={"method": method, "code": err.get("code")},
                    data=err.get("data"),
                )
            raise McpClientError(f"MCP server error for '{method}': {err}", details={"method": method})
        return message.get("result")

    def _dispatch_notification(self, method: str, params: dict[str, Any]) -> None:
        cb = self.on_notification
        if cb is None:
            return
        try:
            cb(method, params)
        except Exception:
            pass

    def _initialize_params(self) -> dict[str, Any]:
        return {
            "protocolVersion": MCP_CLIENT_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "aios", "version": getattr(aios, "__version__", "0")},
        }

    def _handshake(self, timeout: float) -> None:
        result = self.request("initialize", self._initialize_params(), timeout=timeout)
        if not isinstance(result, dict):
            raise McpClientError("MCP server returned an invalid initialize result.")
        info = result.get("serverInfo")
        caps = result.get("capabilities")
        self.server_info = dict(info) if isinstance(info, dict) else {}
        self.server_capabilities = dict(caps) if isinstance(caps, dict) else {}
        self.negotiated_protocol = str(result.get("protocolVersion") or "")
        self.notify("notifications/initialized")

    def ping(self, timeout: Optional[float] = None) -> bool:
        self.request("ping", {}, timeout=timeout)
        return True

    def _paged(self, method: str, key: str, timeout: Optional[float]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        cursor: Optional[str] = None
        seen: set[str] = set()
        for _ in range(MAX_LIST_PAGES):
            params: dict[str, Any] = {}
            if cursor:
                params["cursor"] = cursor
            result = self.request(method, params, timeout=timeout)
            if not isinstance(result, dict):
                raise McpClientError(f"Invalid '{method}' result from MCP server.")
            page = result.get(key) or []
            if not isinstance(page, list):
                raise McpClientError(f"Invalid '{method}' result: '{key}' is not a list.")
            items.extend(p for p in page if isinstance(p, dict))
            nxt = result.get("nextCursor")
            if not nxt or not isinstance(nxt, str) or nxt in seen:
                break
            seen.add(nxt)
            cursor = nxt
        return items

    def list_tools(self, timeout: Optional[float] = None) -> list[dict[str, Any]]:
        return self._paged("tools/list", "tools", timeout)

    def call_tool(
        self, name: str, arguments: Optional[dict[str, Any]] = None, timeout: Optional[float] = None
    ) -> dict[str, Any]:
        result = self.request(
            "tools/call", {"name": name, "arguments": arguments or {}}, timeout=timeout
        )
        if not isinstance(result, dict):
            raise McpClientError("Invalid 'tools/call' result from MCP server.", details={"tool": name})
        return result

    def list_resources(self, timeout: Optional[float] = None) -> list[dict[str, Any]]:
        return self._paged("resources/list", "resources", timeout)

    def read_resource(self, uri: str, timeout: Optional[float] = None) -> dict[str, Any]:
        result = self.request("resources/read", {"uri": uri}, timeout=timeout)
        if not isinstance(result, dict):
            raise McpClientError("Invalid 'resources/read' result from MCP server.", details={"uri": uri})
        return result


# ---------------------------------------------------------------------------
# stdio transport
# ---------------------------------------------------------------------------


class McpStdioClient(McpClientBase):
    """MCP client speaking newline-delimited JSON-RPC 2.0 to a spawned subprocess."""

    transport = "stdio"

    def __init__(
        self,
        command: str,
        args: Optional[list[str]] = None,
        env: Optional[dict[str, str]] = None,
        cwd: Optional[str] = None,
        stderr_log_path: Optional[Path | str] = None,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT,
        max_restarts: int = 3,
        backoff_base: float = 0.5,
        backoff_max: float = 8.0,
        shutdown_grace: float = 2.0,
    ) -> None:
        super().__init__(request_timeout=request_timeout)
        if not command or "\x00" in command:
            raise UsageError("MCP stdio server requires a non-empty command.")
        self.command = command
        self.args = [str(a) for a in (args or [])]
        self._explicit_env = {str(k): str(v) for k, v in (env or {}).items()}
        self.cwd = cwd
        self.stderr_log_path = Path(stderr_log_path) if stderr_log_path else None
        self.startup_timeout = float(startup_timeout)
        self.max_restarts = int(max_restarts)
        self.backoff_base = float(backoff_base)
        self.backoff_max = float(backoff_max)
        self.shutdown_grace = float(shutdown_grace)

        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._reader: Optional[threading.Thread] = None
        self._stderr_fh: Optional[io.BufferedWriter] = None
        self._write_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, _Pending] = {}
        self._user_stopped = False
        self._restart_attempts = 0
        self.restart_count = 0
        self.on_restart: Optional[Callable[[], None]] = None

    # -- environment --------------------------------------------------------
    def build_child_env(self) -> dict[str, str]:
        """Scrubbed parent environment plus ONLY the explicitly configured entries."""
        env = scrub_provider_env()
        env.update(self._explicit_env)
        return env

    def _resolve_command(self, env: dict[str, str]) -> str:
        if os.sep in self.command or (os.altsep and os.altsep in self.command):
            path = Path(self.command).expanduser()
            if not (path.is_file() and os.access(path, os.X_OK)):
                raise NotFoundError(
                    f"MCP server command not found or not executable: {self.command}",
                    details={"command": self.command},
                )
            return str(path)
        found = shutil.which(self.command, path=env.get("PATH", os.defpath))
        if not found:
            raise NotFoundError(
                f"MCP server command not found on PATH: {self.command}",
                details={"command": self.command},
            )
        return found

    # -- lifecycle ----------------------------------------------------------
    def is_alive(self) -> bool:
        proc = self._proc
        return proc is not None and proc.poll() is None

    @property
    def pid(self) -> Optional[int]:
        proc = self._proc
        return proc.pid if proc is not None else None

    def start(self) -> None:
        with self._state_lock:
            self._user_stopped = False
            self._restart_attempts = 0
            if self.is_alive():
                return
            self._spawn_and_initialize()

    def _open_stderr(self) -> Any:
        if self.stderr_log_path is None:
            return subprocess.DEVNULL
        path = self.stderr_log_path
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if path.exists() and path.stat().st_size > _MAX_STDERR_LOG_BYTES:
                path.write_bytes(b"")
        except OSError:
            pass
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self._stderr_fh = os.fdopen(fd, "ab", buffering=0)  # type: ignore[assignment]
        return self._stderr_fh

    def _close_stderr(self) -> None:
        fh = self._stderr_fh
        self._stderr_fh = None
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass

    def _spawn_and_initialize(self) -> None:
        self._teardown_process()
        env = self.build_child_env()
        exe = self._resolve_command(env)
        cwd = self.cwd
        if cwd and not Path(cwd).is_dir():
            raise UsageError(f"MCP server working directory does not exist: {cwd}", details={"cwd": cwd})
        stderr_target = self._open_stderr()
        try:
            proc = subprocess.Popen(
                [exe, *self.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_target,
                env=env,
                cwd=cwd or None,
                bufsize=0,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            self._close_stderr()
            raise McpClientError(
                f"Failed to spawn MCP server '{self.command}': {exc}",
                details={"command": self.command},
            ) from exc
        self._proc = proc
        assert proc.stdout is not None
        reader = threading.Thread(
            target=self._reader_loop,
            args=(proc,),
            name=f"mcp-stdio-reader-{proc.pid}",
            daemon=True,
        )
        self._reader = reader
        reader.start()
        try:
            self._handshake(timeout=self.startup_timeout)
        except BaseException:
            self._teardown_process()
            raise

    def _teardown_process(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            self._terminate(proc)
        reader = self._reader
        self._reader = None
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=2.0)
        self._fail_pending("MCP server connection closed")
        self._close_stderr()

    def _terminate(self, proc: subprocess.Popen[bytes]) -> None:
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=self.shutdown_grace)
        except subprocess.TimeoutExpired:
            self._signal_group(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=self.shutdown_grace)
            except subprocess.TimeoutExpired:
                self._signal_group(proc, signal.SIGKILL)
                try:
                    proc.wait(timeout=self.shutdown_grace)
                except subprocess.TimeoutExpired:
                    pass
        else:
            # Child exited after stdin EOF; reap any stragglers in its group.
            self._signal_group(proc, signal.SIGKILL, ignore_missing=True)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass

    @staticmethod
    def _signal_group(proc: subprocess.Popen[bytes], sig: int, ignore_missing: bool = False) -> None:
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            if not ignore_missing:
                try:
                    proc.send_signal(sig)
                except (ProcessLookupError, OSError):
                    pass
        except OSError:
            pass

    def stop(self) -> None:
        with self._state_lock:
            self._user_stopped = True
            self._teardown_process()

    def tail_stderr(self, max_bytes: int = 4096) -> str:
        path = self.stderr_log_path
        if path is None or not path.exists():
            return ""
        try:
            with open(path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - max_bytes))
                return fh.read().decode("utf-8", errors="replace")
        except OSError:
            return ""

    # -- reader thread ------------------------------------------------------
    def _fail_pending(self, reason: str) -> None:
        with self._pending_lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for slot in pending:
            slot.error = reason
            slot.event.set()

    def _reader_loop(self, proc: subprocess.Popen[bytes]) -> None:
        stream = io.BufferedReader(proc.stdout, buffer_size=65536)  # type: ignore[arg-type]
        try:
            while True:
                line = stream.readline(MAX_MESSAGE_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_MESSAGE_BYTES and not line.endswith(b"\n"):
                    # Oversized frame: discard until the newline and carry on.
                    while True:
                        chunk = stream.readline(65536)
                        if not chunk or chunk.endswith(b"\n"):
                            break
                    continue
                text = line.strip()
                if not text:
                    continue
                try:
                    message = json.loads(text.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                self._handle_incoming(message, proc)
        except (OSError, ValueError):
            pass
        finally:
            if self._proc is proc or self._proc is None:
                self._fail_pending("MCP server process exited")

    def _handle_incoming(self, message: Any, proc: subprocess.Popen[bytes]) -> None:
        if isinstance(message, list):
            for item in message:
                self._handle_incoming(item, proc)
            return
        if not isinstance(message, dict):
            return
        method = message.get("method")
        msg_id = message.get("id")
        if isinstance(method, str):
            params = message.get("params")
            if msg_id is None:
                self._dispatch_notification(method, params if isinstance(params, dict) else {})
                return
            # Server -> client request. Only ping is supported; sampling/roots are refused.
            if method == "ping":
                self._write_message(proc, {"jsonrpc": "2.0", "id": msg_id, "result": {}})
            else:
                self._write_message(
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32601, "message": f"Method not supported by AIOS client: {method}"},
                    },
                )
            return
        if msg_id is None:
            return
        with self._pending_lock:
            slot = self._pending.pop(msg_id, None) if isinstance(msg_id, int) else None
        if slot is not None:
            slot.message = message
            slot.event.set()

    def _write_message(self, proc: subprocess.Popen[bytes], message: dict[str, Any]) -> None:
        data = (json.dumps(message, separators=(",", ":"), default=str) + "\n").encode("utf-8")
        stdin = proc.stdin
        if stdin is None:
            raise McpClientError("MCP server stdin is closed.")
        with self._write_lock:
            try:
                stdin.write(data)
                stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                raise McpClientError(f"Failed to write to MCP server: {exc}", retryable=True) from exc

    # -- requests -----------------------------------------------------------
    def _backoff_delay(self) -> float:
        return min(self.backoff_max, self.backoff_base * (2 ** self._restart_attempts))

    def _ensure_alive(self) -> subprocess.Popen[bytes]:
        with self._state_lock:
            if self.is_alive():
                assert self._proc is not None
                return self._proc
            if self._user_stopped:
                raise McpClientError("MCP server is stopped.", details={"command": self.command})
            if self._restart_attempts >= self.max_restarts:
                raise McpClientError(
                    f"MCP server crashed and exceeded {self.max_restarts} restart attempts.",
                    details={"command": self.command, "stderr_tail": self.tail_stderr(1024)},
                )
            delay = self._backoff_delay()
            self._restart_attempts += 1
        if delay > 0:
            time.sleep(delay)
        with self._state_lock:
            if self._user_stopped:
                raise McpClientError("MCP server is stopped.", details={"command": self.command})
            if not self.is_alive():
                self._spawn_and_initialize()
                self.restart_count += 1
                cb = self.on_restart
                if cb is not None:
                    try:
                        cb()
                    except Exception:
                        pass
            assert self._proc is not None
            return self._proc

    def request(
        self, method: str, params: Optional[dict[str, Any]] = None, timeout: Optional[float] = None
    ) -> Any:
        read_only = method in _READ_ONLY_METHODS
        attempts = 2 if read_only else 1
        last_exc: Optional[McpClientError] = None
        for _ in range(attempts):
            try:
                return self._request_once(method, params, timeout)
            except McpClientError as exc:
                if not exc.retryable:
                    raise
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    def _request_once(
        self, method: str, params: Optional[dict[str, Any]], timeout: Optional[float]
    ) -> Any:
        eff_timeout = self.request_timeout if timeout is None else float(timeout)
        if method == "initialize":
            proc = self._proc
            if proc is None:
                raise McpClientError("MCP server process is not running.")
        else:
            proc = self._ensure_alive()
        req_id = self._next_id()
        slot = _Pending()
        with self._pending_lock:
            self._pending[req_id] = slot
        try:
            self._write_message(proc, self._build_request(req_id, method, params))
        except McpClientError:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise
        if not slot.event.wait(eff_timeout):
            with self._pending_lock:
                self._pending.pop(req_id, None)
            try:
                self._write_message(
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": req_id, "reason": "client timeout"},
                    },
                )
            except McpClientError:
                pass
            raise AIOSTimeoutError(
                f"MCP request '{method}' timed out after {eff_timeout}s.",
                details={"method": method, "timeout": eff_timeout, "command": self.command},
            )
        if slot.message is None:
            raise McpClientError(
                f"MCP server connection lost during '{method}': {slot.error or 'unknown'}",
                details={"method": method, "stderr_tail": self.tail_stderr(1024)},
                retryable=True,
            )
        result = self._unwrap(slot.message, method)
        if method != "initialize":
            self._restart_attempts = 0
        return result

    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        proc = self._proc
        if proc is None:
            raise McpClientError("MCP server process is not running.")
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._write_message(proc, msg)


# ---------------------------------------------------------------------------
# Streamable HTTP transport
# ---------------------------------------------------------------------------


def _validate_header_pairs(headers: dict[str, str]) -> dict[str, str]:
    clean: dict[str, str] = {}
    for key, value in headers.items():
        k = str(key).strip()
        v = str(value)
        if not k or any(c in k for c in "\r\n:") or any(c in v for c in "\r\n\x00"):
            raise UsageError("Invalid HTTP header name or value for MCP server.", details={"header": k})
        clean[k] = v
    return clean


class McpHttpClient(McpClientBase):
    """MCP client for the Streamable HTTP transport (POST JSON-RPC to a single endpoint)."""

    transport = "http"

    def __init__(
        self,
        url: str,
        headers: Optional[dict[str, str]] = None,
        policy: Any = None,
        agent_id: str = "root",
        allow_loopback: bool = False,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT,
    ) -> None:
        super().__init__(request_timeout=request_timeout)
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise UsageError("MCP HTTP server URL must be an absolute http(s) URL.", details={"url": url})
        if parsed.username or parsed.password:
            raise UsageError("Credentials in MCP server URL are not allowed; use headers.")
        self.url = url
        self.headers = _validate_header_pairs(headers or {})
        self.policy = policy
        self.agent_id = agent_id
        self.allow_loopback = bool(allow_loopback)
        self.startup_timeout = float(startup_timeout)
        self.session_id: Optional[str] = None
        self._alive = False
        self._lock = threading.RLock()
        self._ssl_ctx = ssl.create_default_context()

    def is_alive(self) -> bool:
        return self._alive

    def start(self) -> None:
        with self._lock:
            if self._alive:
                return
            self.session_id = None
            self._alive = True
            try:
                self._handshake(timeout=self.startup_timeout)
            except BaseException:
                self._alive = False
                self.session_id = None
                raise

    def stop(self) -> None:
        with self._lock:
            sid = self.session_id
            was_alive = self._alive
            self._alive = False
            self.session_id = None
        if sid and was_alive:
            try:
                self._http("DELETE", None, timeout=3.0, session_id=sid)
            except Exception:
                pass

    # -- HTTP plumbing ------------------------------------------------------
    def _http(
        self,
        verb: str,
        body: Optional[bytes],
        timeout: float,
        session_id: Optional[str] = None,
        expected_id: Optional[int] = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """Perform one validated, DNS-pinned HTTP request. Redirects are never followed."""
        target = validate_url_and_resolve(
            self.policy,
            agent_id=self.agent_id,
            url=self.url,
            allow_private=False,
            allow_loopback_only=self.allow_loopback,
        )
        headers: dict[str, str] = {
            "User-Agent": "AIOS-MCP-Client/1.0",
            "Accept": "application/json, text/event-stream",
        }
        headers.update(self.headers)
        headers = {k: v for k, v in headers.items() if k.lower() not in {"host", "content-length"}}
        headers["Host"] = target.host_header
        if body is not None:
            headers["Content-Type"] = "application/json"
        sid = session_id if session_id is not None else self.session_id
        if sid:
            headers["Mcp-Session-Id"] = sid
        conn: http.client.HTTPConnection
        if target.scheme == "https":
            conn = _PinnedHTTPSConnection(
                pinned_ip=target.ip,
                server_hostname=target.hostname,
                port=target.port,
                timeout=timeout,
                context=self._ssl_ctx,
            )
        else:
            conn = _PinnedHTTPConnection(
                pinned_ip=target.ip, host=target.hostname, port=target.port, timeout=timeout
            )
        try:
            conn.request(verb, target.path_and_query, body=body, headers=headers)
            resp = conn.getresponse()
            status = int(resp.status)
            resp_headers = {str(k).lower(): str(v) for k, v in resp.getheaders()}
            ctype = resp_headers.get("content-type", "").lower()
            if "text/event-stream" in ctype:
                payload = self._read_sse_body(resp, timeout, expected_id)
            else:
                payload = resp.read(MAX_MESSAGE_BYTES + 1)
                if len(payload) > MAX_MESSAGE_BYTES:
                    raise McpClientError("MCP HTTP response exceeds the maximum allowed size.")
            return status, resp_headers, payload
        except socket.timeout as exc:
            raise AIOSTimeoutError(
                f"MCP HTTP request timed out after {timeout}s.", details={"url": self._display_url()}
            ) from exc
        except (http.client.HTTPException, ssl.SSLError, OSError) as exc:
            raise McpClientError(
                f"MCP HTTP request failed: {exc}", details={"url": self._display_url()}, retryable=True
            ) from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _display_url(self) -> str:
        p = urlparse(self.url)
        return f"{p.scheme}://{p.hostname}{p.path or '/'}"

    @classmethod
    def _read_sse_body(
        cls, resp: http.client.HTTPResponse, timeout: float, expected_id: Optional[int]
    ) -> bytes:
        """Read an SSE stream until it closes or the awaited response arrives (size/time bounded)."""
        deadline = time.monotonic() + timeout
        buf = bytearray()
        while True:
            if time.monotonic() > deadline:
                raise AIOSTimeoutError(f"MCP SSE response timed out after {timeout}s.")
            chunk = resp.read1(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > MAX_MESSAGE_BYTES:
                raise McpClientError("MCP SSE response exceeds the maximum allowed size.")
            if expected_id is not None and (b"\n\n" in chunk or b"\r\n\r\n" in chunk):
                for msg in cls._parse_sse(bytes(buf)):
                    if msg.get("id") == expected_id and ("result" in msg or "error" in msg):
                        return bytes(buf)
        return bytes(buf)

    @staticmethod
    def _parse_sse(payload: bytes) -> list[dict[str, Any]]:
        messages: list[dict[str, Any]] = []
        data_lines: list[str] = []

        def flush() -> None:
            if not data_lines:
                return
            raw = "\n".join(data_lines)
            data_lines.clear()
            try:
                obj = json.loads(raw)
            except ValueError:
                return
            if isinstance(obj, list):
                messages.extend(o for o in obj if isinstance(o, dict))
            elif isinstance(obj, dict):
                messages.append(obj)

        for raw_line in payload.decode("utf-8", errors="replace").splitlines():
            if raw_line == "":
                flush()
            elif raw_line.startswith(":"):
                continue
            elif raw_line.startswith("data:"):
                data_lines.append(raw_line[5:].lstrip(" ") if raw_line[5:6] == " " else raw_line[5:])
        flush()
        return messages

    def _messages_from(self, headers: dict[str, str], payload: bytes) -> list[dict[str, Any]]:
        ctype = headers.get("content-type", "").lower()
        if not payload.strip():
            return []
        if "text/event-stream" in ctype:
            return self._parse_sse(payload)
        try:
            obj = json.loads(payload.decode("utf-8", errors="replace"))
        except ValueError as exc:
            raise McpClientError("MCP HTTP server returned invalid JSON.") from exc
        if isinstance(obj, list):
            return [o for o in obj if isinstance(o, dict)]
        return [obj] if isinstance(obj, dict) else []

    # -- requests -----------------------------------------------------------
    def _post(
        self, method: str, params: Optional[dict[str, Any]], timeout: float
    ) -> tuple[int, int, dict[str, str], bytes]:
        req_id = self._next_id()
        body = json.dumps(
            self._build_request(req_id, method, params), separators=(",", ":"), default=str
        ).encode("utf-8")
        status, headers, payload = self._http("POST", body, timeout, expected_id=req_id)
        return req_id, status, headers, payload

    def request(
        self, method: str, params: Optional[dict[str, Any]] = None, timeout: Optional[float] = None
    ) -> Any:
        eff_timeout = self.request_timeout if timeout is None else float(timeout)
        if method != "initialize" and not self._alive:
            raise McpClientError("MCP HTTP client is not started.")
        req_id, status, headers, payload = self._post(method, params, eff_timeout)
        if status == 404 and self.session_id and method != "initialize":
            # Session expired server-side: re-initialize once and retry.
            self.session_id = None
            self._handshake(timeout=eff_timeout)
            req_id, status, headers, payload = self._post(method, params, eff_timeout)
        if status >= 400:
            snippet = payload[:300].decode("utf-8", errors="replace")
            raise McpClientError(
                f"MCP HTTP server returned status {status} for '{method}'.",
                details={"status": status, "method": method, "body": snippet},
                retryable=status in {429, 502, 503, 504},
            )
        if 300 <= status < 400:
            raise McpClientError(
                f"MCP HTTP server attempted a redirect (status {status}); redirects are not followed.",
                details={"status": status},
            )
        new_sid = headers.get("mcp-session-id")
        if new_sid:
            self.session_id = new_sid
        for message in self._messages_from(headers, payload):
            if message.get("id") == req_id and ("result" in message or "error" in message):
                return self._unwrap(message, method)
            msg_method = message.get("method")
            if isinstance(msg_method, str) and message.get("id") is None:
                params_obj = message.get("params")
                self._dispatch_notification(msg_method, params_obj if isinstance(params_obj, dict) else {})
        raise McpClientError(
            f"MCP HTTP server returned no response for '{method}'.", details={"method": method, "status": status}
        )

    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        body = json.dumps(msg, separators=(",", ":"), default=str).encode("utf-8")
        status, _headers, payload = self._http("POST", body, self.request_timeout)
        if status >= 400:
            raise McpClientError(
                f"MCP HTTP server rejected notification '{method}' with status {status}.",
                details={"status": status, "body": payload[:200].decode("utf-8", errors="replace")},
            )
