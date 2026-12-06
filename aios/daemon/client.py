from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlencode

from aios.core.config import AIOSConfig
from aios.core.errors import AIOSTimeoutError, InternalError, UsageError
from aios.core.models import CommandResult


class UnixHTTPConnection(http.client.HTTPConnection):
    """Pure-stdlib HTTPConnection over a Unix domain socket."""

    def __init__(
        self,
        socket_path: str | Path,
        host: str = "localhost",
        timeout: Optional[float] = None,
    ) -> None:
        super().__init__(host=host, timeout=timeout)
        self.socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if self.timeout is not None:
            sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
        except Exception:
            sock.close()
            raise
        self.sock = sock


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        try:
            content = stat_path.read_text(encoding="utf-8", errors="replace")
            rparen = content.rfind(")")
            if rparen != -1:
                state = content[rparen + 2 : rparen + 3]
                if state == "Z":
                    return False
        except OSError:
            pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


class DaemonClient:
    """Client for communicating with and managing the AIOS Kernel Daemon."""

    def __init__(
        self,
        config: AIOSConfig,
        timeout: float = 30.0,
        token: Optional[str] = None,
    ) -> None:
        self.config = config
        self.timeout = timeout
        self._token_override = token.strip() if isinstance(token, str) and token.strip() else None
        self._proc: Optional[subprocess.Popen[Any]] = None

    def read_info(self) -> Optional[dict[str, Any]]:
        path = self.config.daemon_info_path
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _read_pid(self) -> Optional[int]:
        info = self.read_info()
        if info and isinstance(info.get("pid"), int):
            return int(info["pid"])
        if self.config.pid_path.exists():
            try:
                return int(self.config.pid_path.read_text(encoding="utf-8").strip())
            except Exception:
                return None
        return None

    def _get_socket_path(self) -> Path:
        info = self.read_info()
        if info and isinstance(info.get("uds"), str) and info["uds"]:
            return Path(info["uds"])
        return self.config.socket_path

    def _get_token(self) -> Optional[str]:
        if self._token_override:
            return self._token_override
        env_token = os.environ.get("AIOS_AGENT_TOKEN")
        if env_token and env_token.strip():
            return env_token.strip()
        info = self.read_info()
        if info and isinstance(info.get("token"), str) and info["token"]:
            return info["token"]
        return None

    def _request_json(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        require_auth: bool = True,
        timeout: Optional[float] = None,
    ) -> tuple[int, dict[str, Any]]:
        socket_path = self._get_socket_path()
        if not socket_path.exists():
            raise ConnectionError(f"Daemon socket does not exist: {socket_path}")

        headers: dict[str, str] = {"Accept": "application/json"}
        if require_auth:
            token = self._get_token()
            if not token:
                raise ConnectionError(f"Daemon auth token unavailable in {self.config.daemon_info_path}")
            headers["X-AIOS-Token"] = token

        payload_bytes: Optional[bytes] = None
        if body is not None:
            payload_bytes = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        conn = UnixHTTPConnection(socket_path, timeout=timeout if timeout is not None else self.timeout)
        try:
            conn.request(method, path, body=payload_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                parsed = {"detail": raw}
            if not isinstance(parsed, dict):
                parsed = {"data": parsed}
            return resp.status, parsed
        finally:
            conn.close()

    def health(self) -> Optional[dict[str, Any]]:
        socket_path = self._get_socket_path()
        if not socket_path.exists():
            return None
        try:
            status, payload = self._request_json(
                "GET",
                "/v1/health",
                require_auth=False,
                timeout=min(self.timeout, 2.0),
            )
            if status == 200 and payload.get("status") == "ok":
                return payload
            return None
        except Exception:
            return None

    def is_running(self) -> bool:
        return self.health() is not None

    def start_background(
        self,
        http_host: Optional[str] = None,
        http_port: Optional[int] = None,
        wait_seconds: float = 10.0,
        enable_browser: bool = True,
    ) -> dict[str, Any]:
        existing = self.health()
        if existing is not None:
            info = self.read_info() or {}
            return {**info, **existing}

        self.config.ensure_dirs()
        log_path = self.config.logs_dir / "daemon.log"

        cmd = [
            sys.executable,
            "-m",
            "aios.daemon.server",
            "--home",
            str(self.config.home_dir),
        ]
        if http_host:
            cmd.extend(["--http-host", str(http_host)])
        if http_port is not None:
            cmd.extend(["--http-port", str(http_port)])
        if not enable_browser:
            cmd.append("--no-browser")

        repo_root = str(Path(__file__).resolve().parents[2])
        env = os.environ.copy()
        existing_pypath = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{existing_pypath}" if existing_pypath else repo_root

        with open(log_path, "a", encoding="utf-8") as log_file:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=log_file,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
        self._proc = proc

        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            health_data = self.health()
            if health_data is not None:
                info = self.read_info() or {}
                return {**info, **health_data}
            if proc.poll() is not None:
                tail = ""
                try:
                    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    tail = "\n".join(lines[-20:])
                except Exception:
                    pass
                raise InternalError(
                    f"AIOS daemon exited prematurely with code {proc.returncode}",
                    details={"returncode": proc.returncode, "log_path": str(log_path), "log_tail": tail},
                )
            time.sleep(0.1)

        raise AIOSTimeoutError(
            f"Timed out waiting {wait_seconds}s for AIOS daemon to become healthy",
            details={"home_dir": str(self.config.home_dir), "log_path": str(log_path)},
        )

    def _cleanup_stale_files(self) -> None:
        for path in (self.config.socket_path, self.config.pid_path, self.config.daemon_info_path):
            try:
                if path.exists() or path.is_symlink():
                    path.unlink()
            except OSError:
                pass

    def _check_and_reap_pid(self, pid: int) -> bool:
        if self._proc is not None and self._proc.pid == pid:
            if self._proc.poll() is not None:
                self._proc = None
                return False
        return _is_pid_alive(pid)

    def stop(self, wait_seconds: float = 5.0) -> bool:
        pid = self._read_pid()
        if pid is None:
            self._cleanup_stale_files()
            return False

        if not self._check_and_reap_pid(pid):
            self._cleanup_stale_files()
            return False

        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            self._check_and_reap_pid(pid)
            self._cleanup_stale_files()
            return True

        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            if not self._check_and_reap_pid(pid):
                self._cleanup_stale_files()
                return True
            time.sleep(0.05)

        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            self._check_and_reap_pid(pid)
            self._cleanup_stale_files()
            return True

        kill_deadline = time.monotonic() + 2.0
        while time.monotonic() < kill_deadline:
            if not self._check_and_reap_pid(pid):
                self._cleanup_stale_files()
                return True
            time.sleep(0.05)

        return not self._check_and_reap_pid(pid)

    def rpc(
        self,
        command: str,
        args: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
        trace_id: Optional[str] = None,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> CommandResult:
        payload: dict[str, Any] = {
            "command": command,
            "args": args or {},
            "agent_id": agent_id,
            "trace_id": trace_id,
            "dry_run": dry_run,
            "idempotency_key": idempotency_key,
        }
        status, data = self._request_json("POST", "/v1/rpc", body=payload, require_auth=True)
        if status != 200:
            raise InternalError(
                f"Daemon RPC failed with HTTP {status}: {data.get('detail', data)}",
                details={"status": status, "response": data},
            )
        return CommandResult.model_validate(data)

    def get_tools(self, fmt: str = "openai", prefix: Optional[str] = None) -> list[dict[str, Any]]:
        query: dict[str, str] = {"format": fmt}
        if prefix is not None:
            query["prefix"] = prefix
        qs = urlencode(query)
        status, data = self._request_json("GET", f"/v1/tools?{qs}", require_auth=True)
        if status != 200:
            if status == 400:
                raise UsageError(str(data.get("detail", "Invalid tool schema request")))
            raise InternalError(
                f"Daemon get_tools failed with HTTP {status}: {data.get('detail', data)}",
                details={"status": status, "response": data},
            )
        tools = data.get("tools", [])
        return list(tools) if isinstance(tools, list) else []

    def call_tool(
        self,
        tool_name: str,
        args: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> CommandResult:
        payload: dict[str, Any] = {
            "args": args or {},
            "agent_id": agent_id,
            "dry_run": dry_run,
            "idempotency_key": idempotency_key,
        }
        status, data = self._request_json(
            "POST",
            f"/v1/tools/{tool_name}",
            body=payload,
            require_auth=True,
        )
        if status != 200:
            raise InternalError(
                f"Daemon call_tool failed with HTTP {status}: {data.get('detail', data)}",
                details={"status": status, "response": data},
            )
        return CommandResult.model_validate(data)

    def ensure_running(
        self,
        http_host: Optional[str] = None,
        http_port: Optional[int] = None,
        wait_seconds: float = 10.0,
        enable_browser: bool = True,
    ) -> dict[str, Any]:
        health_data = self.health()
        if health_data is not None:
            info = self.read_info() or {}
            return {**info, **health_data}
        return self.start_background(
            http_host=http_host,
            http_port=http_port,
            wait_seconds=wait_seconds,
            enable_browser=enable_browser,
        )
