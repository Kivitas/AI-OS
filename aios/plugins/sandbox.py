from __future__ import annotations

import itertools
import json
import os
import queue
import re
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field, create_model

from aios.core.errors import (
    AIOSError,
    AIOSTimeoutError,
    InternalError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.kernel.registry import CommandSpec
from aios.plugins.base import PluginMeta

_TRUSTED_INPROC_RE = re.compile(r"^\s*TRUSTED_INPROC\s*=\s*True\b", re.MULTILINE)
_SENSITIVE_ENV_EXACT: frozenset[str] = frozenset(
    {
        "AIOS_WALLET_PASSPHRASE",
        "AIOS_AGENT_TOKEN",
        "AIOS_TOKEN",
        "AIOS_DAEMON_TOKEN",
    }
)
_SENSITIVE_ENV_MARKERS: tuple[str, ...] = ("SECRET", "KEY", "TOKEN", "PASSPHRASE", "PASSWORD")


def is_trusted_inproc_plugin(plugin_path: Path) -> bool:
    """Check whether a plugin explicitly declares TRUSTED_INPROC = True."""
    try:
        content = plugin_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(_TRUSTED_INPROC_RE.search(content))


def _sanitized_worker_env() -> dict[str, str]:
    env = dict(os.environ)
    for var_name in list(env.keys()):
        upper = var_name.upper()
        if upper in _SENSITIVE_ENV_EXACT or any(marker in upper for marker in _SENSITIVE_ENV_MARKERS):
            env.pop(var_name, None)
    pkg_root = Path(__file__).resolve().parents[2]
    if (pkg_root / "aios").is_dir():
        existing = env.get("PYTHONPATH", "")
        parts = [p for p in existing.split(os.pathsep) if p]
        if str(pkg_root) not in parts:
            env["PYTHONPATH"] = os.pathsep.join([str(pkg_root), *parts])
    return env


def _json_type_to_python(schema_prop: dict[str, Any]) -> Any:
    if "anyOf" in schema_prop:
        variants = [v for v in schema_prop["anyOf"] if v.get("type") != "null"]
        if len(variants) == 1:
            return Optional[_json_type_to_python(variants[0])]
        return Any

    json_type = schema_prop.get("type")
    if json_type == "string":
        return str
    if json_type == "integer":
        return int
    if json_type == "number":
        return float
    if json_type == "boolean":
        return bool
    if json_type == "array":
        return list[Any]
    if json_type == "object":
        return dict[str, Any]
    return Any


def build_args_model_from_schema(model_name: str, schema: dict[str, Any]) -> type[BaseModel]:
    """Reconstruct a Pydantic BaseModel from a serialized JSON schema."""
    properties = schema.get("properties") or {}
    required = set(schema.get("required") or [])
    fields: dict[str, tuple[Any, Any]] = {}

    for field_name, prop in properties.items():
        if not isinstance(prop, dict):
            continue
        py_type = _json_type_to_python(prop)
        description = prop.get("description")
        if field_name in required and "default" not in prop:
            fields[field_name] = (py_type, Field(..., description=description))
        else:
            default_val = prop.get("default")
            fields[field_name] = (py_type, Field(default=default_val, description=description))

    return create_model(model_name, **fields)  # type: ignore[call-overload]


def _raise_worker_error(err: dict[str, Any], plugin_path: Path) -> None:
    code = str(err.get("code") or "ERR_INTERNAL")
    message = str(err.get("message") or "Plugin worker failed")
    details = dict(err.get("details") or {})
    details.setdefault("plugin_path", str(plugin_path))

    if code == "ERR_USAGE":
        raise UsageError(message, details=details)
    if code == "ERR_NOT_FOUND":
        raise NotFoundError(message, details=details)
    if code == "ERR_POLICY_DENIED":
        raise PolicyDeniedError(message, details=details)
    if code == "ERR_TIMEOUT":
        raise AIOSTimeoutError(message, details=details)
    raise InternalError(message, details=details)


class SandboxedPluginRunner:
    """Executes an untrusted plugin inside a dedicated subprocess worker over JSON lines."""

    def __init__(
        self,
        plugin_path: Path | str,
        timeout_s: float = 15.0,
    ) -> None:
        self.plugin_path = Path(plugin_path).resolve()
        self.timeout_s = float(timeout_s)
        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._stdout_queue: Optional[queue.Queue[Optional[str]]] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._req_counter = itertools.count(1)
        self.meta: Optional[PluginMeta] = None
        self._command_descriptors: list[dict[str, Any]] = []

    def _start_reader(self, proc: subprocess.Popen[str]) -> None:
        q: queue.Queue[Optional[str]] = queue.Queue()
        self._stdout_queue = q

        def _reader() -> None:
            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    q.put(line)
            finally:
                q.put(None)

        thread = threading.Thread(target=_reader, daemon=True)
        thread.start()
        self._reader_thread = thread

    def _read_json_line(self, timeout_s: float) -> dict[str, Any]:
        if self._stdout_queue is None:
            raise InternalError("Plugin worker stdout queue is not initialized.")
        try:
            line = self._stdout_queue.get(timeout=timeout_s)
        except queue.Empty as exc:
            self.stop()
            raise AIOSTimeoutError(
                f"Sandboxed plugin '{self.plugin_path.name}' timed out after {timeout_s}s.",
                details={"plugin_path": str(self.plugin_path), "timeout_s": timeout_s},
            ) from exc

        if line is None:
            stderr_text = ""
            if self._proc is not None and self._proc.stderr is not None:
                try:
                    stderr_text = self._proc.stderr.read().strip()
                except Exception:
                    pass
            self.stop()
            raise InternalError(
                f"Sandboxed plugin '{self.plugin_path.name}' exited unexpectedly.",
                details={"plugin_path": str(self.plugin_path), "stderr": stderr_text},
            )

        try:
            return json.loads(line)
        except ValueError as exc:
            self.stop()
            raise InternalError(
                f"Sandboxed plugin '{self.plugin_path.name}' emitted invalid JSON: {line[:200]}",
                details={"plugin_path": str(self.plugin_path)},
            ) from exc

    def start(self) -> PluginMeta:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None and self.meta is not None:
                return self.meta

            self.stop()
            proc = subprocess.Popen(
                [sys.executable, "-m", "aios.plugins.worker", str(self.plugin_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=_sanitized_worker_env(),
            )
            self._proc = proc
            self._start_reader(proc)

            ready = self._read_json_line(timeout_s=self.timeout_s)
            if not ready.get("ok"):
                _raise_worker_error(ready.get("error") or {}, self.plugin_path)

            self.meta = PluginMeta.model_validate(ready["meta"])
            self._command_descriptors = list(ready.get("commands") or [])
            return self.meta

    def stop(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
            self._stdout_queue = None
            self._reader_thread = None
            if proc is None:
                return
            try:
                if proc.poll() is None and proc.stdin is not None:
                    try:
                        proc.stdin.write(json.dumps({"id": 0, "action": "shutdown"}) + "\n")
                        proc.stdin.flush()
                    except Exception:
                        pass
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass

    def run_command(
        self,
        command: str,
        args: Any,
        *,
        agent_id: str = "root",
        trace_id: str = "",
        timeout_s: Optional[float] = None,
    ) -> Any:
        eff_timeout = self.timeout_s if timeout_s is None else float(timeout_s)
        if isinstance(args, BaseModel):
            args_dict = args.model_dump(mode="json")
        elif isinstance(args, dict):
            args_dict = args
        else:
            args_dict = {}

        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                self.start()

            assert self._proc is not None
            assert self._proc.stdin is not None

            req_id = next(self._req_counter)
            payload = {
                "id": req_id,
                "action": "run",
                "command": command,
                "args": args_dict,
                "agent_id": agent_id,
                "trace_id": trace_id,
            }
            try:
                self._proc.stdin.write(json.dumps(payload, default=str) + "\n")
                self._proc.stdin.flush()
            except OSError as exc:
                self.stop()
                raise InternalError(
                    f"Failed sending request to sandboxed plugin '{self.plugin_path.name}': {exc}",
                    details={"plugin_path": str(self.plugin_path), "command": command},
                ) from exc

            resp = self._read_json_line(timeout_s=eff_timeout)
            if not resp.get("ok"):
                _raise_worker_error(resp.get("error") or {}, self.plugin_path)
            return resp.get("result")

    def build_command_specs(self) -> list[CommandSpec]:
        if self.meta is None:
            self.start()

        specs: list[CommandSpec] = []
        for desc in self._command_descriptors:
            cmd_name = str(desc["name"])
            model_name = "Sandboxed_" + re.sub(r"[^a-zA-Z0-9_]", "_", cmd_name) + "_Args"
            args_model = build_args_model_from_schema(model_name, desc.get("args_schema") or {})

            def _make_handler(bound_cmd: str) -> Any:
                def _handler(ctx: Any, args: BaseModel) -> Any:
                    return self.run_command(
                        bound_cmd,
                        args,
                        agent_id=str(getattr(ctx, "agent_id", "root")),
                        trace_id=str(getattr(ctx, "trace_id", "")),
                    )

                return _handler

            specs.append(
                CommandSpec(
                    name=cmd_name,
                    tool_name=str(desc.get("tool_name") or ""),
                    description=str(desc.get("description") or ""),
                    args_model=args_model,
                    required_capability=desc.get("required_capability"),
                    requires_daemon=bool(desc.get("requires_daemon", False)),
                    read_only=bool(desc.get("read_only", False)),
                    redact_fields=set(desc.get("redact_fields") or ()),
                    handler=_make_handler(cmd_name),
                )
            )
        return specs
