from __future__ import annotations

import fnmatch
import json
import os
import re
import signal
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.harnesses.base import HarnessAdapter, HarnessProfile, read_env_file
from aios.harnesses.cli_coders import (
    AiderAdapter,
    ClaudeCodeAdapter,
    CodexAdapter,
    GenericHarnessAdapter,
)
from aios.harnesses.hermes import HermesAdapter
from aios.harnesses.openclaw import OpenClawAdapter
from aios.kernel.agents import AgentManager
from aios.kernel.auth import AuthManager
from aios.kernel.policy import PolicyEngine
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.kernel.supervisor import AgentSupervisor, _is_pid_running
from aios.store.sqlite_store import SQLiteStore

DEFAULT_HARNESS_SCOPES: list[str] = [
    "llm.chat",
    "memory.*",
    "bus.*",
    "task.*",
    "browser.read",
    "browser.interact",
    "wallet.read",
    "plugin.*",
    "runtime.*",
]

NON_ROOT_MINIMAL_HARNESS_SCOPES: list[str] = [
    "llm.chat",
    "memory.read",
    "memory.write",
    "browser.read",
    "browser.write",
    "task.read",
]

_HARNESS_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

_CANONICAL_HARNESS_BINARIES: dict[str, frozenset[str]] = {
    "hermes": frozenset({"hermes"}),
    "openclaw": frozenset({"openclaw"}),
    "claude_code": frozenset({"claude"}),
    "codex": frozenset({"codex"}),
    "aider": frozenset({"aider"}),
}

_BLOCKED_SHELL_BINARIES: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "fish", "csh", "tcsh", "ksh", "ash", "cmd", "powershell", "pwsh"}
)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

_SENSITIVE_META_FRAGMENTS: tuple[str, ...] = (
    "token",
    "secret",
    "api_key",
    "password",
    "passphrase",
    "authorization",
)

_LOG_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"aios_ag_[A-Za-z0-9_.-]+"), "[REDACTED]"),
    (re.compile(r"sk-[A-Za-z0-9_-]+"), "[REDACTED]"),
    (re.compile(r"(?i)Bearer\s+[A-Za-z0-9._-]+"), "Bearer [REDACTED]"),
    (re.compile(r"([A-Za-z0-9_]*_API_KEY\s*=\s*)[^\s\"']+"), r"\1[REDACTED]"),
)


def _safe_filename(name: str) -> str:
    return "".join(ch if (ch.isalnum() or ch in "-_.") else "_" for ch in name)


def _redact_log_line(line: str) -> str:
    redacted = line
    for pat, repl in _LOG_REDACT_PATTERNS:
        redacted = pat.sub(repl, redacted)
    return redacted


def _redact_sensitive_meta(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl == "token_id":
                out[k] = v
            elif any(frag in kl for frag in _SENSITIVE_META_FRAGMENTS):
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact_sensitive_meta(v)
        return out
    if isinstance(obj, list):
        return [_redact_sensitive_meta(item) for item in obj]
    return obj


class HarnessManager:
    """Manages external agent harnesses (Hermes, OpenClaw, Claude Code, Codex, Generic)."""

    def __init__(
        self,
        config: AIOSConfig,
        store: SQLiteStore,
        agents: AgentManager,
        auth: AuthManager,
        policy: PolicyEngine,
        supervisor: Optional[AgentSupervisor] = None,
        bus: Any = None,
    ) -> None:
        self.config = config
        self.store = store
        self.agents = agents
        self.auth = auth
        self.policy = policy
        self.supervisor = supervisor
        self.bus = bus
        self._lock = threading.Lock()
        self._processes: dict[str, subprocess.Popen[Any]] = {}
        self._log_handles: dict[str, Any] = {}
        self._adapters: dict[str, HarnessAdapter] = {
            "hermes": HermesAdapter(),
            "openclaw": OpenClawAdapter(),
            "claude_code": ClaudeCodeAdapter(),
            "codex": CodexAdapter(),
            "aider": AiderAdapter(),
            "generic": GenericHarnessAdapter(),
        }

    def _emit_event(self, topic: str, payload: dict[str, Any], agent_id: str = "root") -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, payload=payload, agent_id=agent_id)
            except Exception:
                pass

    def _get_adapter(self, kind: str) -> HarnessAdapter:
        clean = (kind or "").strip().lower().replace("-", "_")
        adapter = self._adapters.get(clean)
        if adapter is None:
            valid = ", ".join(sorted(self._adapters.keys()))
            raise UsageError(
                f"Unknown harness kind '{kind}'. Expected one of: {valid}",
                details={"kind": kind, "valid_kinds": sorted(self._adapters.keys())},
            )
        return adapter

    def _resolve_gateway_url(self, gateway_url: Optional[str]) -> str:
        if gateway_url and gateway_url.strip():
            return gateway_url.strip().rstrip("/")
        info_path = self.config.daemon_info_path
        if info_path.exists():
            try:
                info = json.loads(info_path.read_text(encoding="utf-8"))
                if isinstance(info, dict):
                    raw_url = info.get("url") or info.get("http_url")
                    if isinstance(raw_url, str) and raw_url.strip():
                        base = raw_url.strip().rstrip("/")
                        return base if base.endswith("/v1") else f"{base}/v1"
                    port = info.get("http_port") or info.get("port")
                    host = info.get("http_host") or info.get("host") or "127.0.0.1"
                    if port:
                        return f"http://{host}:{int(port)}/v1"
            except (OSError, json.JSONDecodeError, ValueError):
                pass
        return "http://127.0.0.1:8765/v1"

    def _resolve_mcp_url(self, gateway_url: str, meta: dict[str, Any]) -> Optional[str]:
        explicit = meta.get("mcp_url")
        if isinstance(explicit, str) and explicit.strip():
            return explicit.strip()
        if gateway_url.endswith("/v1"):
            return gateway_url[:-3] + "/mcp"
        return None

    def _log_path_for(self, harness_id: str) -> Path:
        safe = _safe_filename(harness_id)
        return self.config.logs_dir / f"harness_{safe}.log"

    def _validate_harness_id(self, harness_id: str) -> str:
        clean_id = (harness_id or "").strip()
        if not clean_id or clean_id in (".", "..") or clean_id.lower() == "root":
            raise UsageError(
                f"Invalid harness_id '{harness_id}'",
                details={"harness_id": harness_id},
            )
        if not _HARNESS_ID_RE.match(clean_id):
            raise UsageError(
                f"Invalid harness_id '{harness_id}': must match ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$",
                details={"harness_id": harness_id},
            )
        return clean_id

    def _validate_config_dir(
        self,
        clean_id: str,
        config_dir: Optional[str | Path],
        *,
        caller_agent: str = "root",
        allow_external_config_dir: bool = False,
    ) -> Path:
        harnesses_root = (self.config.home_dir / "harnesses").resolve()
        if config_dir is None or str(config_dir).strip() == "":
            return (harnesses_root / _safe_filename(clean_id)).resolve()
        raw_path = Path(config_dir)
        if ".." in raw_path.parts:
            raise PolicyDeniedError(
                f"config_dir must not contain path traversal segments: '{config_dir}'",
                details={"config_dir": str(config_dir)},
            )
        resolved = raw_path.expanduser().resolve()
        if not resolved.is_relative_to(harnesses_root):
            if not (caller_agent == "root" and allow_external_config_dir):
                raise PolicyDeniedError(
                    f"config_dir '{resolved}' must be confined within '{harnesses_root}'",
                    details={"config_dir": str(resolved), "harnesses_root": str(harnesses_root)},
                )
        return resolved

    def _validate_url(self, url: str, field_name: str, caller_agent: str) -> str:
        clean = (url or "").strip()
        parsed = urlparse(clean)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise UsageError(
                f"{field_name} must be a valid http:// or https:// URL (got '{url}')",
                details={field_name: url},
            )
        if caller_agent != "root":
            host = parsed.hostname.strip().lower()
            if host not in _LOOPBACK_HOSTS:
                raise PolicyDeniedError(
                    f"Non-root agent '{caller_agent}' cannot set {field_name} to non-loopback host '{host}'",
                    details={"caller": caller_agent, field_name: clean, "host": host},
                )
            self.policy.check_domain(caller_agent, clean)
        return clean

    def _validate_command(self, kind: str, command: Optional[str], caller_agent: str) -> Optional[str]:
        if command is None or not str(command).strip():
            return command
        clean_cmd = str(command).strip()
        if caller_agent != "root" and kind in _CANONICAL_HARNESS_BINARIES:
            basename = Path(clean_cmd).name.lower()
            if basename in _BLOCKED_SHELL_BINARIES or basename not in _CANONICAL_HARNESS_BINARIES[kind]:
                raise PolicyDeniedError(
                    f"Non-root agent '{caller_agent}' cannot override command for '{kind}' harness to '{clean_cmd}'",
                    details={"caller": caller_agent, "kind": kind, "command": clean_cmd},
                )
        return clean_cmd

    def _resolve_harness_scopes(self, caller_agent: str, requested_scopes: Any) -> list[str]:
        if caller_agent != "root":
            scopes = [
                cap
                for cap in NON_ROOT_MINIMAL_HARNESS_SCOPES
                if self.policy.has_capability(caller_agent, cap)
            ]
            if not scopes:
                raise PolicyDeniedError(
                    f"Agent '{caller_agent}' lacks capabilities to mint a harness token",
                    details={"caller": caller_agent},
                )
            return scopes

        if isinstance(requested_scopes, list) and requested_scopes:
            clean_scopes = [str(s).strip() for s in requested_scopes if str(s).strip()]
            for s in clean_scopes:
                if s == "*" or s == "agent.impersonate" or fnmatch.fnmatchcase("agent.impersonate", s):
                    raise PolicyDeniedError(
                        f"Harness scope '{s}' is forbidden",
                        details={"scope": s},
                    )
            if clean_scopes:
                return clean_scopes
        return list(DEFAULT_HARNESS_SCOPES)

    def _assert_harness_access(self, row: Any, caller_agent: str) -> None:
        if caller_agent == "root":
            return
        meta = json.loads(row["meta_json"]) if row["meta_json"] else {}
        if str(row["agent_id"]) == caller_agent or str(meta.get("created_by") or "") == caller_agent:
            return
        raise PolicyDeniedError(
            f"Agent '{caller_agent}' is not authorized to operate on harness '{row['harness_id']}'",
            details={"caller": caller_agent, "harness_id": str(row["harness_id"])},
        )

    def _ensure_harness_agent(self, harness_id: str, name: str, kind: str) -> None:
        try:
            rec = self.agents.get(harness_id)
            role_str = str(rec.role or "")
            if role_str != "harness" and not role_str.startswith("harness:"):
                raise ConflictError(
                    f"Agent '{harness_id}' already exists and is not a harness-owned agent (role='{role_str}')",
                    details={"harness_id": harness_id, "role": role_str},
                )
            if rec.status != "active":
                self.agents.set_status(harness_id, "active")
        except NotFoundError:
            self.agents.register(
                agent_id=harness_id,
                name=name,
                role=f"harness:{kind}",
                metadata={"harness_id": harness_id, "harness_kind": kind},
            )

    def _row_to_dict(self, row: Any, *, refresh_live: bool = True) -> dict[str, Any]:
        harness_id = str(row["harness_id"])
        status = str(row["status"])
        pid = int(row["pid"]) if row["pid"] is not None else None

        if refresh_live and status == "running":
            alive = False
            exit_code: Optional[int] = None
            with self._lock:
                proc = self._processes.get(harness_id)
                if proc is not None:
                    rc = proc.poll()
                    if rc is None:
                        alive = True
                    else:
                        exit_code = rc
                        self._processes.pop(harness_id, None)
                        fh = self._log_handles.pop(harness_id, None)
                        if fh is not None:
                            try:
                                fh.close()
                            except Exception:
                                pass
            if not alive and proc is None and pid is not None:
                alive = _is_pid_running(pid)
            if not alive:
                status = "stopped" if (exit_code is None or exit_code == 0) else "failed"
                pid = None
                now = utc_now_iso()
                with self.store.transaction(immediate=True) as conn:
                    conn.execute(
                        "UPDATE harnesses SET status = ?, pid = NULL, updated_at = ? WHERE harness_id = ?",
                        (status, now, harness_id),
                    )

        args = json.loads(row["args_json"]) if row["args_json"] else []
        meta = json.loads(row["meta_json"]) if row["meta_json"] else {}
        # Never leak any secret/token/password/authorization fields in harness metadata
        safe_meta = _redact_sensitive_meta(meta)
        return {
            "harness_id": harness_id,
            "kind": str(row["kind"]),
            "name": str(row["name"]),
            "agent_id": str(row["agent_id"]),
            "command": row["command"],
            "args": args,
            "workdir": row["workdir"],
            "config_dir": row["config_dir"],
            "model_spec": row["model_spec"],
            "gateway_url": row["gateway_url"],
            "status": status,
            "pid": pid,
            "log_path": str(self._log_path_for(harness_id)),
            "meta": safe_meta,
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _fetch_row(self, harness_id: str) -> Any:
        row = self.store.fetchone(
            "SELECT * FROM harnesses WHERE harness_id = ?",
            (harness_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Harness '{harness_id}' not found",
                details={"harness_id": harness_id},
            )
        return row

    def _build_profile(
        self,
        *,
        harness_id: str,
        kind: str,
        name: str,
        agent_id: str,
        command: Optional[str],
        args: list[str],
        workdir: Optional[str],
        config_dir: Path,
        model_spec: Optional[str],
        gateway_url: str,
        agent_token: str,
        meta: dict[str, Any],
    ) -> HarnessProfile:
        return HarnessProfile(
            harness_id=harness_id,
            kind=kind,
            name=name,
            agent_id=agent_id,
            command=command,
            args=list(args),
            workdir=workdir,
            config_dir=config_dir,
            model_spec=model_spec,
            gateway_url=gateway_url,
            agent_token=agent_token,
            mcp_url=self._resolve_mcp_url(gateway_url, meta),
            aios_home=str(self.config.home_dir),
            meta=dict(meta),
        )

    def _read_or_mint_token(self, config_dir: Path, agent_id: str, scopes: Optional[list[str]] = None) -> tuple[str, Optional[str]]:
        env_map = read_env_file(config_dir / ".env")
        existing_tok = env_map.get("AIOS_AGENT_TOKEN", "").strip()
        if existing_tok.startswith("aios_ag_"):
            try:
                verified = self.auth.verify_token(existing_tok)
                if verified.get("agent_id") == agent_id:
                    return existing_tok, str(verified.get("token_id"))
            except PolicyDeniedError:
                pass
        tok_info = self.auth.issue_token(
            agent_id=agent_id,
            scopes=scopes or list(DEFAULT_HARNESS_SCOPES),
        )
        return str(tok_info["token"]), str(tok_info["token_id"])

    def detect_all(self) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for kind in ("hermes", "openclaw", "claude_code", "codex", "aider", "generic"):
            results.append(self._adapters[kind].detect())
        return {"harnesses": results}

    def add_harness(
        self,
        harness_id: str,
        kind: str,
        name: Optional[str] = None,
        command: Optional[str] = None,
        args: Optional[list[str]] = None,
        workdir: Optional[str] = None,
        config_dir: Optional[str | Path] = None,
        model_spec: Optional[str] = None,
        gateway_url: Optional[str] = None,
        meta: Optional[dict[str, Any]] = None,
        caller_agent: str = "root",
        allow_external_config_dir: bool = False,
    ) -> dict[str, Any]:
        clean_id = self._validate_harness_id(harness_id)
        adapter = self._get_adapter(kind)
        clean_kind = adapter.kind

        existing = self.store.fetchone(
            "SELECT 1 FROM harnesses WHERE harness_id = ?",
            (clean_id,),
        )
        if existing is not None:
            raise ConflictError(
                f"Harness '{clean_id}' already exists",
                details={"harness_id": clean_id},
            )

        self.config.ensure_dirs()
        eff_name = (name or clean_id).strip() or clean_id
        eff_args = [str(a) for a in (args or [])]
        eff_command = self._validate_command(clean_kind, command, caller_agent)
        eff_workdir = str(self.policy.check_path(caller_agent, workdir)) if workdir else None
        eff_config_dir = self._validate_config_dir(
            clean_id,
            config_dir,
            caller_agent=caller_agent,
            allow_external_config_dir=allow_external_config_dir,
        )
        eff_gateway = self._validate_url(self._resolve_gateway_url(gateway_url), "gateway_url", caller_agent)
        eff_meta = dict(meta or {})
        if eff_meta.get("mcp_url"):
            eff_meta["mcp_url"] = self._validate_url(str(eff_meta["mcp_url"]), "mcp_url", caller_agent)

        scopes = self._resolve_harness_scopes(caller_agent, eff_meta.get("scopes"))
        eff_meta["scopes"] = scopes
        eff_meta["created_by"] = caller_agent

        self._ensure_harness_agent(clean_id, eff_name, clean_kind)

        token_info = self.auth.issue_token(agent_id=clean_id, scopes=scopes)
        raw_token = str(token_info["token"])
        eff_meta["token_id"] = str(token_info["token_id"])

        profile = self._build_profile(
            harness_id=clean_id,
            kind=clean_kind,
            name=eff_name,
            agent_id=clean_id,
            command=eff_command,
            args=eff_args,
            workdir=eff_workdir,
            config_dir=eff_config_dir,
            model_spec=model_spec,
            gateway_url=eff_gateway,
            agent_token=raw_token,
            meta=eff_meta,
        )
        gen_result = adapter.generate_config(profile)
        eff_meta["config_files"] = gen_result.get("files", [])

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO harnesses (
                    harness_id, kind, name, agent_id, command, args_json, workdir,
                    config_dir, model_spec, gateway_url, status, pid, meta_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_id,
                    clean_kind,
                    eff_name,
                    clean_id,
                    eff_command,
                    json.dumps(eff_args),
                    eff_workdir,
                    str(eff_config_dir),
                    model_spec,
                    eff_gateway,
                    "configured",
                    None,
                    json.dumps(eff_meta),
                    now,
                    now,
                ),
            )

        self._emit_event(
            "harness.added",
            {"harness_id": clean_id, "kind": clean_kind, "agent_id": clean_id, "config_dir": str(eff_config_dir)},
            agent_id=caller_agent,
        )
        out = self.get_harness(clean_id)
        out["generated"] = gen_result
        return out

    def configure_harness(
        self,
        harness_id: str,
        model_spec: Optional[str] = None,
        gateway_url: Optional[str] = None,
        args: Optional[list[str]] = None,
        workdir: Optional[str] = None,
        command: Optional[str] = None,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_row(harness_id)
        self._assert_harness_access(row, caller_agent)
        adapter = self._get_adapter(str(row["kind"]))
        cur_args = json.loads(row["args_json"]) if row["args_json"] else []
        cur_meta = json.loads(row["meta_json"]) if row["meta_json"] else {}

        eff_model = model_spec if model_spec is not None else row["model_spec"]
        eff_gateway = (
            self._validate_url(self._resolve_gateway_url(gateway_url), "gateway_url", caller_agent)
            if gateway_url is not None
            else str(row["gateway_url"] or self._resolve_gateway_url(None))
        )
        eff_args = [str(a) for a in args] if args is not None else cur_args
        eff_workdir = (
            str(self.policy.check_path(caller_agent, workdir))
            if workdir is not None
            else row["workdir"]
        )
        eff_command = (
            self._validate_command(adapter.kind, command, caller_agent)
            if command is not None
            else row["command"]
        )
        config_dir = Path(str(row["config_dir"]))
        agent_id = str(row["agent_id"])

        raw_token, token_id = self._read_or_mint_token(
            config_dir,
            agent_id,
            scopes=cur_meta.get("scopes") if isinstance(cur_meta.get("scopes"), list) else None,
        )
        if token_id:
            cur_meta["token_id"] = token_id

        profile = self._build_profile(
            harness_id=harness_id,
            kind=adapter.kind,
            name=str(row["name"]),
            agent_id=agent_id,
            command=eff_command,
            args=eff_args,
            workdir=eff_workdir,
            config_dir=config_dir,
            model_spec=eff_model,
            gateway_url=eff_gateway,
            agent_token=raw_token,
            meta=cur_meta,
        )
        gen_result = adapter.generate_config(profile)
        cur_meta["config_files"] = gen_result.get("files", [])

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                UPDATE harnesses
                SET command = ?, args_json = ?, workdir = ?, model_spec = ?,
                    gateway_url = ?, meta_json = ?, updated_at = ?
                WHERE harness_id = ?
                """,
                (
                    eff_command,
                    json.dumps(eff_args),
                    eff_workdir,
                    eff_model,
                    eff_gateway,
                    json.dumps(cur_meta),
                    now,
                    harness_id,
                ),
            )

        out = self.get_harness(harness_id)
        out["generated"] = gen_result
        return out

    def start_harness(
        self,
        harness_id: str,
        task_prompt: Optional[str] = None,
        timeout_s: Optional[float] = None,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_row(harness_id)
        self._assert_harness_access(row, caller_agent)
        adapter = self._get_adapter(str(row["kind"]))
        agent_id = str(row["agent_id"])
        config_dir = Path(str(row["config_dir"]))
        args = json.loads(row["args_json"]) if row["args_json"] else []
        meta = json.loads(row["meta_json"]) if row["meta_json"] else {}

        with self._lock:
            existing_proc = self._processes.get(harness_id)
            if existing_proc is not None and existing_proc.poll() is None:
                raise ConflictError(
                    f"Harness '{harness_id}' is already running (pid={existing_proc.pid})",
                    details={"harness_id": harness_id, "pid": existing_proc.pid},
                )

        self._ensure_harness_agent(agent_id, str(row["name"]), adapter.kind)
        raw_token, token_id = self._read_or_mint_token(
            config_dir,
            agent_id,
            scopes=meta.get("scopes") if isinstance(meta.get("scopes"), list) else None,
        )
        if token_id and meta.get("token_id") != token_id:
            meta["token_id"] = token_id

        eff_gateway = str(row["gateway_url"] or self._resolve_gateway_url(None))
        profile = self._build_profile(
            harness_id=harness_id,
            kind=adapter.kind,
            name=str(row["name"]),
            agent_id=agent_id,
            command=row["command"],
            args=args,
            workdir=row["workdir"],
            config_dir=config_dir,
            model_spec=row["model_spec"],
            gateway_url=eff_gateway,
            agent_token=raw_token,
            meta=meta,
        )
        # Ensure .env exists with current token before launching
        if not (config_dir / ".env").exists():
            adapter.generate_config(profile)

        launch = adapter.build_launch_spec(profile, task_prompt=task_prompt)

        self.config.ensure_dirs()
        log_path = self._log_path_for(harness_id)
        log_fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.chmod(log_path, 0o600)
        except OSError:
            pass
        log_fh = os.fdopen(log_fd, "a", encoding="utf-8")
        try:
            proc = subprocess.Popen(
                launch.cmd,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=log_fh,
                cwd=launch.cwd,
                env=launch.env,
                start_new_session=True,
                close_fds=True,
            )
        except Exception:
            log_fh.close()
            raise

        with self._lock:
            old_fh = self._log_handles.pop(harness_id, None)
            if old_fh is not None:
                try:
                    old_fh.close()
                except Exception:
                    pass
            self._processes[harness_id] = proc
            self._log_handles[harness_id] = log_fh

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE harnesses SET status = ?, pid = ?, meta_json = ?, updated_at = ? WHERE harness_id = ?",
                ("running", proc.pid, json.dumps(meta), now, harness_id),
            )

        self._emit_event(
            "harness.started",
            {"harness_id": harness_id, "agent_id": agent_id, "pid": proc.pid, "log_path": str(log_path)},
            agent_id=agent_id,
        )

        exit_code: Optional[int] = None
        timed_out = False
        if timeout_s is not None and timeout_s > 0:
            try:
                exit_code = proc.wait(timeout=float(timeout_s))
                with self._lock:
                    self._processes.pop(harness_id, None)
                    fh = self._log_handles.pop(harness_id, None)
                    if fh is not None:
                        try:
                            fh.flush()
                            fh.close()
                        except Exception:
                            pass
                final_status = "stopped" if exit_code == 0 else "failed"
                with self.store.transaction(immediate=True) as conn:
                    conn.execute(
                        "UPDATE harnesses SET status = ?, pid = NULL, updated_at = ? WHERE harness_id = ?",
                        (final_status, utc_now_iso(), harness_id),
                    )
            except subprocess.TimeoutExpired:
                timed_out = True

        out = self.get_harness(harness_id)
        out["exit_code"] = exit_code
        out["timed_out"] = timed_out
        return out

    def stop_harness(
        self,
        harness_id: str,
        timeout_s: float = 2.0,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_row(harness_id)
        self._assert_harness_access(row, caller_agent)
        pid = int(row["pid"]) if row["pid"] is not None else None

        with self._lock:
            proc = self._processes.pop(harness_id, None)
            fh = self._log_handles.pop(harness_id, None)
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass

        terminated = False
        if proc is not None:
            pid = proc.pid
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=timeout_s)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.0)
                terminated = True
        elif pid is not None and _is_pid_running(pid):
            try:
                os.kill(pid, signal.SIGTERM)
                deadline = time.monotonic() + timeout_s
                while time.monotonic() < deadline and _is_pid_running(pid):
                    time.sleep(0.05)
                if _is_pid_running(pid):
                    os.kill(pid, signal.SIGKILL)
                terminated = True
            except ProcessLookupError:
                pass

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE harnesses SET status = ?, pid = NULL, updated_at = ? WHERE harness_id = ?",
                ("stopped", now, harness_id),
            )

        self._emit_event(
            "harness.stopped",
            {"harness_id": harness_id, "pid": pid, "terminated": terminated},
            agent_id=str(row["agent_id"]),
        )
        out = self.get_harness(harness_id)
        out["terminated"] = terminated
        return out

    def get_logs(
        self,
        harness_id: str,
        tail: int = 100,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_row(harness_id)
        self._assert_harness_access(row, caller_agent)
        log_path = self._log_path_for(harness_id)
        safe_tail = max(1, min(int(tail), 5000))
        if not log_path.exists():
            return {"harness_id": harness_id, "log_path": str(log_path), "lines": [], "text": ""}
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            lines = list(deque((_redact_log_line(line.rstrip("\n")) for line in fh), maxlen=safe_tail))
        return {
            "harness_id": harness_id,
            "log_path": str(log_path),
            "lines": lines,
            "text": "\n".join(lines),
        }

    def get_harness(self, harness_id: str) -> dict[str, Any]:
        row = self._fetch_row(harness_id)
        return self._row_to_dict(row, refresh_live=True)

    def list_harnesses(self, agent_id: Optional[str] = None) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            "SELECT * FROM harnesses ORDER BY created_at ASC, harness_id ASC"
        )
        if agent_id is not None:
            filtered: list[Any] = []
            for row in rows:
                if str(row["agent_id"]) == agent_id:
                    filtered.append(row)
                    continue
                meta = json.loads(row["meta_json"]) if row["meta_json"] else {}
                if str(meta.get("created_by") or "") == agent_id:
                    filtered.append(row)
            rows = filtered
        return [self._row_to_dict(row, refresh_live=True) for row in rows]

    def remove_harness(self, harness_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_row(harness_id)
        self._assert_harness_access(row, caller_agent)
        try:
            self.stop_harness(harness_id, timeout_s=1.0, caller_agent=caller_agent)
        except Exception:
            pass

        agent_id = str(row["agent_id"])
        meta = json.loads(row["meta_json"]) if row["meta_json"] else {}
        token_id = meta.get("token_id")
        if isinstance(token_id, str) and token_id:
            try:
                self.auth.revoke_token(token_id)
            except Exception:
                pass

        with self.store.transaction(immediate=True) as conn:
            conn.execute("DELETE FROM harnesses WHERE harness_id = ?", (harness_id,))

        self._emit_event(
            "harness.removed",
            {"harness_id": harness_id, "agent_id": agent_id},
            agent_id=caller_agent,
        )
        return {"removed": True, "harness_id": harness_id}

    def shutdown_all(self) -> None:
        with self._lock:
            ids = list(self._processes.keys())
        for hid in ids:
            try:
                self.stop_harness(hid, timeout_s=1.0)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Command Registry Integration
# ---------------------------------------------------------------------------

class _EmptyHarnessArgs(BaseModel):
    pass


class HarnessAddArgs(BaseModel):
    harness_id: str = Field(..., min_length=1, description="Unique harness ID.")
    kind: str = Field(..., min_length=1, description="Harness kind: hermes, openclaw, claude_code, codex, aider, generic.")
    name: Optional[str] = Field(default=None, description="Human-readable harness name.")
    command: Optional[str] = Field(default=None, description="Custom executable command.")
    args: list[str] = Field(default_factory=list, description="Default command arguments.")
    workdir: Optional[str] = Field(default=None, description="Working directory for the harness.")
    config_dir: Optional[str] = Field(default=None, description="Directory for generated harness configs.")
    model_spec: Optional[str] = Field(default=None, description="Default model spec (e.g. provider:model).")
    gateway_url: Optional[str] = Field(default=None, description="AIOS OpenAI-compatible gateway URL.")
    meta: dict[str, Any] = Field(default_factory=dict, description="Additional metadata.")


class HarnessConfigureArgs(BaseModel):
    harness_id: str = Field(..., min_length=1, description="Harness ID to configure.")
    model_spec: Optional[str] = Field(default=None, description="Updated model spec.")
    gateway_url: Optional[str] = Field(default=None, description="Updated gateway URL.")
    args: Optional[list[str]] = Field(default=None, description="Updated command arguments.")
    workdir: Optional[str] = Field(default=None, description="Updated working directory.")
    command: Optional[str] = Field(default=None, description="Updated command.")


class HarnessStartArgs(BaseModel):
    harness_id: str = Field(..., min_length=1, description="Harness ID to start.")
    task_prompt: Optional[str] = Field(default=None, description="Optional task prompt to pass to the harness.")
    timeout_s: Optional[float] = Field(default=None, gt=0, description="Optional synchronous wait timeout in seconds.")


class HarnessIdArgs(BaseModel):
    harness_id: str = Field(..., min_length=1, description="Harness ID.")


class HarnessLogsArgs(BaseModel):
    harness_id: str = Field(..., min_length=1, description="Harness ID.")
    tail: int = Field(default=100, ge=1, le=5000, description="Number of trailing log lines to return.")


def _resolve_harnesses(ctx: Any) -> HarnessManager:
    mgr = getattr(ctx, "harnesses", None)
    if mgr is not None:
        return mgr
    return HarnessManager(
        config=ctx.config,
        store=ctx.store,
        agents=ctx.agents,
        auth=ctx.auth,
        policy=ctx.policy,
        supervisor=getattr(ctx, "supervisor", None),
        bus=getattr(ctx, "bus", None),
    )


def register_harness_commands(registry: CommandRegistry) -> None:
    def _caller(ctx: Any) -> str:
        return str(getattr(ctx, "agent_id", "root") or "root")

    def _handle_detect(ctx: Any, args: _EmptyHarnessArgs) -> dict[str, Any]:
        return _resolve_harnesses(ctx).detect_all()

    def _handle_list(ctx: Any, args: _EmptyHarnessArgs) -> dict[str, Any]:
        mgr = _resolve_harnesses(ctx)
        caller = _caller(ctx)
        agent_filter = None if caller == "root" else caller
        return {"harnesses": mgr.list_harnesses(agent_id=agent_filter)}

    def _handle_add(ctx: Any, args: HarnessAddArgs) -> dict[str, Any]:
        return _resolve_harnesses(ctx).add_harness(
            harness_id=args.harness_id,
            kind=args.kind,
            name=args.name,
            command=args.command,
            args=args.args,
            workdir=args.workdir,
            config_dir=args.config_dir,
            model_spec=args.model_spec,
            gateway_url=args.gateway_url,
            meta=args.meta,
            caller_agent=_caller(ctx),
        )

    def _handle_configure(ctx: Any, args: HarnessConfigureArgs) -> dict[str, Any]:
        return _resolve_harnesses(ctx).configure_harness(
            harness_id=args.harness_id,
            model_spec=args.model_spec,
            gateway_url=args.gateway_url,
            args=args.args,
            workdir=args.workdir,
            command=args.command,
            caller_agent=_caller(ctx),
        )

    def _handle_start(ctx: Any, args: HarnessStartArgs) -> dict[str, Any]:
        return _resolve_harnesses(ctx).start_harness(
            harness_id=args.harness_id,
            task_prompt=args.task_prompt,
            timeout_s=args.timeout_s,
            caller_agent=_caller(ctx),
        )

    def _handle_stop(ctx: Any, args: HarnessIdArgs) -> dict[str, Any]:
        return _resolve_harnesses(ctx).stop_harness(args.harness_id, caller_agent=_caller(ctx))

    def _handle_logs(ctx: Any, args: HarnessLogsArgs) -> dict[str, Any]:
        return _resolve_harnesses(ctx).get_logs(args.harness_id, tail=args.tail, caller_agent=_caller(ctx))

    def _handle_rm(ctx: Any, args: HarnessIdArgs) -> dict[str, Any]:
        return _resolve_harnesses(ctx).remove_harness(args.harness_id, caller_agent=_caller(ctx))

    specs = [
        CommandSpec(
            name="harness.detect",
            description="Detect installed external agent harnesses and show install instructions.",
            args_model=_EmptyHarnessArgs,
            required_capability="harness.read",
            read_only=True,
            handler=_handle_detect,
        ),
        CommandSpec(
            name="harness.list",
            description="List configured external agent harnesses.",
            args_model=_EmptyHarnessArgs,
            required_capability="harness.read",
            read_only=True,
            handler=_handle_list,
        ),
        CommandSpec(
            name="harness.add",
            description="Register and configure an external agent harness with a scoped AIOS agent token.",
            args_model=HarnessAddArgs,
            required_capability="harness.write",
            handler=_handle_add,
        ),
        CommandSpec(
            name="harness.configure",
            description="Update harness settings and regenerate its configuration files.",
            args_model=HarnessConfigureArgs,
            required_capability="harness.write",
            handler=_handle_configure,
        ),
        CommandSpec(
            name="harness.start",
            description="Launch a configured external agent harness with scrubbed provider env.",
            args_model=HarnessStartArgs,
            required_capability="harness.write",
            handler=_handle_start,
        ),
        CommandSpec(
            name="harness.stop",
            description="Terminate a running external agent harness.",
            args_model=HarnessIdArgs,
            required_capability="harness.write",
            handler=_handle_stop,
        ),
        CommandSpec(
            name="harness.logs",
            description="Read trailing log lines captured from an external agent harness.",
            args_model=HarnessLogsArgs,
            required_capability="harness.read",
            read_only=True,
            handler=_handle_logs,
        ),
        CommandSpec(
            name="harness.rm",
            description="Stop and remove a registered external agent harness.",
            args_model=HarnessIdArgs,
            required_capability="harness.write",
            handler=_handle_rm,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
