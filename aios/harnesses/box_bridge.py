# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""AIOS Harness-in-the-Box Bridge & Bidirectional Brain Memory Sync.

Connects external agent harnesses (Hermes, OpenClaw, Claude Code, Codex, Generic)
to run inside an isolated AIOS Box (``BoxManager``) talking ONLY to the host
``BoxGatewayServer`` (Unix socket + per-box scoped bearer token) and the AIOS
Brain MCP server.

Security invariants:
- Zero-secret invariant: generated harness configs and env dicts NEVER contain
  real upstream provider API keys, wallet private keys, or daemon root tokens.
- Path confinement: all file writes/reads inside a box workspace are confined
  to ``/work`` via ``safe_resolve_within``.
- Tenant isolation: workspace memory mirrors default to ``agent-<agent_id>``
  and enforce Brain ACLs; Brain exports only export notes readable by ``agent_id``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import quote

from pydantic import BaseModel, Field

from aios.box.backend import validate_box_id
from aios.box.manager import BoxManager
from aios.brain.manager import BrainManager
from aios.brain.parser import parse_markdown, slugify
from aios.brain.vault import validate_space
from aios.core.errors import NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.harnesses.base import (
    RAW_PROVIDER_ENV_KEYS,
    dump_yaml,
    write_secure_env_file,
    write_secure_file,
)
from aios.kernel.fs_sandbox import safe_resolve_within
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore

SUPPORTED_HARNESS_KINDS: tuple[str, ...] = (
    "hermes",
    "openclaw",
    "claude_code",
    "codex",
    "generic",
)

_HARNESS_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_MAX_MIRROR_FILE_BYTES: int = 4 * 1024 * 1024  # 4 MiB safety cap
_SKIP_WALK_DIRS: frozenset[str] = frozenset(
    {".git", ".tmp", ".aios-harness", "__pycache__", "node_modules", ".venv"}
)

# Secret detection patterns for the zero-secret invariant.
# NOTE: Per-box scoped gateway tokens (`aios_box_...`) are explicitly allowed.
_FORBIDDEN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_or_anthropic_api_key", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{12,}")),
    ("google_api_key", re.compile(r"\bAIza[A-Za-z0-9_\-]{16,}")),
    ("github_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("daemon_root_token", re.compile(r"\baios_(?:root|daemon)_[A-Za-z0-9_\-]{6,}")),
    ("wallet_private_key_hex", re.compile(r"\b0x[0-9a-fA-F]{64}\b")),
)

_HOST_SECRET_ENV_KEYS: tuple[str, ...] = (
    *RAW_PROVIDER_ENV_KEYS,
    "AIOS_ROOT_TOKEN",
    "AIOS_WALLET_PRIVATE_KEY",
    "AIOS_WALLET_PASSPHRASE",
)

SENSITIVE_ENV_SUFFIXES: tuple[str, ...] = (
    "_API_KEY",
    "_SECRET",
    "_TOKEN",
    "_PASSPHRASE",
)

_EXCLUDED_SECRET_ENV_KEYS: frozenset[str] = frozenset({"AIOS_BOX_GATEWAY_TOKEN"})

HARNESS_BOX_SYNC_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS harness_box_memory_sync (
    box_id TEXT NOT NULL,
    harness_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    space TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    node_id TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (box_id, harness_id, space, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_harness_box_sync_box
    ON harness_box_memory_sync(box_id, harness_id);
"""


def ensure_harness_box_schema(conn: sqlite3.Connection) -> None:
    """Idempotently create the ``harness_box_memory_sync`` tracking table."""
    for stmt in HARNESS_BOX_SYNC_SCHEMA_SQL.split(";"):
        sql = stmt.strip()
        if sql:
            conn.execute(sql)


def _validate_harness_id(harness_id: str) -> str:
    clean = (harness_id or "").strip()
    if not clean or clean in (".", "..") or "/" in clean or "\\" in clean:
        raise UsageError(
            f"Invalid harness_id '{harness_id}'.",
            details={"harness_id": harness_id},
        )
    if not _HARNESS_ID_RE.match(clean):
        raise UsageError(
            f"Invalid harness_id '{harness_id}': must match ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$",
            details={"harness_id": harness_id},
        )
    return clean


def _normalize_kind(kind: str) -> str:
    clean = (kind or "").strip().lower().replace("-", "_")
    if clean not in SUPPORTED_HARNESS_KINDS:
        raise UsageError(
            f"Unsupported harness kind '{kind}'. Expected one of: {', '.join(SUPPORTED_HARNESS_KINDS)}",
            details={"kind": kind, "supported_kinds": list(SUPPORTED_HARNESS_KINDS)},
        )
    return clean


def _validate_agent_id(agent_id: str) -> str:
    clean = (agent_id or "").strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean or "\x00" in clean:
        raise UsageError(
            f"Invalid agent_id '{agent_id}'.",
            details={"agent_id": agent_id},
        )
    return clean


def _collect_host_secret_values(extra_forbidden: Optional[Iterable[str]] = None) -> list[str]:
    values: list[str] = []
    seen: set[str] = set()
    for key in _HOST_SECRET_ENV_KEYS:
        val = os.environ.get(key, "").strip()
        if len(val) >= 8 and val not in seen:
            seen.add(val)
            values.append(val)
    for key, raw_val in os.environ.items():
        if key in _EXCLUDED_SECRET_ENV_KEYS:
            continue
        upper_key = key.upper()
        if any(upper_key.endswith(suffix) for suffix in SENSITIVE_ENV_SUFFIXES):
            val = raw_val.strip()
            if len(val) >= 8 and val not in seen:
                seen.add(val)
                values.append(val)
    if extra_forbidden:
        for item in extra_forbidden:
            s = str(item or "").strip()
            if len(s) >= 8 and s not in seen:
                seen.add(s)
                values.append(s)
    return values


def scan_for_secrets(
    text: str,
    *,
    forbidden_values: Optional[Iterable[str]] = None,
) -> list[str]:
    """Scan text for forbidden real provider API keys, wallet keys, or daemon root tokens.

    Returns a list of finding labels (empty list means clean).
    """
    findings: list[str] = []
    if not text:
        return findings

    for label, pattern in _FORBIDDEN_SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(label)

    for secret_val in _collect_host_secret_values(forbidden_values):
        if secret_val in text:
            findings.append("host_env_secret_leak")
            break

    return findings


def _assert_zero_secrets(
    payload_text: str,
    context_label: str,
    *,
    forbidden_values: Optional[Iterable[str]] = None,
) -> None:
    findings = scan_for_secrets(payload_text, forbidden_values=forbidden_values)
    if findings:
        raise PolicyDeniedError(
            f"Zero-secret invariant violated in {context_label}: detected {', '.join(sorted(set(findings)))}.",
            details={"context": context_label, "findings": sorted(set(findings))},
        )


def _validate_gateway_token(gateway_token: Optional[str]) -> str:
    raw = (gateway_token or "").strip()
    if not raw:
        raise UsageError(
            "gateway_token is required and must be a per-box scoped token from BoxGatewayServer."
        )
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise UsageError("gateway_token must not contain control characters.")
    _assert_zero_secrets(raw, "gateway_token")
    if not raw.startswith("aios_box_"):
        raise UsageError(
            "gateway_token must be a per-box scoped token prefixed with 'aios_box_'.",
            details={"expected_prefix": "aios_box_"},
        )
    return raw


def _normalize_box_subpath(raw_subpath: Optional[str], *, default: str = ".") -> str:
    if raw_subpath is None:
        return default
    raw = raw_subpath.strip()
    if not raw or raw in (".", "/work", "/work/"):
        return "."
    if "\x00" in raw:
        raise UsageError("Box workspace path must not contain NUL bytes.")
    if raw.startswith("/work/"):
        rel = raw[len("/work/") :]
    elif raw.startswith("/"):
        raise PolicyDeniedError(
            f"Path '{raw_subpath}' is outside the box workspace '/work'.",
            details={"path": raw_subpath},
        )
    else:
        rel = raw
    if ".." in Path(rel).parts:
        raise PolicyDeniedError(
            f"Path '{raw_subpath}' must not contain '..' traversal segments.",
            details={"path": raw_subpath},
        )
    return rel or "."


def _build_gateway_proxy_url(socket_path: str, explicit_url: Optional[str] = None) -> str:
    if explicit_url and explicit_url.strip():
        clean = explicit_url.strip().rstrip("/")
        return clean if clean.endswith("/v1") else f"{clean}/v1"
    encoded_sock = quote(socket_path, safe="")
    return f"http+unix://{encoded_sock}/v1"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class HarnessBoxBridge:
    """Bridge running external harnesses inside AIOS Boxes with Brain MCP & memory sync."""

    def __init__(
        self,
        boxes: BoxManager,
        brain: Optional[BrainManager] = None,
        store: Optional[SQLiteStore] = None,
        bus: Any = None,
    ) -> None:
        self.boxes = boxes
        self.brain = brain
        self.store = store or getattr(boxes, "store", None) or getattr(brain, "store", None)
        self.bus = bus or getattr(boxes, "bus", None)
        self._mem_hash_cache: dict[tuple[str, str, str, str], tuple[str, str]] = {}

        if self.store is not None:
            with self.store.transaction(immediate=True) as conn:
                ensure_harness_box_schema(conn)

    # ------------------------------------------------------------------ helpers
    def _emit_event(self, topic: str, payload: dict[str, Any], agent_id: str = "root") -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, payload=payload, agent_id=agent_id)
            except Exception:
                pass

    def _resolve_box_work_dir(self, box_id: str, caller_agent: str) -> tuple[str, Path, dict[str, Any]]:
        clean_box_id = validate_box_id(box_id)
        box_info = self.boxes.inspect_box(clean_box_id, caller_agent=caller_agent)

        home_dir = Path(self.boxes.config.home_dir).expanduser().resolve()
        box_root = (home_dir / "boxes" / clean_box_id).resolve()

        meta = box_info.get("meta") if isinstance(box_info.get("meta"), dict) else {}
        raw_work = meta.get("work_dir")
        if isinstance(raw_work, str) and raw_work.strip():
            work_dir = safe_resolve_within(box_root, Path(raw_work.strip()))
        else:
            work_dir = safe_resolve_within(box_root, box_root / "work")

        work_dir.mkdir(parents=True, exist_ok=True)
        return clean_box_id, work_dir, box_info

    def _assert_box_agent_alignment(
        self,
        box_info: dict[str, Any],
        clean_agent_id: str,
        eff_caller: str,
        *,
        allow_cross_tenant: bool = False,
    ) -> None:
        box_owner = str(box_info.get("agent_id") or "").strip()
        if eff_caller == "root" and not allow_cross_tenant and box_owner and box_owner != clean_agent_id:
            raise PolicyDeniedError(
                f"Box '{box_info.get('box_id')}' belongs to agent '{box_owner}', not '{clean_agent_id}'. "
                "Pass allow_cross_tenant=True to explicitly override.",
                details={
                    "box_id": box_info.get("box_id"),
                    "box_agent_id": box_owner,
                    "agent_id": clean_agent_id,
                    "caller": eff_caller,
                },
            )

    def _resolve_in_work_dir(self, work_dir: Path, subpath: Optional[str], *, default: str = ".") -> tuple[Path, str]:
        rel = _normalize_box_subpath(subpath, default=default)
        if rel == ".":
            return work_dir.resolve(), "/work"
        resolved = safe_resolve_within(work_dir, Path(rel))
        box_rel = resolved.relative_to(work_dir.resolve()).as_posix()
        return resolved, f"/work/{box_rel}"

    def _get_synced_hash(
        self,
        box_id: str,
        harness_id: str,
        space: str,
        rel_path: str,
    ) -> Optional[tuple[str, str]]:
        key = (box_id, harness_id, space, rel_path)
        if self.store is not None:
            row = self.store.fetchone(
                """
                SELECT content_hash, node_id
                FROM harness_box_memory_sync
                WHERE box_id = ? AND harness_id = ? AND space = ? AND rel_path = ?
                """,
                key,
            )
            if row is not None:
                return str(row["content_hash"]), str(row["node_id"])
            return None
        return self._mem_hash_cache.get(key)

    def _set_synced_hash(
        self,
        box_id: str,
        harness_id: str,
        agent_id: str,
        space: str,
        rel_path: str,
        content_hash: str,
        node_id: str,
    ) -> None:
        key = (box_id, harness_id, space, rel_path)
        self._mem_hash_cache[key] = (content_hash, node_id)
        if self.store is not None:
            now = utc_now_iso()
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO harness_box_memory_sync (
                        box_id, harness_id, agent_id, space, rel_path,
                        content_hash, node_id, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(box_id, harness_id, space, rel_path) DO UPDATE SET
                        agent_id = excluded.agent_id,
                        content_hash = excluded.content_hash,
                        node_id = excluded.node_id,
                        updated_at = excluded.updated_at
                    """,
                    (box_id, harness_id, agent_id, space, rel_path, content_hash, node_id, now),
                )

    def _brain_node_exists(self, node_id: str) -> bool:
        if self.brain is None:
            return False
        row = self.brain.store.fetchone(
            "SELECT 1 FROM brain_nodes WHERE node_id = ?",
            (node_id,),
        )
        return row is not None

    # ------------------------------------------------------- harness box prep
    def prepare_harness_box(
        self,
        harness_id: str,
        kind: str,
        agent_id: str,
        box_id: str,
        model_spec: Optional[str] = None,
        gateway_socket_path: Optional[str | Path] = None,
        gateway_token: Optional[str] = None,
        *,
        gateway_url: Optional[str] = None,
        brain_mcp_command: Optional[str] = None,
        brain_mcp_args: Optional[list[str]] = None,
        caller_agent: Optional[str] = None,
        allow_cross_tenant: bool = False,
    ) -> dict[str, Any]:
        """Generate sanitized harness configs inside ``/work/.aios-harness/<harness_id>/``.

        Enforces the zero-secret invariant: configs point LLM calls exclusively to
        the host ``BoxGatewayServer`` Unix socket proxy and MCP calls to the AIOS
        Brain MCP server, using only the per-box scoped ``gateway_token``.
        """
        clean_harness_id = _validate_harness_id(harness_id)
        clean_kind = _normalize_kind(kind)
        clean_agent_id = _validate_agent_id(agent_id)
        eff_caller = _validate_agent_id(caller_agent) if caller_agent else clean_agent_id

        if eff_caller != "root" and eff_caller != clean_agent_id:
            raise PolicyDeniedError(
                f"Agent '{eff_caller}' cannot prepare a harness box for agent '{clean_agent_id}'.",
                details={"caller": eff_caller, "agent_id": clean_agent_id},
            )

        clean_box_id, work_dir, _box_info = self._resolve_box_work_dir(box_id, caller_agent=eff_caller)
        self._assert_box_agent_alignment(
            _box_info,
            clean_agent_id,
            eff_caller,
            allow_cross_tenant=allow_cross_tenant,
        )
        clean_token = _validate_gateway_token(gateway_token)

        if gateway_socket_path is None or not str(gateway_socket_path).strip():
            default_sock = (
                Path(self.boxes.config.home_dir).expanduser().resolve()
                / "boxes"
                / clean_box_id
                / "gateway.sock"
            )
            socket_str = str(default_sock)
        else:
            socket_str = str(gateway_socket_path).strip()
            if "\x00" in socket_str or "\n" in socket_str:
                raise UsageError("gateway_socket_path must not contain control characters.")

        eff_model = (model_spec or "default").strip() or "default"
        proxy_url = _build_gateway_proxy_url(socket_str, explicit_url=gateway_url)
        mcp_cmd = (brain_mcp_command or sys.executable).strip()
        mcp_argv = (
            [str(a) for a in brain_mcp_args]
            if brain_mcp_args is not None
            else ["-m", "aios", "brain", "mcp", "--agent", clean_agent_id]
        )

        harness_dir, box_harness_dir = self._resolve_in_work_dir(
            work_dir, f".aios-harness/{clean_harness_id}"
        )
        harness_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(harness_dir, 0o700)
        except OSError:
            pass

        brain_mcp_env: dict[str, str] = {
            "AIOS_AGENT_ID": clean_agent_id,
            "AIOS_BOX_ID": clean_box_id,
            "AIOS_BOX_GATEWAY_SOCKET": socket_str,
            "AIOS_BOX_GATEWAY_TOKEN": clean_token,
        }
        brain_mcp_entry: dict[str, Any] = {
            "command": mcp_cmd,
            "args": mcp_argv,
            "transport": "stdio",
            "env": brain_mcp_env,
        }

        # Common box-scoped environment variables (zero raw provider keys or root tokens).
        env_vars: dict[str, str] = {
            "OPENAI_BASE_URL": proxy_url,
            "OPENAI_API_KEY": clean_token,
            "AIOS_BOX_GATEWAY_SOCKET": socket_str,
            "AIOS_BOX_GATEWAY_URL": proxy_url,
            "AIOS_BOX_GATEWAY_TOKEN": clean_token,
            "AIOS_BOX_ID": clean_box_id,
            "AIOS_AGENT_ID": clean_agent_id,
            "AIOS_HARNESS_ID": clean_harness_id,
            "AIOS_HARNESS_KIND": clean_kind,
            "AIOS_HARNESS_CONFIG_DIR": box_harness_dir,
            "AIOS_MODEL": eff_model,
        }

        files_to_write: list[tuple[Path, str, str]] = []  # (host_path, box_path, content)

        if clean_kind == "hermes":
            hermes_dir = safe_resolve_within(harness_dir, harness_dir / ".hermes")
            cfg_path = safe_resolve_within(harness_dir, hermes_dir / "config.yaml")
            box_cfg_path = f"{box_harness_dir}/.hermes/config.yaml"
            hermes_cfg: dict[str, Any] = {
                "provider": "custom",
                "model": eff_model,
                "base_url": proxy_url,
                "api_key_env": "AIOS_BOX_GATEWAY_TOKEN",
                "gateway_socket": socket_str,
                "mcp_servers": {
                    "aios-brain": brain_mcp_entry,
                },
            }
            files_to_write.append((cfg_path, box_cfg_path, dump_yaml(hermes_cfg) + "\n"))
            env_vars["HERMES_HOME"] = f"{box_harness_dir}/.hermes"

        elif clean_kind == "openclaw":
            oc_dir = safe_resolve_within(harness_dir, harness_dir / ".openclaw")
            cfg_path = safe_resolve_within(harness_dir, oc_dir / "openclaw.json")
            box_cfg_path = f"{box_harness_dir}/.openclaw/openclaw.json"
            oc_cfg: dict[str, Any] = {
                "models": {
                    "default": eff_model,
                    "customProviders": {
                        "aios-box": {
                            "baseUrl": proxy_url,
                            "apiKeyEnv": "AIOS_BOX_GATEWAY_TOKEN",
                            "socketPath": socket_str,
                        }
                    },
                },
                "mcpServers": {
                    "aios-brain": brain_mcp_entry,
                },
            }
            files_to_write.append((cfg_path, box_cfg_path, json.dumps(oc_cfg, indent=2) + "\n"))
            env_vars["OPENCLAW_CONFIG_DIR"] = f"{box_harness_dir}/.openclaw"

        elif clean_kind == "claude_code":
            cfg_path = safe_resolve_within(harness_dir, harness_dir / ".claude.json")
            box_cfg_path = f"{box_harness_dir}/.claude.json"
            claude_cfg: dict[str, Any] = {
                "model": eff_model,
                "apiBaseUrl": proxy_url,
                "gatewaySocket": socket_str,
                "mcpServers": {
                    "aios-brain": brain_mcp_entry,
                },
            }
            files_to_write.append((cfg_path, box_cfg_path, json.dumps(claude_cfg, indent=2) + "\n"))
            env_vars["CLAUDE_CONFIG_DIR"] = box_harness_dir
            env_vars["ANTHROPIC_BASE_URL"] = proxy_url
            env_vars["ANTHROPIC_API_KEY"] = clean_token
            env_vars["AIOS_MCP_CONFIG"] = box_cfg_path

        elif clean_kind == "codex":
            codex_dir = safe_resolve_within(harness_dir, harness_dir / ".codex")
            cfg_path = safe_resolve_within(harness_dir, codex_dir / "config.toml")
            box_cfg_path = f"{box_harness_dir}/.codex/config.toml"
            toml_lines = [
                f"model = {json.dumps(eff_model)}",
                'model_provider = "aios-box"',
                "",
                "[model_providers.aios-box]",
                'name = "AIOS Box Gateway"',
                f"base_url = {json.dumps(proxy_url)}",
                'env_key = "AIOS_BOX_GATEWAY_TOKEN"',
                f"socket_path = {json.dumps(socket_str)}",
                "",
                "[mcp_servers.aios-brain]",
                f"command = {json.dumps(mcp_cmd)}",
                f"args = {json.dumps(mcp_argv)}",
                "",
                "[mcp_servers.aios-brain.env]",
                f"AIOS_AGENT_ID = {json.dumps(clean_agent_id)}",
                f"AIOS_BOX_ID = {json.dumps(clean_box_id)}",
                f"AIOS_BOX_GATEWAY_SOCKET = {json.dumps(socket_str)}",
                f"AIOS_BOX_GATEWAY_TOKEN = {json.dumps(clean_token)}",
                "",
            ]
            files_to_write.append((cfg_path, box_cfg_path, "\n".join(toml_lines)))
            env_vars["CODEX_HOME"] = f"{box_harness_dir}/.codex"

        else:  # generic
            cfg_path = safe_resolve_within(harness_dir, harness_dir / "mcp_config.json")
            box_cfg_path = f"{box_harness_dir}/mcp_config.json"
            generic_cfg: dict[str, Any] = {
                "model": eff_model,
                "gateway": {
                    "base_url": proxy_url,
                    "socket_path": socket_str,
                    "token_env": "AIOS_BOX_GATEWAY_TOKEN",
                },
                "mcpServers": {
                    "aios-brain": brain_mcp_entry,
                },
            }
            files_to_write.append((cfg_path, box_cfg_path, json.dumps(generic_cfg, indent=2) + "\n"))
            env_vars["AIOS_MCP_CONFIG"] = box_cfg_path

        # Enforce zero-secret invariant on all generated content and env vars BEFORE writing.
        for _host_p, box_p, content in files_to_write:
            _assert_zero_secrets(content, f"config file {box_p}")
        for k, v in env_vars.items():
            _assert_zero_secrets(f"{k}={v}", f"env var {k}")

        written_host_paths: list[str] = []
        written_box_paths: list[str] = []
        for host_p, box_p, content in files_to_write:
            write_secure_file(host_p, content, mode=0o600)
            written_host_paths.append(str(host_p))
            written_box_paths.append(box_p)

        env_path = safe_resolve_within(harness_dir, harness_dir / ".env")
        box_env_path = f"{box_harness_dir}/.env"
        write_secure_env_file(env_path, env_vars)
        written_host_paths.append(str(env_path))
        written_box_paths.append(box_env_path)

        primary_host_path = written_host_paths[0]
        primary_box_path = written_box_paths[0]

        self._emit_event(
            "harness.box.prepared",
            {
                "harness_id": clean_harness_id,
                "kind": clean_kind,
                "agent_id": clean_agent_id,
                "box_id": clean_box_id,
                "box_config_path": primary_box_path,
            },
            agent_id=eff_caller,
        )

        return {
            "harness_id": clean_harness_id,
            "kind": clean_kind,
            "agent_id": clean_agent_id,
            "box_id": clean_box_id,
            "model_spec": eff_model,
            "gateway_socket_path": socket_str,
            "gateway_url": proxy_url,
            "config_dir": str(harness_dir),
            "box_config_dir": box_harness_dir,
            "config_path": primary_host_path,
            "box_config_path": primary_box_path,
            "env_path": str(env_path),
            "box_env_path": box_env_path,
            "files": written_host_paths,
            "box_files": written_box_paths,
            "env": env_vars,
        }

    # ------------------------------------------- workspace -> Brain memory sync
    def mirror_workspace_to_brain(
        self,
        agent_id: str,
        box_id: str,
        harness_id: str,
        workspace_subdir: str = ".",
        space: Optional[str] = None,
        *,
        caller_agent: Optional[str] = None,
        allow_cross_tenant: bool = False,
    ) -> dict[str, Any]:
        """Mirror Markdown files from a box workspace subdir into the Brain vault.

        Defaults to the tenant-private space ``f"agent-{agent_id}"`` so agent
        memories never leak across tenants. Tracks SHA-256 content hashes so
        unchanged files are skipped on subsequent syncs.
        """
        if self.brain is None:
            raise UsageError("BrainManager is not configured on HarnessBoxBridge.")

        clean_agent_id = _validate_agent_id(agent_id)
        clean_harness_id = _validate_harness_id(harness_id)
        eff_caller = _validate_agent_id(caller_agent) if caller_agent else clean_agent_id

        if eff_caller != "root" and eff_caller != clean_agent_id:
            raise PolicyDeniedError(
                f"Agent '{eff_caller}' cannot mirror workspace memory for agent '{clean_agent_id}'.",
                details={"caller": eff_caller, "agent_id": clean_agent_id},
            )

        clean_box_id, work_dir, _box_info = self._resolve_box_work_dir(box_id, caller_agent=eff_caller)
        self._assert_box_agent_alignment(
            _box_info,
            clean_agent_id,
            eff_caller,
            allow_cross_tenant=allow_cross_tenant,
        )
        target_space = (
            validate_space(space)
            if space is not None and str(space).strip()
            else validate_space(f"agent-{clean_agent_id}")
        )

        # Enforce Brain write ACL for both caller and target agent (never leak across tenants).
        self.brain.assert_access(target_space, eff_caller, required="write")
        self.brain.assert_access(target_space, clean_agent_id, required="write")

        source_path, box_source_path = self._resolve_in_work_dir(work_dir, workspace_subdir, default=".")

        work_resolved = work_dir.resolve()
        md_files: list[tuple[str, Path]] = []
        if source_path.is_file():
            raw_rel = _normalize_box_subpath(workspace_subdir, default=".")
            raw_source = work_resolved / raw_rel if raw_rel != "." else work_resolved
            if not raw_source.is_symlink() and source_path.suffix.lower() == ".md":
                rel_parts = source_path.relative_to(work_resolved).parts
                if not any(part in _SKIP_WALK_DIRS for part in rel_parts):
                    rel_posix = source_path.relative_to(work_resolved).as_posix()
                    md_files.append((rel_posix, source_path))
        elif source_path.is_dir():
            for root, dirs, files in os.walk(source_path, followlinks=False):
                # Prune internal/ignored directories deterministically
                dirs[:] = sorted(d for d in dirs if d not in _SKIP_WALK_DIRS)
                root_path = Path(root)
                for fname in sorted(files):
                    if not fname.lower().endswith(".md"):
                        continue
                    fpath = root_path / fname
                    if fpath.is_symlink():
                        continue
                    try:
                        resolved_file = safe_resolve_within(work_resolved, fpath)
                    except PolicyDeniedError:
                        # Skip any symlink attempting to escape the box workspace
                        continue
                    if not resolved_file.is_file():
                        continue
                    if resolved_file.suffix.lower() != ".md":
                        continue
                    rel_parts = resolved_file.relative_to(work_resolved).parts
                    if any(part in _SKIP_WALK_DIRS for part in rel_parts):
                        continue
                    rel_posix = resolved_file.relative_to(work_resolved).as_posix()
                    md_files.append((rel_posix, resolved_file))

        md_files.sort(key=lambda item: item[0])

        mirrored = 0
        skipped = 0
        mirrored_files: list[str] = []
        skipped_files: list[str] = []
        node_ids: list[str] = []

        for rel_posix, fpath in md_files:
            try:
                st = fpath.stat()
            except OSError:
                continue
            if st.st_size > _MAX_MIRROR_FILE_BYTES:
                continue
            try:
                raw_text = fpath.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue

            file_hash = _sha256_text(raw_text)
            prev = self._get_synced_hash(clean_box_id, clean_harness_id, target_space, rel_posix)
            if prev is not None and prev[0] == file_hash and self._brain_node_exists(prev[1]):
                skipped += 1
                skipped_files.append(rel_posix)
                node_ids.append(prev[1])
                continue

            parsed = parse_markdown(raw_text, filename_stem=fpath.stem)
            rel_no_ext = rel_posix[:-3] if rel_posix.lower().endswith(".md") else rel_posix
            note_slug = slugify(f"{clean_harness_id}-{rel_no_ext}")
            tags = sorted(set(parsed.tags) | {"harness", clean_harness_id, f"box-{clean_box_id}"})
            props: dict[str, Any] = {
                "source_harness_id": clean_harness_id,
                "source_box_id": clean_box_id,
                "source_rel_path": rel_posix,
                "source_content_hash": file_hash,
            }

            note = self.brain.write_note(
                title=parsed.title,
                body=parsed.body,
                space=target_space,
                kind="harness_memory",
                slug=note_slug,
                tags=tags,
                props=props,
                agent_id=clean_agent_id,
            )
            nid = str(note["node_id"])
            self._set_synced_hash(
                clean_box_id,
                clean_harness_id,
                clean_agent_id,
                target_space,
                rel_posix,
                file_hash,
                nid,
            )
            mirrored += 1
            mirrored_files.append(rel_posix)
            node_ids.append(nid)

        self._emit_event(
            "harness.box.memory_synced",
            {
                "box_id": clean_box_id,
                "harness_id": clean_harness_id,
                "agent_id": clean_agent_id,
                "space": target_space,
                "mirrored": mirrored,
                "skipped": skipped,
            },
            agent_id=eff_caller,
        )

        return {
            "box_id": clean_box_id,
            "harness_id": clean_harness_id,
            "agent_id": clean_agent_id,
            "space": target_space,
            "workspace_subdir": workspace_subdir,
            "box_source_path": box_source_path,
            "mirrored": mirrored,
            "skipped": skipped,
            "mirrored_files": mirrored_files,
            "skipped_files": skipped_files,
            "node_ids": node_ids,
        }

    # ------------------------------------------- Brain -> workspace export (RO)
    def sync_brain_to_workspace(
        self,
        agent_id: str,
        box_id: str,
        harness_id: str,
        target_subdir: str = "brain-ref",
        space: Optional[str] = None,
        *,
        limit: int = 200,
        caller_agent: Optional[str] = None,
        allow_cross_tenant: bool = False,
    ) -> dict[str, Any]:
        """Export ACL-accessible Brain notes into a read-only reference directory inside the box.

        Only notes readable by ``agent_id`` are exported; each exported Markdown file
        is written with mode ``0444`` (read-only).
        """
        if self.brain is None:
            raise UsageError("BrainManager is not configured on HarnessBoxBridge.")

        clean_agent_id = _validate_agent_id(agent_id)
        clean_harness_id = _validate_harness_id(harness_id)
        eff_caller = _validate_agent_id(caller_agent) if caller_agent else clean_agent_id

        if eff_caller != "root" and eff_caller != clean_agent_id:
            raise PolicyDeniedError(
                f"Agent '{eff_caller}' cannot export Brain notes into agent '{clean_agent_id}' box.",
                details={"caller": eff_caller, "agent_id": clean_agent_id},
            )

        clean_box_id, work_dir, _box_info = self._resolve_box_work_dir(box_id, caller_agent=eff_caller)
        self._assert_box_agent_alignment(
            _box_info,
            clean_agent_id,
            eff_caller,
            allow_cross_tenant=allow_cross_tenant,
        )

        target_space: Optional[str] = None
        if space is not None and str(space).strip():
            target_space = validate_space(space)
            self.brain.assert_access(target_space, clean_agent_id, required="read")

        target_dir, box_target_dir = self._resolve_in_work_dir(
            work_dir, target_subdir, default="brain-ref"
        )
        target_dir.mkdir(parents=True, exist_ok=True, mode=0o755)

        # Always fetch notes as clean_agent_id (NEVER as root) to strictly enforce Brain ACLs.
        notes = self.brain.recent(
            space=target_space,
            limit=max(0, int(limit)),
            pinned_first=True,
            agent_id=clean_agent_id,
        )

        exported = 0
        skipped = 0
        exported_files: list[str] = []

        for meta in notes:
            note_space = str(meta["space"])
            note_slug = str(meta["slug"])
            note_id = str(meta["node_id"])
            try:
                full = self.brain.read_note(note_id, space=note_space, agent_id=clean_agent_id)
            except (NotFoundError, PolicyDeniedError):
                continue

            raw_md = str(full.get("raw_markdown") or "")
            out_path = safe_resolve_within(target_dir, target_dir / note_space / f"{note_slug}.md")
            out_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)

            new_hash = _sha256_text(raw_md)
            if out_path.is_file():
                try:
                    existing_hash = _sha256_text(out_path.read_text(encoding="utf-8"))
                    if existing_hash == new_hash:
                        # Ensure read-only permissions remain enforced
                        os.chmod(out_path, 0o444)
                        skipped += 1
                        exported_files.append(out_path.relative_to(target_dir).as_posix())
                        continue
                except OSError:
                    pass
                # Temporarily make writable to update content
                try:
                    os.chmod(out_path, 0o600)
                except OSError:
                    pass

            out_path.write_text(raw_md, encoding="utf-8")
            os.chmod(out_path, 0o444)
            exported += 1
            exported_files.append(out_path.relative_to(target_dir).as_posix())

        self._emit_event(
            "harness.box.brain_exported",
            {
                "box_id": clean_box_id,
                "harness_id": clean_harness_id,
                "agent_id": clean_agent_id,
                "space": target_space,
                "exported": exported,
                "skipped": skipped,
            },
            agent_id=eff_caller,
        )

        return {
            "box_id": clean_box_id,
            "harness_id": clean_harness_id,
            "agent_id": clean_agent_id,
            "space": target_space,
            "target_subdir": target_subdir,
            "target_dir": str(target_dir),
            "box_target_dir": box_target_dir,
            "exported": exported,
            "skipped": skipped,
            "files": exported_files,
            "read_only": True,
        }

    def register_commands(self, registry: CommandRegistry) -> None:
        """Register ``harness.box.*`` commands bound to this bridge on ``registry``."""
        _register_harness_box_command_specs(registry, bound_bridge=self)


# ---------------------------------------------------------------------------
# Command Registry Integration
# ---------------------------------------------------------------------------


class HarnessBoxPrepareArgs(BaseModel):
    harness_id: str = Field(..., min_length=1, description="Unique harness ID.")
    kind: str = Field(
        ...,
        min_length=1,
        description="Harness kind: hermes, openclaw, claude_code, codex, generic.",
    )
    box_id: str = Field(..., min_length=1, description="Target AIOS Box ID.")
    agent_id: Optional[str] = Field(
        default=None, description="Agent ID (defaults to calling agent)."
    )
    model_spec: Optional[str] = Field(
        default=None, description="Default model spec (e.g. provider:model)."
    )
    gateway_socket_path: Optional[str] = Field(
        default=None, description="Path to the host BoxGatewayServer Unix socket."
    )
    gateway_token: str = Field(
        ..., min_length=1, description="Per-box scoped bearer token from BoxGatewayServer."
    )
    gateway_url: Optional[str] = Field(
        default=None, description="Optional override for box gateway proxy URL."
    )


class HarnessBoxSyncMemoryArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target AIOS Box ID.")
    harness_id: str = Field(..., min_length=1, description="Harness ID.")
    agent_id: Optional[str] = Field(
        default=None, description="Agent ID (defaults to calling agent)."
    )
    workspace_subdir: str = Field(
        default=".", description="Subdirectory inside /work containing harness Markdown files."
    )
    space: Optional[str] = Field(
        default=None,
        description="Optional Brain space (defaults to agent-<agent_id>).",
    )


class HarnessBoxExportBrainArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target AIOS Box ID.")
    harness_id: str = Field(..., min_length=1, description="Harness ID.")
    agent_id: Optional[str] = Field(
        default=None, description="Agent ID (defaults to calling agent)."
    )
    target_subdir: str = Field(
        default="brain-ref",
        description="Target read-only reference subdirectory inside /work.",
    )
    space: Optional[str] = Field(
        default=None,
        description="Optional Brain space filter (exports all accessible spaces if omitted).",
    )
    limit: int = Field(default=200, ge=1, le=2000, description="Maximum notes to export.")


def _resolve_bridge(
    ctx: Any,
    bound_bridge: Optional[HarnessBoxBridge] = None,
) -> HarnessBoxBridge:
    if bound_bridge is not None:
        return bound_bridge
    existing = getattr(ctx, "harness_box", None) or getattr(ctx, "harness_box_bridge", None)
    if isinstance(existing, HarnessBoxBridge):
        return existing
    boxes = getattr(ctx, "boxes", None)
    if boxes is None:
        boxes = BoxManager(
            config=ctx.config,
            store=ctx.store,
            policy=getattr(ctx, "policy", None),
            bus=getattr(ctx, "bus", None),
        )
    brain = getattr(ctx, "brain", None)
    return HarnessBoxBridge(
        boxes=boxes,
        brain=brain,
        store=getattr(ctx, "store", None),
        bus=getattr(ctx, "bus", None),
    )


def _register_harness_box_command_specs(
    registry: CommandRegistry,
    *,
    bound_bridge: Optional[HarnessBoxBridge] = None,
) -> None:
    def _caller(ctx: Any) -> str:
        return str(getattr(ctx, "agent_id", "root") or "root")

    def _bridge(ctx: Any) -> HarnessBoxBridge:
        return _resolve_bridge(ctx, bound_bridge=bound_bridge)

    def _handle_prepare(ctx: Any, args: HarnessBoxPrepareArgs) -> dict[str, Any]:
        caller = _caller(ctx)
        eff_agent = (args.agent_id or caller).strip() or caller
        return _bridge(ctx).prepare_harness_box(
            harness_id=args.harness_id,
            kind=args.kind,
            agent_id=eff_agent,
            box_id=args.box_id,
            model_spec=args.model_spec,
            gateway_socket_path=args.gateway_socket_path,
            gateway_token=args.gateway_token,
            gateway_url=args.gateway_url,
            caller_agent=caller,
        )

    def _handle_sync_memory(ctx: Any, args: HarnessBoxSyncMemoryArgs) -> dict[str, Any]:
        caller = _caller(ctx)
        eff_agent = (args.agent_id or caller).strip() or caller
        return _bridge(ctx).mirror_workspace_to_brain(
            agent_id=eff_agent,
            box_id=args.box_id,
            harness_id=args.harness_id,
            workspace_subdir=args.workspace_subdir,
            space=args.space,
            caller_agent=caller,
        )

    def _handle_export_brain(ctx: Any, args: HarnessBoxExportBrainArgs) -> dict[str, Any]:
        caller = _caller(ctx)
        eff_agent = (args.agent_id or caller).strip() or caller
        return _bridge(ctx).sync_brain_to_workspace(
            agent_id=eff_agent,
            box_id=args.box_id,
            harness_id=args.harness_id,
            target_subdir=args.target_subdir,
            space=args.space,
            limit=args.limit,
            caller_agent=caller,
        )

    specs = [
        CommandSpec(
            name="harness.box.prepare",
            description="Generate sanitized zero-secret harness config files inside an AIOS Box.",
            args_model=HarnessBoxPrepareArgs,
            required_capability="harness.write",
            redact_fields={"gateway_token"},
            handler=_handle_prepare,
        ),
        CommandSpec(
            name="harness.box.sync_memory",
            description="Mirror harness Markdown workspace files from an AIOS Box into the Brain vault.",
            args_model=HarnessBoxSyncMemoryArgs,
            required_capability="harness.write",
            handler=_handle_sync_memory,
        ),
        CommandSpec(
            name="harness.box.export_brain",
            description="Export ACL-accessible Brain notes into a read-only reference directory inside an AIOS Box.",
            args_model=HarnessBoxExportBrainArgs,
            required_capability="harness.write",
            handler=_handle_export_brain,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)


def register_harness_box_commands(
    registry: CommandRegistry,
    *,
    bridge: Optional[HarnessBoxBridge] = None,
) -> None:
    """Register ``harness.box.prepare``, ``harness.box.sync_memory``, and ``harness.box.export_brain``."""
    _register_harness_box_command_specs(registry, bound_bridge=bridge)
