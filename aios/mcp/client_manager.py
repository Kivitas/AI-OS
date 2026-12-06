"""External MCP client manager: server registry, lifecycle, namespaced tool registration.

Remote tools are exposed in the live :class:`~aios.kernel.registry.CommandRegistry` as
``ext.<namespace>.<tool>`` commands. Every invocation therefore flows through the normal
:class:`~aios.kernel.dispatcher.CommandDispatcher` pipeline (policy capability check using the
capability ``ext.<namespace>.<tool>``, audit log, tracing, redaction). Results are flagged
``meta.untrusted = true`` because they originate from third-party servers.

Secrets (stdio env values, HTTP header values and URL-bearing arguments) are encrypted at rest
with AES-256-GCM through :class:`aios.providers.vault.ProviderSecretVault` and are never returned
by any listing API.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import re
import threading
from pathlib import Path
from typing import Any, Literal, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field, RootModel

from aios.core.config import AIOSConfig
from aios.core.errors import (
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import utc_now_iso
from aios.kernel.dispatcher import _redact_sensitive
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.mcp.client import (
    McpClientBase,
    McpClientError,
    McpHttpClient,
    McpStdioClient,
)
from aios.providers.vault import ProviderSecretVault, make_key_hint
from aios.store.sqlite_store import SQLiteStore

SERVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_TOOL_CHARS_RE = re.compile(r"[^A-Za-z0-9_-]")
_MULTI_UNDERSCORE_RE = re.compile(r"_{2,}")
_URL_PASSWORD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@")
_SECRET_ARG_TOKEN_RE = re.compile(r"^\{\{secret:(\d+)\}\}$")

MAX_SERVERS = 32
MAX_TOOLS_PER_SERVER = 256
MAX_ARGS = 128
MAX_ARG_LEN = 4096
MAX_ENV_ENTRIES = 64
MAX_SECRET_VALUE_LEN = 16384
MAX_META_BYTES = 16384
MAX_DESCRIPTION_CHARS = 2000
MAX_SCHEMA_BYTES = 65536
MAX_RESULT_TEXT_CHARS = 512 * 1024
_RESERVED_META_KEY = "_aios"

_DEFAULT_SCHEMA: dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": True}

MCP_SERVER_PRESETS: dict[str, dict[str, Any]] = {
    "filesystem": {
        "description": "Official filesystem MCP server. Append allowed directories via args.",
        "category": "files",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem"],
        "command_template": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "<allowed_dir>"],
        "env_keys": [],
        "required_env": [],
        "arg_hints": ["<allowed_dir>"],
        "schema_metadata": {
            "capabilities": ["read_file", "write_file", "list_directory", "search_files"],
            "read_only_default": False,
            "requires_network": False,
        },
        "notes": "Pass one or more directory paths as additional args.",
    },
    "git": {
        "description": "Official Git MCP server for repository inspection, diffs, and history.",
        "category": "vcs",
        "transport": "stdio",
        "command": "uvx",
        "args": ["mcp-server-git"],
        "command_template": ["uvx", "mcp-server-git", "--repository", "<repo_path>"],
        "env_keys": [],
        "required_env": [],
        "arg_hints": ["--repository", "<repo_path>"],
        "schema_metadata": {
            "capabilities": ["git_status", "git_diff", "git_log", "git_show", "git_commit"],
            "read_only_default": False,
            "requires_network": False,
        },
        "notes": "Pass --repository <path> as additional args. Requires uv.",
    },
    "github": {
        "description": "Official GitHub MCP server (repos, issues, PRs).",
        "category": "vcs",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-github"],
        "command_template": ["npx", "-y", "@modelcontextprotocol/server-github"],
        "env_keys": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
        "required_env": [
            {
                "name": "GITHUB_PERSONAL_ACCESS_TOKEN",
                "description": "GitHub personal access token with least-privilege repo scopes.",
                "secret": True,
            }
        ],
        "arg_hints": [],
        "schema_metadata": {
            "capabilities": ["get_file_contents", "list_issues", "create_issue", "list_pull_requests"],
            "read_only_default": False,
            "requires_network": True,
        },
        "notes": "Requires env GITHUB_PERSONAL_ACCESS_TOKEN (stored encrypted).",
    },
    "postgres": {
        "description": "Official PostgreSQL MCP server (read-only SQL).",
        "category": "database",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-postgres"],
        "command_template": ["npx", "-y", "@modelcontextprotocol/server-postgres", "<postgres_url>"],
        "env_keys": [],
        "required_env": [],
        "arg_hints": ["postgresql://user:pass@host:5432/dbname"],
        "schema_metadata": {
            "capabilities": ["query", "list_tables", "describe_schema"],
            "read_only_default": True,
            "requires_network": True,
        },
        "notes": "Append the connection URL as an extra arg (credentials are encrypted at rest).",
    },
    "sqlite": {
        "description": "Official SQLite MCP server for querying and inspecting local SQLite databases.",
        "category": "database",
        "transport": "stdio",
        "command": "uvx",
        "args": ["mcp-server-sqlite"],
        "command_template": ["uvx", "mcp-server-sqlite", "--db-path", "<path_to_sqlite_db>"],
        "env_keys": [],
        "required_env": [],
        "arg_hints": ["--db-path", "<path_to_sqlite_db>"],
        "schema_metadata": {
            "capabilities": ["read_query", "write_query", "list_tables", "describe_table"],
            "read_only_default": False,
            "requires_network": False,
        },
        "notes": "Pass --db-path <file.db> as additional args. Requires uv.",
    },
    "fetch": {
        "description": "Reference web-fetch MCP server (Python).",
        "category": "web",
        "transport": "stdio",
        "command": "uvx",
        "args": ["mcp-server-fetch"],
        "command_template": ["uvx", "mcp-server-fetch"],
        "env_keys": [],
        "required_env": [],
        "arg_hints": [],
        "schema_metadata": {
            "capabilities": ["fetch"],
            "read_only_default": True,
            "requires_network": True,
        },
        "notes": "Requires uv. Nothing is installed automatically.",
    },
    "obsidian": {
        "description": "Obsidian Local REST API MCP bridge for vault notes, search, and backlinks.",
        "category": "knowledge",
        "transport": "stdio",
        "command": "uvx",
        "args": ["mcp-obsidian"],
        "command_template": ["uvx", "mcp-obsidian"],
        "env_keys": ["OBSIDIAN_API_KEY", "OBSIDIAN_HOST", "OBSIDIAN_PORT"],
        "required_env": [
            {
                "name": "OBSIDIAN_API_KEY",
                "description": "API key from the Obsidian Local REST API plugin.",
                "secret": True,
            },
            {
                "name": "OBSIDIAN_HOST",
                "description": "Obsidian Local REST host (default 127.0.0.1).",
                "secret": False,
            },
            {
                "name": "OBSIDIAN_PORT",
                "description": "Obsidian Local REST port (default 27124).",
                "secret": False,
            },
        ],
        "arg_hints": [],
        "schema_metadata": {
            "capabilities": ["list_files_in_vault", "get_file_contents", "simple_search", "patch_content"],
            "read_only_default": False,
            "requires_network": False,
        },
        "notes": "Requires Obsidian with Local REST API plugin enabled and OBSIDIAN_API_KEY.",
    },
    "brave-search": {
        "description": "Official Brave Search MCP server for web and local search.",
        "category": "web",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-brave-search"],
        "command_template": ["npx", "-y", "@modelcontextprotocol/server-brave-search"],
        "env_keys": ["BRAVE_API_KEY"],
        "required_env": [
            {
                "name": "BRAVE_API_KEY",
                "description": "Brave Search API subscription key.",
                "secret": True,
            }
        ],
        "arg_hints": [],
        "schema_metadata": {
            "capabilities": ["brave_web_search", "brave_local_search"],
            "read_only_default": True,
            "requires_network": True,
        },
        "notes": "Requires env BRAVE_API_KEY (stored encrypted).",
    },
    "memory": {
        "description": "Official knowledge-graph memory MCP server.",
        "category": "memory",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-memory"],
        "command_template": ["npx", "-y", "@modelcontextprotocol/server-memory"],
        "env_keys": [],
        "required_env": [],
        "arg_hints": [],
        "schema_metadata": {
            "capabilities": ["create_entities", "create_relations", "search_nodes", "read_graph"],
            "read_only_default": False,
            "requires_network": False,
        },
        "notes": "",
    },
    "puppeteer": {
        "description": "Official Puppeteer headless browser automation MCP server.",
        "category": "browser",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-puppeteer"],
        "command_template": ["npx", "-y", "@modelcontextprotocol/server-puppeteer"],
        "env_keys": [],
        "required_env": [],
        "arg_hints": [],
        "schema_metadata": {
            "capabilities": ["puppeteer_navigate", "puppeteer_screenshot", "puppeteer_click", "puppeteer_evaluate"],
            "read_only_default": False,
            "requires_network": True,
        },
        "notes": "Launches headless Chromium via Puppeteer.",
    },
    "slack": {
        "description": "Official Slack MCP server.",
        "category": "messaging",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-slack"],
        "command_template": ["npx", "-y", "@modelcontextprotocol/server-slack"],
        "env_keys": ["SLACK_BOT_TOKEN", "SLACK_TEAM_ID"],
        "required_env": [
            {
                "name": "SLACK_BOT_TOKEN",
                "description": "Slack Bot User OAuth token (xoxb-...).",
                "secret": True,
            },
            {
                "name": "SLACK_TEAM_ID",
                "description": "Slack workspace Team ID (T...).",
                "secret": False,
            },
        ],
        "arg_hints": [],
        "schema_metadata": {
            "capabilities": ["list_channels", "post_message", "get_channel_history"],
            "read_only_default": False,
            "requires_network": True,
        },
        "notes": "Requires SLACK_BOT_TOKEN and SLACK_TEAM_ID.",
    },
    "playwright": {
        "description": "Playwright browser automation MCP server.",
        "category": "browser",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@playwright/mcp@latest"],
        "command_template": ["npx", "-y", "@playwright/mcp@latest"],
        "env_keys": [],
        "required_env": [],
        "arg_hints": [],
        "schema_metadata": {
            "capabilities": ["browser_navigate", "browser_snapshot", "browser_click"],
            "read_only_default": False,
            "requires_network": True,
        },
        "notes": "",
    },
}


def sanitize_name_part(raw: str, fallback: str = "tool", max_len: int = 48) -> str:
    """Map an arbitrary remote tool name to a safe ``[A-Za-z0-9_-]`` command-name segment."""
    cleaned = _TOOL_CHARS_RE.sub("_", str(raw))
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).strip("_-")
    if not cleaned:
        cleaned = fallback
    return cleaned[:max_len]


def _mask_url(url: Optional[str]) -> Optional[str]:
    if not url:
        return url
    try:
        p = urlparse(url)
    except ValueError:
        return "***"
    host = p.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    try:
        port = f":{p.port}" if p.port else ""
    except ValueError:
        port = ""
    query = "?***" if p.query else ""
    return f"{p.scheme}://{host}{port}{p.path}{query}"


class RemoteToolArgs(RootModel[dict[str, Any]]):
    """Base args model for remote tools: accepts an arbitrary JSON object."""


def make_remote_args_model(tool_name: str, input_schema: dict[str, Any]) -> type[BaseModel]:
    """Create an args model that accepts any dict and exports the remote ``inputSchema``."""
    frozen_schema = copy.deepcopy(input_schema)

    class _RemoteArgs(RemoteToolArgs):
        @classmethod
        def model_json_schema(cls, *args: Any, **kwargs: Any) -> dict[str, Any]:  # type: ignore[override]
            return copy.deepcopy(frozen_schema)

    _RemoteArgs.__name__ = f"RemoteArgs_{sanitize_name_part(tool_name)}"
    _RemoteArgs.__qualname__ = _RemoteArgs.__name__
    return _RemoteArgs


def _clean_input_schema(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return copy.deepcopy(_DEFAULT_SCHEMA)
    schema = copy.deepcopy(raw)
    schema.pop("$schema", None)
    if schema.get("type") != "object":
        schema["type"] = "object"
    if not isinstance(schema.get("properties"), dict):
        schema["properties"] = {}
    try:
        if len(json.dumps(schema, default=str)) > MAX_SCHEMA_BYTES:
            return copy.deepcopy(_DEFAULT_SCHEMA)
    except (TypeError, ValueError):
        return copy.deepcopy(_DEFAULT_SCHEMA)
    return schema


class McpClientManager:
    """Manages configured external MCP servers and mirrors their tools into the command registry."""

    def __init__(
        self,
        config: AIOSConfig,
        store: SQLiteStore,
        registry: CommandRegistry,
        policy: Any,
        bus: Any = None,
    ) -> None:
        self.config = config
        self.store = store
        self.registry = registry
        self.policy = policy
        self.bus = bus
        self.vault = ProviderSecretVault(config.home_dir)
        self._lock = threading.RLock()
        self._server_locks: dict[str, threading.RLock] = {}
        self._clients: dict[str, McpClientBase] = {}
        self._tool_map: dict[str, dict[str, str]] = {}
        self._remote_tools: dict[str, list[dict[str, Any]]] = {}
        self._refreshing: set[str] = set()
        self._closing = threading.Event()

    # ------------------------------------------------------------------ helpers
    def _server_lock(self, server_id: str) -> threading.RLock:
        with self._lock:
            lock = self._server_locks.get(server_id)
            if lock is None:
                lock = threading.RLock()
                self._server_locks[server_id] = lock
            return lock

    def _emit(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        bus = self.bus
        if bus is None:
            return
        pub = getattr(bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    def _row(self, server_id: str) -> Any:
        row = self.store.fetchone("SELECT * FROM mcp_servers WHERE server_id = ?", (server_id,))
        if row is None:
            raise NotFoundError(
                f"MCP server '{server_id}' not found", details={"server_id": server_id}
            )
        return row

    @staticmethod
    def _assert_owner(row: Any, caller: str) -> None:
        if caller == "root":
            return
        if str(row["created_by"]) != caller:
            raise PolicyDeniedError(
                f"Agent '{caller}' cannot manage MCP server '{row['server_id']}' owned by another agent.",
                details={"agent_id": caller, "server_id": str(row["server_id"])},
            )

    @staticmethod
    def _meta(row: Any) -> dict[str, Any]:
        try:
            meta = json.loads(row["meta_json"] or "{}")
        except ValueError:
            meta = {}
        return meta if isinstance(meta, dict) else {}

    @classmethod
    def _sys_meta(cls, row: Any) -> dict[str, Any]:
        sys_meta = cls._meta(row).get(_RESERVED_META_KEY)
        return sys_meta if isinstance(sys_meta, dict) else {}

    @staticmethod
    def namespace_of(row: Any) -> str:
        return str(row["namespace"] or row["server_id"])

    def _set_status(self, server_id: str, status: str, error: Optional[str] = None) -> None:
        try:
            with self.store.transaction(immediate=True) as conn:
                cur = conn.execute("SELECT meta_json FROM mcp_servers WHERE server_id = ?", (server_id,)).fetchone()
                if cur is None:
                    return
                try:
                    meta = json.loads(cur["meta_json"] or "{}")
                except ValueError:
                    meta = {}
                sys_meta = meta.setdefault(_RESERVED_META_KEY, {})
                if error:
                    sys_meta["last_error"] = error[:500]
                elif status == "running":
                    sys_meta.pop("last_error", None)
                conn.execute(
                    "UPDATE mcp_servers SET status = ?, meta_json = ?, updated_at = ? WHERE server_id = ?",
                    (status, json.dumps(meta), utc_now_iso(), server_id),
                )
        except Exception:
            pass

    # ------------------------------------------------------------------ secrets
    def _encrypt_secrets(
        self, server_id: str, blob: dict[str, Any]
    ) -> tuple[Optional[str], Optional[str]]:
        if not any(blob.get(k) for k in ("env", "headers", "args")):
            return None, None
        ct, nonce, _hint = self.vault.encrypt(json.dumps(blob, separators=(",", ":")), aad=f"mcp:{server_id}")
        return ct, nonce

    def _decrypt_secrets(self, row: Any) -> dict[str, Any]:
        ct, nonce = row["secrets_ciphertext"], row["secrets_nonce"]
        if not ct or not nonce:
            return {"env": {}, "headers": {}, "args": {}}
        raw = self.vault.decrypt(str(ct), str(nonce), aad=f"mcp:{row['server_id']}")
        data = json.loads(raw)
        return {
            "env": dict(data.get("env") or {}),
            "headers": dict(data.get("headers") or {}),
            "args": dict(data.get("args") or {}),
        }

    # ------------------------------------------------------------------ CRUD
    def add_server(
        self,
        server_id: str,
        transport: Literal["stdio", "http"] = "stdio",
        command: Optional[str] = None,
        args: Optional[list[str]] = None,
        env: Optional[dict[str, str]] = None,
        url: Optional[str] = None,
        headers: Optional[dict[str, str]] = None,
        enabled: bool = True,
        allowed_tools: Optional[list[str]] = None,
        namespace: Optional[str] = None,
        meta: Optional[dict[str, Any]] = None,
        created_by: str = "root",
        cwd: Optional[str] = None,
        allow_loopback: bool = False,
        request_timeout: Optional[float] = None,
        preset: Optional[str] = None,
    ) -> dict[str, Any]:
        sid = (server_id or "").strip()
        if not SERVER_ID_RE.match(sid) or "__" in sid:
            raise UsageError(
                "Invalid server_id. Use 1-32 chars of [A-Za-z0-9_-], starting alphanumeric, without '__'.",
                details={"server_id": server_id},
            )
        ns = (namespace or "").strip() or None
        if ns is not None and (not SERVER_ID_RE.match(ns) or "__" in ns):
            raise UsageError("Invalid namespace.", details={"namespace": namespace})
        transport = str(transport).lower()  # type: ignore[assignment]
        if transport not in ("stdio", "http"):
            raise UsageError("transport must be 'stdio' or 'http'.", details={"transport": transport})

        args_list = [str(a) for a in (args or [])]
        env_map = {str(k): str(v) for k, v in (env or {}).items()}
        header_map = {str(k): str(v) for k, v in (headers or {}).items()}
        if len(args_list) > MAX_ARGS or any(len(a) > MAX_ARG_LEN or "\x00" in a for a in args_list):
            raise UsageError("Too many or oversized server args.")
        if len(env_map) > MAX_ENV_ENTRIES or len(header_map) > MAX_ENV_ENTRIES:
            raise UsageError("Too many env/header entries.")
        for key, val in env_map.items():
            if not _ENV_KEY_RE.match(key):
                raise UsageError(f"Invalid environment variable name: {key!r}")
            if len(val) > MAX_SECRET_VALUE_LEN or "\x00" in val:
                raise UsageError(f"Invalid value for environment variable {key}.")
            if created_by != "root" and key.upper().startswith(("LD_", "DYLD_")):
                raise PolicyDeniedError(
                    f"Environment variable {key} may only be set by root.", details={"env": key}
                )
        for key, val in header_map.items():
            if len(val) > MAX_SECRET_VALUE_LEN:
                raise UsageError(f"Header {key} value is too long.")
        if allowed_tools is not None:
            if not isinstance(allowed_tools, list) or not all(
                isinstance(t, str) and t.strip() for t in allowed_tools
            ):
                raise UsageError("allowed_tools must be a list of non-empty strings.")
            allowed_tools = [t.strip() for t in allowed_tools]
        user_meta = dict(meta or {})
        if _RESERVED_META_KEY in user_meta:
            raise UsageError(f"meta key '{_RESERVED_META_KEY}' is reserved.")
        try:
            if len(json.dumps(user_meta)) > MAX_META_BYTES:
                raise UsageError("meta is too large.")
        except (TypeError, ValueError) as exc:
            raise UsageError("meta must be JSON-serializable.") from exc

        sys_meta: dict[str, Any] = {}
        if preset:
            sys_meta["preset"] = preset
        if request_timeout is not None:
            if not (0.1 <= float(request_timeout) <= 3600):
                raise UsageError("request_timeout must be between 0.1 and 3600 seconds.")
            sys_meta["request_timeout"] = float(request_timeout)

        secret_blob: dict[str, Any] = {"env": {}, "headers": {}, "args": {}}
        command_value: Optional[str] = None
        url_value: Optional[str] = None
        if transport == "stdio":
            if url or header_map:
                raise UsageError("url/headers are only valid for the http transport.")
            command_value = (command or "").strip()
            if not command_value or "\x00" in command_value:
                raise UsageError("stdio transport requires a command.")
            if cwd:
                resolved_cwd = self.policy.check_path(created_by, cwd)
                if not Path(resolved_cwd).is_dir():
                    raise UsageError(f"cwd is not a directory: {cwd}", details={"cwd": cwd})
                sys_meta["cwd"] = str(resolved_cwd)
            secret_blob["env"] = env_map
            stored_args: list[str] = []
            for idx, arg in enumerate(args_list):
                if _URL_PASSWORD_RE.match(arg):
                    secret_blob["args"][str(idx)] = arg
                    stored_args.append("{{secret:%d}}" % idx)
                else:
                    stored_args.append(arg)
            args_list = stored_args
        else:
            if command or env_map or cwd:
                raise UsageError("command/env/cwd are only valid for the stdio transport.")
            url_value = (url or "").strip()
            parsed = urlparse(url_value)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise UsageError("http transport requires an absolute http(s) url.", details={"url": _mask_url(url_value)})
            if parsed.username or parsed.password:
                raise UsageError("Credentials in the URL are not allowed; use headers instead.")
            if allow_loopback and created_by != "root":
                raise PolicyDeniedError(
                    "Only root may allow loopback/private-network MCP servers.",
                    details={"agent_id": created_by},
                )
            self.policy.check_domain(created_by, url_value)
            McpHttpClient(url_value, headers=header_map)  # validates header names/values
            secret_blob["headers"] = header_map
            sys_meta["allow_loopback"] = bool(allow_loopback)
        if transport == "stdio" and allow_loopback:
            raise UsageError("allow_loopback is only valid for the http transport.")

        hints: dict[str, str] = {}
        for key, val in secret_blob["env"].items():
            hints[f"env:{key}"] = make_key_hint(val)
        for key, val in secret_blob["headers"].items():
            hints[f"header:{key}"] = make_key_hint(val)
        for idx in secret_blob["args"]:
            hints[f"arg:{idx}"] = "***"
        sys_meta["secret_hints"] = hints
        user_meta[_RESERVED_META_KEY] = sys_meta

        now = utc_now_iso()
        with self._lock:
            with self.store.transaction(immediate=True) as conn:
                existing = conn.execute("SELECT server_id, namespace FROM mcp_servers").fetchall()
                if len(existing) >= MAX_SERVERS:
                    raise ConflictError(f"Maximum of {MAX_SERVERS} MCP servers reached.")
                eff_ns = ns or sid
                for r in existing:
                    if str(r["server_id"]) == sid:
                        raise ConflictError(
                            f"MCP server '{sid}' already exists", details={"server_id": sid}
                        )
                    if str(r["namespace"] or r["server_id"]) == eff_ns:
                        raise ConflictError(
                            f"Namespace '{eff_ns}' is already in use", details={"namespace": eff_ns}
                        )
                ct, nonce = self._encrypt_secrets(sid, secret_blob)
                conn.execute(
                    """
                    INSERT INTO mcp_servers (
                        server_id, transport, command, args_json, url,
                        secrets_ciphertext, secrets_nonce, secret_keys_json,
                        enabled, allowed_tools_json, namespace, status, created_by,
                        meta_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'stopped', ?, ?, ?, ?)
                    """,
                    (
                        sid,
                        transport,
                        command_value,
                        json.dumps(args_list),
                        url_value,
                        ct,
                        nonce,
                        json.dumps(sorted(hints.keys())),
                        1 if enabled else 0,
                        json.dumps(allowed_tools) if allowed_tools is not None else None,
                        ns,
                        created_by,
                        json.dumps(user_meta),
                        now,
                        now,
                    ),
                )
        self._emit("mcpclient.server.added", created_by, {"server_id": sid, "transport": transport})
        return self.describe_server(sid)

    def _describe_row(self, row: Any) -> dict[str, Any]:
        sid = str(row["server_id"])
        meta = self._meta(row)
        sys_meta = self._sys_meta(row)
        hints = sys_meta.get("secret_hints") or {}
        secrets: dict[str, Any] = {"env": {}, "headers": {}, "args": {}}
        for full_key, hint in hints.items():
            kind, _, name = str(full_key).partition(":")
            bucket = {"env": "env", "header": "headers", "arg": "args"}.get(kind)
            if bucket:
                secrets[bucket][name] = hint
        try:
            raw_args = json.loads(row["args_json"] or "[]")
        except ValueError:
            raw_args = []
        shown_args = ["***" if _SECRET_ARG_TOKEN_RE.match(str(a)) else str(a) for a in raw_args]
        try:
            allowed = json.loads(row["allowed_tools_json"]) if row["allowed_tools_json"] else None
        except ValueError:
            allowed = None
        with self._lock:
            client = self._clients.get(sid)
            tools = sorted(self._tool_map.get(sid, {}).keys())
        user_meta = {k: v for k, v in meta.items() if k != _RESERVED_META_KEY}
        info: dict[str, Any] = {
            "server_id": sid,
            "transport": str(row["transport"]),
            "command": row["command"],
            "args": shown_args,
            "url": _mask_url(row["url"]),
            "enabled": bool(row["enabled"]),
            "allowed_tools": allowed,
            "namespace": self.namespace_of(row),
            "status": str(row["status"]),
            "running": bool(client is not None and client.is_alive()),
            "created_by": str(row["created_by"]),
            "meta": _redact_sensitive(user_meta),
            "secrets": secrets,
            "secret_keys": sorted(str(k) for k in hints.keys()),
            "tools": tools,
            "tool_count": len(tools),
            "last_error": sys_meta.get("last_error"),
            "preset": sys_meta.get("preset"),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }
        if client is not None:
            info["server_info"] = dict(client.server_info)
        return info

    def describe_server(self, server_id: str) -> dict[str, Any]:
        return self._describe_row(self._row(server_id))

    def list_servers(self, agent_id: Optional[str] = None) -> list[dict[str, Any]]:
        """List servers without secrets. Non-root callers only see servers they created."""
        rows = self.store.fetchall("SELECT * FROM mcp_servers ORDER BY server_id ASC")
        if agent_id and agent_id != "root":
            rows = [r for r in rows if str(r["created_by"]) == agent_id]
        return [self._describe_row(r) for r in rows]

    def remove_server(self, server_id: str, caller: str = "root") -> dict[str, Any]:
        row = self._row(server_id)
        self._assert_owner(row, caller)
        with self._server_lock(server_id):
            self._stop_locked(server_id)
            with self.store.transaction(immediate=True) as conn:
                conn.execute("DELETE FROM mcp_servers WHERE server_id = ?", (server_id,))
        with self._lock:
            self._server_locks.pop(server_id, None)
        self._emit("mcpclient.server.removed", caller, {"server_id": server_id})
        return {"removed": True, "server_id": server_id}

    # ------------------------------------------------------------------ lifecycle
    def _build_client(self, row: Any) -> McpClientBase:
        sid = str(row["server_id"])
        secrets = self._decrypt_secrets(row)
        sys_meta = self._sys_meta(row)
        timeout = float(sys_meta.get("request_timeout") or 30.0)
        if str(row["transport"]) == "stdio":
            try:
                raw_args = [str(a) for a in json.loads(row["args_json"] or "[]")]
            except ValueError:
                raw_args = []
            final_args: list[str] = []
            for a in raw_args:
                m = _SECRET_ARG_TOKEN_RE.match(a)
                if m:
                    final_args.append(str(secrets["args"].get(m.group(1), "")))
                else:
                    final_args.append(a)
            return McpStdioClient(
                command=str(row["command"]),
                args=final_args,
                env=secrets["env"],
                cwd=sys_meta.get("cwd"),
                stderr_log_path=self.config.logs_dir / "mcp" / f"{sid}.stderr.log",
                request_timeout=timeout,
            )
        return McpHttpClient(
            url=str(row["url"]),
            headers=secrets["headers"],
            policy=self.policy,
            agent_id=str(row["created_by"]),
            allow_loopback=bool(sys_meta.get("allow_loopback", False)),
            request_timeout=timeout,
        )

    def start_server(self, server_id: str, caller: str = "root") -> dict[str, Any]:
        row = self._row(server_id)
        self._assert_owner(row, caller)
        with self._server_lock(server_id):
            with self._lock:
                existing = self._clients.get(server_id)
            if existing is not None and existing.is_alive():
                return self.describe_server(server_id)
            self._stop_locked(server_id)
            row = self._row(server_id)
            self._set_status(server_id, "starting")
            client: Optional[McpClientBase] = None
            try:
                client = self._build_client(row)
                client.on_notification = lambda m, p, s=server_id: self._on_notification(s, m, p)
                if isinstance(client, McpStdioClient):
                    client.on_restart = lambda s=server_id: self._schedule_refresh(s)
                client.start()
                tools = client.list_tools()
            except Exception as exc:
                if client is not None:
                    try:
                        client.stop()
                    except Exception:
                        pass
                self._set_status(server_id, "error", error=getattr(exc, "message", None) or str(exc))
                self._emit("mcpclient.server.error", caller, {"server_id": server_id, "error": str(exc)[:300]})
                raise
            with self._lock:
                self._clients[server_id] = client
            self._register_tools(server_id, row, tools)
            self._set_status(server_id, "running")
            if self._closing.is_set():
                self._stop_locked(server_id)
            else:
                self._emit(
                    "mcpclient.server.started",
                    caller,
                    {"server_id": server_id, "tool_count": len(self._tool_map.get(server_id, {}))},
                )
        return self.describe_server(server_id)

    def _stop_locked(self, server_id: str) -> bool:
        self._unregister_tools(server_id)
        with self._lock:
            client = self._clients.pop(server_id, None)
            self._remote_tools.pop(server_id, None)
        stopped = False
        if client is not None:
            try:
                client.stop()
            except Exception:
                pass
            stopped = True
        try:
            row = self.store.fetchone("SELECT status FROM mcp_servers WHERE server_id = ?", (server_id,))
            if row is not None and str(row["status"]) != "stopped":
                self._set_status(server_id, "stopped")
        except Exception:
            pass
        return stopped

    def stop_server(self, server_id: str, caller: str = "root", disable: bool = False) -> dict[str, Any]:
        row = self._row(server_id)
        self._assert_owner(row, caller)
        with self._server_lock(server_id):
            self._stop_locked(server_id)
            if disable:
                with self.store.transaction(immediate=True) as conn:
                    conn.execute(
                        "UPDATE mcp_servers SET enabled = 0, updated_at = ? WHERE server_id = ?",
                        (utc_now_iso(), server_id),
                    )
        self._emit("mcpclient.server.stopped", caller, {"server_id": server_id})
        return self.describe_server(server_id)

    def reload_server(self, server_id: str, caller: str = "root") -> dict[str, Any]:
        row = self._row(server_id)
        self._assert_owner(row, caller)
        with self._server_lock(server_id):
            self._stop_locked(server_id)
            return self.start_server(server_id, caller=caller)

    def shutdown_all(self) -> None:
        """Stop every running client (daemon shutdown)."""
        self._closing.set()
        with self._lock:
            ids = list(self._clients.keys())
        for sid in ids:
            with self._server_lock(sid):
                self._stop_locked(sid)

    def autostart_async(self) -> Optional[threading.Thread]:
        """Start all enabled servers in a background thread without blocking daemon startup."""
        try:
            rows = self.store.fetchall("SELECT server_id FROM mcp_servers WHERE enabled = 1 ORDER BY server_id")
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE mcp_servers SET status = 'stopped' WHERE status IN ('running', 'starting')"
                )
        except Exception:
            return None
        ids = [str(r["server_id"]) for r in rows]
        if not ids:
            return None
        thread = threading.Thread(
            target=self._autostart_worker, args=(ids,), name="aios-mcp-autostart", daemon=True
        )
        thread.start()
        return thread

    def _autostart_worker(self, ids: list[str]) -> None:
        for sid in ids:
            if self._closing.is_set():
                return
            try:
                self.start_server(sid)
            except Exception as exc:
                self._set_status(sid, "error", error=getattr(exc, "message", None) or str(exc))

    # ------------------------------------------------------------------ tool registry
    def _on_notification(self, server_id: str, method: str, params: dict[str, Any]) -> None:
        if method == "notifications/tools/list_changed":
            self._schedule_refresh(server_id)

    def _schedule_refresh(self, server_id: str) -> None:
        with self._lock:
            if server_id in self._refreshing or self._closing.is_set():
                return
            self._refreshing.add(server_id)
        threading.Thread(
            target=self._refresh_worker, args=(server_id,), name=f"aios-mcp-refresh-{server_id}", daemon=True
        ).start()

    def _refresh_worker(self, server_id: str) -> None:
        try:
            self.refresh_tools(server_id)
        except Exception:
            pass
        finally:
            with self._lock:
                self._refreshing.discard(server_id)

    def refresh_tools(self, server_id: str) -> list[str]:
        with self._server_lock(server_id):
            with self._lock:
                client = self._clients.get(server_id)
            if client is None or not client.is_alive():
                raise ConflictError(f"MCP server '{server_id}' is not running", details={"server_id": server_id})
            row = self._row(server_id)
            tools = client.list_tools()
            self._register_tools(server_id, row, tools)
            return sorted(self._tool_map.get(server_id, {}).keys())

    @staticmethod
    def _tool_allowed(name: str, allowed: Optional[list[str]]) -> bool:
        if allowed is None:
            return True
        return any(name == pat or fnmatch.fnmatchcase(name, pat) for pat in allowed)

    def _allowed_list(self, row: Any) -> Optional[list[str]]:
        try:
            raw = json.loads(row["allowed_tools_json"]) if row["allowed_tools_json"] else None
        except ValueError:
            return None
        return [str(x) for x in raw] if isinstance(raw, list) else None

    def _unregister_tools(self, server_id: str) -> int:
        with self._lock:
            mapping = self._tool_map.pop(server_id, {})
        removed = 0
        for cmd_name in mapping:
            if self.registry.unregister(cmd_name):
                removed += 1
        return removed

    def _register_tools(self, server_id: str, row: Any, tools: list[dict[str, Any]]) -> None:
        ns = self.namespace_of(row)
        allowed = self._allowed_list(row)
        self._unregister_tools(server_id)
        mapping: dict[str, str] = {}
        used_segments: set[str] = set()
        with self._lock:
            self._remote_tools[server_id] = [copy.deepcopy(t) for t in tools]
        for tool in tools:
            if len(mapping) >= MAX_TOOLS_PER_SERVER:
                break
            remote_name = tool.get("name")
            if not isinstance(remote_name, str) or not remote_name:
                continue
            if not self._tool_allowed(remote_name, allowed):
                continue
            base = sanitize_name_part(remote_name)
            segment = base
            counter = 2
            while True:
                cmd_name = f"ext.{ns}.{segment}"
                tool_name = f"ext_{ns}_{segment}".replace(".", "_").replace("-", "_")
                if (
                    segment not in used_segments
                    and self.registry.get(cmd_name) is None
                    and self.registry.get_by_tool_name(tool_name) is None
                ):
                    break
                suffix = f"_{counter}"
                segment = f"{base[: 48 - len(suffix)]}{suffix}"
                counter += 1
            used_segments.add(segment)
            schema = _clean_input_schema(tool.get("inputSchema"))
            desc_raw = tool.get("description")
            desc = str(desc_raw).strip() if isinstance(desc_raw, str) else ""
            desc = desc[:MAX_DESCRIPTION_CHARS] or f"Remote tool '{remote_name}'."
            annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
            spec = CommandSpec(
                name=cmd_name,
                tool_name=tool_name,
                description=f"[external MCP server '{ns}'; untrusted output] {desc}",
                args_model=make_remote_args_model(remote_name, schema),
                required_capability=cmd_name,
                requires_daemon=False,
                read_only=bool(annotations.get("readOnlyHint", False)),
                untrusted_output=True,
                handler=self._make_handler(server_id, remote_name),
            )
            self.registry.register(spec)
            mapping[cmd_name] = remote_name
        with self._lock:
            self._tool_map[server_id] = mapping

    def _make_handler(self, server_id: str, remote_name: str) -> Any:
        def handler(ctx: Any, args: Any) -> dict[str, Any]:
            payload = args.root if hasattr(args, "root") else dict(args)
            return self._invoke(server_id, remote_name, dict(payload), timeout=None)

        return handler

    # ------------------------------------------------------------------ tool access
    def _capability_for(self, row: Any, remote_name: str) -> str:
        sid = str(row["server_id"])
        with self._lock:
            mapping = dict(self._tool_map.get(sid, {}))
        for cmd_name, remote in mapping.items():
            if remote == remote_name:
                return cmd_name
        return f"ext.{self.namespace_of(row)}.{sanitize_name_part(remote_name)}"

    def _ensure_running(self, server_id: str) -> McpClientBase:
        with self._lock:
            client = self._clients.get(server_id)
        if client is not None and client.is_alive():
            return client
        row = self._row(server_id)
        if not bool(row["enabled"]):
            raise ConflictError(
                f"MCP server '{server_id}' is not running and is disabled.", details={"server_id": server_id}
            )
        self.start_server(server_id, caller="root")
        with self._lock:
            client = self._clients.get(server_id)
        if client is None:
            raise ConflictError(f"MCP server '{server_id}' failed to start.", details={"server_id": server_id})
        return client

    def list_remote_tools(self, server_id: str, caller: str = "root", refresh: bool = False) -> list[dict[str, Any]]:
        row = self._row(server_id)
        ns = self.namespace_of(row)
        if caller != "root" and str(row["created_by"]) != caller and not self.policy.has_capability(caller, f"ext.{ns}.*"):
            raise PolicyDeniedError(
                f"Agent '{caller}' cannot inspect MCP server '{server_id}'.",
                details={"agent_id": caller, "server_id": server_id},
            )
        client = self._ensure_running(server_id)
        if refresh:
            self.refresh_tools(server_id)
        with self._lock:
            tools = [copy.deepcopy(t) for t in self._remote_tools.get(server_id)] if server_id in self._remote_tools else None
        if tools is None:
            tools = client.list_tools()
        allowed = self._allowed_list(row)
        out: list[dict[str, Any]] = []
        for tool in tools:
            name = tool.get("name")
            if not isinstance(name, str):
                continue
            is_allowed = self._tool_allowed(name, allowed)
            desc = tool.get("description")
            out.append(
                {
                    "name": name,
                    "description": str(desc)[:MAX_DESCRIPTION_CHARS] if isinstance(desc, str) else "",
                    "inputSchema": _clean_input_schema(tool.get("inputSchema")),
                    "allowed": is_allowed,
                    "registered_as": self._capability_for(row, name) if is_allowed else None,
                }
            )
        return out

    def call_tool(
        self,
        server_id: str,
        tool: str,
        args: Optional[dict[str, Any]] = None,
        caller: str = "root",
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        """Call a remote tool, enforcing the per-tool ``ext.<ns>.<tool>`` capability for ``caller``."""
        row = self._row(server_id)
        self.policy.authorize(caller, self._capability_for(row, tool), resource=f"mcp:{server_id}")
        return self._invoke(server_id, tool, dict(args or {}), timeout=timeout)

    def _invoke(
        self, server_id: str, tool: str, arguments: dict[str, Any], timeout: Optional[float]
    ) -> dict[str, Any]:
        row = self._row(server_id)
        if not self._tool_allowed(tool, self._allowed_list(row)):
            raise PolicyDeniedError(
                f"Tool '{tool}' is not in the allowed_tools list of MCP server '{server_id}'.",
                details={"server_id": server_id, "tool": tool},
            )
        client = self._ensure_running(server_id)
        try:
            raw = client.call_tool(tool, arguments, timeout=timeout)
        except McpClientError as exc:
            if not client.is_alive() and isinstance(client, McpStdioClient):
                self._set_status(server_id, "error", error=exc.message)
            raise
        return self._normalize_result(server_id, tool, raw)

    @staticmethod
    def _normalize_result(server_id: str, tool: str, raw: dict[str, Any]) -> dict[str, Any]:
        content_in = raw.get("content")
        content: list[dict[str, Any]] = []
        texts: list[str] = []
        budget = MAX_RESULT_TEXT_CHARS
        truncated = False
        if isinstance(content_in, list):
            for item in content_in:
                if not isinstance(item, dict):
                    continue
                entry = dict(item)
                if entry.get("type") == "text" and isinstance(entry.get("text"), str):
                    text = entry["text"]
                    if len(text) > budget:
                        text = text[:budget]
                        truncated = True
                    budget -= len(text)
                    entry["text"] = text
                    texts.append(text)
                elif isinstance(entry.get("data"), str):
                    if len(entry["data"]) > budget:
                        entry["data"] = ""
                        entry["truncated"] = True
                        truncated = True
                    else:
                        budget -= len(entry["data"])
                content.append(entry)
        out: dict[str, Any] = {
            "server_id": server_id,
            "tool": tool,
            "isError": bool(raw.get("isError", False)),
            "text": "\n".join(texts),
            "content": content,
            "structuredContent": raw.get("structuredContent"),
            "truncated": truncated,
            "untrusted": True,
        }
        if out["isError"]:
            raise McpClientError(
                f"Remote tool '{tool}' on '{server_id}' reported an error: {out['text'][:500]}",
                details={"server_id": server_id, "tool": tool},
                data=out,
            )
        return out

    def list_resources(self, server_id: str) -> list[dict[str, Any]]:
        return self._ensure_running(server_id).list_resources()

    def read_resource(self, server_id: str, uri: str) -> dict[str, Any]:
        result = self._ensure_running(server_id).read_resource(uri)
        return {"server_id": server_id, "uri": uri, "untrusted": True, **result}

    def get_stderr_tail(self, server_id: str, max_bytes: int = 4096) -> str:
        with self._lock:
            client = self._clients.get(server_id)
        if isinstance(client, McpStdioClient):
            return client.tail_stderr(max_bytes)
        path = self.config.logs_dir / "mcp" / f"{server_id}.stderr.log"
        if path.exists():
            try:
                return path.read_bytes()[-max_bytes:].decode("utf-8", errors="replace")
            except OSError:
                return ""
        return ""


# ---------------------------------------------------------------------------
# Kernel commands
# ---------------------------------------------------------------------------


class McpAddArgs(BaseModel):
    server_id: Optional[str] = Field(default=None, description="Unique server id (defaults to the preset name)")
    transport: Optional[Literal["stdio", "http"]] = Field(default=None, description="stdio or http (inferred)")
    preset: Optional[str] = Field(default=None, description="Preset name from mcpclient.presets")
    command: Optional[str] = None
    args: list[str] = Field(default_factory=list, description="Extra args (appended to preset args)")
    env: dict[str, str] = Field(default_factory=dict, description="Environment entries (stored encrypted)")
    cwd: Optional[str] = None
    url: Optional[str] = None
    headers: dict[str, str] = Field(default_factory=dict, description="HTTP headers (stored encrypted)")
    enabled: bool = True
    allowed_tools: Optional[list[str]] = Field(default=None, description="Allow-list of remote tool names/globs")
    namespace: Optional[str] = None
    meta: dict[str, Any] = Field(default_factory=dict)
    allow_loopback: bool = Field(default=False, description="Root only: allow loopback/private HTTP targets")
    request_timeout: Optional[float] = None
    start: bool = Field(default=False, description="Start the server immediately after adding it")


class McpServerIdArgs(BaseModel):
    server_id: str


class McpStopArgs(BaseModel):
    server_id: str
    disable: bool = False


class McpListArgs(BaseModel):
    server_id: Optional[str] = None


class McpToolsArgs(BaseModel):
    server_id: str
    refresh: bool = False


class McpCallArgs(BaseModel):
    server_id: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    args: Optional[dict[str, Any]] = None
    timeout: Optional[float] = None


class McpPresetsArgs(BaseModel):
    pass


def _resolve_manager(ctx: Any) -> McpClientManager:
    mgr = getattr(ctx, "mcp_client", None)
    if mgr is None:
        raise UsageError("External MCP client manager is not available in this kernel context.")
    return mgr  # type: ignore[no-any-return]


def _caller(ctx: Any) -> str:
    return str(getattr(ctx, "agent_id", "root") or "root")


def _handle_add(ctx: Any, args: McpAddArgs) -> dict[str, Any]:
    mgr = _resolve_manager(ctx)
    caller = _caller(ctx)
    command = args.command
    extra_args = list(args.args)
    transport = args.transport
    server_id = args.server_id
    if args.preset:
        preset = MCP_SERVER_PRESETS.get(args.preset)
        if preset is None:
            raise NotFoundError(
                f"Unknown MCP preset '{args.preset}'",
                details={"presets": sorted(MCP_SERVER_PRESETS.keys())},
            )
        command = command or preset["command"]
        extra_args = ([*preset["args"], *extra_args]) if command == preset["command"] else extra_args
        transport = transport or preset["transport"]
        server_id = server_id or args.preset
    if not server_id:
        raise UsageError("server_id is required.")
    if transport is None:
        transport = "http" if args.url else "stdio"
    info = mgr.add_server(
        server_id=server_id,
        transport=transport,
        command=command,
        args=extra_args,
        env=args.env,
        url=args.url,
        headers=args.headers,
        enabled=args.enabled,
        allowed_tools=args.allowed_tools,
        namespace=args.namespace,
        meta=args.meta,
        created_by=caller,
        cwd=args.cwd,
        allow_loopback=args.allow_loopback,
        request_timeout=args.request_timeout,
        preset=args.preset,
    )
    if args.start:
        info = mgr.start_server(server_id, caller=caller)
    return info


def _handle_list(ctx: Any, args: McpListArgs) -> dict[str, Any]:
    mgr = _resolve_manager(ctx)
    caller = _caller(ctx)
    servers = mgr.list_servers(agent_id=caller)
    if args.server_id:
        servers = [s for s in servers if s["server_id"] == args.server_id]
        if not servers:
            raise NotFoundError(f"MCP server '{args.server_id}' not found", details={"server_id": args.server_id})
    return {"servers": servers, "count": len(servers)}


def _handle_rm(ctx: Any, args: McpServerIdArgs) -> dict[str, Any]:
    return _resolve_manager(ctx).remove_server(args.server_id, caller=_caller(ctx))


def _handle_start(ctx: Any, args: McpServerIdArgs) -> dict[str, Any]:
    return _resolve_manager(ctx).start_server(args.server_id, caller=_caller(ctx))


def _handle_stop(ctx: Any, args: McpStopArgs) -> dict[str, Any]:
    return _resolve_manager(ctx).stop_server(args.server_id, caller=_caller(ctx), disable=args.disable)


def _handle_reload(ctx: Any, args: McpServerIdArgs) -> dict[str, Any]:
    return _resolve_manager(ctx).reload_server(args.server_id, caller=_caller(ctx))


def _handle_tools(ctx: Any, args: McpToolsArgs) -> dict[str, Any]:
    tools = _resolve_manager(ctx).list_remote_tools(args.server_id, caller=_caller(ctx), refresh=args.refresh)
    return {"server_id": args.server_id, "tools": tools, "count": len(tools), "untrusted": True}


def _handle_call(ctx: Any, args: McpCallArgs) -> dict[str, Any]:
    call_args = args.arguments if args.arguments else (args.args or {})
    return _resolve_manager(ctx).call_tool(
        args.server_id, args.tool, call_args, caller=_caller(ctx), timeout=args.timeout
    )


def _handle_presets(ctx: Any, args: McpPresetsArgs) -> dict[str, Any]:
    presets = [{"name": name, **copy.deepcopy(meta)} for name, meta in sorted(MCP_SERVER_PRESETS.items())]
    return {"presets": presets, "count": len(presets)}


def register_mcp_client_commands(registry: CommandRegistry) -> None:
    """Register ``mcpclient.*`` kernel commands (idempotent)."""
    specs = [
        CommandSpec(
            name="mcpclient.add",
            description="Register an external MCP server (stdio or HTTP). Secrets are encrypted at rest.",
            args_model=McpAddArgs,
            required_capability="mcpclient.manage",
            redact_fields={"env", "headers", "args"},
            handler=_handle_add,
        ),
        CommandSpec(
            name="mcpclient.list",
            description="List configured external MCP servers (secret values are never returned).",
            args_model=McpListArgs,
            required_capability="mcpclient.read",
            read_only=True,
            handler=_handle_list,
        ),
        CommandSpec(
            name="mcpclient.rm",
            description="Remove an external MCP server and unregister its tools.",
            args_model=McpServerIdArgs,
            required_capability="mcpclient.manage",
            handler=_handle_rm,
        ),
        CommandSpec(
            name="mcpclient.start",
            description="Start an external MCP server and register its tools as ext.<server>.<tool>.",
            args_model=McpServerIdArgs,
            required_capability="mcpclient.manage",
            handler=_handle_start,
        ),
        CommandSpec(
            name="mcpclient.stop",
            description="Stop an external MCP server and unregister its tools.",
            args_model=McpStopArgs,
            required_capability="mcpclient.manage",
            handler=_handle_stop,
        ),
        CommandSpec(
            name="mcpclient.reload",
            description="Restart an external MCP server and re-register its tools.",
            args_model=McpServerIdArgs,
            required_capability="mcpclient.manage",
            handler=_handle_reload,
        ),
        CommandSpec(
            name="mcpclient.tools",
            description="List the tools advertised by an external MCP server (untrusted metadata).",
            args_model=McpToolsArgs,
            required_capability="mcpclient.read",
            read_only=True,
            untrusted_output=True,
            handler=_handle_tools,
        ),
        CommandSpec(
            name="mcpclient.call",
            description="Call a tool on an external MCP server (requires the ext.<server>.<tool> capability).",
            args_model=McpCallArgs,
            required_capability="mcpclient.call",
            untrusted_output=True,
            handler=_handle_call,
        ),
        CommandSpec(
            name="mcpclient.presets",
            description="List metadata for well-known MCP server presets (nothing is installed automatically).",
            args_model=McpPresetsArgs,
            required_capability="mcpclient.read",
            read_only=True,
            handler=_handle_presets,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
