# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Obsidian Vault and Obsidian MCP integration bridge for AIOS Brain."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from aios.brain.vault import BrainVault
from aios.core.config import AIOSConfig
from aios.core.errors import UsageError
from aios.core.models import utc_now_iso
from aios.providers.vault import ProviderSecretVault
from aios.store.sqlite_store import SQLiteStore

_CONFIG_ROW_ID = "default"
_API_KEY_AAD = "brain.obsidian.api_key"
_SHELL_WRAPPERS: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return bool(ip_obj.ipv4_mapped.is_loopback)
    return bool(ip_obj.is_loopback)


def _validate_mcp_url(
    mcp_url: str,
    *,
    has_api_key: bool,
    policy: Any = None,
) -> str:
    raw = str(mcp_url).strip()
    if not raw or any(c in raw for c in "\r\n\x00"):
        raise UsageError(
            "Obsidian MCP URL must be a valid non-empty http(s) URL without control characters."
        )
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").strip().lower()
    hostname = (parsed.hostname or "").strip().lower()
    if scheme not in ("http", "https") or not hostname:
        raise UsageError(
            "Obsidian MCP URL must be an absolute http(s) URL with a valid hostname.",
            details={"mcp_url": raw},
        )
    try:
        _ = parsed.port
    except ValueError as exc:
        raise UsageError(
            f"Invalid port in Obsidian MCP URL: {exc}",
            details={"mcp_url": raw},
        ) from exc
    if parsed.username or parsed.password:
        raise UsageError(
            "Credentials in Obsidian MCP URL are not allowed; provide 'api_key' instead."
        )
    if has_api_key and scheme != "https" and not _is_loopback_host(hostname):
        raise UsageError(
            "Plaintext http:// Obsidian MCP URL with an API key is only permitted for loopback hosts; use https:// for non-loopback hosts.",
            details={"mcp_url": raw, "hostname": hostname},
        )
    if policy is not None and hasattr(policy, "check_domain"):
        policy.check_domain("root", raw)
    return raw


def _validate_mcp_command(
    mcp_command: list[str],
    *,
    allow_shell_wrapper: bool = False,
) -> list[str]:
    if not isinstance(mcp_command, (list, tuple)) or len(mcp_command) == 0:
        raise UsageError("mcp_command must be a non-empty list of strings.")
    validated: list[str] = []
    for idx, entry in enumerate(mcp_command):
        if not isinstance(entry, str) or not entry.strip() or "\x00" in entry:
            raise UsageError(
                f"mcp_command[{idx}] must be a non-empty string with no NUL bytes.",
                details={"index": idx},
            )
        validated.append(entry)
    exe_name = validated[0].strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not allow_shell_wrapper and exe_name in _SHELL_WRAPPERS:
        raise UsageError(
            f"Shell wrapper '{exe_name}' is not allowed as mcp_command[0] unless explicitly allowed.",
            details={"command": validated[0]},
        )
    return validated


class ObsidianBridge:
    """Connects an existing Obsidian vault directory and/or Obsidian MCP server to AIOS Brain."""

    def __init__(
        self,
        config: AIOSConfig,
        store: SQLiteStore,
        vault: BrainVault,
        on_sync_reindex: Optional[Callable[[], dict[str, Any]]] = None,
        policy: Any = None,
    ) -> None:
        self.config = config
        self.store = store
        self.vault = vault
        self._on_sync_reindex = on_sync_reindex
        self.policy = policy
        self._secret_vault = ProviderSecretVault(config.home_dir)
        self.restore_from_db()

    def _load_row(self) -> Optional[sqlite3.Row]:
        try:
            return self.store.fetchone(
                "SELECT * FROM brain_obsidian_config WHERE id = ?",
                (_CONFIG_ROW_ID,),
            )
        except sqlite3.Error:
            return None

    def restore_from_db(self) -> None:
        """Restore persisted external Obsidian vault configuration into ``BrainVault`` if available."""
        row = self._load_row()
        if row is None:
            return
        vault_path = row["vault_path"]
        mode = str(row["mode"] or "mirror")
        if vault_path:
            p = Path(str(vault_path)).expanduser()
            if p.is_dir():
                try:
                    self.vault.set_external_vault(p, mode=mode)
                except Exception:
                    pass

    def connect_vault(
        self,
        vault_path: Optional[str | Path] = None,
        mode: str = "mirror",
        mcp_server_id: Optional[str] = None,
        mcp_transport: Optional[str] = None,
        mcp_command: Optional[list[str]] = None,
        mcp_url: Optional[str] = None,
        api_key: Optional[str] = None,
        allow_shell_wrapper: bool = False,
    ) -> dict[str, Any]:
        """Connect an Obsidian vault directory and/or an Obsidian MCP server.

        Stores configuration in ``brain_obsidian_config`` with any ``api_key`` encrypted
        via AES-256-GCM (never persisted in plaintext).
        """
        mode_norm = (mode or "mirror").strip().lower()
        if mode_norm not in ("primary", "mirror"):
            raise UsageError(
                "Obsidian mode must be 'primary' or 'mirror'.",
                details={"mode": mode},
            )

        if not vault_path and not mcp_server_id and mcp_command is None and not mcp_url:
            raise UsageError(
                "Provide at least 'vault_path' or an Obsidian MCP server configuration."
            )

        validated_command: Optional[list[str]] = None
        if mcp_command is not None:
            validated_command = _validate_mcp_command(
                mcp_command,
                allow_shell_wrapper=allow_shell_wrapper,
            )

        mcp_url_norm: Optional[str] = None
        if mcp_url is not None and str(mcp_url).strip():
            mcp_url_norm = str(mcp_url).strip()

        transport_norm: Optional[str] = None
        if mcp_transport is not None and mcp_transport.strip():
            transport_norm = mcp_transport.strip().lower()
            if transport_norm not in ("stdio", "http"):
                raise UsageError(
                    "Obsidian MCP transport must be 'stdio' or 'http'.",
                    details={"mcp_transport": mcp_transport},
                )
        elif mcp_url_norm:
            transport_norm = "http"
        elif validated_command or mcp_server_id:
            transport_norm = "stdio"

        cmd_json = json.dumps(validated_command) if validated_command else None

        existing = self._load_row()
        existing_url = existing["mcp_url"] if existing is not None else None
        existing_cmd_json = existing["mcp_command_json"] if existing is not None else None
        target_changed = existing is not None and (
            mcp_url_norm != existing_url or cmd_json != existing_cmd_json
        )

        if api_key is not None and api_key.strip():
            ciphertext: Optional[str]
            nonce: Optional[str]
            hint: Optional[str]
            ciphertext, nonce, hint = self._secret_vault.encrypt(
                api_key.strip(),
                aad=_API_KEY_AAD,
            )
        elif target_changed:
            ciphertext = None
            nonce = None
            hint = None
        else:
            ciphertext = existing["api_key_ciphertext"] if existing is not None else None
            nonce = existing["api_key_nonce"] if existing is not None else None
            hint = existing["api_key_hint"] if existing is not None else None

        if mcp_url_norm is not None:
            mcp_url_norm = _validate_mcp_url(
                mcp_url_norm,
                has_api_key=bool(ciphertext),
                policy=self.policy,
            )

        resolved_vault_str: Optional[str] = None
        if vault_path is not None and str(vault_path).strip():
            ext_path = self.vault.set_external_vault(vault_path, mode=mode_norm)
            resolved_vault_str = str(ext_path)

        now_iso = utc_now_iso()

        with self.store.transaction(immediate=True):
            self.store.execute(
                """
                INSERT INTO brain_obsidian_config (
                    id, vault_path, mode, mcp_server_id, mcp_transport,
                    mcp_command_json, mcp_url,
                    api_key_ciphertext, api_key_nonce, api_key_hint,
                    last_sync_at, last_sync_summary_json, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    vault_path = excluded.vault_path,
                    mode = excluded.mode,
                    mcp_server_id = excluded.mcp_server_id,
                    mcp_transport = excluded.mcp_transport,
                    mcp_command_json = excluded.mcp_command_json,
                    mcp_url = excluded.mcp_url,
                    api_key_ciphertext = excluded.api_key_ciphertext,
                    api_key_nonce = excluded.api_key_nonce,
                    api_key_hint = excluded.api_key_hint,
                    updated_at = excluded.updated_at
                """,
                (
                    _CONFIG_ROW_ID,
                    resolved_vault_str,
                    mode_norm,
                    mcp_server_id,
                    transport_norm,
                    cmd_json,
                    mcp_url_norm,
                    ciphertext,
                    nonce,
                    hint,
                    existing["last_sync_at"] if existing is not None else None,
                    existing["last_sync_summary_json"] if existing is not None else None,
                    now_iso,
                ),
            )

        return self.status()

    def get_decrypted_api_key(self) -> Optional[str]:
        """Decrypt the stored Obsidian API key for internal runtime calls (never expose in CLI output)."""
        row = self._load_row()
        if row is None or not row["api_key_ciphertext"] or not row["api_key_nonce"]:
            return None
        return self._secret_vault.decrypt(
            str(row["api_key_ciphertext"]),
            str(row["api_key_nonce"]),
            aad=_API_KEY_AAD,
        )

    def status(self) -> dict[str, Any]:
        """Return current Obsidian vault and MCP integration status (never exposes plaintext API key)."""
        row = self._load_row()
        if row is None:
            return {
                "connected": False,
                "vault_path": None,
                "vault_exists": False,
                "mode": None,
                "mcp_server_id": None,
                "mcp_transport": None,
                "mcp_command": None,
                "mcp_url": None,
                "api_key_configured": False,
                "api_key_hint": None,
                "last_sync_at": None,
                "last_sync_summary": None,
                "local_vault_root": str(self.vault.local_root),
                "active_vault_root": str(self.vault.active_root),
            }

        vault_path_str = row["vault_path"]
        vault_exists = bool(vault_path_str and Path(str(vault_path_str)).is_dir())
        try:
            mcp_command = json.loads(row["mcp_command_json"]) if row["mcp_command_json"] else None
        except ValueError:
            mcp_command = None
        try:
            last_sync_summary = (
                json.loads(row["last_sync_summary_json"])
                if row["last_sync_summary_json"]
                else None
            )
        except ValueError:
            last_sync_summary = None

        return {
            "connected": bool(
                vault_path_str
                or row["mcp_server_id"]
                or row["mcp_command_json"]
                or row["mcp_url"]
            ),
            "vault_path": vault_path_str,
            "vault_exists": vault_exists,
            "mode": str(row["mode"] or "mirror"),
            "mcp_server_id": row["mcp_server_id"],
            "mcp_transport": row["mcp_transport"],
            "mcp_command": mcp_command,
            "mcp_url": row["mcp_url"],
            "api_key_configured": bool(row["api_key_ciphertext"]),
            "api_key_hint": row["api_key_hint"],
            "last_sync_at": row["last_sync_at"],
            "last_sync_summary": last_sync_summary,
            "updated_at": row["updated_at"],
            "local_vault_root": str(self.vault.local_root),
            "active_vault_root": str(self.vault.active_root),
        }

    def sync_now(self, direction: str = "bidirectional") -> dict[str, Any]:
        """Synchronize the connected Obsidian vault and re-index Brain SQLite tables."""
        row = self._load_row()
        if row is None or not row["vault_path"]:
            raise UsageError(
                "No Obsidian vault directory is connected. Run 'brain.obsidian.connect' first."
            )

        self.vault.set_external_vault(str(row["vault_path"]), mode=str(row["mode"] or "mirror"))
        sync_summary = self.vault.sync_external_vault(direction=direction)

        reindex_summary: Optional[dict[str, Any]] = None
        if callable(self._on_sync_reindex):
            reindex_summary = self._on_sync_reindex()

        now_iso = utc_now_iso()
        combined = dict(sync_summary)
        if reindex_summary is not None:
            combined["index"] = reindex_summary

        with self.store.transaction(immediate=True):
            self.store.execute(
                """
                UPDATE brain_obsidian_config
                SET last_sync_at = ?, last_sync_summary_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (now_iso, json.dumps(combined), now_iso, _CONFIG_ROW_ID),
            )

        return {
            "ok": True,
            "synced_at": now_iso,
            **combined,
        }

    def _build_mcp_client(
        self,
        *,
        allow_loopback: bool = True,
        timeout: float = 15.0,
    ) -> Any:
        """Instantiate an ``McpStdioClient`` or ``McpHttpClient`` for the configured Obsidian MCP server."""
        from aios.mcp.client import McpHttpClient, McpStdioClient

        st = self.status()
        if not st["connected"]:
            raise UsageError(
                "No Obsidian MCP server is connected. Run 'brain.obsidian.connect' first."
            )

        api_key = self.get_decrypted_api_key()
        transport = st.get("mcp_transport")
        mcp_url = st.get("mcp_url")
        mcp_command = st.get("mcp_command")

        if transport == "http" or (mcp_url and transport != "stdio"):
            if not mcp_url:
                raise UsageError("Obsidian HTTP MCP transport requires 'mcp_url'.")
            validated_url = _validate_mcp_url(
                str(mcp_url),
                has_api_key=bool(api_key),
                policy=self.policy,
            )
            headers: dict[str, str] = {}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            return McpHttpClient(
                url=validated_url,
                headers=headers,
                policy=self.policy,
                allow_loopback=allow_loopback,
                request_timeout=timeout,
                startup_timeout=timeout,
            )

        if not mcp_command or not isinstance(mcp_command, list):
            raise UsageError(
                "Obsidian stdio MCP transport requires 'mcp_command' (list of command + args)."
            )
        validated_cmd = _validate_mcp_command(mcp_command, allow_shell_wrapper=True)

        cmd = validated_cmd[0]
        args = validated_cmd[1:]
        env: dict[str, str] = {}
        if api_key:
            env["OBSIDIAN_API_KEY"] = api_key
        if st.get("vault_path"):
            env["OBSIDIAN_VAULT_PATH"] = str(st["vault_path"])
        return McpStdioClient(
            command=cmd,
            args=args,
            env=env,
            request_timeout=timeout,
            startup_timeout=timeout,
            max_restarts=0,
        )

    def probe_mcp(
        self,
        *,
        allow_loopback: bool = True,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """Connect to the configured Obsidian MCP server, complete initialize handshake, and list tools."""
        client = self._build_mcp_client(allow_loopback=allow_loopback, timeout=timeout)
        try:
            client.start()
            tools = client.list_tools(timeout=timeout)
            return {
                "ok": True,
                "transport": client.transport,
                "protocol_version": client.negotiated_protocol,
                "server_info": dict(client.server_info),
                "tools": [str(t.get("name", "")) for t in tools if isinstance(t, dict)],
                "tool_count": len(tools),
            }
        finally:
            client.stop()

    def call_mcp_tool(
        self,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        *,
        allow_loopback: bool = True,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """Invoke a specific tool on the configured Obsidian MCP server over stdio or HTTP."""
        if not tool_name or not tool_name.strip():
            raise UsageError("tool_name must be a non-empty string.")
        client = self._build_mcp_client(allow_loopback=allow_loopback, timeout=timeout)
        try:
            client.start()
            res = client.call_tool(tool_name.strip(), arguments or {}, timeout=timeout)
            return {
                "ok": not bool(res.get("isError", False)),
                "transport": client.transport,
                "tool": tool_name.strip(),
                "result": res,
            }
        finally:
            client.stop()

    def query_mcp(
        self,
        query: str,
        *,
        tool_name: Optional[str] = None,
        allow_loopback: bool = True,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """Query the connected Obsidian MCP server using a search tool (auto-detected if omitted)."""
        preferred_search_tools = (
            "search_notes",
            "obsidian_simple_search",
            "search_vault",
            "obsidian_search",
            "search",
        )
        client = self._build_mcp_client(allow_loopback=allow_loopback, timeout=timeout)
        try:
            client.start()
            chosen = (tool_name or "").strip()
            if not chosen:
                tools = client.list_tools(timeout=timeout)
                available = [str(t.get("name", "")) for t in tools if isinstance(t, dict)]
                for candidate in preferred_search_tools:
                    if candidate in available:
                        chosen = candidate
                        break
                if not chosen:
                    if not available:
                        raise UsageError("Connected Obsidian MCP server exposes no tools.")
                    raise UsageError(
                        "Connected Obsidian MCP server exposes no recognized search tool; specify 'tool_name' explicitly.",
                        details={
                            "available_tools": available,
                            "recognized_search_tools": list(preferred_search_tools),
                        },
                    )
            res = client.call_tool(chosen, {"query": query}, timeout=timeout)
            return {
                "ok": not bool(res.get("isError", False)),
                "transport": client.transport,
                "tool": chosen,
                "query": query,
                "result": res,
            }
        finally:
            client.stop()

    def export_mcp_config(self) -> dict[str, Any]:
        """Return a ready-to-paste MCP server configuration for Hermes/OpenClaw/Claude Code/Obsidian."""
        st = self.status()
        servers: dict[str, Any] = {
            "aios-brain": {
                "transport": "stdio",
                "command": "python3",
                "args": ["-m", "aios", "mcp", "serve"],
                "env": {
                    "AIOS_HOME": str(self.config.home_dir),
                },
            }
        }

        if st["connected"]:
            server_name = str(st["mcp_server_id"] or "obsidian")
            if st["mcp_transport"] == "http" or st["mcp_url"]:
                entry: dict[str, Any] = {
                    "transport": "http",
                    "url": st["mcp_url"] or "http://127.0.0.1:27123",
                }
                if st["api_key_configured"]:
                    entry["headers"] = {"Authorization": "Bearer ${OBSIDIAN_API_KEY}"}
                servers[server_name] = entry
            else:
                cmd_list = st["mcp_command"] or ["npx", "-y", "mcp-obsidian"]
                args = list(cmd_list[1:])
                if st["vault_path"] and st["vault_path"] not in args:
                    args.append(str(st["vault_path"]))
                entry = {
                    "transport": "stdio",
                    "command": str(cmd_list[0]),
                    "args": args,
                }
                if st["api_key_configured"]:
                    entry["env"] = {"OBSIDIAN_API_KEY": "${OBSIDIAN_API_KEY}"}
                servers[server_name] = entry

        return {
            "mcpServers": servers,
            "vault_path": st["vault_path"],
            "mode": st["mode"],
        }
