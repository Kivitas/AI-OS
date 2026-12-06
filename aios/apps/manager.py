# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterable, Mapping
from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator

from aios.apps.catalog import get_catalog_app, list_catalog_apps
from aios.apps.manifest import (
    AppManifest,
    VALID_INSTALLERS,
    parse_manifest,
    parse_simple_yaml,
    validate_app_name,
    validate_command_name,
    validate_package_name,
)
from aios.apps.signing import (
    SIGNATURE_ALGORITHM,
    _merge_trusted_entries,
    add_trusted_key,
    load_trusted_keys,
    require_signed_apps_env,
    verify_manifest_signature,
)
from aios.box.manager import BoxManager, ensure_box_schema
from aios.core.config import AIOSConfig
from aios.core.errors import InternalError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import AuditEntry, new_id, utc_now_iso
from aios.kernel.policy import PolicyEngine
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore


class _EmptyAppArgs(BaseModel):
    pass


class AppInstallArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")
    app: Optional[str] = Field(
        default=None,
        min_length=1,
        description="Catalog app name, custom app name, or inline JSON/YAML manifest (optional when 'manifest' is supplied).",
    )
    manifest: Optional[dict[str, Any]] = Field(default=None, description="Optional explicit app manifest mapping.")
    installer: Optional[str] = Field(default=None, description="Optional installer override (apt, pip, npm, cargo, custom).")
    packages: list[str] = Field(default_factory=list, description="Optional package list override.")
    require_signed: bool = Field(
        default=False,
        description="Require a valid Ed25519 manifest signature from a trusted key before installing.",
    )
    trusted_keys: list[str] = Field(
        default_factory=list,
        description="Optional additional trusted Ed25519 public key PEMs for manifest verification.",
    )

    @model_validator(mode="after")
    def _require_app_or_manifest(self) -> AppInstallArgs:
        if self.app is None and self.manifest is None:
            raise ValueError("Either 'app' or 'manifest' must be provided.")
        return self


class AppUninstallArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")
    app_name: str = Field(..., min_length=1, description="Installed app name to uninstall.")


class AppListArgs(BaseModel):
    box_id: Optional[str] = Field(default=None, description="Optional box ID filter.")


class AppInspectArgs(BaseModel):
    app_name: str = Field(..., min_length=1, description="App name to inspect.")
    box_id: Optional[str] = Field(default=None, description="Optional box ID to inspect an installed app.")


class AppRunArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")
    app_name: str = Field(..., min_length=1, description="Installed app name.")
    command_name: str = Field(..., min_length=1, description="Command name defined by the app manifest.")
    extra_args: list[str] = Field(default_factory=list, description="Additional arguments appended to argv_template.")
    cwd: Optional[str] = Field(default=None, description="Working directory inside the box.")
    timeout_s: Optional[float] = Field(
        default=None,
        gt=0,
        le=3600.0,
        description="Optional execution timeout override in seconds (defaults to the app command's timeout_s).",
    )


def _default_install_argv(installer: str, packages: list[str]) -> list[str]:
    if not packages:
        raise UsageError(
            f"Installer '{installer}' requires at least one package or an explicit 'install_cmd'.",
            details={"installer": installer},
        )
    validated = [validate_package_name(p) for p in packages]
    if installer == "apt":
        return ["apt-get", "install", "-y", *validated]
    if installer == "pip":
        return ["python3", "-m", "pip", "install", "--user", *validated]
    if installer == "npm":
        return ["npm", "install", "-g", *validated]
    if installer == "cargo":
        return ["cargo", "install", *validated]
    raise UsageError(
        f"Custom installer requires a non-empty 'install_cmd'.",
        details={"installer": installer},
    )


def _default_uninstall_argv(installer: str, packages: list[str]) -> list[str]:
    if not packages:
        return []
    validated = [validate_package_name(p) for p in packages]
    if installer == "apt":
        return ["apt-get", "remove", "-y", *validated]
    if installer == "pip":
        return ["python3", "-m", "pip", "uninstall", "-y", *validated]
    if installer == "npm":
        return ["npm", "uninstall", "-g", *validated]
    if installer == "cargo":
        return ["cargo", "uninstall", *validated]
    return []


class AppManager:
    """Manages app installation, uninstallation, inspection, and tool execution inside AIOS boxes."""

    def __init__(
        self,
        config: AIOSConfig,
        store: SQLiteStore,
        box_manager: Optional[BoxManager] = None,
        policy: Optional[PolicyEngine] = None,
        bus: Any = None,
        trusted_keys: Optional[Iterable[str | bytes] | Mapping[str, str | bytes]] = None,
        require_signed: Optional[bool] = None,
    ) -> None:
        self.config = config
        self.store = store
        self.policy = policy
        self.bus = bus
        self._extra_trusted_keys = trusted_keys
        self.require_signed = bool(require_signed) if require_signed is not None else False
        self.box_manager = (
            box_manager
            if box_manager is not None
            else BoxManager(config=config, store=store, policy=policy, bus=bus)
        )
        with self.store.transaction(immediate=True) as conn:
            ensure_box_schema(conn)

    def add_trusted_key(self, public_pem: str | bytes, expected_key_id: Optional[str] = None) -> str:
        """Pin an Ed25519 public key into this AIOS home's trusted app signing keyring."""
        return add_trusted_key(self.config.home_dir, public_pem, expected_key_id=expected_key_id)

    def list_trusted_keys(
        self,
        extra_keys: Optional[Iterable[str | bytes] | Mapping[str, str | bytes]] = None,
    ) -> dict[str, str]:
        """Return all trusted Ed25519 app signing public keys as ``{key_id: pem}``."""
        merged = load_trusted_keys(self.config.home_dir, extra_keys=self._extra_trusted_keys)
        if extra_keys is not None:
            _merge_trusted_entries(merged, extra_keys)
        return merged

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

    def _audit(
        self,
        command: str,
        agent_id: str,
        args: dict[str, Any],
        *,
        ok: bool = True,
        exit_code: int = 0,
        duration_ms: float = 0.0,
        error_code: Optional[str] = None,
    ) -> None:
        if self.policy is None:
            return
        recorder = getattr(self.policy, "record_audit", None)
        if not callable(recorder):
            return
        try:
            entry = AuditEntry(
                trace_id=new_id("tr"),
                agent_id=agent_id,
                command=command,
                args_json=json.dumps(args, sort_keys=True, default=str),
                ok=ok,
                exit_code=exit_code,
                duration_ms=round(duration_ms, 2),
                error_code=error_code,
                timestamp=utc_now_iso(),
            )
            recorder(entry)
        except Exception:
            pass

    @staticmethod
    def _manifest_to_catalog_dict(manifest: AppManifest) -> dict[str, Any]:
        data = manifest.to_dict()
        data["tools"] = manifest.tool_names()
        return data

    @staticmethod
    def _row_to_installed_dict(row: sqlite3.Row) -> dict[str, Any]:
        meta: dict[str, Any] = {}
        try:
            parsed = json.loads(row["meta_json"]) if row["meta_json"] else {}
            if isinstance(parsed, dict):
                meta = parsed
        except json.JSONDecodeError:
            meta = {}
        manifest_dict = meta.get("manifest") if isinstance(meta.get("manifest"), dict) else {}
        tools = meta.get("tools") if isinstance(meta.get("tools"), list) else []
        sig_verification = (
            meta.get("signature_verification")
            if isinstance(meta.get("signature_verification"), dict)
            else {
                "signed": False,
                "verified": False,
                "key_id": None,
                "algorithm": None,
                "reason": "unsigned",
                "require_signed": False,
            }
        )
        return {
            "app_id": row["app_id"],
            "box_id": row["box_id"],
            "name": row["name"],
            "version": manifest_dict.get("version", "1.0.0"),
            "description": manifest_dict.get("description", ""),
            "installer": manifest_dict.get("installer", "custom"),
            "packages": manifest_dict.get("packages", []),
            "command": row["command"],
            "port": row["port"],
            "status": row["status"],
            "tools": tools,
            "installed_by": meta.get("installed_by", "root"),
            "signature_verification": sig_verification,
            "manifest": manifest_dict,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _resolve_manifest(
        self,
        app_name_or_manifest: str | dict[str, Any] | AppManifest,
        *,
        installer: Optional[str] = None,
        packages: Optional[list[str]] = None,
    ) -> AppManifest:
        if installer is not None and installer not in VALID_INSTALLERS:
            raise UsageError(
                f"Invalid installer '{installer}'. Expected one of: {', '.join(VALID_INSTALLERS)}",
                details={"installer": installer},
            )
        override_packages: Optional[list[str]] = None
        if packages is not None:
            if not isinstance(packages, list):
                raise UsageError("packages must be a list of strings.")
            override_packages = [validate_package_name(p) for p in packages]

        manifest: AppManifest
        if isinstance(app_name_or_manifest, AppManifest):
            manifest = AppManifest.from_dict(app_name_or_manifest.to_dict())
        elif isinstance(app_name_or_manifest, dict):
            manifest = AppManifest.from_dict(app_name_or_manifest)
        elif isinstance(app_name_or_manifest, str):
            raw = app_name_or_manifest.strip()
            if not raw:
                raise UsageError("App name or manifest must not be empty.")
            if raw.startswith("{") or "\n" in raw:
                manifest = parse_manifest(raw)
            else:
                clean_name = validate_app_name(raw)
                catalog_entry = get_catalog_app(clean_name)
                if catalog_entry is not None:
                    manifest = catalog_entry
                elif installer is not None or (override_packages is not None and len(override_packages) > 0):
                    manifest = AppManifest(
                        name=clean_name,
                        installer=installer or "pip",
                        packages=list(override_packages or []),
                    )
                else:
                    raise NotFoundError(
                        f"App '{clean_name}' not found in curated catalog. "
                        "Provide a manifest or specify 'installer' and 'packages'.",
                        details={"app_name": clean_name},
                    )
        else:
            raise UsageError(
                f"Unsupported app specification type: {type(app_name_or_manifest).__name__}"
            )

        if installer is not None and installer != manifest.installer:
            manifest.installer = installer
        if override_packages is not None and len(override_packages) > 0:
            manifest.packages = list(override_packages)
        if manifest.installer != "custom":
            manifest.install_cmd = _default_install_argv(manifest.installer, manifest.packages)
            manifest.uninstall_cmd = _default_uninstall_argv(manifest.installer, manifest.packages)
        manifest.validate()
        return manifest

    @staticmethod
    def _is_inline_manifest_input(app_name_or_manifest: str | dict[str, Any] | AppManifest) -> bool:
        if isinstance(app_name_or_manifest, (AppManifest, dict)):
            return True
        if isinstance(app_name_or_manifest, str):
            raw = app_name_or_manifest.strip()
            return raw.startswith("{") or "\n" in raw
        return False

    def _require_custom_app_permission(
        self,
        agent_id: str,
        *,
        app_name: str,
        reason: str,
    ) -> None:
        if agent_id == "root":
            return
        if self.policy is not None and self.policy.has_capability(agent_id, "app.custom"):
            return
        raise PolicyDeniedError(
            f"Agent '{agent_id}' is not authorized to install custom app '{app_name}' ({reason}). "
            "Requires 'root' or explicit 'app.custom' capability.",
            details={
                "agent_id": agent_id,
                "app_name": app_name,
                "capability": "app.custom",
                "reason": reason,
            },
        )

    def _resolve_install_argv(self, manifest: AppManifest) -> list[str]:
        if manifest.installer != "custom":
            return _default_install_argv(manifest.installer, manifest.packages)
        if manifest.install_cmd:
            return list(manifest.install_cmd)
        return _default_install_argv(manifest.installer, manifest.packages)

    def _resolve_uninstall_argv(self, manifest: AppManifest) -> list[str]:
        if manifest.installer != "custom":
            return _default_uninstall_argv(manifest.installer, manifest.packages)
        if manifest.uninstall_cmd:
            return list(manifest.uninstall_cmd)
        return []

    @staticmethod
    def _extract_port(manifest: AppManifest) -> Optional[int]:
        for section in (manifest.gui, manifest.mcp):
            if isinstance(section, dict) and "port" in section and section["port"] is not None:
                try:
                    return int(section["port"])
                except (TypeError, ValueError):
                    return None
        return None

    # --------------------------------------------------------------- operations
    def list_catalog(self) -> list[dict[str, Any]]:
        """Return all curated built-in catalog apps."""
        return [self._manifest_to_catalog_dict(m) for m in list_catalog_apps()]

    @staticmethod
    def _extract_raw_manifest_dict(
        app_name_or_manifest: str | dict[str, Any] | AppManifest,
    ) -> Optional[dict[str, Any]]:
        if isinstance(app_name_or_manifest, dict):
            return app_name_or_manifest
        if isinstance(app_name_or_manifest, str):
            raw = app_name_or_manifest.strip()
            if raw.startswith("{") or "\n" in raw:
                return parse_simple_yaml(raw)
        return None

    def _verify_install_signature(
        self,
        *,
        agent_id: str,
        box_id: str,
        manifest: AppManifest,
        raw_manifest: Optional[dict[str, Any]],
        installer_override: Optional[str],
        packages_override: Optional[list[str]],
        require_signed: bool,
        trusted_keys: Optional[Iterable[str | bytes] | Mapping[str, str | bytes]],
        t0: float,
    ) -> dict[str, Any]:
        env_require_signed = require_signed_apps_env()
        effective_require = bool(require_signed) or bool(self.require_signed) or env_require_signed

        caller_trusted_keys: Optional[list[str | bytes] | Mapping[str, str | bytes]] = None
        has_caller_trusted_keys = False
        if trusted_keys is not None:
            if isinstance(trusted_keys, (str, bytes, bytearray)):
                has_caller_trusted_keys = True
                caller_trusted_keys = trusted_keys  # type: ignore[assignment]
            elif isinstance(trusted_keys, Mapping):
                has_caller_trusted_keys = len(trusted_keys) > 0
                if has_caller_trusted_keys:
                    caller_trusted_keys = trusted_keys
            else:
                tk_list = list(trusted_keys)
                has_caller_trusted_keys = len(tk_list) > 0
                if has_caller_trusted_keys:
                    caller_trusted_keys = tk_list

        # Prevent non-root callers from bypassing the pinned root keyring via ad-hoc trusted_keys.
        if has_caller_trusted_keys and agent_id != "root":
            duration_ms = (time.monotonic() - t0) * 1000.0
            self._audit(
                "app.install",
                agent_id,
                {
                    "box_id": box_id,
                    "app": manifest.name,
                    "phase": "signature_verification",
                    "reason": "caller_trusted_keys_denied",
                    "env_require_signed": env_require_signed,
                },
                ok=False,
                exit_code=3,
                duration_ms=duration_ms,
                error_code="ERR_POLICY_DENIED",
            )
            raise PolicyDeniedError(
                f"Agent '{agent_id}' is not authorized to supply ad-hoc 'trusted_keys' during app.install. "
                "Only 'root' may supply ad-hoc trusted_keys; pin keys out-of-band in "
                "<home_dir>/keys/trusted_app_keys.json or AIOS_APP_TRUSTED_KEYS.",
                details={
                    "agent_id": agent_id,
                    "app_name": manifest.name,
                    "reason": "caller_trusted_keys_denied",
                },
            )

        has_signature = (
            isinstance(raw_manifest, dict)
            and "signature" in raw_manifest
            and raw_manifest["signature"] is not None
        )

        if not has_signature:
            if effective_require:
                duration_ms = (time.monotonic() - t0) * 1000.0
                self._audit(
                    "app.install",
                    agent_id,
                    {
                        "box_id": box_id,
                        "app": manifest.name,
                        "phase": "signature_verification",
                        "reason": "unsigned",
                    },
                    ok=False,
                    exit_code=3,
                    duration_ms=duration_ms,
                    error_code="ERR_POLICY_DENIED",
                )
                raise PolicyDeniedError(
                    f"App '{manifest.name}' manifest is unsigned, but signed manifests are required "
                    "(require_signed=True or AIOS_REQUIRE_SIGNED_APPS=1).",
                    details={
                        "app_name": manifest.name,
                        "signed": False,
                        "verified": False,
                        "reason": "unsigned",
                    },
                )
            return {
                "signed": False,
                "verified": False,
                "key_id": None,
                "algorithm": None,
                "reason": "unsigned",
                "require_signed": False,
            }

        assert raw_manifest is not None
        # Reject overrides that would alter a signed manifest's installer or packages.
        if installer_override is not None and installer_override != raw_manifest.get("installer"):
            raise PolicyDeniedError(
                f"Cannot override 'installer' on signed app manifest '{manifest.name}'.",
                details={"app_name": manifest.name, "field": "installer"},
            )
        if packages_override is not None and list(packages_override) != list(raw_manifest.get("packages") or []):
            raise PolicyDeniedError(
                f"Cannot override 'packages' on signed app manifest '{manifest.name}'.",
                details={"app_name": manifest.name, "field": "packages"},
            )

        keyring = self.list_trusted_keys(extra_keys=caller_trusted_keys)
        valid, reason, key_id = verify_manifest_signature(raw_manifest, keyring)
        if not valid:
            duration_ms = (time.monotonic() - t0) * 1000.0
            self._audit(
                "app.install",
                agent_id,
                {
                    "box_id": box_id,
                    "app": manifest.name,
                    "phase": "signature_verification",
                    "key_id": key_id,
                    "reason": reason,
                },
                ok=False,
                exit_code=3,
                duration_ms=duration_ms,
                error_code="ERR_POLICY_DENIED",
            )
            raise PolicyDeniedError(
                f"App '{manifest.name}' manifest signature verification failed: {reason}",
                details={
                    "app_name": manifest.name,
                    "signed": True,
                    "verified": False,
                    "key_id": key_id,
                    "reason": reason,
                },
            )

        return {
            "signed": True,
            "verified": True,
            "key_id": key_id,
            "algorithm": SIGNATURE_ALGORITHM,
            "reason": "ok",
            "require_signed": effective_require,
        }

    def install_app(
        self,
        agent_id: str,
        box_id: str,
        app_name_or_manifest: str | dict[str, Any] | AppManifest,
        installer: Optional[str] = None,
        packages: Optional[list[str]] = None,
        *,
        require_signed: bool = False,
        trusted_keys: Optional[Iterable[str | bytes] | Mapping[str, str | bytes]] = None,
    ) -> dict[str, Any]:
        """Validate, verify signature if signed/required, and install an app inside ``box_id``."""
        t0 = time.monotonic()
        is_inline = self._is_inline_manifest_input(app_name_or_manifest)
        raw_manifest = self._extract_raw_manifest_dict(app_name_or_manifest)
        manifest = self._resolve_manifest(
            app_name_or_manifest,
            installer=installer,
            packages=packages,
        )
        sig_status = self._verify_install_signature(
            agent_id=agent_id,
            box_id=box_id,
            manifest=manifest,
            raw_manifest=raw_manifest,
            installer_override=installer,
            packages_override=packages,
            require_signed=require_signed,
            trusted_keys=trusted_keys,
            t0=t0,
        )
        if manifest.installer == "custom":
            self._require_custom_app_permission(
                agent_id,
                app_name=manifest.name,
                reason="installer='custom'",
            )
        elif is_inline and (manifest.verify_cmd or manifest.commands):
            self._require_custom_app_permission(
                agent_id,
                app_name=manifest.name,
                reason="inline manifest defines arbitrary verify_cmd or command argv_template",
            )
        install_argv = self._resolve_install_argv(manifest)

        # Enforce tenant access and existence via BoxManager (never touch host).
        box = self.box_manager.inspect_box(box_id, caller_agent=agent_id)
        resolved_box_id = str(box["box_id"])

        install_res = self.box_manager.exec_in_box(
            resolved_box_id,
            install_argv,
            timeout_s=300.0,
            caller_agent=agent_id,
        )
        if int(install_res.get("exit_code", 1)) != 0:
            duration_ms = (time.monotonic() - t0) * 1000.0
            self._audit(
                "app.install",
                agent_id,
                {"box_id": resolved_box_id, "app": manifest.name, "installer": manifest.installer},
                ok=False,
                exit_code=int(install_res.get("exit_code", 1)),
                duration_ms=duration_ms,
                error_code="ERR_INTERNAL",
            )
            raise InternalError(
                f"Failed to install app '{manifest.name}' in box '{resolved_box_id}' "
                f"(exit_code={install_res.get('exit_code')}).",
                details={
                    "box_id": resolved_box_id,
                    "app_name": manifest.name,
                    "exit_code": install_res.get("exit_code"),
                    "stdout": install_res.get("stdout", ""),
                    "stderr": install_res.get("stderr", ""),
                },
            )

        verify_res: Optional[dict[str, Any]] = None
        if manifest.verify_cmd:
            verify_res = self.box_manager.exec_in_box(
                resolved_box_id,
                list(manifest.verify_cmd),
                timeout_s=60.0,
                caller_agent=agent_id,
            )
            if int(verify_res.get("exit_code", 1)) != 0:
                duration_ms = (time.monotonic() - t0) * 1000.0
                self._audit(
                    "app.install",
                    agent_id,
                    {"box_id": resolved_box_id, "app": manifest.name, "phase": "verify"},
                    ok=False,
                    exit_code=int(verify_res.get("exit_code", 1)),
                    duration_ms=duration_ms,
                    error_code="ERR_INTERNAL",
                )
                raise InternalError(
                    f"Verification failed for app '{manifest.name}' in box '{resolved_box_id}' "
                    f"(exit_code={verify_res.get('exit_code')}).",
                    details={
                        "box_id": resolved_box_id,
                        "app_name": manifest.name,
                        "exit_code": verify_res.get("exit_code"),
                        "stdout": verify_res.get("stdout", ""),
                        "stderr": verify_res.get("stderr", ""),
                    },
                )

        now = utc_now_iso()
        tools = manifest.tool_names()
        port = self._extract_port(manifest)
        cmd_summary = " ".join(install_argv)
        meta = {
            "manifest": manifest.to_dict(),
            "tools": tools,
            "installed_by": agent_id,
            "install_exit_code": install_res.get("exit_code", 0),
            "verify_exit_code": verify_res.get("exit_code", 0) if verify_res is not None else None,
            "signature_verification": sig_status,
        }

        with self.store.transaction(immediate=True) as conn:
            existing = conn.execute(
                "SELECT app_id, created_at FROM box_apps WHERE box_id = ? AND name = ?",
                (resolved_box_id, manifest.name),
            ).fetchone()
            if existing is not None:
                app_id = str(existing["app_id"])
                conn.execute(
                    """
                    UPDATE box_apps
                    SET command = ?, port = ?, status = 'installed', meta_json = ?, updated_at = ?
                    WHERE app_id = ?
                    """,
                    (cmd_summary, port, json.dumps(meta, sort_keys=True), now, app_id),
                )
            else:
                app_id = new_id("app")
                conn.execute(
                    """
                    INSERT INTO box_apps (
                        app_id, box_id, name, command, port, status, meta_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'installed', ?, ?, ?)
                    """,
                    (
                        app_id,
                        resolved_box_id,
                        manifest.name,
                        cmd_summary,
                        port,
                        json.dumps(meta, sort_keys=True),
                        now,
                        now,
                    ),
                )

        duration_ms = (time.monotonic() - t0) * 1000.0
        self._audit(
            "app.install",
            agent_id,
            {
                "box_id": resolved_box_id,
                "app_id": app_id,
                "app": manifest.name,
                "installer": manifest.installer,
                "packages": manifest.packages,
            },
            ok=True,
            exit_code=0,
            duration_ms=duration_ms,
        )
        self._emit_event(
            "app.installed",
            {
                "app_id": app_id,
                "box_id": resolved_box_id,
                "name": manifest.name,
                "version": manifest.version,
                "installer": manifest.installer,
                "tools": tools,
            },
            agent_id=agent_id,
        )

        row = self.store.fetchone("SELECT * FROM box_apps WHERE app_id = ?", (app_id,))
        assert row is not None
        result = self._row_to_installed_dict(row)
        result["install_result"] = install_res
        result["verify_result"] = verify_res
        return result

    def uninstall_app(
        self,
        agent_id: str,
        box_id: str,
        app_name: str,
    ) -> dict[str, Any]:
        """Uninstall an app from ``box_id``, running uninstall_cmd if applicable and removing DB state."""
        t0 = time.monotonic()
        clean_name = validate_app_name(app_name)
        box = self.box_manager.inspect_box(box_id, caller_agent=agent_id)
        resolved_box_id = str(box["box_id"])

        row = self.store.fetchone(
            "SELECT * FROM box_apps WHERE box_id = ? AND name = ?",
            (resolved_box_id, clean_name),
        )
        if row is None:
            raise NotFoundError(
                f"App '{clean_name}' is not installed in box '{resolved_box_id}'.",
                details={"box_id": resolved_box_id, "app_name": clean_name},
            )

        app_id = str(row["app_id"])
        uninstall_result: Optional[dict[str, Any]] = None
        try:
            meta = json.loads(row["meta_json"]) if row["meta_json"] else {}
            manifest_dict = meta.get("manifest") if isinstance(meta, dict) else None
            if isinstance(manifest_dict, dict) and manifest_dict.get("name"):
                manifest = AppManifest.from_dict(manifest_dict)
                uninstall_argv = self._resolve_uninstall_argv(manifest)
                if uninstall_argv and box.get("status") == "running":
                    uninstall_result = self.box_manager.exec_in_box(
                        resolved_box_id,
                        uninstall_argv,
                        timeout_s=180.0,
                        caller_agent=agent_id,
                    )
        except Exception as exc:
            uninstall_result = {"exit_code": -1, "stdout": "", "stderr": str(exc)}

        with self.store.transaction(immediate=True) as conn:
            conn.execute("DELETE FROM box_apps WHERE app_id = ?", (app_id,))

        duration_ms = (time.monotonic() - t0) * 1000.0
        self._audit(
            "app.uninstall",
            agent_id,
            {"box_id": resolved_box_id, "app_id": app_id, "app": clean_name},
            ok=True,
            exit_code=0,
            duration_ms=duration_ms,
        )
        self._emit_event(
            "app.uninstalled",
            {"app_id": app_id, "box_id": resolved_box_id, "name": clean_name},
            agent_id=agent_id,
        )
        return {
            "uninstalled": True,
            "app_id": app_id,
            "box_id": resolved_box_id,
            "name": clean_name,
            "uninstall_result": uninstall_result,
        }

    def list_installed(
        self,
        agent_id: str,
        box_id: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """List installed apps visible to ``agent_id``, optionally filtered by ``box_id``."""
        if box_id is not None:
            box = self.box_manager.inspect_box(box_id, caller_agent=agent_id)
            rows = self.store.fetchall(
                "SELECT * FROM box_apps WHERE box_id = ? ORDER BY created_at ASC",
                (box["box_id"],),
            )
            return [self._row_to_installed_dict(r) for r in rows]

        accessible_boxes = self.box_manager.list_boxes(caller_agent=agent_id)
        if not accessible_boxes:
            return []
        box_ids = [str(b["box_id"]) for b in accessible_boxes]
        placeholders = ", ".join("?" for _ in box_ids)
        rows = self.store.fetchall(
            f"SELECT * FROM box_apps WHERE box_id IN ({placeholders}) ORDER BY created_at ASC",
            tuple(box_ids),
        )
        return [self._row_to_installed_dict(r) for r in rows]

    def inspect_app(
        self,
        agent_id: str,
        app_name: str,
        box_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Inspect an installed app (if ``box_id`` is given) or a curated catalog app."""
        clean_name = validate_app_name(app_name)
        if box_id is not None:
            box = self.box_manager.inspect_box(box_id, caller_agent=agent_id)
            row = self.store.fetchone(
                "SELECT * FROM box_apps WHERE box_id = ? AND name = ?",
                (box["box_id"], clean_name),
            )
            if row is None:
                raise NotFoundError(
                    f"App '{clean_name}' is not installed in box '{box['box_id']}'.",
                    details={"box_id": box["box_id"], "app_name": clean_name},
                )
            data = self._row_to_installed_dict(row)
            data["source"] = "installed"
            return data

        catalog_entry = get_catalog_app(clean_name)
        if catalog_entry is not None:
            data = self._manifest_to_catalog_dict(catalog_entry)
            data["source"] = "catalog"
            return data

        installed = [a for a in self.list_installed(agent_id) if a["name"] == clean_name]
        if installed:
            data = dict(installed[0])
            data["source"] = "installed"
            return data

        raise NotFoundError(
            f"App '{clean_name}' not found in catalog or installed boxes.",
            details={"app_name": clean_name},
        )

    def run_app_command(
        self,
        agent_id: str,
        box_id: str,
        app_name: str,
        command_name: str,
        extra_args: Optional[list[str]] = None,
        cwd: Optional[str] = None,
        timeout_s: Optional[float] = None,
    ) -> dict[str, Any]:
        """Run an exposed ``app.<app_name>.<command_name>`` command inside ``box_id``."""
        t0 = time.monotonic()
        clean_app = validate_app_name(app_name)
        clean_cmd = validate_command_name(command_name)
        tool_name = f"app.{clean_app}.{clean_cmd}"

        box = self.box_manager.inspect_box(box_id, caller_agent=agent_id)
        resolved_box_id = str(box["box_id"])

        row = self.store.fetchone(
            "SELECT * FROM box_apps WHERE box_id = ? AND name = ?",
            (resolved_box_id, clean_app),
        )
        if row is None:
            raise NotFoundError(
                f"App '{clean_app}' is not installed in box '{resolved_box_id}'.",
                details={"box_id": resolved_box_id, "app_name": clean_app},
            )

        try:
            meta = json.loads(row["meta_json"]) if row["meta_json"] else {}
            manifest_dict = meta.get("manifest") if isinstance(meta, dict) else None
            if not isinstance(manifest_dict, dict):
                raise UsageError(f"Corrupt manifest metadata for app '{clean_app}'.")
            manifest = AppManifest.from_dict(manifest_dict)
        except json.JSONDecodeError as exc:
            raise InternalError(f"Corrupt metadata JSON for app '{clean_app}': {exc}") from exc

        cmd_spec = manifest.get_command(clean_cmd)
        if cmd_spec is None:
            raise NotFoundError(
                f"Command '{clean_cmd}' not found on app '{clean_app}'.",
                details={
                    "app_name": clean_app,
                    "command_name": clean_cmd,
                    "available_commands": [c.name for c in manifest.commands],
                },
            )

        clean_extra: list[str] = []
        if extra_args is not None:
            if not isinstance(extra_args, list):
                raise UsageError("extra_args must be a list of strings.")
            if len(extra_args) > 0 and not cmd_spec.allow_extra_args:
                raise UsageError(
                    f"Command '{tool_name}' does not allow extra arguments.",
                    details={"tool_name": tool_name},
                )
            for idx, arg in enumerate(extra_args):
                if not isinstance(arg, str) or "\x00" in arg:
                    raise UsageError(
                        f"extra_args[{idx}] must be a string without NUL bytes.",
                        details={"index": idx},
                    )
                clean_extra.append(arg)

        # Build argv strictly as a list (never shell=True).
        argv: list[str] = list(cmd_spec.argv_template) + clean_extra
        effective_timeout = float(timeout_s) if timeout_s is not None else float(cmd_spec.timeout_s)
        if effective_timeout <= 0 or effective_timeout > 3600.0:
            raise UsageError(f"timeout_s must be in (0, 3600] (got {effective_timeout}).")

        exec_res = self.box_manager.exec_in_box(
            resolved_box_id,
            argv,
            cwd=cwd,
            timeout_s=effective_timeout,
            caller_agent=agent_id,
        )
        duration_ms = (time.monotonic() - t0) * 1000.0
        exit_code = int(exec_res.get("exit_code", 0))
        timed_out = bool(exec_res.get("timed_out", False))

        self._audit(
            tool_name,
            agent_id,
            {
                "box_id": resolved_box_id,
                "app_name": clean_app,
                "command_name": clean_cmd,
                "argv": argv[:8],
                "exit_code": exit_code,
            },
            ok=(exit_code == 0 and not timed_out),
            exit_code=exit_code,
            duration_ms=duration_ms,
        )

        return {
            "tool_name": tool_name,
            "app_name": clean_app,
            "command_name": clean_cmd,
            "box_id": resolved_box_id,
            "argv": argv,
            "stdout": str(exec_res.get("stdout", "")),
            "stderr": str(exec_res.get("stderr", "")),
            "exit_code": exit_code,
            "duration_ms": float(exec_res.get("duration_ms", round(duration_ms, 2))),
            "timed_out": timed_out,
            "truncated": bool(exec_res.get("truncated", False)),
        }

    # ------------------------------------------------------ command registration
    def register_commands(self, registry: CommandRegistry) -> None:
        """Register all ``app.*`` commands bound to this AppManager on ``registry``."""
        _register_app_command_specs(registry, bound_manager=self)


def _resolve_app_manager(ctx: Any, bound_manager: Optional[AppManager] = None) -> AppManager:
    if bound_manager is not None:
        return bound_manager
    mgr = getattr(ctx, "apps", None)
    if mgr is not None:
        return mgr
    return AppManager(
        config=ctx.config,
        store=ctx.store,
        box_manager=getattr(ctx, "boxes", None),
        policy=getattr(ctx, "policy", None),
        bus=getattr(ctx, "bus", None),
    )


def _register_app_command_specs(
    registry: CommandRegistry,
    *,
    bound_manager: Optional[AppManager] = None,
) -> None:
    def _caller(ctx: Any) -> str:
        return str(getattr(ctx, "agent_id", "root") or "root")

    def _mgr(ctx: Any) -> AppManager:
        return _resolve_app_manager(ctx, bound_manager=bound_manager)

    def _handle_catalog(ctx: Any, _args: _EmptyAppArgs) -> dict[str, Any]:
        apps = _mgr(ctx).list_catalog()
        return {"apps": apps, "count": len(apps)}

    def _handle_install(ctx: Any, args: AppInstallArgs) -> dict[str, Any]:
        if args.manifest is not None:
            target: str | dict[str, Any] = args.manifest
        elif args.app is not None:
            target = args.app
        else:
            raise UsageError("Either 'app' or 'manifest' must be provided.")
        return _mgr(ctx).install_app(
            _caller(ctx),
            args.box_id,
            target,
            installer=args.installer,
            packages=args.packages if args.packages else None,
            require_signed=args.require_signed,
            trusted_keys=args.trusted_keys if args.trusted_keys else None,
        )

    def _handle_uninstall(ctx: Any, args: AppUninstallArgs) -> dict[str, Any]:
        return _mgr(ctx).uninstall_app(_caller(ctx), args.box_id, args.app_name)

    def _handle_ls(ctx: Any, args: AppListArgs) -> dict[str, Any]:
        apps = _mgr(ctx).list_installed(_caller(ctx), box_id=args.box_id)
        return {"apps": apps, "count": len(apps)}

    def _handle_inspect(ctx: Any, args: AppInspectArgs) -> dict[str, Any]:
        return _mgr(ctx).inspect_app(_caller(ctx), args.app_name, box_id=args.box_id)

    def _handle_run(ctx: Any, args: AppRunArgs) -> dict[str, Any]:
        return _mgr(ctx).run_app_command(
            _caller(ctx),
            args.box_id,
            args.app_name,
            args.command_name,
            extra_args=args.extra_args,
            cwd=args.cwd,
            timeout_s=args.timeout_s,
        )

    specs = [
        CommandSpec(
            name="app.catalog",
            description="List curated applications available for installation in AIOS boxes.",
            args_model=_EmptyAppArgs,
            required_capability="app.read",
            read_only=True,
            handler=_handle_catalog,
        ),
        CommandSpec(
            name="app.install",
            description="Install a curated or custom application inside a sandbox box.",
            args_model=AppInstallArgs,
            required_capability="app.write",
            handler=_handle_install,
        ),
        CommandSpec(
            name="app.uninstall",
            description="Uninstall an application from a sandbox box.",
            args_model=AppUninstallArgs,
            required_capability="app.write",
            handler=_handle_uninstall,
        ),
        CommandSpec(
            name="app.ls",
            description="List applications installed in sandbox boxes visible to the caller.",
            args_model=AppListArgs,
            required_capability="app.read",
            read_only=True,
            handler=_handle_ls,
        ),
        CommandSpec(
            name="app.inspect",
            description="Inspect a catalog or installed box application manifest.",
            args_model=AppInspectArgs,
            required_capability="app.read",
            read_only=True,
            handler=_handle_inspect,
        ),
        CommandSpec(
            name="app.run",
            description="Run an exposed command from an application installed inside a box.",
            args_model=AppRunArgs,
            required_capability="app.exec",
            untrusted_output=True,
            handler=_handle_run,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)


def register_app_commands(registry: CommandRegistry) -> None:
    """Register all ``app.*`` commands on ``registry`` using the kernel context's AppManager."""
    _register_app_command_specs(registry, bound_manager=None)
