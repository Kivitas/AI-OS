# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Multi-user & Role-Based Access Control (RBAC) engine for AIOS.

Provides SQLite-backed users, built-in and custom roles with fine-grained command/resource
permissions, user-to-role bindings, strict tenant isolation, privilege-escalation protection,
and audit logging.
"""

from __future__ import annotations

import fnmatch
import json
import re
from typing import Any, Optional

from pydantic import BaseModel, Field

from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_PERM_RE = re.compile(r"^[A-Za-z0-9_*.:/-]{1,128}$")

BUILTIN_ROLES: dict[str, dict[str, Any]] = {
    "admin": {
        "description": "Full administrative access within the bound tenant.",
        "permissions": ["*"],
    },
    "operator": {
        "description": "Operational control over boxes, harnesses, jobs, channels, and telemetry.",
        "permissions": [
            "system.*",
            "box.*",
            "harness.*",
            "jobs.*",
            "workflow.*",
            "channel.*",
            "trigger.*",
            "provider.list",
            "model.*",
            "usage.*",
            "cost.*",
            "trace.*",
            "brain.read",
            "brain.search",
            "rbac.read",
            "rbac.check",
        ],
    },
    "developer": {
        "description": "Development access to boxes, brain, memory, tasks, MCP tools, and LLM chat.",
        "permissions": [
            "box.create",
            "box.exec",
            "box.list",
            "box.inspect",
            "box.stop",
            "brain.*",
            "memory.*",
            "task.*",
            "harness.list",
            "harness.run",
            "mcpclient.read",
            "mcpclient.call",
            "skill.*",
            "llm.chat",
            "cost.summary",
            "trace.list",
            "trace.get",
            "rbac.check",
        ],
    },
    "viewer": {
        "description": "Read-only observability and inspection access.",
        "permissions": [
            "system.status",
            "system.version",
            "system.doctor",
            "box.list",
            "box.inspect",
            "brain.read",
            "brain.search",
            "memory.read",
            "task.read",
            "provider.list",
            "cost.summary",
            "trace.list",
            "trace.get",
            "rbac.check",
        ],
    },
}


def _validate_identifier(value: str, field_name: str) -> str:
    clean = (value or "").strip()
    if not clean or not _ID_RE.match(clean):
        raise UsageError(
            f"Invalid {field_name} '{value}': must match ^[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}$",
            details={field_name: value},
        )
    return clean


def _validate_tenant(value: str, *, allow_wildcard: bool = False) -> str:
    clean = (value or "").strip()
    if allow_wildcard and clean == "*":
        return "*"
    return _validate_identifier(clean, "tenant_id")


def _validate_permissions(permissions: list[str]) -> list[str]:
    if not permissions:
        raise UsageError("At least one permission pattern is required.")
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in permissions:
        p = str(raw).strip()
        if not p or not _PERM_RE.match(p):
            raise UsageError(
                f"Invalid permission pattern '{raw}'.",
                details={"permission": raw},
            )
        if p not in seen:
            seen.add(p)
            cleaned.append(p)
    return cleaned


def _permission_matches(pattern: str, permission: str, resource: Optional[str] = None) -> bool:
    """Return True if ``pattern`` grants ``permission`` (optionally scoped to ``resource``)."""
    if pattern == "*":
        return True
    if resource:
        # Resource-scoped pattern e.g. "box.exec:box-123" or "box.*:box-*"
        if ":" in pattern:
            p_perm, p_res = pattern.split(":", 1)
            return fnmatch.fnmatchcase(permission, p_perm) and fnmatch.fnmatchcase(resource, p_res)
        return fnmatch.fnmatchcase(permission, pattern)
    # No resource specified: a resource-scoped pattern cannot match a bare permission check
    if ":" in pattern:
        return False
    return fnmatch.fnmatchcase(permission, pattern)


def _pattern_subsumes(holder_patterns: list[str], target_pattern: str) -> bool:
    """Return True if ``holder_patterns`` strictly covers ``target_pattern`` (anti-escalation)."""
    for hp in holder_patterns:
        if hp == "*":
            return True
        if hp == target_pattern:
            return True
        if ":" in target_pattern and ":" not in hp:
            t_perm = target_pattern.split(":", 1)[0]
            if fnmatch.fnmatchcase(t_perm, hp):
                return True
        elif ":" not in target_pattern and ":" not in hp:
            if hp.endswith(".*") and target_pattern.startswith(hp[:-1]):
                return True
            if fnmatch.fnmatchcase(target_pattern, hp) and "*" not in target_pattern:
                return True
    return False


class RBACManager:
    """SQLite-backed multi-user & RBAC engine with tenant isolation and audit logging."""

    def __init__(self, store: SQLiteStore, bus: Any = None) -> None:
        self.store = store
        self.bus = bus
        self._ensure_schema()
        self._seed_builtin_roles()

    def _ensure_schema(self) -> None:
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rbac_users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    status TEXT NOT NULL DEFAULT 'active',
                    display_name TEXT,
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rbac_roles (
                    role_name TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT '*',
                    description TEXT NOT NULL DEFAULT '',
                    permissions_json TEXT NOT NULL,
                    is_builtin INTEGER NOT NULL DEFAULT 0,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rbac_user_roles (
                    user_id TEXT NOT NULL,
                    role_name TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    assigned_by TEXT NOT NULL,
                    assigned_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, role_name, tenant_id),
                    FOREIGN KEY (user_id) REFERENCES rbac_users(user_id) ON DELETE CASCADE,
                    FOREIGN KEY (role_name) REFERENCES rbac_roles(role_name) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rbac_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    user_id TEXT,
                    tenant_id TEXT,
                    permission TEXT,
                    allowed INTEGER,
                    reason TEXT,
                    details_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rbac_users_tenant ON rbac_users(tenant_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rbac_user_roles_user ON rbac_user_roles(user_id, tenant_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rbac_audit_ts ON rbac_audit_log(ts)"
            )

    def _seed_builtin_roles(self) -> None:
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            for role_name, spec in BUILTIN_ROLES.items():
                existing = conn.execute(
                    "SELECT 1 FROM rbac_roles WHERE role_name = ?", (role_name,)
                ).fetchone()
                if existing is None:
                    conn.execute(
                        """
                        INSERT INTO rbac_roles (
                            role_name, tenant_id, description, permissions_json,
                            is_builtin, created_by, created_at, updated_at
                        ) VALUES (?, '*', ?, ?, 1, 'root', ?, ?)
                        """,
                        (
                            role_name,
                            spec["description"],
                            json.dumps(spec["permissions"]),
                            now,
                            now,
                        ),
                    )

    def _audit(
        self,
        *,
        actor: str,
        action: str,
        user_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        permission: Optional[str] = None,
        allowed: Optional[bool] = None,
        reason: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        now = utc_now_iso()
        allowed_int = None if allowed is None else (1 if allowed else 0)
        self.store.execute(
            """
            INSERT INTO rbac_audit_log (
                ts, actor, action, user_id, tenant_id, permission, allowed, reason, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                actor,
                action,
                user_id,
                tenant_id,
                permission,
                allowed_int,
                reason,
                json.dumps(details or {}, sort_keys=True),
            ),
        )
        if self.bus is not None:
            pub = getattr(self.bus, "publish", None)
            if callable(pub):
                try:
                    pub(
                        topic=f"rbac.{action}",
                        agent_id=actor,
                        payload={
                            "user_id": user_id,
                            "tenant_id": tenant_id,
                            "permission": permission,
                            "allowed": allowed,
                            "reason": reason,
                        },
                    )
                except Exception:
                    pass

    def _caller_permissions(self, caller: str, tenant_id: str) -> list[str]:
        if caller == "root":
            return ["*"]
        user_row = self.store.fetchone(
            "SELECT tenant_id, status FROM rbac_users WHERE user_id = ?", (caller,)
        )
        if user_row is None or str(user_row["status"]) != "active":
            return []
        if tenant_id != "*" and str(user_row["tenant_id"]) != tenant_id:
            return []
        rows = self.store.fetchall(
            """
            SELECT r.permissions_json
            FROM rbac_user_roles ur
            JOIN rbac_roles r ON r.role_name = ur.role_name
            WHERE ur.user_id = ? AND ur.tenant_id = ?
            """,
            (caller, str(user_row["tenant_id"])),
        )
        perms: list[str] = []
        for r in rows:
            try:
                loaded = json.loads(r["permissions_json"])
                if isinstance(loaded, list):
                    perms.extend(str(p) for p in loaded)
            except (TypeError, json.JSONDecodeError):
                pass
        return perms

    def _caller_tenant(self, caller: str, action: str) -> str:
        user_row = self.store.fetchone(
            "SELECT tenant_id, status FROM rbac_users WHERE user_id = ?", (caller,)
        )
        if user_row is None or str(user_row["status"]) != "active":
            self._audit(
                actor=caller,
                action=action,
                allowed=False,
                reason="caller_not_active_or_unknown",
            )
            raise PolicyDeniedError(
                f"Caller '{caller}' is not an active RBAC user.",
                details={"caller": caller, "action": action},
            )
        return str(user_row["tenant_id"])

    def _require_admin_or_manage(self, caller: str, tenant_id: str, action: str) -> None:
        if caller == "root":
            return
        if tenant_id == "*":
            self._audit(
                actor=caller,
                action=action,
                tenant_id=tenant_id,
                allowed=False,
                reason="global_scope_requires_root",
            )
            raise PolicyDeniedError(
                f"Caller '{caller}' cannot modify global ('*') RBAC scope; root is required.",
                details={"caller": caller, "tenant_id": tenant_id, "action": action},
            )
        auth = self.authorize(caller, "rbac.manage", tenant_id=tenant_id, audit=False)
        if not auth["allowed"]:
            self._audit(
                actor=caller,
                action=action,
                tenant_id=tenant_id,
                permission="rbac.manage",
                allowed=False,
                reason=auth["reason"],
            )
            raise PolicyDeniedError(
                f"Caller '{caller}' is not authorized to perform '{action}' in tenant '{tenant_id}'.",
                details={"caller": caller, "tenant_id": tenant_id, "action": action, "reason": auth["reason"]},
            )

    def _user_roles(self, user_id: str) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            """
            SELECT role_name, tenant_id, assigned_by, assigned_at
            FROM rbac_user_roles
            WHERE user_id = ?
            ORDER BY role_name ASC
            """,
            (user_id,),
        )
        return [
            {
                "role_name": str(r["role_name"]),
                "tenant_id": str(r["tenant_id"]),
                "assigned_by": str(r["assigned_by"]),
                "assigned_at": str(r["assigned_at"]),
            }
            for r in rows
        ]

    # ------------------------------------------------------------------ users
    def create_user(
        self,
        user_id: str,
        username: Optional[str] = None,
        tenant_id: str = "default",
        display_name: Optional[str] = None,
        roles: Optional[list[str]] = None,
        meta: Optional[dict[str, Any]] = None,
        caller: str = "root",
    ) -> dict[str, Any]:
        clean_uid = _validate_identifier(user_id, "user_id")
        clean_uname = _validate_identifier(username or clean_uid, "username")
        clean_tenant = _validate_tenant(tenant_id, allow_wildcard=False)
        self._require_admin_or_manage(caller, clean_tenant, "user.create")

        now = utc_now_iso()
        existing = self.store.fetchone(
            "SELECT user_id FROM rbac_users WHERE user_id = ? OR username = ?",
            (clean_uid, clean_uname),
        )
        if existing is not None:
            raise ConflictError(
                f"User '{clean_uid}' or username '{clean_uname}' already exists.",
                details={"user_id": clean_uid, "username": clean_uname},
            )

        # Pre-validate all initial roles before inserting so creation + binding is atomic.
        validated_roles: list[str] = []
        if roles:
            seen_roles: set[str] = set()
            caller_perms = self._caller_permissions(caller, clean_tenant) if caller != "root" else ["*"]
            for raw_role in roles:
                clean_rname = _validate_identifier(raw_role, "role_name")
                if clean_rname in seen_roles:
                    continue
                role = self.get_role(clean_rname)
                if role["tenant_id"] != "*" and role["tenant_id"] != clean_tenant:
                    self._audit(
                        actor=caller,
                        action="role.assign",
                        user_id=clean_uid,
                        tenant_id=clean_tenant,
                        allowed=False,
                        reason="cross_tenant_role_denied",
                        details={"role_name": clean_rname},
                    )
                    if caller == "root":
                        raise PolicyDeniedError(
                            f"Role '{clean_rname}' is scoped to tenant '{role['tenant_id']}' "
                            f"and cannot be assigned in tenant '{clean_tenant}'.",
                            details={
                                "role_name": clean_rname,
                                "role_tenant": role["tenant_id"],
                                "tenant_id": clean_tenant,
                            },
                        )
                    raise PolicyDeniedError(
                        f"Tenant isolation violation: role '{clean_rname}' cannot be assigned in this tenant.",
                        details={"role_name": clean_rname, "tenant_id": clean_tenant},
                    )
                if caller != "root":
                    for perm in role["permissions"]:
                        if not _pattern_subsumes(caller_perms, perm):
                            self._audit(
                                actor=caller,
                                action="role.assign",
                                user_id=clean_uid,
                                tenant_id=clean_tenant,
                                permission=perm,
                                allowed=False,
                                reason="privilege_escalation_denied",
                                details={"role_name": clean_rname},
                            )
                            raise PolicyDeniedError(
                                f"Privilege escalation denied: caller '{caller}' cannot assign role "
                                f"'{clean_rname}' containing permission '{perm}'.",
                                details={"caller": caller, "role_name": clean_rname, "permission": perm},
                            )
                seen_roles.add(clean_rname)
                validated_roles.append(clean_rname)

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO rbac_users (
                    user_id, username, tenant_id, status, display_name,
                    meta_json, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?)
                """,
                (
                    clean_uid,
                    clean_uname,
                    clean_tenant,
                    display_name,
                    json.dumps(meta or {}, sort_keys=True),
                    caller,
                    now,
                    now,
                ),
            )
            for rname in validated_roles:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO rbac_user_roles (
                        user_id, role_name, tenant_id, assigned_by, assigned_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (clean_uid, rname, clean_tenant, caller, now),
                )

        self._audit(
            actor=caller,
            action="user.create",
            user_id=clean_uid,
            tenant_id=clean_tenant,
            allowed=True,
            reason="created",
            details={"username": clean_uname, "roles": validated_roles},
        )
        for rname in validated_roles:
            self._audit(
                actor=caller,
                action="role.assign",
                user_id=clean_uid,
                tenant_id=clean_tenant,
                allowed=True,
                reason="assigned",
                details={"role_name": rname},
            )

        return self.get_user(clean_uid)

    def get_user(self, user_id: str) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT * FROM rbac_users WHERE user_id = ?", (user_id,)
        )
        if row is None:
            raise NotFoundError(f"RBAC user '{user_id}' not found.", details={"user_id": user_id})
        return {
            "user_id": str(row["user_id"]),
            "username": str(row["username"]),
            "tenant_id": str(row["tenant_id"]),
            "status": str(row["status"]),
            "display_name": row["display_name"],
            "meta": json.loads(row["meta_json"]) if row["meta_json"] else {},
            "roles": self._user_roles(str(row["user_id"])),
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_users(
        self,
        tenant_id: Optional[str] = None,
        caller: str = "root",
    ) -> list[dict[str, Any]]:
        if caller != "root":
            caller_tenant = self._caller_tenant(caller, "user.list")
            if tenant_id is not None and tenant_id.strip():
                clean_tenant = _validate_tenant(tenant_id, allow_wildcard=False)
                if clean_tenant != caller_tenant:
                    self._audit(
                        actor=caller,
                        action="user.list",
                        tenant_id=clean_tenant,
                        allowed=False,
                        reason="cross_tenant_read_denied",
                    )
                    raise PolicyDeniedError(
                        f"Caller '{caller}' cannot list users outside their own tenant.",
                        details={"caller": caller, "requested_tenant": clean_tenant},
                    )
            else:
                clean_tenant = caller_tenant
            rows = self.store.fetchall(
                "SELECT user_id FROM rbac_users WHERE tenant_id = ? ORDER BY user_id ASC",
                (clean_tenant,),
            )
            return [self.get_user(str(r["user_id"])) for r in rows]

        if tenant_id:
            clean_tenant = _validate_tenant(tenant_id, allow_wildcard=False)
            rows = self.store.fetchall(
                "SELECT user_id FROM rbac_users WHERE tenant_id = ? ORDER BY user_id ASC",
                (clean_tenant,),
            )
        else:
            rows = self.store.fetchall("SELECT user_id FROM rbac_users ORDER BY user_id ASC")
        return [self.get_user(str(r["user_id"])) for r in rows]

    # ------------------------------------------------------------------ roles
    def create_role(
        self,
        role_name: str,
        permissions: list[str],
        description: str = "",
        tenant_id: str = "*",
        caller: str = "root",
    ) -> dict[str, Any]:
        clean_role = _validate_identifier(role_name, "role_name")
        clean_tenant = _validate_tenant(tenant_id, allow_wildcard=True)
        clean_perms = _validate_permissions(permissions)

        self._require_admin_or_manage(caller, clean_tenant, "role.create")

        if clean_role in BUILTIN_ROLES:
            raise ConflictError(
                f"Cannot overwrite built-in role '{clean_role}'.",
                details={"role_name": clean_role},
            )

        existing = self.store.fetchone(
            "SELECT 1 FROM rbac_roles WHERE role_name = ?", (clean_role,)
        )
        if existing is not None:
            raise ConflictError(
                f"Role '{clean_role}' already exists.",
                details={"role_name": clean_role},
            )

        # Anti-escalation: non-root callers cannot create a role with permissions they lack.
        if caller != "root":
            caller_perms = self._caller_permissions(caller, clean_tenant)
            for perm in clean_perms:
                if not _pattern_subsumes(caller_perms, perm):
                    self._audit(
                        actor=caller,
                        action="role.create",
                        tenant_id=clean_tenant,
                        permission=perm,
                        allowed=False,
                        reason="privilege_escalation_denied",
                    )
                    raise PolicyDeniedError(
                        f"Privilege escalation denied: caller '{caller}' cannot grant permission '{perm}'.",
                        details={"caller": caller, "role_name": clean_role, "permission": perm},
                    )

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO rbac_roles (
                    role_name, tenant_id, description, permissions_json,
                    is_builtin, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    clean_role,
                    clean_tenant,
                    description.strip(),
                    json.dumps(clean_perms),
                    caller,
                    now,
                    now,
                ),
            )

        self._audit(
            actor=caller,
            action="role.create",
            tenant_id=clean_tenant,
            allowed=True,
            reason="created",
            details={"role_name": clean_role, "permissions": clean_perms},
        )
        return self.get_role(clean_role)

    def get_role(self, role_name: str) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT * FROM rbac_roles WHERE role_name = ?", (role_name,)
        )
        if row is None:
            raise NotFoundError(f"RBAC role '{role_name}' not found.", details={"role_name": role_name})
        return {
            "role_name": str(row["role_name"]),
            "tenant_id": str(row["tenant_id"]),
            "description": str(row["description"]),
            "permissions": json.loads(row["permissions_json"]),
            "is_builtin": bool(row["is_builtin"]),
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_roles(
        self,
        tenant_id: Optional[str] = None,
        caller: str = "root",
    ) -> list[dict[str, Any]]:
        if caller != "root":
            caller_tenant = self._caller_tenant(caller, "role.list")
            if tenant_id is not None and tenant_id.strip():
                clean_tenant = _validate_tenant(tenant_id, allow_wildcard=True)
                if clean_tenant != caller_tenant:
                    self._audit(
                        actor=caller,
                        action="role.list",
                        tenant_id=clean_tenant,
                        allowed=False,
                        reason="cross_tenant_read_denied",
                    )
                    raise PolicyDeniedError(
                        f"Caller '{caller}' cannot list roles outside their own tenant.",
                        details={"caller": caller, "requested_tenant": clean_tenant},
                    )
            else:
                clean_tenant = caller_tenant
            rows = self.store.fetchall(
                "SELECT role_name FROM rbac_roles WHERE tenant_id = '*' OR tenant_id = ? ORDER BY is_builtin DESC, role_name ASC",
                (clean_tenant,),
            )
            return [self.get_role(str(r["role_name"])) for r in rows]

        if tenant_id:
            clean_tenant = _validate_tenant(tenant_id, allow_wildcard=True)
            rows = self.store.fetchall(
                "SELECT role_name FROM rbac_roles WHERE tenant_id = '*' OR tenant_id = ? ORDER BY is_builtin DESC, role_name ASC",
                (clean_tenant,),
            )
        else:
            rows = self.store.fetchall(
                "SELECT role_name FROM rbac_roles ORDER BY is_builtin DESC, role_name ASC"
            )
        return [self.get_role(str(r["role_name"])) for r in rows]

    def assign_role(
        self,
        user_id: str,
        role_name: str,
        tenant_id: Optional[str] = None,
        caller: str = "root",
    ) -> dict[str, Any]:
        clean_uid = _validate_identifier(user_id, "user_id")
        clean_role = _validate_identifier(role_name, "role_name")

        caller_tenant: Optional[str] = None
        if caller != "root":
            caller_tenant = self._caller_tenant(caller, "role.assign")
            auth_tenant = (
                _validate_tenant(tenant_id, allow_wildcard=False)
                if tenant_id is not None and tenant_id.strip()
                else caller_tenant
            )
            # Authorize caller BEFORE looking up target user or role to avoid existence/tenant disclosure.
            self._require_admin_or_manage(caller, auth_tenant, "role.assign")

        user = self.get_user(clean_uid)
        role = self.get_role(clean_role)

        effective_tenant = _validate_tenant(tenant_id or user["tenant_id"], allow_wildcard=False)

        # Strict tenant isolation: user cannot be bound to a different tenant (or across caller's tenant).
        if effective_tenant != user["tenant_id"] or (
            caller_tenant is not None and user["tenant_id"] != caller_tenant
        ):
            self._audit(
                actor=caller,
                action="role.assign",
                user_id=clean_uid,
                tenant_id=effective_tenant,
                allowed=False,
                reason="cross_tenant_binding_denied",
                details={"role_name": clean_role},
            )
            if caller == "root":
                raise PolicyDeniedError(
                    f"Tenant isolation violation: user '{clean_uid}' belongs to tenant "
                    f"'{user['tenant_id']}', cannot assign role in tenant '{effective_tenant}'.",
                    details={
                        "user_id": clean_uid,
                        "user_tenant": user["tenant_id"],
                        "requested_tenant": effective_tenant,
                    },
                )
            raise PolicyDeniedError(
                "Tenant isolation violation: cannot assign role across tenant boundaries.",
                details={"user_id": clean_uid},
            )

        # Tenant-scoped role cannot be assigned in a different tenant.
        if role["tenant_id"] != "*" and role["tenant_id"] != effective_tenant:
            self._audit(
                actor=caller,
                action="role.assign",
                user_id=clean_uid,
                tenant_id=effective_tenant,
                allowed=False,
                reason="cross_tenant_role_denied",
                details={"role_name": clean_role},
            )
            if caller == "root":
                raise PolicyDeniedError(
                    f"Role '{clean_role}' is scoped to tenant '{role['tenant_id']}' "
                    f"and cannot be assigned in tenant '{effective_tenant}'.",
                    details={
                        "role_name": clean_role,
                        "role_tenant": role["tenant_id"],
                        "tenant_id": effective_tenant,
                    },
                )
            raise PolicyDeniedError(
                f"Tenant isolation violation: role '{clean_role}' cannot be assigned in this tenant.",
                details={"role_name": clean_role, "tenant_id": effective_tenant},
            )

        # Anti-escalation: non-root cannot assign a role with permissions they do not hold.
        if caller != "root":
            caller_perms = self._caller_permissions(caller, effective_tenant)
            for perm in role["permissions"]:
                if not _pattern_subsumes(caller_perms, perm):
                    self._audit(
                        actor=caller,
                        action="role.assign",
                        user_id=clean_uid,
                        tenant_id=effective_tenant,
                        permission=perm,
                        allowed=False,
                        reason="privilege_escalation_denied",
                        details={"role_name": clean_role},
                    )
                    raise PolicyDeniedError(
                        f"Privilege escalation denied: caller '{caller}' cannot assign role "
                        f"'{clean_role}' containing permission '{perm}'.",
                        details={"caller": caller, "role_name": clean_role, "permission": perm},
                    )

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO rbac_user_roles (
                    user_id, role_name, tenant_id, assigned_by, assigned_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (clean_uid, clean_role, effective_tenant, caller, now),
            )

        self._audit(
            actor=caller,
            action="role.assign",
            user_id=clean_uid,
            tenant_id=effective_tenant,
            allowed=True,
            reason="assigned",
            details={"role_name": clean_role},
        )
        return {
            "user_id": clean_uid,
            "role_name": clean_role,
            "tenant_id": effective_tenant,
            "assigned_by": caller,
            "assigned_at": now,
        }

    # ------------------------------------------------------------------ authorization
    def authorize(
        self,
        user_id: str,
        permission: str,
        tenant_id: Optional[str] = None,
        resource: Optional[str] = None,
        audit: bool = True,
        caller: str = "root",
    ) -> dict[str, Any]:
        clean_perm = (permission or "").strip()
        if not clean_perm:
            raise UsageError("Permission must be non-empty.")

        caller_tenant: Optional[str] = None
        if caller != "root":
            caller_tenant = self._caller_tenant(caller, "authorize")
            if tenant_id is not None and tenant_id.strip():
                clean_req_tenant = _validate_tenant(tenant_id, allow_wildcard=False)
                if clean_req_tenant != caller_tenant:
                    if audit:
                        self._audit(
                            actor=caller,
                            action="authorize",
                            user_id=user_id,
                            tenant_id=clean_req_tenant,
                            permission=clean_perm,
                            allowed=False,
                            reason="cross_tenant_check_denied",
                        )
                    raise PolicyDeniedError(
                        f"Caller '{caller}' cannot check permissions outside their own tenant.",
                        details={"caller": caller, "requested_tenant": clean_req_tenant},
                    )

        row = self.store.fetchone(
            "SELECT user_id, tenant_id, status FROM rbac_users WHERE user_id = ?",
            (user_id,),
        )
        if row is None:
            result = {
                "allowed": False,
                "user_id": user_id,
                "tenant_id": tenant_id if tenant_id is not None else caller_tenant,
                "permission": clean_perm,
                "resource": resource,
                "matched_role": None,
                "matched_pattern": None,
                "reason": "user_not_found",
            }
            if audit:
                self._audit(
                    actor=caller if caller != "root" else user_id,
                    action="authorize",
                    user_id=user_id,
                    tenant_id=result["tenant_id"],
                    permission=clean_perm,
                    allowed=False,
                    reason="user_not_found",
                )
            return result

        user_tenant = str(row["tenant_id"])
        if caller_tenant is not None and user_tenant != caller_tenant:
            if audit:
                self._audit(
                    actor=caller,
                    action="authorize",
                    user_id=user_id,
                    tenant_id=caller_tenant,
                    permission=clean_perm,
                    allowed=False,
                    reason="cross_tenant_check_denied",
                )
            raise PolicyDeniedError(
                f"Caller '{caller}' cannot check permissions for a user in another tenant.",
                details={"caller": caller, "user_id": user_id},
            )

        effective_tenant = tenant_id if tenant_id is not None else user_tenant

        if str(row["status"]) != "active":
            result = {
                "allowed": False,
                "user_id": user_id,
                "tenant_id": effective_tenant,
                "permission": clean_perm,
                "resource": resource,
                "matched_role": None,
                "matched_pattern": None,
                "reason": "user_disabled",
            }
            if audit:
                self._audit(
                    actor=user_id,
                    action="authorize",
                    user_id=user_id,
                    tenant_id=effective_tenant,
                    permission=clean_perm,
                    allowed=False,
                    reason="user_disabled",
                )
            return result

        # Strict tenant isolation check
        if tenant_id is not None and tenant_id != user_tenant:
            result = {
                "allowed": False,
                "user_id": user_id,
                "tenant_id": tenant_id,
                "permission": clean_perm,
                "resource": resource,
                "matched_role": None,
                "matched_pattern": None,
                "reason": "tenant_mismatch",
            }
            if audit:
                self._audit(
                    actor=user_id,
                    action="authorize",
                    user_id=user_id,
                    tenant_id=tenant_id,
                    permission=clean_perm,
                    allowed=False,
                    reason="tenant_mismatch",
                    details={"user_tenant": user_tenant},
                )
            return result

        role_rows = self.store.fetchall(
            """
            SELECT r.role_name, r.permissions_json
            FROM rbac_user_roles ur
            JOIN rbac_roles r ON r.role_name = ur.role_name
            WHERE ur.user_id = ? AND ur.tenant_id = ?
            ORDER BY r.role_name ASC
            """,
            (user_id, effective_tenant),
        )

        matched_role: Optional[str] = None
        matched_pattern: Optional[str] = None
        for rr in role_rows:
            try:
                patterns = json.loads(rr["permissions_json"])
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(patterns, list):
                continue
            for pat in patterns:
                if _permission_matches(str(pat), clean_perm, resource=resource):
                    matched_role = str(rr["role_name"])
                    matched_pattern = str(pat)
                    break
            if matched_role is not None:
                break

        allowed = matched_role is not None
        reason = "allowed" if allowed else "permission_denied"
        result = {
            "allowed": allowed,
            "user_id": user_id,
            "tenant_id": effective_tenant,
            "permission": clean_perm,
            "resource": resource,
            "matched_role": matched_role,
            "matched_pattern": matched_pattern,
            "reason": reason,
        }
        if audit:
            self._audit(
                actor=user_id,
                action="authorize",
                user_id=user_id,
                tenant_id=effective_tenant,
                permission=clean_perm,
                allowed=allowed,
                reason=reason,
                details={"matched_role": matched_role, "resource": resource},
            )
        return result

    def audit_entries(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            "SELECT * FROM rbac_audit_log ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), 1000)),),
        )
        return [
            {
                "id": int(r["id"]),
                "ts": str(r["ts"]),
                "actor": str(r["actor"]),
                "action": str(r["action"]),
                "user_id": r["user_id"],
                "tenant_id": r["tenant_id"],
                "permission": r["permission"],
                "allowed": None if r["allowed"] is None else bool(r["allowed"]),
                "reason": r["reason"],
                "details": json.loads(r["details_json"]) if r["details_json"] else {},
            }
            for r in rows
        ]


# ------------------------------------------------------------------ kernel command specs
class RbacUserCreateArgs(BaseModel):
    user_id: str = Field(..., min_length=1, description="Unique RBAC user ID.")
    username: Optional[str] = Field(default=None, description="Unique username (defaults to user_id).")
    tenant_id: str = Field(default="default", description="Tenant identifier for isolation.")
    display_name: Optional[str] = Field(default=None, description="Optional human display name.")
    roles: list[str] = Field(default_factory=list, description="Optional initial roles to assign.")


class RbacUserListArgs(BaseModel):
    tenant_id: Optional[str] = Field(default=None, description="Optional tenant filter.")


class RbacRoleCreateArgs(BaseModel):
    role_name: str = Field(..., min_length=1, description="Unique custom role name.")
    permissions: list[str] = Field(..., min_length=1, description="List of command/resource permission patterns.")
    description: str = Field(default="", description="Role description.")
    tenant_id: str = Field(default="*", description="Tenant scope ('*' for global or specific tenant_id).")


class RbacRoleAssignArgs(BaseModel):
    user_id: str = Field(..., min_length=1, description="Target user ID.")
    role_name: str = Field(..., min_length=1, description="Role name to assign.")
    tenant_id: Optional[str] = Field(default=None, description="Tenant scope (defaults to user's tenant).")


class RbacRoleListArgs(BaseModel):
    tenant_id: Optional[str] = Field(default=None, description="Optional tenant filter.")


class RbacCheckArgs(BaseModel):
    user_id: str = Field(..., min_length=1, description="User ID to evaluate.")
    permission: str = Field(..., min_length=1, description="Permission or command name to check.")
    tenant_id: Optional[str] = Field(default=None, description="Tenant context to enforce.")
    resource: Optional[str] = Field(default=None, description="Optional resource identifier.")


def _resolve_rbac(ctx: Any) -> RBACManager:
    mgr = getattr(ctx, "rbac", None)
    if mgr is None:
        raise UsageError("RBAC manager is not initialized in this kernel context.")
    return mgr


def _caller(ctx: Any) -> str:
    return str(getattr(ctx, "agent_id", None) or "root")


def _handle_user_create(ctx: Any, args: RbacUserCreateArgs) -> dict[str, Any]:
    return _resolve_rbac(ctx).create_user(
        user_id=args.user_id,
        username=args.username,
        tenant_id=args.tenant_id,
        display_name=args.display_name,
        roles=args.roles,
        caller=_caller(ctx),
    )


def _handle_user_ls(ctx: Any, args: RbacUserListArgs) -> dict[str, Any]:
    users = _resolve_rbac(ctx).list_users(tenant_id=args.tenant_id, caller=_caller(ctx))
    return {"users": users, "count": len(users)}


def _handle_role_create(ctx: Any, args: RbacRoleCreateArgs) -> dict[str, Any]:
    return _resolve_rbac(ctx).create_role(
        role_name=args.role_name,
        permissions=args.permissions,
        description=args.description,
        tenant_id=args.tenant_id,
        caller=_caller(ctx),
    )


def _handle_role_assign(ctx: Any, args: RbacRoleAssignArgs) -> dict[str, Any]:
    return _resolve_rbac(ctx).assign_role(
        user_id=args.user_id,
        role_name=args.role_name,
        tenant_id=args.tenant_id,
        caller=_caller(ctx),
    )


def _handle_role_ls(ctx: Any, args: RbacRoleListArgs) -> dict[str, Any]:
    roles = _resolve_rbac(ctx).list_roles(tenant_id=args.tenant_id, caller=_caller(ctx))
    return {"roles": roles, "count": len(roles)}


def _handle_check(ctx: Any, args: RbacCheckArgs) -> dict[str, Any]:
    return _resolve_rbac(ctx).authorize(
        user_id=args.user_id,
        permission=args.permission,
        tenant_id=args.tenant_id,
        resource=args.resource,
        caller=_caller(ctx),
    )


def register_rbac_commands(registry: CommandRegistry) -> None:
    """Register ``rbac.*`` kernel commands (idempotent)."""
    specs = [
        CommandSpec(
            name="rbac.user.create",
            description="Create a multi-user RBAC principal (root/admin gated).",
            args_model=RbacUserCreateArgs,
            required_capability="rbac.manage",
            handler=_handle_user_create,
        ),
        CommandSpec(
            name="rbac.user.ls",
            description="List RBAC users and their role bindings.",
            args_model=RbacUserListArgs,
            required_capability="rbac.read",
            read_only=True,
            handler=_handle_user_ls,
        ),
        CommandSpec(
            name="rbac.role.create",
            description="Create a custom RBAC role with fine-grained permissions (root/admin gated).",
            args_model=RbacRoleCreateArgs,
            required_capability="rbac.manage",
            handler=_handle_role_create,
        ),
        CommandSpec(
            name="rbac.role.assign",
            description="Assign an RBAC role to a user within their tenant (root/admin gated).",
            args_model=RbacRoleAssignArgs,
            required_capability="rbac.manage",
            handler=_handle_role_assign,
        ),
        CommandSpec(
            name="rbac.role.ls",
            description="List built-in and custom RBAC roles.",
            args_model=RbacRoleListArgs,
            required_capability="rbac.read",
            read_only=True,
            handler=_handle_role_ls,
        ),
        CommandSpec(
            name="rbac.check",
            description="Evaluate whether a user is authorized for a permission within a tenant.",
            args_model=RbacCheckArgs,
            required_capability="rbac.check",
            read_only=True,
            handler=_handle_check,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
