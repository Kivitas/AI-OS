# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional

from pydantic import BaseModel, Field

from aios.box.backend import (
    BoxSpec,
    DEFAULT_BOX_IMAGE,
    SandboxBackend,
    validate_box_id,
)
from aios.box.container_backend import ContainerBackend, needs_internal_network
from aios.box.egress_proxy import BoxEgressProxy
from aios.box.gateway import BoxGatewayServer
from aios.box.local_backend import LocalFallbackBackend
from aios.box.microvm_backend import MicroVMBackend
from aios.box.network import BoxEgressGuard, EgressPolicy
from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import AuditEntry, new_id, utc_now_iso
from aios.kernel.fs_sandbox import safe_resolve_within
from aios.kernel.policy import PolicyEngine
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore

BOX_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS boxes (
    box_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    owner_agent_id TEXT NOT NULL,
    backend TEXT NOT NULL,
    isolation_level TEXT NOT NULL,
    image TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'created',
    network_mode TEXT NOT NULL DEFAULT 'open',
    allow_lan INTEGER NOT NULL DEFAULT 0,
    cpu REAL NOT NULL DEFAULT 2.0,
    mem_mb INTEGER NOT NULL DEFAULT 2048,
    disk_mb INTEGER NOT NULL DEFAULT 10240,
    pids INTEGER NOT NULL DEFAULT 256,
    ttl_s INTEGER,
    spec_json TEXT NOT NULL DEFAULT '{}',
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    started_at TEXT,
    stopped_at TEXT
);

CREATE TABLE IF NOT EXISTS box_snapshots (
    snap_id TEXT PRIMARY KEY,
    box_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    archive_path TEXT NOT NULL,
    image_ref TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (box_id) REFERENCES boxes(box_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS box_apps (
    app_id TEXT PRIMARY KEY,
    box_id TEXT NOT NULL,
    name TEXT NOT NULL,
    command TEXT NOT NULL,
    port INTEGER,
    status TEXT NOT NULL DEFAULT 'stopped',
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (box_id) REFERENCES boxes(box_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS box_egress_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    box_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL,
    port INTEGER,
    action TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (box_id) REFERENCES boxes(box_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_boxes_agent ON boxes(agent_id);
CREATE INDEX IF NOT EXISTS idx_boxes_owner ON boxes(owner_agent_id);
CREATE INDEX IF NOT EXISTS idx_box_snapshots_box ON box_snapshots(box_id, created_at);
CREATE INDEX IF NOT EXISTS idx_box_apps_box ON box_apps(box_id);
CREATE INDEX IF NOT EXISTS idx_box_egress_box ON box_egress_log(box_id, created_at);
"""


def ensure_box_schema(conn: sqlite3.Connection) -> None:
    """Idempotently create Box Runtime tables (boxes, box_snapshots, box_apps, box_egress_log)."""
    for stmt in BOX_SCHEMA_SQL.split(";"):
        sql = stmt.strip()
        if sql:
            conn.execute(sql)


class _EmptyBoxArgs(BaseModel):
    pass


class BoxCreateArgs(BaseModel):
    box_id: Optional[str] = Field(default=None, description="Optional unique box ID (auto-generated if omitted).")
    name: Optional[str] = Field(default=None, description="Human-readable box name.")
    agent_id: Optional[str] = Field(default=None, description="Assigned agent ID (defaults to caller).")
    backend: Optional[str] = Field(default=None, description="Backend: container, podman, docker, microvm, or local.")
    image: str = Field(default=DEFAULT_BOX_IMAGE, description="Container image for container backend.")
    network_mode: str = Field(
        default="open",
        description="Network mode: open, logged, allowlist, egress_only, or offline.",
    )
    allow_lan: bool = Field(default=False, description="Allow LAN/private network access (OFF by default).")
    allowlist_domains: list[str] = Field(default_factory=list, description="Allowed domains when network_mode=allowlist.")
    cpu: float = Field(default=2.0, gt=0, le=256, description="CPU core limit.")
    mem_mb: int = Field(default=2048, ge=64, description="Memory limit in MiB.")
    disk_mb: int = Field(default=10240, ge=64, description="Workspace disk limit in MiB.")
    pids: int = Field(default=256, ge=16, description="Maximum PIDs inside the box.")
    ttl_s: Optional[int] = Field(default=None, gt=0, description="Optional box TTL in seconds.")
    mounts: list[Any] = Field(default_factory=list, description="Validated host mounts (src:dst[:ro|rw]).")
    brain_mount: Optional[str] = Field(default=None, description="Optional read-only /brain mount path.")
    env: dict[str, str] = Field(default_factory=dict, description="Environment variables passed to the box.")
    start: bool = Field(default=False, description="Immediately start the box after creation.")


class BoxIdArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Box ID.")


class BoxRmArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Box ID.")
    force: bool = Field(default=False, description="Force removal even if box is running.")


class BoxListArgs(BaseModel):
    agent_id: Optional[str] = Field(default=None, description="Filter boxes by agent ID (root only for other agents).")
    status: Optional[str] = Field(default=None, description="Filter boxes by status.")


class BoxExecArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Box ID.")
    argv: list[str] = Field(..., min_length=1, description="Command and arguments to execute.")
    cwd: Optional[str] = Field(default=None, description="Working directory inside the box (default /work).")
    env: dict[str, str] = Field(default_factory=dict, description="Additional environment variables.")
    timeout_s: float = Field(default=60.0, gt=0, le=600.0, description="Command timeout in seconds.")


class BoxSnapshotArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Box ID.")
    label: str = Field(default="", description="Optional human-readable snapshot label.")
    snap_id: Optional[str] = Field(default=None, description="Optional custom snapshot ID.")


class BoxRestoreArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Box ID.")
    snap_id: str = Field(..., min_length=1, description="Snapshot ID to restore.")


class BoxLogsArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Box ID.")
    tail: int = Field(default=100, ge=1, le=10000, description="Number of trailing log lines.")


class BoxManager:
    """Orchestrates AIOS Box lifecycle, tenant isolation, snapshots, audit logging, and events."""

    def __init__(
        self,
        config: AIOSConfig,
        store: SQLiteStore,
        policy: Optional[PolicyEngine] = None,
        bus: Any = None,
        *,
        backends: Optional[dict[str, SandboxBackend]] = None,
        default_backend: Optional[str] = None,
        gateway_ctx: Optional[Any] = None,
    ) -> None:
        self.config = config
        self.store = store
        self.policy = policy
        self.bus = bus
        self._default_backend_name = default_backend
        self._gateway_ctx: Optional[Any] = gateway_ctx
        self._runtime_lock = threading.RLock()
        self._box_locks_guard = threading.Lock()
        self._box_locks: dict[str, threading.RLock] = {}
        self._gateways: dict[str, BoxGatewayServer] = {}
        self._egress_proxies: dict[str, BoxEgressProxy] = {}

        with self.store.transaction(immediate=True) as conn:
            ensure_box_schema(conn)
        self._egress_guard = BoxEgressGuard(store)

        if backends is not None:
            self._backends: dict[str, SandboxBackend] = dict(backends)
        else:
            self._backends = {
                "container": ContainerBackend(config.home_dir),
                "microvm": MicroVMBackend(config.home_dir),
                "local": LocalFallbackBackend(config.home_dir),
            }

    def bind_context(self, ctx: Any) -> None:
        """Bind the live KernelContext so per-box gateways can dispatch host RPC and LLM calls."""
        self._gateway_ctx = ctx

    def _resolve_gateway_ctx(self) -> Any:
        if self._gateway_ctx is not None:
            return self._gateway_ctx
        return SimpleNamespace(
            config=self.config,
            store=self.store,
            policy=self.policy,
            bus=self.bus,
            registry=CommandRegistry(),
        )

    def _box_lifecycle_lock(self, box_id: str) -> threading.RLock:
        clean = validate_box_id(box_id)
        with self._box_locks_guard:
            lock = self._box_locks.get(clean)
            if lock is None:
                lock = threading.RLock()
                self._box_locks[clean] = lock
            return lock

    def _box_run_dir(self, box_id: str) -> Path:
        clean = validate_box_id(box_id)
        return (Path(self.config.home_dir).expanduser().resolve() / "boxes" / clean / "run")

    def _write_gateway_token_file(self, token_path: Path, token: str) -> None:
        token_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(token_path.parent, 0o700)
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(token_path, open_flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(token + "\n")
        finally:
            try:
                os.chmod(token_path, 0o600)
            except OSError:
                pass
            if os.getuid() == 0:
                try:
                    os.chown(token_path, 1000, 1000)
                except OSError:
                    pass

    def _start_box_services(self, row: sqlite3.Row) -> dict[str, Any]:
        """Start per-box BoxGatewayServer and (when enforced) BoxEgressProxy on <run_dir>."""
        box_id = str(row["box_id"])
        agent_id = str(row["agent_id"])
        network_mode = str(row["network_mode"])
        allow_lan = bool(row["allow_lan"])
        try:
            spec_dict = json.loads(row["spec_json"]) if row["spec_json"] else {}
        except json.JSONDecodeError:
            spec_dict = {}
        allowlist_domains = list(spec_dict.get("allowlist_domains") or [])

        run_dir = self._box_run_dir(box_id)
        run_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(run_dir, 0o700)
        if os.getuid() == 0:
            try:
                os.chown(run_dir, 1000, 1000)
            except OSError:
                pass

        gw_sock = run_dir / "gateway.sock"
        tok_file = run_dir / "gateway.token"
        egress_sock = run_dir / "egress.sock"

        with self._runtime_lock:
            gw = self._gateways.get(box_id)
            if gw is None or not gw.is_running:
                gw = BoxGatewayServer(
                    self._resolve_gateway_ctx(),
                    box_id=box_id,
                    agent_id=agent_id,
                    socket_path=gw_sock,
                )
                gw.start()
                if os.getuid() == 0:
                    try:
                        os.chown(gw_sock, 1000, 1000)
                    except OSError:
                        pass
                self._write_gateway_token_file(tok_file, gw.token)
                self._gateways[box_id] = gw

            proxy_started = False
            if needs_internal_network(network_mode, allow_lan):
                proxy = self._egress_proxies.get(box_id)
                if proxy is None or not proxy.is_running:
                    policy = EgressPolicy(
                        mode=network_mode,
                        allow_lan=allow_lan,
                        allowlist=allowlist_domains,
                    )
                    proxy = BoxEgressProxy(
                        box_id=box_id,
                        agent_id=agent_id,
                        policy=policy,
                        socket_path=egress_sock,
                        guard=self._egress_guard,
                    )
                    proxy.start()
                    self._egress_proxies[box_id] = proxy
                proxy_started = True
            else:
                old_proxy = self._egress_proxies.pop(box_id, None)
                if old_proxy is not None:
                    old_proxy.stop()
                try:
                    if egress_sock.exists() or egress_sock.is_symlink():
                        egress_sock.unlink()
                except OSError:
                    pass

        return {
            "run_dir": str(run_dir),
            "gateway_sock": str(gw_sock),
            "egress_sock": str(egress_sock) if proxy_started else None,
        }

    def _stop_box_services(self, box_id: str) -> None:
        """Stop and unlink per-box gateway server, token file, and egress proxy."""
        with self._box_lifecycle_lock(box_id):
            with self._runtime_lock:
                gw = self._gateways.pop(box_id, None)
                proxy = self._egress_proxies.pop(box_id, None)

            if gw is not None:
                try:
                    gw.revoke_token(gw.token)
                except Exception:
                    pass
                try:
                    gw.stop()
                except Exception:
                    pass

            if proxy is not None:
                try:
                    proxy.stop()
                except Exception:
                    pass

            run_dir = self._box_run_dir(box_id)
            for fname in ("gateway.token", "gateway.sock", "egress.sock"):
                p = run_dir / fname
                try:
                    if p.exists() or p.is_symlink():
                        p.unlink()
                except OSError:
                    pass

    def get_box_gateway(self, box_id: str) -> Optional[BoxGatewayServer]:
        """Return the active BoxGatewayServer for ``box_id``, if running."""
        with self._runtime_lock:
            return self._gateways.get(box_id)

    def get_box_egress_proxy(self, box_id: str) -> Optional[BoxEgressProxy]:
        """Return the active BoxEgressProxy for ``box_id``, if running."""
        with self._runtime_lock:
            return self._egress_proxies.get(box_id)

    def shutdown(self) -> None:
        """Stop and unlink all active per-box gateways and egress proxies."""
        with self._runtime_lock:
            box_ids = sorted(set(self._gateways.keys()) | set(self._egress_proxies.keys()))
        for bid in box_ids:
            self._stop_box_services(bid)

    @property
    def backends(self) -> dict[str, SandboxBackend]:
        """Registered sandbox backends keyed by name."""
        return self._backends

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

    def _select_backend(self, requested: Optional[str] = None) -> SandboxBackend:
        req = (requested or self._default_backend_name or "").strip().lower()
        if req:
            # Direct match by registration key
            if req in self._backends:
                be = self._backends[req]
                if not be.is_available():
                    raise UsageError(
                        f"Requested box backend '{req}' is not available on this host.",
                        details={"backend": req},
                    )
                return be
            # Match by backend.name (e.g. "podman" or "docker")
            for be in self._backends.values():
                if be.name == req or (req in ("podman", "docker") and be.isolation_level == "container"):
                    if isinstance(be, ContainerBackend) and req in ("podman", "docker"):
                        specific = ContainerBackend(self.config.home_dir, runtime=req)
                        if specific.is_available():
                            return specific
                        raise UsageError(
                            f"Requested container runtime '{req}' is not available on this host.",
                            details={"backend": req},
                        )
                    if be.is_available():
                        return be
            raise UsageError(
                f"Unknown box backend '{req}'. Available keys: {', '.join(sorted(self._backends.keys()))}",
                details={"backend": req},
            )

        # Prefer container backend if available, else local fallback.
        container = self._backends.get("container")
        if container is not None and container.is_available():
            return container
        for be in self._backends.values():
            if be.isolation_level == "container" and be.is_available():
                return be
        local = self._backends.get("local")
        if local is not None and local.is_available():
            return local
        for be in self._backends.values():
            if be.is_available():
                return be
        raise UsageError("No sandbox backend is available on this host.")

    def _backend_for_row(self, row: sqlite3.Row) -> SandboxBackend:
        stored_name = str(row["backend"])
        iso = str(row["isolation_level"])
        if stored_name in self._backends:
            return self._backends[stored_name]
        for be in self._backends.values():
            if be.name == stored_name:
                return be
        if iso == "container" and "container" in self._backends:
            return self._backends["container"]
        if iso == "microvm" and "microvm" in self._backends:
            return self._backends["microvm"]
        if iso == "weak_local" and "local" in self._backends:
            return self._backends["local"]
        raise UsageError(
            f"Backend '{stored_name}' for box '{row['box_id']}' is not registered.",
            details={"box_id": row["box_id"], "backend": stored_name},
        )

    def _fetch_box_row(self, box_id: str) -> sqlite3.Row:
        clean = validate_box_id(box_id)
        row = self.store.fetchone("SELECT * FROM boxes WHERE box_id = ?", (clean,))
        if row is None:
            raise NotFoundError(f"Box '{box_id}' not found.", details={"box_id": box_id})
        return row

    @staticmethod
    def _assert_box_access(row: sqlite3.Row, caller_agent: str) -> None:
        if caller_agent == "root":
            return
        if str(row["agent_id"]) == caller_agent or str(row["owner_agent_id"]) == caller_agent:
            return
        raise PolicyDeniedError(
            f"Agent '{caller_agent}' is not permitted to access box '{row['box_id']}'.",
            details={"caller": caller_agent, "box_id": row["box_id"]},
        )

    def _assert_non_root_mounts_allowed(self, caller_agent: str, spec: BoxSpec) -> None:
        mount_sources: list[str] = [str(m["source"]) for m in spec.mounts]
        if spec.brain_mount:
            mount_sources.append(str(spec.brain_mount))
        if not mount_sources:
            return
        if self.policy is None:
            raise PolicyDeniedError(
                f"Non-root agent '{caller_agent}' is not permitted to mount host paths without a policy engine.",
                details={"caller": caller_agent, "mounts": mount_sources},
            )
        agent_policy = (
            self.policy.get_policy(caller_agent)
            if hasattr(self.policy, "get_policy")
            else None
        )
        ws_dir = getattr(agent_policy, "workspace_dir", None) if agent_policy is not None else None
        if not ws_dir:
            raise PolicyDeniedError(
                f"Non-root agent '{caller_agent}' cannot mount host paths without a configured workspace_dir.",
                details={"caller": caller_agent, "mounts": mount_sources},
            )
        ws_path = Path(ws_dir)
        for src in mount_sources:
            safe_resolve_within(ws_path, Path(src))
            if hasattr(self.policy, "check_path"):
                self.policy.check_path(caller_agent, src)

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        spec = {}
        meta = {}
        try:
            spec = json.loads(row["spec_json"]) if row["spec_json"] else {}
        except json.JSONDecodeError:
            spec = {}
        try:
            meta = json.loads(row["meta_json"]) if row["meta_json"] else {}
        except json.JSONDecodeError:
            meta = {}
        return {
            "box_id": row["box_id"],
            "name": row["name"],
            "agent_id": row["agent_id"],
            "owner_agent_id": row["owner_agent_id"],
            "backend": row["backend"],
            "isolation_level": row["isolation_level"],
            "image": row["image"],
            "status": row["status"],
            "network_mode": row["network_mode"],
            "allow_lan": bool(row["allow_lan"]),
            "cpu": float(row["cpu"]),
            "mem_mb": int(row["mem_mb"]),
            "disk_mb": int(row["disk_mb"]),
            "pids": int(row["pids"]),
            "ttl_s": row["ttl_s"],
            "spec": spec,
            "meta": meta,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "started_at": row["started_at"],
            "stopped_at": row["stopped_at"],
        }

    # --------------------------------------------------------------- operations
    def list_backends(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        seen: set[int] = set()
        for key, be in self._backends.items():
            if id(be) in seen:
                continue
            seen.add(id(be))
            avail = False
            try:
                avail = bool(be.is_available())
            except Exception:
                avail = False
            results.append(
                {
                    "key": key,
                    "name": be.name,
                    "isolation_level": be.isolation_level,
                    "available": avail,
                }
            )
        return results

    def create_box(
        self,
        *,
        box_id: Optional[str] = None,
        name: Optional[str] = None,
        agent_id: Optional[str] = None,
        backend: Optional[str] = None,
        image: str = DEFAULT_BOX_IMAGE,
        network_mode: str = "open",
        allow_lan: bool = False,
        allowlist_domains: Optional[list[str]] = None,
        cpu: float = 2.0,
        mem_mb: int = 2048,
        disk_mb: int = 10240,
        pids: int = 256,
        ttl_s: Optional[int] = None,
        mounts: Optional[list[Any]] = None,
        brain_mount: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        start: bool = False,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        target_agent = (agent_id or caller_agent or "root").strip()
        if caller_agent != "root" and target_agent != caller_agent:
            raise PolicyDeniedError(
                f"Non-root agent '{caller_agent}' cannot create a box for agent '{target_agent}'.",
                details={"caller": caller_agent, "agent_id": target_agent},
            )

        clean_id = validate_box_id(box_id) if box_id else new_id("box")
        existing = self.store.fetchone("SELECT box_id FROM boxes WHERE box_id = ?", (clean_id,))
        if existing is not None:
            raise ConflictError(f"Box '{clean_id}' already exists.", details={"box_id": clean_id})

        spec = BoxSpec(
            box_id=clean_id,
            name=(name or clean_id).strip(),
            agent_id=target_agent,
            image=image,
            network_mode=network_mode,
            allow_lan=allow_lan,
            allowlist_domains=list(allowlist_domains or []),
            cpu=cpu,
            mem_mb=mem_mb,
            disk_mb=disk_mb,
            pids=pids,
            ttl_s=ttl_s,
            mounts=list(mounts or []),
            brain_mount=brain_mount,
            env=dict(env or {}),
            home_dir=str(self.config.home_dir),
        )

        if caller_agent != "root":
            self._assert_non_root_mounts_allowed(caller_agent, spec)

        be = self._select_backend(backend)
        backend_meta = be.create(spec)
        now = utc_now_iso()

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO boxes (
                    box_id, name, agent_id, owner_agent_id, backend, isolation_level,
                    image, status, network_mode, allow_lan, cpu, mem_mb, disk_mb, pids,
                    ttl_s, spec_json, meta_json, created_at, updated_at, started_at, stopped_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (
                    spec.box_id,
                    spec.name,
                    spec.agent_id,
                    caller_agent,
                    be.name,
                    be.isolation_level,
                    spec.image,
                    "created",
                    spec.network_mode,
                    1 if spec.allow_lan else 0,
                    spec.cpu,
                    spec.mem_mb,
                    spec.disk_mb,
                    spec.pids,
                    spec.ttl_s,
                    json.dumps(spec.to_dict(), sort_keys=True),
                    json.dumps(backend_meta, sort_keys=True, default=str),
                    now,
                    now,
                ),
            )

        self._audit(
            "box.create",
            caller_agent,
            {"box_id": spec.box_id, "backend": be.name, "isolation_level": be.isolation_level},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        self._emit_event(
            "box.created",
            {
                "box_id": spec.box_id,
                "agent_id": spec.agent_id,
                "backend": be.name,
                "isolation_level": be.isolation_level,
            },
            agent_id=caller_agent,
        )

        if start:
            return self.start_box(spec.box_id, caller_agent=caller_agent)
        return self._row_to_dict(self._fetch_box_row(spec.box_id))

    def start_box(self, box_id: str, caller_agent: str = "root") -> dict[str, Any]:
        t0 = time.monotonic()
        clean_id = validate_box_id(box_id)
        with self._box_lifecycle_lock(clean_id):
            row = self._fetch_box_row(clean_id)
            self._assert_box_access(row, caller_agent)
            be = self._backend_for_row(row)
            try:
                self._start_box_services(row)
                res = be.start(row["box_id"])
            except Exception:
                self._stop_box_services(row["box_id"])
                raise
            now = res.get("started_at") or utc_now_iso()
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE boxes SET status = 'running', started_at = ?, stopped_at = NULL, updated_at = ? WHERE box_id = ?",
                    (now, now, row["box_id"]),
                )
            self._audit(
                "box.start",
                caller_agent,
                {"box_id": row["box_id"]},
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
            self._emit_event(
                "box.started",
                {"box_id": row["box_id"], "agent_id": row["agent_id"]},
                agent_id=caller_agent,
            )
            return self._row_to_dict(self._fetch_box_row(row["box_id"]))

    def stop_box(self, box_id: str, caller_agent: str = "root") -> dict[str, Any]:
        t0 = time.monotonic()
        clean_id = validate_box_id(box_id)
        with self._box_lifecycle_lock(clean_id):
            row = self._fetch_box_row(clean_id)
            self._assert_box_access(row, caller_agent)
            be = self._backend_for_row(row)
            try:
                res = be.stop(row["box_id"])
            finally:
                self._stop_box_services(row["box_id"])
            now = res.get("stopped_at") or utc_now_iso()
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE boxes SET status = 'stopped', stopped_at = ?, updated_at = ? WHERE box_id = ?",
                    (now, now, row["box_id"]),
                )
            self._audit(
                "box.stop",
                caller_agent,
                {"box_id": row["box_id"]},
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
            self._emit_event(
                "box.stopped",
                {"box_id": row["box_id"], "agent_id": row["agent_id"]},
                agent_id=caller_agent,
            )
            return self._row_to_dict(self._fetch_box_row(row["box_id"]))

    def remove_box(self, box_id: str, force: bool = False, caller_agent: str = "root") -> dict[str, Any]:
        t0 = time.monotonic()
        clean_id = validate_box_id(box_id)
        with self._box_lifecycle_lock(clean_id):
            row = self._fetch_box_row(clean_id)
            self._assert_box_access(row, caller_agent)
            if row["status"] == "running" and not force:
                raise ConflictError(
                    f"Box '{row['box_id']}' is running. Stop it first or pass force=True.",
                    details={"box_id": row["box_id"], "status": row["status"]},
                )
            be = self._backend_for_row(row)
            if row["status"] == "running":
                try:
                    be.stop(row["box_id"])
                except Exception:
                    pass
            self._stop_box_services(row["box_id"])
            be.remove(row["box_id"])
            with self.store.transaction(immediate=True) as conn:
                conn.execute("DELETE FROM boxes WHERE box_id = ?", (row["box_id"],))
            self._audit(
                "box.rm",
                caller_agent,
                {"box_id": row["box_id"], "force": force},
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
            self._emit_event(
                "box.removed",
                {"box_id": row["box_id"], "agent_id": row["agent_id"]},
                agent_id=caller_agent,
            )
            return {"removed": True, "box_id": row["box_id"]}

    # Convenience aliases for lifecycle management.
    start = start_box
    stop = stop_box
    destroy = remove_box

    def list_boxes(
        self,
        *,
        agent_id: Optional[str] = None,
        status: Optional[str] = None,
        caller_agent: str = "root",
    ) -> list[dict[str, Any]]:
        if caller_agent != "root":
            if agent_id is not None and agent_id != caller_agent:
                raise PolicyDeniedError(
                    f"Non-root agent '{caller_agent}' cannot list boxes for '{agent_id}'.",
                    details={"caller": caller_agent, "agent_id": agent_id},
                )
            rows = self.store.fetchall(
                "SELECT * FROM boxes WHERE (agent_id = ? OR owner_agent_id = ?) ORDER BY created_at ASC",
                (caller_agent, caller_agent),
            )
        elif agent_id is not None:
            rows = self.store.fetchall(
                "SELECT * FROM boxes WHERE agent_id = ? ORDER BY created_at ASC",
                (agent_id,),
            )
        else:
            rows = self.store.fetchall("SELECT * FROM boxes ORDER BY created_at ASC")

        result = [self._row_to_dict(r) for r in rows]
        if status is not None:
            clean_status = status.strip().lower()
            result = [b for b in result if str(b["status"]).lower() == clean_status]
        return result

    def inspect_box(self, box_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_box_row(box_id)
        self._assert_box_access(row, caller_agent)
        data = self._row_to_dict(row)
        snaps = self.store.fetchall(
            "SELECT * FROM box_snapshots WHERE box_id = ? ORDER BY created_at DESC",
            (row["box_id"],),
        )
        data["snapshots_count"] = len(snaps)
        return data

    def exec_in_box(
        self,
        box_id: str,
        argv: list[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        timeout_s: float = 60.0,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        row = self._fetch_box_row(box_id)
        self._assert_box_access(row, caller_agent)
        if row["status"] != "running":
            raise ConflictError(
                f"Box '{row['box_id']}' is not running (status={row['status']}).",
                details={"box_id": row["box_id"], "status": row["status"]},
            )
        be = self._backend_for_row(row)
        res = be.exec(row["box_id"], argv, cwd=cwd, env=env, timeout_s=timeout_s)
        self._audit(
            "box.exec",
            caller_agent,
            {"box_id": row["box_id"], "argv": argv[:8], "exit_code": res.exit_code},
            ok=(res.exit_code == 0 and not res.timed_out),
            exit_code=0 if res.exit_code == 0 else res.exit_code,
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        out = res.to_dict()
        out["box_id"] = row["box_id"]
        return out

    def snapshot_box(
        self,
        box_id: str,
        *,
        label: str = "",
        snap_id: Optional[str] = None,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        row = self._fetch_box_row(box_id)
        self._assert_box_access(row, caller_agent)
        be = self._backend_for_row(row)
        clean_snap = validate_box_id(snap_id) if snap_id else new_id("snap")

        existing = self.store.fetchone("SELECT snap_id FROM box_snapshots WHERE snap_id = ?", (clean_snap,))
        if existing is not None:
            raise ConflictError(f"Snapshot '{clean_snap}' already exists.", details={"snap_id": clean_snap})

        info = be.snapshot(row["box_id"], clean_snap, label=label)
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO box_snapshots (
                    snap_id, box_id, label, archive_path, image_ref, size_bytes, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    info.snap_id,
                    row["box_id"],
                    info.label,
                    info.archive_path,
                    info.image_ref,
                    info.size_bytes,
                    caller_agent,
                    info.created_at,
                ),
            )

        self._audit(
            "box.snapshot",
            caller_agent,
            {"box_id": row["box_id"], "snap_id": info.snap_id, "label": info.label},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        self._emit_event(
            "box.snapshot",
            {
                "box_id": row["box_id"],
                "snap_id": info.snap_id,
                "label": info.label,
                "size_bytes": info.size_bytes,
            },
            agent_id=caller_agent,
        )
        return info.to_dict()

    def restore_box(self, box_id: str, snap_id: str, caller_agent: str = "root") -> dict[str, Any]:
        t0 = time.monotonic()
        row = self._fetch_box_row(box_id)
        self._assert_box_access(row, caller_agent)
        snap_row = self.store.fetchone(
            "SELECT * FROM box_snapshots WHERE snap_id = ? AND box_id = ?",
            (snap_id, row["box_id"]),
        )
        if snap_row is None:
            raise NotFoundError(
                f"Snapshot '{snap_id}' not found for box '{row['box_id']}'.",
                details={"box_id": row["box_id"], "snap_id": snap_id},
            )
        be = self._backend_for_row(row)
        res = be.restore(row["box_id"], snap_id)
        self._audit(
            "box.restore",
            caller_agent,
            {"box_id": row["box_id"], "snap_id": snap_id},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        self._emit_event(
            "box.restored",
            {"box_id": row["box_id"], "snap_id": snap_id},
            agent_id=caller_agent,
        )
        return res

    def list_snapshots(self, box_id: str, caller_agent: str = "root") -> list[dict[str, Any]]:
        row = self._fetch_box_row(box_id)
        self._assert_box_access(row, caller_agent)
        rows = self.store.fetchall(
            "SELECT * FROM box_snapshots WHERE box_id = ? ORDER BY created_at DESC",
            (row["box_id"],),
        )
        return [
            {
                "snap_id": r["snap_id"],
                "box_id": r["box_id"],
                "label": r["label"],
                "archive_path": r["archive_path"],
                "image_ref": r["image_ref"],
                "size_bytes": int(r["size_bytes"]),
                "created_by": r["created_by"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def box_stats(self, box_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_box_row(box_id)
        self._assert_box_access(row, caller_agent)
        be = self._backend_for_row(row)
        return be.stats(row["box_id"]).to_dict()

    def box_logs(self, box_id: str, tail: int = 100, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_box_row(box_id)
        self._assert_box_access(row, caller_agent)
        be = self._backend_for_row(row)
        content = be.logs(row["box_id"], tail=tail)
        return {"box_id": row["box_id"], "tail": tail, "logs": content}

    def ensure_default_box(
        self,
        agent_id: str = "root",
        *,
        start: bool = True,
        backend: Optional[str] = None,
    ) -> dict[str, Any]:
        """Zero-config first-run helper: ensure a default box exists (and is running) for ``agent_id``."""
        clean_agent = (agent_id or "root").strip() or "root"
        safe_suffix = re.sub(r"[^A-Za-z0-9_-]", "-", clean_agent)[:48].strip("-") or "agent"
        default_id = "default" if clean_agent == "root" else f"default-{safe_suffix}"

        row = self.store.fetchone("SELECT * FROM boxes WHERE box_id = ?", (default_id,))
        if row is not None:
            self._assert_box_access(row, clean_agent)
            if start and row["status"] != "running":
                return self.start_box(default_id, caller_agent=clean_agent)
            return self._row_to_dict(row)

        return self.create_box(
            box_id=default_id,
            name=f"Default box ({clean_agent})",
            agent_id=clean_agent,
            backend=backend,
            network_mode="open",
            allow_lan=False,
            start=start,
            caller_agent=clean_agent,
        )

    # ------------------------------------------------------ command registration
    def register_commands(self, registry: CommandRegistry) -> None:
        """Register all ``box.*`` commands bound to this BoxManager on ``registry``."""
        _register_box_command_specs(registry, bound_manager=self)


def _resolve_box_manager(ctx: Any, bound_manager: Optional[BoxManager] = None) -> BoxManager:
    if bound_manager is not None:
        return bound_manager
    mgr = getattr(ctx, "boxes", None)
    if mgr is not None:
        return mgr
    return BoxManager(
        config=ctx.config,
        store=ctx.store,
        policy=getattr(ctx, "policy", None),
        bus=getattr(ctx, "bus", None),
    )


def _register_box_command_specs(
    registry: CommandRegistry,
    *,
    bound_manager: Optional[BoxManager] = None,
) -> None:
    def _caller(ctx: Any) -> str:
        return str(getattr(ctx, "agent_id", "root") or "root")

    def _mgr(ctx: Any) -> BoxManager:
        return _resolve_box_manager(ctx, bound_manager=bound_manager)

    def _handle_create(ctx: Any, args: BoxCreateArgs) -> dict[str, Any]:
        return _mgr(ctx).create_box(
            box_id=args.box_id,
            name=args.name,
            agent_id=args.agent_id,
            backend=args.backend,
            image=args.image,
            network_mode=args.network_mode,
            allow_lan=args.allow_lan,
            allowlist_domains=args.allowlist_domains,
            cpu=args.cpu,
            mem_mb=args.mem_mb,
            disk_mb=args.disk_mb,
            pids=args.pids,
            ttl_s=args.ttl_s,
            mounts=args.mounts,
            brain_mount=args.brain_mount,
            env=args.env,
            start=args.start,
            caller_agent=_caller(ctx),
        )

    def _handle_start(ctx: Any, args: BoxIdArgs) -> dict[str, Any]:
        return _mgr(ctx).start_box(args.box_id, caller_agent=_caller(ctx))

    def _handle_stop(ctx: Any, args: BoxIdArgs) -> dict[str, Any]:
        return _mgr(ctx).stop_box(args.box_id, caller_agent=_caller(ctx))

    def _handle_rm(ctx: Any, args: BoxRmArgs) -> dict[str, Any]:
        return _mgr(ctx).remove_box(args.box_id, force=args.force, caller_agent=_caller(ctx))

    def _handle_ls(ctx: Any, args: BoxListArgs) -> dict[str, Any]:
        boxes = _mgr(ctx).list_boxes(
            agent_id=args.agent_id,
            status=args.status,
            caller_agent=_caller(ctx),
        )
        return {"boxes": boxes, "count": len(boxes)}

    def _handle_inspect(ctx: Any, args: BoxIdArgs) -> dict[str, Any]:
        return _mgr(ctx).inspect_box(args.box_id, caller_agent=_caller(ctx))

    def _handle_exec(ctx: Any, args: BoxExecArgs) -> dict[str, Any]:
        return _mgr(ctx).exec_in_box(
            args.box_id,
            args.argv,
            cwd=args.cwd,
            env=args.env,
            timeout_s=args.timeout_s,
            caller_agent=_caller(ctx),
        )

    def _handle_snapshot(ctx: Any, args: BoxSnapshotArgs) -> dict[str, Any]:
        return _mgr(ctx).snapshot_box(
            args.box_id,
            label=args.label,
            snap_id=args.snap_id,
            caller_agent=_caller(ctx),
        )

    def _handle_restore(ctx: Any, args: BoxRestoreArgs) -> dict[str, Any]:
        return _mgr(ctx).restore_box(args.box_id, args.snap_id, caller_agent=_caller(ctx))

    def _handle_snapshots(ctx: Any, args: BoxIdArgs) -> dict[str, Any]:
        snaps = _mgr(ctx).list_snapshots(args.box_id, caller_agent=_caller(ctx))
        return {"box_id": args.box_id, "snapshots": snaps, "count": len(snaps)}

    def _handle_stats(ctx: Any, args: BoxIdArgs) -> dict[str, Any]:
        return _mgr(ctx).box_stats(args.box_id, caller_agent=_caller(ctx))

    def _handle_logs(ctx: Any, args: BoxLogsArgs) -> dict[str, Any]:
        return _mgr(ctx).box_logs(args.box_id, tail=args.tail, caller_agent=_caller(ctx))

    def _handle_backends(ctx: Any, args: _EmptyBoxArgs) -> dict[str, Any]:
        backends = _mgr(ctx).list_backends()
        return {"backends": backends}

    specs = [
        CommandSpec(
            name="box.create",
            description="Create a new isolated AIOS sandbox box.",
            args_model=BoxCreateArgs,
            required_capability="box.write",
            handler=_handle_create,
        ),
        CommandSpec(
            name="box.start",
            description="Start a created or stopped sandbox box.",
            args_model=BoxIdArgs,
            required_capability="box.write",
            handler=_handle_start,
        ),
        CommandSpec(
            name="box.stop",
            description="Stop a running sandbox box.",
            args_model=BoxIdArgs,
            required_capability="box.write",
            handler=_handle_stop,
        ),
        CommandSpec(
            name="box.rm",
            description="Remove a sandbox box and its workspace.",
            args_model=BoxRmArgs,
            required_capability="box.write",
            handler=_handle_rm,
        ),
        CommandSpec(
            name="box.ls",
            description="List sandbox boxes visible to the calling agent.",
            args_model=BoxListArgs,
            required_capability="box.read",
            read_only=True,
            handler=_handle_ls,
        ),
        CommandSpec(
            name="box.inspect",
            description="Inspect configuration and metadata for a sandbox box.",
            args_model=BoxIdArgs,
            required_capability="box.read",
            read_only=True,
            handler=_handle_inspect,
        ),
        CommandSpec(
            name="box.exec",
            description="Execute a command inside a running sandbox box.",
            args_model=BoxExecArgs,
            required_capability="box.exec",
            untrusted_output=True,
            handler=_handle_exec,
        ),
        CommandSpec(
            name="box.snapshot",
            description="Capture a point-in-time snapshot of a sandbox box.",
            args_model=BoxSnapshotArgs,
            required_capability="box.write",
            handler=_handle_snapshot,
        ),
        CommandSpec(
            name="box.restore",
            description="Restore a sandbox box workspace from a snapshot.",
            args_model=BoxRestoreArgs,
            required_capability="box.write",
            handler=_handle_restore,
        ),
        CommandSpec(
            name="box.snapshots",
            description="List snapshots captured for a sandbox box.",
            args_model=BoxIdArgs,
            required_capability="box.read",
            read_only=True,
            handler=_handle_snapshots,
        ),
        CommandSpec(
            name="box.stats",
            description="Show resource usage statistics for a sandbox box.",
            args_model=BoxIdArgs,
            required_capability="box.read",
            read_only=True,
            handler=_handle_stats,
        ),
        CommandSpec(
            name="box.logs",
            description="Read trailing output logs from a sandbox box.",
            args_model=BoxLogsArgs,
            required_capability="box.read",
            read_only=True,
            untrusted_output=True,
            handler=_handle_logs,
        ),
        CommandSpec(
            name="box.backends",
            description="List available sandbox backends and their isolation levels.",
            args_model=_EmptyBoxArgs,
            required_capability="box.read",
            read_only=True,
            handler=_handle_backends,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)


def register_box_commands(registry: CommandRegistry) -> None:
    """Register all ``box.*`` commands on ``registry`` using the kernel context's BoxManager."""
    _register_box_command_specs(registry, bound_manager=None)
