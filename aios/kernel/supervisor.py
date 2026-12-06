from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from collections import deque
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from pydantic import BaseModel, Field

from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.agents import AgentManager, AgentRecord
from aios.kernel.auth import AuthManager
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore


class AgentQuota(BaseModel):
    """Per-agent execution quota configuration."""

    max_rpm: Optional[int] = Field(default=None, ge=1, description="Maximum requests per minute (sliding 60s window).")
    max_concurrent: Optional[int] = Field(default=None, ge=1, description="Maximum concurrent in-flight dispatches.")


class RateLimiter:
    """Thread-safe per-agent sliding-window RPM limiter and concurrency gate."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._timestamps: dict[str, deque[float]] = {}
        self._inflight: dict[str, int] = {}

    @staticmethod
    def resolve_quota(agent: Optional[AgentRecord], policy: Any = None) -> AgentQuota:
        max_rpm: Optional[int] = None
        max_concurrent: Optional[int] = None

        if policy is not None:
            p_rpm = getattr(policy, "max_rpm", None)
            p_conc = getattr(policy, "max_concurrent", None)
            if p_rpm is not None:
                max_rpm = int(p_rpm)
            if p_conc is not None:
                max_concurrent = int(p_conc)

        if agent is not None and isinstance(agent.metadata, dict):
            quota_meta = agent.metadata.get("quota")
            if isinstance(quota_meta, dict):
                if quota_meta.get("max_rpm") is not None:
                    max_rpm = int(quota_meta["max_rpm"])
                if quota_meta.get("max_concurrent") is not None:
                    max_concurrent = int(quota_meta["max_concurrent"])
            if agent.metadata.get("max_rpm") is not None:
                max_rpm = int(agent.metadata["max_rpm"])
            if agent.metadata.get("max_concurrent") is not None:
                max_concurrent = int(agent.metadata["max_concurrent"])

        return AgentQuota(max_rpm=max_rpm, max_concurrent=max_concurrent)

    def acquire(
        self,
        agent_id: str,
        quota: AgentQuota,
        *,
        now: Optional[float] = None,
    ) -> None:
        ts = now if now is not None else time.monotonic()
        cutoff = ts - 60.0

        with self._lock:
            if quota.max_concurrent is not None:
                current_inflight = self._inflight.get(agent_id, 0)
                if current_inflight >= quota.max_concurrent:
                    raise PolicyDeniedError(
                        f"Agent '{agent_id}' exceeded concurrency limit ({quota.max_concurrent})",
                        details={
                            "agent_id": agent_id,
                            "limit_type": "max_concurrent",
                            "max_concurrent": quota.max_concurrent,
                            "inflight": current_inflight,
                        },
                        retryable=True,
                    )

            if quota.max_rpm is not None:
                bucket = self._timestamps.setdefault(agent_id, deque())
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()
                if len(bucket) >= quota.max_rpm:
                    raise PolicyDeniedError(
                        f"Agent '{agent_id}' exceeded rate limit ({quota.max_rpm} RPM)",
                        details={
                            "agent_id": agent_id,
                            "limit_type": "max_rpm",
                            "max_rpm": quota.max_rpm,
                            "window_count": len(bucket),
                        },
                        retryable=True,
                    )
                bucket.append(ts)

            self._inflight[agent_id] = self._inflight.get(agent_id, 0) + 1

    def release(self, agent_id: str) -> None:
        with self._lock:
            current = self._inflight.get(agent_id, 0)
            if current <= 1:
                self._inflight.pop(agent_id, None)
            else:
                self._inflight[agent_id] = current - 1

    @contextmanager
    def guard(self, agent_id: str, quota: AgentQuota) -> Iterator[None]:
        self.acquire(agent_id, quota)
        try:
            yield
        finally:
            self.release(agent_id)


def _parse_iso_timestamp(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _is_pid_running(pid: int) -> bool:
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


class AgentSupervisor:
    """Supervises agent subprocesses, parent-child hierarchy trees, and heartbeat watchdogs."""

    def __init__(
        self,
        store: SQLiteStore,
        config: AIOSConfig,
        bus: Any = None,
        agents: Optional[AgentManager] = None,
        auth: Optional[AuthManager] = None,
    ) -> None:
        self.store = store
        self.config = config
        self.bus = bus
        self.agents = agents or AgentManager(store)
        self.auth = auth or AuthManager(store)
        self._lock = threading.Lock()
        self._processes: dict[str, subprocess.Popen[Any]] = {}
        self._log_handles: dict[str, Any] = {}

    def _emit_event(self, topic: str, payload: dict[str, Any], agent_id: str = "root") -> None:
        if self.bus is None:
            return
        try:
            self.bus.publish(topic=topic, payload=payload, agent_id=agent_id)
        except Exception:
            pass

    def spawn_subprocess(
        self,
        agent_id: str,
        name: str,
        cmd: list[str],
        role: str = "worker",
        heartbeat_ttl_s: float = 60.0,
        parent_agent_id: str = "root",
        scopes: Optional[list[str]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        clean_id = agent_id.strip()
        if not clean_id:
            raise UsageError("agent_id must not be empty")
        if not cmd:
            raise UsageError("cmd must be a non-empty command argument list")
        if heartbeat_ttl_s <= 0:
            raise UsageError("heartbeat_ttl_s must be positive")

        self.config.ensure_dirs()
        now = utc_now_iso()

        existing: Optional[AgentRecord] = None
        try:
            existing = self.agents.get(clean_id)
        except NotFoundError:
            existing = None

        merged_meta: dict[str, Any] = dict(existing.metadata) if existing else {}
        if metadata:
            merged_meta.update(metadata)
        merged_meta["parent_agent_id"] = parent_agent_id
        merged_meta["heartbeat_ttl_s"] = float(heartbeat_ttl_s)
        merged_meta["supervised"] = True
        merged_meta["cmd"] = list(cmd)

        if existing is None:
            record = self.agents.register(
                agent_id=clean_id,
                name=name,
                role=role,
                metadata=merged_meta,
            )
            # Initialize heartbeat timestamp upon spawn so watchdog has a baseline.
            record = self.agents.heartbeat(clean_id, metadata=merged_meta)
        else:
            if existing.status == "terminated":
                self.agents.set_status(clean_id, "active")
            elif existing.status == "paused":
                self.agents.set_status(clean_id, "active")
            record = self.agents.heartbeat(clean_id, metadata=merged_meta)

        with self._lock:
            old_proc = self._processes.get(clean_id)
            if old_proc is not None and old_proc.poll() is None:
                raise ConflictError(
                    f"Supervised subprocess for agent '{clean_id}' is already running (pid={old_proc.pid})",
                    details={"agent_id": clean_id, "pid": old_proc.pid},
                )

        token_info = self.auth.issue_token(
            agent_id=clean_id,
            scopes=scopes,
        )

        safe_name = "".join(ch if (ch.isalnum() or ch in "-_.") else "_" for ch in clean_id)
        log_path = self.config.logs_dir / f"agent_{safe_name}.log"

        env = os.environ.copy()
        env["AIOS_HOME"] = str(self.config.home_dir)
        env["AIOS_AGENT_ID"] = clean_id
        env["AIOS_AGENT_TOKEN"] = token_info["token"]
        pkg_root = Path(__file__).resolve().parents[2]
        if (pkg_root / "aios").is_dir():
            pkg_root_str = str(pkg_root)
            existing_pypath = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{pkg_root_str}{os.pathsep}{existing_pypath}" if existing_pypath else pkg_root_str

        log_fh = open(log_path, "a", encoding="utf-8")
        try:
            proc = subprocess.Popen(
                list(cmd),
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=log_fh,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
        except Exception:
            log_fh.close()
            raise

        with self._lock:
            old_fh = self._log_handles.pop(clean_id, None)
            if old_fh is not None:
                try:
                    old_fh.close()
                except Exception:
                    pass
            self._processes[clean_id] = proc
            self._log_handles[clean_id] = log_fh

        spawn_meta = {
            "pid": proc.pid,
            "log_path": str(log_path),
            "token_id": token_info["token_id"],
            "spawned_at": now,
            "parent_agent_id": parent_agent_id,
            "heartbeat_ttl_s": float(heartbeat_ttl_s),
            "supervised": True,
        }
        record = self.agents.heartbeat(clean_id, metadata=spawn_meta)

        self._emit_event(
            "agent.spawned",
            {
                "agent_id": clean_id,
                "parent_agent_id": parent_agent_id,
                "pid": proc.pid,
                "role": record.role,
                "log_path": str(log_path),
            },
            agent_id=parent_agent_id,
        )

        return {
            "agent_id": clean_id,
            "name": record.name,
            "role": record.role,
            "parent_agent_id": parent_agent_id,
            "pid": proc.pid,
            "log_path": str(log_path),
            "token_id": token_info["token_id"],
            "heartbeat_ttl_s": float(heartbeat_ttl_s),
            "status": record.status,
        }

    def kill_agent(self, agent_id: str, timeout_s: float = 2.0) -> dict[str, Any]:
        if agent_id == "root":
            raise PolicyDeniedError("Cannot kill the root agent", details={"agent_id": agent_id})

        record = self.agents.get(agent_id)
        pid: Optional[int] = None
        proc: Optional[subprocess.Popen[Any]] = None

        with self._lock:
            proc = self._processes.pop(agent_id, None)
            fh = self._log_handles.pop(agent_id, None)
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass

        if proc is not None:
            pid = proc.pid
        elif isinstance(record.metadata, dict) and isinstance(record.metadata.get("pid"), int):
            pid = int(record.metadata["pid"])

        terminated_process = False
        if proc is not None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=timeout_s)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.0)
                terminated_process = True
        elif pid is not None and _is_pid_running(pid):
            import signal

            try:
                os.kill(pid, signal.SIGTERM)
                deadline = time.monotonic() + timeout_s
                while time.monotonic() < deadline and _is_pid_running(pid):
                    time.sleep(0.05)
                if _is_pid_running(pid):
                    os.kill(pid, signal.SIGKILL)
                terminated_process = True
            except ProcessLookupError:
                pass

        # Revoke active tokens for killed agent
        for tok in self.auth.list_tokens(agent_id=agent_id):
            if tok.get("revoked_at") is None:
                self.auth.revoke_token(tok["token_id"])

        updated = self.agents.set_status(agent_id, "terminated")
        self._emit_event(
            "agent.killed",
            {"agent_id": agent_id, "pid": pid, "terminated_process": terminated_process},
            agent_id="root",
        )
        return {
            "agent_id": agent_id,
            "pid": pid,
            "terminated_process": terminated_process,
            "status": updated.status,
        }

    def agent_tree(self) -> list[dict[str, Any]]:
        records = self.agents.list_agents()
        nodes: dict[str, dict[str, Any]] = {}
        for rec in records:
            meta = rec.metadata if isinstance(rec.metadata, dict) else {}
            pid = meta.get("pid")
            alive = False
            with self._lock:
                proc = self._processes.get(rec.agent_id)
                if proc is not None:
                    alive = proc.poll() is None
            if not alive and isinstance(pid, int) and rec.status == "active":
                alive = _is_pid_running(pid)

            parent_id = meta.get("parent_agent_id")
            if rec.agent_id != "root" and not parent_id:
                parent_id = "root"

            nodes[rec.agent_id] = {
                "agent_id": rec.agent_id,
                "name": rec.name,
                "role": rec.role,
                "status": rec.status,
                "parent_agent_id": parent_id,
                "pid": pid,
                "process_alive": alive,
                "last_heartbeat": rec.last_heartbeat,
                "children": [],
            }

        roots: list[dict[str, Any]] = []
        for agent_id, node in nodes.items():
            parent_id = node["parent_agent_id"]
            if parent_id and parent_id in nodes and parent_id != agent_id:
                nodes[parent_id]["children"].append(node)
            else:
                roots.append(node)
        return roots

    def check_stale_heartbeats(self, default_ttl_s: float = 300.0) -> list[str]:
        now = time.time()
        missed: list[str] = []
        for rec in self.agents.list_agents(status="active"):
            if rec.agent_id == "root":
                continue
            meta = rec.metadata if isinstance(rec.metadata, dict) else {}
            if not meta.get("supervised"):
                continue

            ttl_val = meta.get("heartbeat_ttl_s", default_ttl_s)
            try:
                ttl_s = float(ttl_val)
            except (TypeError, ValueError):
                ttl_s = float(default_ttl_s)

            ref_ts = _parse_iso_timestamp(rec.last_heartbeat)
            if ref_ts is None:
                ref_ts = _parse_iso_timestamp(meta.get("spawned_at")) or _parse_iso_timestamp(rec.created_at)

            if ref_ts is not None and (now - ref_ts) > ttl_s:
                self.agents.set_status(rec.agent_id, "paused")
                missed.append(rec.agent_id)
                self._emit_event(
                    "agent.heartbeat.missed",
                    {
                        "agent_id": rec.agent_id,
                        "last_heartbeat": rec.last_heartbeat,
                        "ttl_s": ttl_s,
                    },
                    agent_id="root",
                )
        return missed

    def shutdown_all(self) -> None:
        with self._lock:
            agent_ids = list(self._processes.keys())
        for agent_id in agent_ids:
            try:
                self.kill_agent(agent_id, timeout_s=1.0)
            except Exception:
                pass


class AgentSpawnArgs(BaseModel):
    agent_id: str = Field(..., min_length=1, description="Unique agent ID to spawn.")
    name: str = Field(..., min_length=1, description="Human-readable agent name.")
    cmd: list[str] = Field(..., min_length=1, description="Command and arguments to launch.")
    role: str = Field(default="worker", description="Agent role.")
    heartbeat_ttl_s: float = Field(default=60.0, gt=0, description="Heartbeat TTL in seconds.")
    parent_agent_id: Optional[str] = Field(default=None, description="Parent agent ID.")
    scopes: Optional[list[str]] = Field(default=None, description="Token scopes for spawned agent.")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional metadata.")


class AgentKillArgs(BaseModel):
    agent_id: str = Field(..., min_length=1, description="Agent ID to terminate.")


class _EmptySupervisorArgs(BaseModel):
    pass


class AgentWatchdogSweepArgs(BaseModel):
    default_ttl_s: float = Field(default=300.0, gt=0, description="Default heartbeat TTL in seconds.")


def _resolve_supervisor(ctx: Any) -> AgentSupervisor:
    sup = getattr(ctx, "supervisor", None)
    if sup is not None:
        return sup
    return AgentSupervisor(
        store=ctx.store,
        config=ctx.config,
        bus=getattr(ctx, "bus", None),
        agents=getattr(ctx, "agents", None),
        auth=getattr(ctx, "auth", None),
    )


def register_supervisor_commands(registry: CommandRegistry) -> None:
    def _handle_spawn(ctx: Any, args: AgentSpawnArgs) -> dict[str, Any]:
        sup = _resolve_supervisor(ctx)
        caller = getattr(ctx, "agent_id", "root")
        parent = args.parent_agent_id or caller
        if caller != "root" and parent != caller:
            raise PolicyDeniedError(
                f"Agent '{caller}' cannot spawn under parent '{parent}'",
                details={"caller": caller, "parent_agent_id": parent},
            )
        return sup.spawn_subprocess(
            agent_id=args.agent_id,
            name=args.name,
            cmd=args.cmd,
            role=args.role,
            heartbeat_ttl_s=args.heartbeat_ttl_s,
            parent_agent_id=parent,
            scopes=args.scopes,
            metadata=args.metadata,
        )

    def _handle_kill(ctx: Any, args: AgentKillArgs) -> dict[str, Any]:
        return _resolve_supervisor(ctx).kill_agent(args.agent_id)

    def _handle_tree(ctx: Any, args: _EmptySupervisorArgs) -> dict[str, Any]:
        return {"tree": _resolve_supervisor(ctx).agent_tree()}

    def _handle_watchdog_sweep(ctx: Any, args: AgentWatchdogSweepArgs) -> dict[str, Any]:
        missed = _resolve_supervisor(ctx).check_stale_heartbeats(default_ttl_s=args.default_ttl_s)
        return {"paused_agents": missed, "count": len(missed)}

    specs = [
        CommandSpec(
            name="agent.spawn",
            description="Spawn a supervised background agent subprocess with a scoped bearer token.",
            args_model=AgentSpawnArgs,
            required_capability="agent.write",
            handler=_handle_spawn,
        ),
        CommandSpec(
            name="agent.kill",
            description="Terminate a supervised agent subprocess and mark the agent terminated.",
            args_model=AgentKillArgs,
            required_capability="agent.write",
            handler=_handle_kill,
        ),
        CommandSpec(
            name="agent.tree",
            description="Return the hierarchical parent-child agent supervision tree.",
            args_model=_EmptySupervisorArgs,
            required_capability="agent.read",
            read_only=True,
            handler=_handle_tree,
        ),
        CommandSpec(
            name="agent.watchdog.sweep",
            description="Pause supervised agents whose heartbeats have exceeded their TTL.",
            args_model=AgentWatchdogSweepArgs,
            required_capability="agent.write",
            handler=_handle_watchdog_sweep,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
