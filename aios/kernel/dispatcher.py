from __future__ import annotations

import asyncio
import contextvars
import hashlib
import inspect
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Literal, Optional, TYPE_CHECKING

from pydantic import BaseModel, Field, ValidationError

import aios
from aios.core.errors import (
    AIOSError,
    ConflictError,
    ExitCode,
    InternalError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import AuditEntry, CommandError, CommandResult, new_id, utc_now_iso
from aios.kernel.agents import AgentRecord, AgentStatus
from aios.kernel.auth import AuthManager
from aios.kernel.policy import AgentPolicy, WalletPolicy
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.kernel.supervisor import RateLimiter
from aios.kernel.tracing import TraceManager

if TYPE_CHECKING:
    from aios.kernel.context import KernelContext

_ACTIVE_TRACE_ID: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "aios_active_trace_id", default=None
)
_ACTIVE_SPAN_ID: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "aios_active_span_id", default=None
)


_DEFAULT_REDACT_KEYS: frozenset[str] = frozenset(
    {
        "passphrase",
        "private_key",
        "private_key_hex",
        "key",
        "api_key",
        "credential",
        "mnemonic",
        "token",
        "secret",
        "password",
        "authorization",
        "x-api-key",
        "x-goog-api-key",
    }
)
_HEX_SECRET_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_DEFAULT_IDEMPOTENCY_TTL_SECONDS = 86400.0


def _redact_sensitive(obj: Any, extra_fields: Optional[set[str]] = None) -> Any:
    redact_keys = set(_DEFAULT_REDACT_KEYS)
    if extra_fields:
        redact_keys.update(k.lower() for k in extra_fields)

    if isinstance(obj, dict):
        sanitized: dict[Any, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in redact_keys:
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = _redact_sensitive(v, extra_fields)
        return sanitized
    if isinstance(obj, list):
        return [_redact_sensitive(item, extra_fields) for item in obj]
    if isinstance(obj, tuple):
        return [_redact_sensitive(item, extra_fields) for item in obj]
    if isinstance(obj, str):
        if _HEX_SECRET_RE.match(obj) or obj.startswith(("aios_ag_", "aios_rt_")):
            return "[REDACTED]"
        return obj
    return obj


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _is_agent_check_exempt(command: str, agent_id: str) -> bool:
    if agent_id == "root":
        return True
    if command.startswith("system."):
        return True
    return False


class _EmptyArgs(BaseModel):
    pass


class AgentRegisterArgs(BaseModel):
    agent_id: str
    name: str
    role: str = "agent"
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentGetArgs(BaseModel):
    agent_id: str


class AgentListArgs(BaseModel):
    status: Optional[AgentStatus] = None


class AgentHeartbeatArgs(BaseModel):
    agent_id: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentSetStatusArgs(BaseModel):
    agent_id: str
    status: AgentStatus


class AgentDeleteArgs(BaseModel):
    agent_id: str


class AgentTokenIssueArgs(BaseModel):
    agent_id: str
    ttl: Optional[float] = None
    scopes: Optional[list[str]] = None


class AgentTokenListArgs(BaseModel):
    agent_id: Optional[str] = None


class AgentTokenRevokeArgs(BaseModel):
    token_id: str


class PolicyGetArgs(BaseModel):
    agent_id: str


class PolicySetArgs(BaseModel):
    agent_id: str
    capabilities: Optional[list[str]] = None
    allowed_domains: Optional[list[str]] = None
    denied_domains: Optional[list[str]] = None
    allowed_memory_namespaces: Optional[list[str]] = None
    allowed_bus_topics: Optional[list[str]] = None
    allow_private_network: Optional[bool] = None
    workspace_dir: Optional[str] = None
    wallet: Optional[WalletPolicy] = None


class PolicyCheckArgs(BaseModel):
    agent_id: str
    capability: Optional[str] = None
    resource: Optional[str] = None
    url_or_host: Optional[str] = None
    path: Optional[str] = None


class PolicyAuditArgs(BaseModel):
    agent_id: Optional[str] = None
    limit: int = 50


def _resolve_auth_manager(ctx: KernelContext) -> AuthManager:
    auth = getattr(ctx, "auth", None)
    if auth is not None:
        return auth
    return AuthManager(ctx.store)


def _handle_agent_register(ctx: KernelContext, args: AgentRegisterArgs) -> dict[str, Any]:
    record = ctx.agents.register(
        agent_id=args.agent_id,
        name=args.name,
        role=args.role,
        metadata=args.metadata,
    )
    return record.model_dump(mode="json")


def _handle_agent_get(ctx: KernelContext, args: AgentGetArgs) -> dict[str, Any]:
    return ctx.agents.get(args.agent_id).model_dump(mode="json")


def _handle_agent_list(ctx: KernelContext, args: AgentListArgs) -> dict[str, Any]:
    records = ctx.agents.list_agents(status=args.status)
    return {"agents": [r.model_dump(mode="json") for r in records]}


def _handle_agent_heartbeat(ctx: KernelContext, args: AgentHeartbeatArgs) -> dict[str, Any]:
    return ctx.agents.heartbeat(args.agent_id, metadata=args.metadata).model_dump(mode="json")


def _handle_agent_set_status(ctx: KernelContext, args: AgentSetStatusArgs) -> dict[str, Any]:
    return ctx.agents.set_status(args.agent_id, args.status).model_dump(mode="json")


def _handle_agent_delete(ctx: KernelContext, args: AgentDeleteArgs) -> dict[str, Any]:
    deleted = ctx.agents.delete(args.agent_id)
    if not deleted:
        raise NotFoundError(
            f"Agent '{args.agent_id}' not found",
            details={"agent_id": args.agent_id},
        )
    return {"deleted": True, "agent_id": args.agent_id}


def _handle_agent_token_issue(ctx: KernelContext, args: AgentTokenIssueArgs) -> dict[str, Any]:
    return _resolve_auth_manager(ctx).issue_token(
        agent_id=args.agent_id,
        ttl_seconds=args.ttl,
        scopes=args.scopes,
    )


def _handle_agent_token_list(ctx: KernelContext, args: AgentTokenListArgs) -> dict[str, Any]:
    caller = getattr(ctx, "agent_id", "root")
    target_agent_id = args.agent_id
    if caller != "root" and not ctx.policy.has_capability(caller, "agent.admin"):
        target_agent_id = caller
    tokens = _resolve_auth_manager(ctx).list_tokens(agent_id=target_agent_id)
    return {"tokens": tokens}


def _handle_agent_token_revoke(ctx: KernelContext, args: AgentTokenRevokeArgs) -> dict[str, Any]:
    revoked = _resolve_auth_manager(ctx).revoke_token(args.token_id)
    if not revoked:
        raise NotFoundError(
            f"Agent token '{args.token_id}' not found",
            details={"token_id": args.token_id},
        )
    return {"revoked": True, "token_id": args.token_id}


def _handle_policy_get(ctx: KernelContext, args: PolicyGetArgs) -> dict[str, Any]:
    return ctx.policy.get_policy(args.agent_id).model_dump(mode="json")


def _handle_policy_set(ctx: KernelContext, args: PolicySetArgs) -> dict[str, Any]:
    existing = ctx.policy.get_policy(args.agent_id)
    updated = AgentPolicy(
        agent_id=args.agent_id,
        capabilities=args.capabilities if args.capabilities is not None else existing.capabilities,
        allowed_domains=args.allowed_domains if args.allowed_domains is not None else existing.allowed_domains,
        denied_domains=args.denied_domains if args.denied_domains is not None else existing.denied_domains,
        allowed_memory_namespaces=(
            args.allowed_memory_namespaces
            if args.allowed_memory_namespaces is not None
            else existing.allowed_memory_namespaces
        ),
        allowed_bus_topics=(
            args.allowed_bus_topics
            if args.allowed_bus_topics is not None
            else existing.allowed_bus_topics
        ),
        allow_private_network=(
            args.allow_private_network
            if args.allow_private_network is not None
            else existing.allow_private_network
        ),
        workspace_dir=args.workspace_dir if args.workspace_dir is not None else existing.workspace_dir,
        wallet=args.wallet if args.wallet is not None else existing.wallet,
    )
    saved = ctx.policy.set_policy(updated)
    return saved.model_dump(mode="json")


def _handle_policy_check(ctx: KernelContext, args: PolicyCheckArgs) -> dict[str, Any]:
    if args.capability is not None:
        ctx.policy.authorize(args.agent_id, args.capability, resource=args.resource)
    if args.url_or_host is not None:
        ctx.policy.check_domain(args.agent_id, args.url_or_host)
    resolved_path: Optional[str] = None
    if args.path is not None:
        resolved_path = str(ctx.policy.check_path(args.agent_id, args.path))
    return {
        "allowed": True,
        "agent_id": args.agent_id,
        "capability": args.capability,
        "url_or_host": args.url_or_host,
        "resolved_path": resolved_path,
    }


def _handle_policy_audit(ctx: KernelContext, args: PolicyAuditArgs) -> dict[str, Any]:
    entries = ctx.policy.list_audit(agent_id=args.agent_id, limit=args.limit)
    return {"entries": entries}


def _handle_policy_audit_verify(ctx: KernelContext, args: _EmptyArgs) -> dict[str, Any]:
    return ctx.policy.verify_audit_chain()


def _handle_system_version(ctx: KernelContext, args: _EmptyArgs) -> dict[str, Any]:
    return {"version": aios.__version__, "name": "aios"}


def _handle_system_status(ctx: KernelContext, args: _EmptyArgs) -> dict[str, Any]:
    agents = ctx.agents.list_agents()
    active_count = sum(1 for a in agents if a.status == "active")
    return {
        "version": aios.__version__,
        "home_dir": str(ctx.config.home_dir),
        "db_path": str(ctx.config.db_path),
        "agents_total": len(agents),
        "agents_active": active_count,
        "commands_registered": len(ctx.registry.list_specs()),
        "subsystems": {
            "memory": ctx.memory is not None,
            "bus": ctx.bus is not None,
            "wallet": ctx.wallet is not None,
            "browser": ctx.browser is not None,
            "plugins": ctx.plugins is not None,
        },
    }


def _handle_system_doctor(ctx: KernelContext, args: _EmptyArgs) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    db_ok = False
    try:
        row = ctx.store.fetchone("SELECT 1 AS ok")
        db_ok = bool(row and row["ok"] == 1)
    except Exception as exc:
        checks.append({"name": "sqlite_store", "ok": False, "detail": str(exc)})
    else:
        checks.append({"name": "sqlite_store", "ok": db_ok, "detail": str(ctx.config.db_path)})

    root_ok = False
    try:
        root_agent = ctx.agents.get("root")
        root_ok = root_agent.status == "active"
    except Exception as exc:
        checks.append({"name": "root_agent", "ok": False, "detail": str(exc)})
    else:
        checks.append({"name": "root_agent", "ok": root_ok, "detail": "active"})

    browser_exe = ctx.config.browser_executable
    checks.append(
        {
            "name": "browser_executable",
            "ok": bool(browser_exe and Path(browser_exe).exists()),
            "detail": browser_exe or "not configured",
        }
    )

    overall_ok = db_ok and root_ok
    return {"ok": overall_ok, "checks": checks}


def register_kernel_commands(registry: CommandRegistry) -> None:
    specs = [
        CommandSpec(
            name="agent.register",
            description="Register a new agent with the kernel.",
            args_model=AgentRegisterArgs,
            required_capability="agent.write",
            handler=_handle_agent_register,
        ),
        CommandSpec(
            name="agent.get",
            description="Fetch an agent record by ID.",
            args_model=AgentGetArgs,
            required_capability="agent.read",
            read_only=True,
            handler=_handle_agent_get,
        ),
        CommandSpec(
            name="agent.list",
            description="List registered agents, optionally filtered by status.",
            args_model=AgentListArgs,
            required_capability="agent.read",
            read_only=True,
            handler=_handle_agent_list,
        ),
        CommandSpec(
            name="agent.heartbeat",
            description="Update an agent's heartbeat timestamp and optional metadata.",
            args_model=AgentHeartbeatArgs,
            required_capability="agent.heartbeat",
            handler=_handle_agent_heartbeat,
        ),
        CommandSpec(
            name="agent.status",
            description="Set an agent's status (active, paused, or terminated).",
            args_model=AgentSetStatusArgs,
            required_capability="agent.write",
            handler=_handle_agent_set_status,
        ),
        CommandSpec(
            name="agent.delete",
            description="Delete a non-root agent record.",
            args_model=AgentDeleteArgs,
            required_capability="agent.write",
            handler=_handle_agent_delete,
        ),
        CommandSpec(
            name="agent.token.issue",
            description="Issue a scoped cryptographic bearer token for an agent.",
            args_model=AgentTokenIssueArgs,
            required_capability="agent.admin",
            handler=_handle_agent_token_issue,
        ),
        CommandSpec(
            name="agent.token.list",
            description="List issued agent tokens (metadata only).",
            args_model=AgentTokenListArgs,
            required_capability="agent.admin",
            read_only=True,
            handler=_handle_agent_token_list,
        ),
        CommandSpec(
            name="agent.token.revoke",
            description="Revoke an issued agent token by token_id.",
            args_model=AgentTokenRevokeArgs,
            required_capability="agent.admin",
            handler=_handle_agent_token_revoke,
        ),
        CommandSpec(
            name="policy.get",
            description="Get the effective policy for an agent.",
            args_model=PolicyGetArgs,
            required_capability="policy.read",
            read_only=True,
            handler=_handle_policy_get,
        ),
        CommandSpec(
            name="policy.set",
            description="Set or update policy fields for an agent.",
            args_model=PolicySetArgs,
            required_capability="policy.write",
            handler=_handle_policy_set,
        ),
        CommandSpec(
            name="policy.check",
            description="Check whether a capability, domain, or path is permitted for an agent.",
            args_model=PolicyCheckArgs,
            required_capability="policy.read",
            read_only=True,
            handler=_handle_policy_check,
        ),
        CommandSpec(
            name="policy.audit",
            description="List recent kernel audit log entries.",
            args_model=PolicyAuditArgs,
            required_capability="policy.read",
            read_only=True,
            handler=_handle_policy_audit,
        ),
        CommandSpec(
            name="policy.audit.verify",
            description="Verify tamper-evident SHA-256 hash chain integrity of the audit log.",
            args_model=_EmptyArgs,
            required_capability="policy.read",
            read_only=True,
            handler=_handle_policy_audit_verify,
        ),
        CommandSpec(
            name="system.version",
            description="Return the AIOS version.",
            args_model=_EmptyArgs,
            required_capability=None,
            read_only=True,
            handler=_handle_system_version,
        ),
        CommandSpec(
            name="system.status",
            description="Return overall AIOS kernel status and active subsystems.",
            args_model=_EmptyArgs,
            required_capability=None,
            read_only=True,
            handler=_handle_system_status,
        ),
        CommandSpec(
            name="system.doctor",
            description="Run diagnostic checks on the AIOS kernel environment.",
            args_model=_EmptyArgs,
            required_capability=None,
            read_only=True,
            handler=_handle_system_doctor,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)


class CommandDispatcher:
    """Validates, authorizes, dispatches, and audits kernel commands."""

    def __init__(self, ctx: KernelContext) -> None:
        self.ctx = ctx
        self._rate_limiter: RateLimiter = getattr(ctx, "rate_limiter", None) or RateLimiter()
        if getattr(ctx, "tracer", None) is None:
            try:
                ctx.tracer = TraceManager(ctx.store)
            except Exception:
                pass

    def _prepare(
        self,
        command: str,
        raw_args: Optional[dict[str, Any]],
        agent_id: str,
        trace_id: str,
        span_id: str,
        parent_span_id: Optional[str],
    ) -> tuple[CommandSpec, BaseModel, KernelContext, Optional[AgentRecord]]:
        spec = self.ctx.registry.get(command)
        if spec is None:
            raise NotFoundError(
                f"Unknown command '{command}'",
                details={"command": command},
            )

        try:
            validated_args = spec.args_model.model_validate(raw_args or {})
        except ValidationError as exc:
            raise UsageError(
                f"Invalid arguments for '{command}': {exc.errors()[0]['msg'] if exc.errors() else str(exc)}",
                details={"command": command, "errors": exc.errors()},
            ) from exc

        agent: Optional[AgentRecord] = None
        if not _is_agent_check_exempt(command, agent_id):
            agent = self.ctx.agents.get(agent_id)
            if agent.status != "active":
                raise PolicyDeniedError(
                    f"Agent '{agent_id}' is '{agent.status}' and cannot execute commands",
                    details={"agent_id": agent_id, "status": agent.status, "command": command},
                )
        else:
            try:
                agent = self.ctx.agents.get(agent_id)
            except Exception:
                agent = None

        if spec.required_capability:
            self.ctx.policy.authorize(agent_id, spec.required_capability, resource=command)

        req_ctx = self.ctx.with_request(
            agent_id=agent_id,
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=parent_span_id,
        )
        return spec, validated_args, req_ctx, agent

    def _acquire_rate_limit(self, agent_id: str, agent: Optional[AgentRecord], command: str) -> bool:
        if _is_agent_check_exempt(command, agent_id):
            return False
        limiter: RateLimiter = getattr(self.ctx, "rate_limiter", None) or self._rate_limiter
        try:
            policy = self.ctx.policy.get_policy(agent_id)
        except Exception:
            policy = None
        quota = limiter.resolve_quota(agent, policy)
        if quota.max_rpm is None and quota.max_concurrent is None:
            return False
        limiter.acquire(agent_id, quota)
        return True

    def _release_rate_limit(self, agent_id: str, acquired: bool) -> None:
        if not acquired:
            return
        limiter: RateLimiter = getattr(self.ctx, "rate_limiter", None) or self._rate_limiter
        limiter.release(agent_id)

    def _check_idempotency(
        self,
        agent_id: str,
        command: str,
        idempotency_key: str,
        request_hash: str,
    ) -> Optional[CommandResult]:
        now_ts = time.time()
        row = self.ctx.store.fetchone(
            """
            SELECT request_hash, result_json, expires_at
            FROM idempotency_keys
            WHERE agent_id = ? AND command = ? AND idem_key = ?
            """,
            (agent_id, command, idempotency_key),
        )
        if row is None:
            return None
        if float(row["expires_at"]) <= now_ts:
            with self.ctx.store.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    DELETE FROM idempotency_keys
                    WHERE agent_id = ? AND command = ? AND idem_key = ?
                    """,
                    (agent_id, command, idempotency_key),
                )
            return None
        if row["request_hash"] != request_hash:
            raise ConflictError(
                "Idempotency key reused with different arguments",
                details={"agent_id": agent_id, "command": command, "idempotency_key": idempotency_key},
            )
        stored = CommandResult.model_validate_json(row["result_json"])
        stored.meta["replayed"] = True
        return stored

    def _store_idempotency(
        self,
        agent_id: str,
        command: str,
        idempotency_key: str,
        request_hash: str,
        result: CommandResult,
        ttl_seconds: float = _DEFAULT_IDEMPOTENCY_TTL_SECONDS,
    ) -> None:
        now_ts = time.time()
        expires_at = now_ts + ttl_seconds
        created_at = utc_now_iso()
        result_json = result.model_dump_json()
        with self.ctx.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO idempotency_keys (
                    agent_id, command, idem_key, request_hash, result_json, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id, command, idem_key) DO UPDATE SET
                    request_hash = excluded.request_hash,
                    result_json = excluded.result_json,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at
                """,
                (agent_id, command, idempotency_key, request_hash, result_json, expires_at, created_at),
            )

    def _record_audit_safe(
        self,
        trace_id: str,
        agent_id: str,
        command: str,
        raw_args: Optional[dict[str, Any]],
        ok: bool,
        exit_code: int,
        duration_ms: float,
        error_code: Optional[str],
        extra_redact_fields: Optional[set[str]] = None,
    ) -> None:
        try:
            redacted = _redact_sensitive(raw_args or {}, extra_fields=extra_redact_fields)
            args_json = json.dumps(redacted, default=str)
        except Exception:
            args_json = "{}"
        entry = AuditEntry(
            trace_id=trace_id,
            agent_id=agent_id,
            command=command,
            args_json=args_json,
            ok=ok,
            exit_code=exit_code,
            duration_ms=duration_ms,
            error_code=error_code,
        )
        try:
            self.ctx.policy.record_audit(entry)
        except Exception:
            pass

    def _resolve_trace_context(
        self,
        trace_id: Optional[str],
        parent_span_id: Optional[str],
    ) -> tuple[str, str, Optional[str]]:
        active_trace = _ACTIVE_TRACE_ID.get()
        active_span = _ACTIVE_SPAN_ID.get()
        ctx_trace = getattr(self.ctx, "trace_id", "") or None
        ctx_span = getattr(self.ctx, "span_id", "") or None
        env_parent = os.environ.get("AIOS_TRACE_PARENT")
        env_parent_clean = env_parent.strip() if env_parent and env_parent.strip() else None

        eff_trace_id = trace_id or active_trace or ctx_trace or new_id("tr")
        eff_parent_span_id = (
            parent_span_id
            if parent_span_id is not None
            else (active_span or ctx_span or env_parent_clean)
        )
        eff_span_id = new_id("sp")
        return eff_trace_id, eff_span_id, eff_parent_span_id

    def _record_span_safe(
        self,
        *,
        trace_id: str,
        span_id: str,
        parent_span_id: Optional[str],
        agent_id: str,
        command: str,
        raw_args: Optional[dict[str, Any]],
        result: CommandResult,
        started_at: str,
        extra_redact_fields: Optional[set[str]] = None,
    ) -> None:
        tracer = getattr(self.ctx, "tracer", None)
        if tracer is None:
            return
        try:
            redacted = _redact_sensitive(raw_args or {}, extra_fields=extra_redact_fields)
            if not isinstance(redacted, dict):
                redacted = {}
            tracer.record_span(
                trace_id=trace_id,
                span_id=span_id,
                parent_span_id=parent_span_id,
                agent_id=agent_id,
                command=command,
                redacted_args=redacted,
                result_data=result.data,
                error=result.error,
                ok=result.ok,
                exit_code=result.exit_code,
                duration_ms=result.duration_ms,
                started_at=started_at,
            )
        except Exception:
            pass

    def _build_error_result(
        self,
        command: str,
        agent_id: str,
        via: str,
        trace_id: str,
        duration_ms: float,
        exc: Exception,
    ) -> tuple[CommandResult, Optional[str]]:
        if isinstance(exc, AIOSError):
            err_code = exc.code
            exit_code = int(exc.exit_code)
            cmd_err = CommandError(
                code=exc.code,
                message=exc.message,
                details=exc.details,
                retryable=exc.retryable,
            )
            data = exc.data
        else:
            err_code = "ERR_INTERNAL"
            exit_code = int(ExitCode.ERR_INTERNAL)
            cmd_err = CommandError(
                code=err_code,
                message=str(exc) or exc.__class__.__name__,
                details={"exception_type": exc.__class__.__name__},
                retryable=False,
            )
            data = None

        result = CommandResult(
            ok=False,
            command=command,
            exit_code=exit_code,
            agent_id=agent_id,
            timestamp=utc_now_iso(),
            duration_ms=duration_ms,
            data=data,
            error=cmd_err,
            meta={"trace_id": trace_id, "via": via},
        )
        return result, err_code

    def dispatch(
        self,
        command: str,
        raw_args: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
        via: str = "standalone",
        trace_id: Optional[str] = None,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        parent_span_id: Optional[str] = None,
    ) -> CommandResult:
        t0 = time.perf_counter()
        started_at = utc_now_iso()
        eff_trace_id, eff_span_id, eff_parent_span_id = self._resolve_trace_context(
            trace_id, parent_span_id
        )
        spec: Optional[CommandSpec] = None
        rate_acquired = False
        tok_trace = _ACTIVE_TRACE_ID.set(eff_trace_id)
        tok_span = _ACTIVE_SPAN_ID.set(eff_span_id)
        try:
            spec, validated_args, req_ctx, agent = self._prepare(
                command, raw_args, agent_id, eff_trace_id, eff_span_id, eff_parent_span_id
            )

            if dry_run:
                duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                meta: dict[str, Any] = {
                    "trace_id": eff_trace_id,
                    "span_id": eff_span_id,
                    "via": via,
                    "dry_run": True,
                }
                if eff_parent_span_id is not None:
                    meta["parent_span_id"] = eff_parent_span_id
                result = CommandResult(
                    ok=True,
                    command=command,
                    exit_code=int(ExitCode.OK),
                    agent_id=agent_id,
                    timestamp=utc_now_iso(),
                    duration_ms=duration_ms,
                    data={
                        "dry_run": True,
                        "would_allow": True,
                        "command": command,
                        "agent_id": agent_id,
                    },
                    error=None,
                    meta=meta,
                )
                self._record_audit_safe(
                    eff_trace_id,
                    agent_id,
                    command,
                    raw_args,
                    True,
                    int(ExitCode.OK),
                    duration_ms,
                    None,
                    extra_redact_fields=spec.redact_fields,
                )
                self._record_span_safe(
                    trace_id=eff_trace_id,
                    span_id=eff_span_id,
                    parent_span_id=eff_parent_span_id,
                    agent_id=agent_id,
                    command=command,
                    raw_args=raw_args,
                    result=result,
                    started_at=started_at,
                    extra_redact_fields=spec.redact_fields,
                )
                return result

            request_hash: Optional[str] = None
            if idempotency_key:
                request_hash = hashlib.sha256(
                    _canonical_json(raw_args or {}).encode("utf-8")
                ).hexdigest()
                replayed = self._check_idempotency(agent_id, command, idempotency_key, request_hash)
                if replayed is not None:
                    return replayed

            rate_acquired = self._acquire_rate_limit(agent_id, agent, command)

            out = spec.handler(req_ctx, validated_args)
            if inspect.isawaitable(out):
                try:
                    asyncio.get_running_loop()
                except RuntimeError:
                    out = asyncio.run(out)
                else:
                    raise UsageError(
                        f"Command '{command}' is async and cannot be dispatched synchronously inside a running event loop; use dispatch_async()"
                    )
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            meta = {"trace_id": eff_trace_id, "span_id": eff_span_id, "via": via}
            if eff_parent_span_id is not None:
                meta["parent_span_id"] = eff_parent_span_id
            if spec.untrusted_output:
                meta["untrusted"] = True
            result = CommandResult(
                ok=True,
                command=command,
                exit_code=int(ExitCode.OK),
                agent_id=agent_id,
                timestamp=utc_now_iso(),
                duration_ms=duration_ms,
                data=out,
                error=None,
                meta=meta,
            )
            if idempotency_key and request_hash is not None:
                self._store_idempotency(agent_id, command, idempotency_key, request_hash, result)
            self._record_audit_safe(
                eff_trace_id,
                agent_id,
                command,
                raw_args,
                True,
                int(ExitCode.OK),
                duration_ms,
                None,
                extra_redact_fields=spec.redact_fields,
            )
            self._record_span_safe(
                trace_id=eff_trace_id,
                span_id=eff_span_id,
                parent_span_id=eff_parent_span_id,
                agent_id=agent_id,
                command=command,
                raw_args=raw_args,
                result=result,
                started_at=started_at,
                extra_redact_fields=spec.redact_fields,
            )
            return result
        except Exception as exc:
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            result, err_code = self._build_error_result(
                command, agent_id, via, eff_trace_id, duration_ms, exc
            )
            result.meta["span_id"] = eff_span_id
            if eff_parent_span_id is not None:
                result.meta["parent_span_id"] = eff_parent_span_id
            if spec is not None and spec.untrusted_output:
                result.meta["untrusted"] = True
            self._record_audit_safe(
                eff_trace_id,
                agent_id,
                command,
                raw_args,
                False,
                result.exit_code,
                duration_ms,
                err_code,
                extra_redact_fields=spec.redact_fields if spec is not None else None,
            )
            self._record_span_safe(
                trace_id=eff_trace_id,
                span_id=eff_span_id,
                parent_span_id=eff_parent_span_id,
                agent_id=agent_id,
                command=command,
                raw_args=raw_args,
                result=result,
                started_at=started_at,
                extra_redact_fields=spec.redact_fields if spec is not None else None,
            )
            return result
        finally:
            _ACTIVE_SPAN_ID.reset(tok_span)
            _ACTIVE_TRACE_ID.reset(tok_trace)
            self._release_rate_limit(agent_id, rate_acquired)

    async def dispatch_async(
        self,
        command: str,
        raw_args: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
        via: str = "standalone",
        trace_id: Optional[str] = None,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        parent_span_id: Optional[str] = None,
    ) -> CommandResult:
        t0 = time.perf_counter()
        started_at = utc_now_iso()
        eff_trace_id, eff_span_id, eff_parent_span_id = self._resolve_trace_context(
            trace_id, parent_span_id
        )
        spec: Optional[CommandSpec] = None
        rate_acquired = False
        tok_trace = _ACTIVE_TRACE_ID.set(eff_trace_id)
        tok_span = _ACTIVE_SPAN_ID.set(eff_span_id)
        try:
            spec, validated_args, req_ctx, agent = self._prepare(
                command, raw_args, agent_id, eff_trace_id, eff_span_id, eff_parent_span_id
            )

            if dry_run:
                duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                meta: dict[str, Any] = {
                    "trace_id": eff_trace_id,
                    "span_id": eff_span_id,
                    "via": via,
                    "dry_run": True,
                }
                if eff_parent_span_id is not None:
                    meta["parent_span_id"] = eff_parent_span_id
                result = CommandResult(
                    ok=True,
                    command=command,
                    exit_code=int(ExitCode.OK),
                    agent_id=agent_id,
                    timestamp=utc_now_iso(),
                    duration_ms=duration_ms,
                    data={
                        "dry_run": True,
                        "would_allow": True,
                        "command": command,
                        "agent_id": agent_id,
                    },
                    error=None,
                    meta=meta,
                )
                self._record_audit_safe(
                    eff_trace_id,
                    agent_id,
                    command,
                    raw_args,
                    True,
                    int(ExitCode.OK),
                    duration_ms,
                    None,
                    extra_redact_fields=spec.redact_fields,
                )
                self._record_span_safe(
                    trace_id=eff_trace_id,
                    span_id=eff_span_id,
                    parent_span_id=eff_parent_span_id,
                    agent_id=agent_id,
                    command=command,
                    raw_args=raw_args,
                    result=result,
                    started_at=started_at,
                    extra_redact_fields=spec.redact_fields,
                )
                return result

            request_hash: Optional[str] = None
            if idempotency_key:
                request_hash = hashlib.sha256(
                    _canonical_json(raw_args or {}).encode("utf-8")
                ).hexdigest()
                replayed = self._check_idempotency(agent_id, command, idempotency_key, request_hash)
                if replayed is not None:
                    return replayed

            rate_acquired = self._acquire_rate_limit(agent_id, agent, command)

            if inspect.iscoroutinefunction(spec.handler):
                out = await spec.handler(req_ctx, validated_args)
            else:
                out = await asyncio.to_thread(spec.handler, req_ctx, validated_args)
                if inspect.isawaitable(out):
                    out = await out

            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            meta = {"trace_id": eff_trace_id, "span_id": eff_span_id, "via": via}
            if eff_parent_span_id is not None:
                meta["parent_span_id"] = eff_parent_span_id
            if spec.untrusted_output:
                meta["untrusted"] = True
            result = CommandResult(
                ok=True,
                command=command,
                exit_code=int(ExitCode.OK),
                agent_id=agent_id,
                timestamp=utc_now_iso(),
                duration_ms=duration_ms,
                data=out,
                error=None,
                meta=meta,
            )
            if idempotency_key and request_hash is not None:
                self._store_idempotency(agent_id, command, idempotency_key, request_hash, result)
            self._record_audit_safe(
                eff_trace_id,
                agent_id,
                command,
                raw_args,
                True,
                int(ExitCode.OK),
                duration_ms,
                None,
                extra_redact_fields=spec.redact_fields,
            )
            self._record_span_safe(
                trace_id=eff_trace_id,
                span_id=eff_span_id,
                parent_span_id=eff_parent_span_id,
                agent_id=agent_id,
                command=command,
                raw_args=raw_args,
                result=result,
                started_at=started_at,
                extra_redact_fields=spec.redact_fields,
            )
            return result
        except Exception as exc:
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            result, err_code = self._build_error_result(
                command, agent_id, via, eff_trace_id, duration_ms, exc
            )
            result.meta["span_id"] = eff_span_id
            if eff_parent_span_id is not None:
                result.meta["parent_span_id"] = eff_parent_span_id
            if spec is not None and spec.untrusted_output:
                result.meta["untrusted"] = True
            self._record_audit_safe(
                eff_trace_id,
                agent_id,
                command,
                raw_args,
                False,
                result.exit_code,
                duration_ms,
                err_code,
                extra_redact_fields=spec.redact_fields if spec is not None else None,
            )
            self._record_span_safe(
                trace_id=eff_trace_id,
                span_id=eff_span_id,
                parent_span_id=eff_parent_span_id,
                agent_id=agent_id,
                command=command,
                raw_args=raw_args,
                result=result,
                started_at=started_at,
                extra_redact_fields=spec.redact_fields if spec is not None else None,
            )
            return result
        finally:
            _ACTIVE_SPAN_ID.reset(tok_span)
            _ACTIVE_TRACE_ID.reset(tok_trace)
            self._release_rate_limit(agent_id, rate_acquired)
