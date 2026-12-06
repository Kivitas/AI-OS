from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from typing import TYPE_CHECKING, Any, Optional

from pydantic import BaseModel, Field

from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import new_id, utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec

if TYPE_CHECKING:
    from aios.kernel.context import KernelContext
    from aios.kernel.dispatcher import CommandDispatcher


def _row_to_job(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "job_id": row["job_id"],
        "agent_id": row["agent_id"],
        "command": row["command"],
        "args": json.loads(row["args_json"]) if row["args_json"] else {},
        "status": row["status"],
        "priority": int(row["priority"]),
        "attempt": int(row["attempt"]),
        "max_attempts": int(row["max_attempts"]),
        "run_after": float(row["run_after"]),
        "result": json.loads(row["result_json"]) if row["result_json"] else None,
        "error": json.loads(row["error_json"]) if row["error_json"] else None,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_timer(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "timer_id": row["timer_id"],
        "name": row["name"],
        "agent_id": row["agent_id"],
        "interval_s": float(row["interval_s"]),
        "command": row["command"],
        "args": json.loads(row["args_json"]) if row["args_json"] else {},
        "enabled": bool(row["enabled"]),
        "next_run_at": float(row["next_run_at"]),
        "last_run_at": row["last_run_at"],
        "created_at": row["created_at"],
    }


class JobManager:
    """SQLite-backed asynchronous job queue and interval timer scheduler."""

    def __init__(self, ctx: "KernelContext", dispatcher: "CommandDispatcher") -> None:
        self.ctx = ctx
        self.dispatcher = dispatcher

    def _emit_event(self, topic: str, payload: dict[str, Any], agent_id: str) -> None:
        bus = getattr(self.ctx, "bus", None)
        if bus is None:
            return
        try:
            bus.publish(topic=topic, payload=payload, agent_id=agent_id)
        except Exception:
            pass

    def submit(
        self,
        command: str,
        args: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
        delay_s: float = 0.0,
        max_attempts: int = 1,
        priority: int = 0,
    ) -> dict[str, Any]:
        if not command.strip():
            raise UsageError("command must not be empty")
        if max_attempts < 1:
            raise UsageError("max_attempts must be >= 1")
        if delay_s < 0:
            raise UsageError("delay_s must be >= 0")

        if self.ctx.registry.get(command) is None:
            raise NotFoundError(f"Unknown command '{command}'", details={"command": command})

        try:
            args_json = json.dumps(args or {})
        except (TypeError, ValueError) as exc:
            raise UsageError(f"Job args must be JSON-serializable: {exc}") from exc

        job_id = new_id("job")
        now_iso = utc_now_iso()
        run_after = time.time() + float(delay_s)

        with self.ctx.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO jobs (
                    job_id, agent_id, command, args_json, status, priority,
                    attempt, max_attempts, run_after, result_json, error_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'queued', ?, 0, ?, ?, NULL, NULL, ?, ?)
                """,
                (
                    job_id,
                    agent_id,
                    command,
                    args_json,
                    int(priority),
                    int(max_attempts),
                    run_after,
                    now_iso,
                    now_iso,
                ),
            )
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        assert row is not None
        job = _row_to_job(row)
        self._emit_event(
            "job.submitted",
            {"job_id": job_id, "command": command, "agent_id": agent_id},
            agent_id=agent_id,
        )
        return job

    def get_job(self, job_id: str) -> dict[str, Any]:
        row = self.ctx.store.fetchone("SELECT * FROM jobs WHERE job_id = ?", (job_id,))
        if row is None:
            raise NotFoundError(f"Job '{job_id}' not found", details={"job_id": job_id})
        return _row_to_job(row)

    def list_jobs(self, status: Optional[str] = None, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        if status is not None:
            rows = self.ctx.store.fetchall(
                "SELECT * FROM jobs WHERE status = ? ORDER BY created_at DESC, job_id DESC LIMIT ?",
                (status, safe_limit),
            )
        else:
            rows = self.ctx.store.fetchall(
                "SELECT * FROM jobs ORDER BY created_at DESC, job_id DESC LIMIT ?",
                (safe_limit,),
            )
        return [_row_to_job(row) for row in rows]

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        now_iso = utc_now_iso()
        with self.ctx.store.transaction(immediate=True) as conn:
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"Job '{job_id}' not found", details={"job_id": job_id})
            if row["status"] in {"completed", "failed", "cancelled"}:
                raise ConflictError(
                    f"Job '{job_id}' is already '{row['status']}' and cannot be cancelled",
                    details={"job_id": job_id, "status": row["status"]},
                )
            conn.execute(
                "UPDATE jobs SET status = 'cancelled', updated_at = ? WHERE job_id = ?",
                (now_iso, job_id),
            )
            updated = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        assert updated is not None
        return _row_to_job(updated)

    def _claim_next_job(self, now_ts: float) -> Optional[dict[str, Any]]:
        now_iso = utc_now_iso()
        with self.ctx.store.transaction(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT * FROM jobs
                WHERE status = 'queued' AND run_after <= ?
                ORDER BY priority DESC, run_after ASC, created_at ASC
                LIMIT 1
                """,
                (now_ts,),
            ).fetchone()
            if row is None:
                return None
            next_attempt = int(row["attempt"]) + 1
            cur = conn.execute(
                """
                UPDATE jobs
                SET status = 'running', attempt = ?, updated_at = ?
                WHERE job_id = ? AND status = 'queued'
                """,
                (next_attempt, now_iso, row["job_id"]),
            )
            if cur.rowcount == 0:
                return None
            claimed = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (row["job_id"],)).fetchone()
        return _row_to_job(claimed) if claimed is not None else None

    async def _execute_claimed_job(self, job: dict[str, Any]) -> dict[str, Any]:
        job_id = job["job_id"]
        attempt = int(job["attempt"])
        max_attempts = int(job["max_attempts"])
        agent_id = job["agent_id"]

        cmd_res = await self.dispatcher.dispatch_async(
            job["command"],
            job["args"],
            agent_id=agent_id,
            via="job_queue",
        )
        now_iso = utc_now_iso()
        if cmd_res.ok:
            result_json = json.dumps(cmd_res.model_dump(mode="json"), default=str)
            with self.ctx.store.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    UPDATE jobs
                    SET status = 'completed', result_json = ?, error_json = NULL, updated_at = ?
                    WHERE job_id = ?
                    """,
                    (result_json, now_iso, job_id),
                )
                row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            assert row is not None
            updated = _row_to_job(row)
            self._emit_event(
                "job.completed",
                {"job_id": job_id, "command": job["command"], "attempt": attempt},
                agent_id=agent_id,
            )
            return updated

        err_payload = (
            cmd_res.error.model_dump(mode="json")
            if cmd_res.error is not None
            else {"code": "ERR_INTERNAL", "message": "Job execution failed"}
        )
        err_json = json.dumps(err_payload, default=str)

        if attempt < max_attempts:
            backoff_s = min(30.0, 0.2 * (2 ** (attempt - 1)))
            next_run_after = time.time() + backoff_s
            with self.ctx.store.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    UPDATE jobs
                    SET status = 'queued', run_after = ?, error_json = ?, updated_at = ?
                    WHERE job_id = ? AND status = 'running'
                    """,
                    (next_run_after, err_json, now_iso, job_id),
                )
                row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            assert row is not None
            return _row_to_job(row)

        with self.ctx.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status = 'failed', error_json = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (err_json, now_iso, job_id),
            )
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        assert row is not None
        updated = _row_to_job(row)
        self._emit_event(
            "job.failed",
            {
                "job_id": job_id,
                "command": job["command"],
                "attempt": attempt,
                "error": err_payload,
            },
            agent_id=agent_id,
        )
        return updated

    async def process_pending_async(self, limit: int = 10) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        processed: list[dict[str, Any]] = []
        now_ts = time.time()
        for _ in range(safe_limit):
            claimed = self._claim_next_job(now_ts)
            if claimed is None:
                break
            updated = await self._execute_claimed_job(claimed)
            processed.append(updated)
        return processed

    def process_pending(self, limit: int = 10) -> list[dict[str, Any]]:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.process_pending_async(limit=limit))
        raise UsageError("process_pending() cannot be called inside a running event loop; use process_pending_async()")

    async def run_next(self, worker_loop: bool = False, poll_interval_s: float = 0.25) -> Optional[dict[str, Any]]:
        if not worker_loop:
            claimed = self._claim_next_job(time.time())
            if claimed is None:
                return None
            return await self._execute_claimed_job(claimed)

        while True:
            self.tick_timers()
            await self.process_pending_async(limit=10)
            await asyncio.sleep(poll_interval_s)

    def create_timer(
        self,
        name: str,
        interval_s: float,
        command: str,
        args: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
        start_immediately: bool = False,
    ) -> dict[str, Any]:
        if not name.strip():
            raise UsageError("Timer name must not be empty")
        if interval_s <= 0:
            raise UsageError("interval_s must be > 0")
        if self.ctx.registry.get(command) is None:
            raise NotFoundError(f"Unknown command '{command}'", details={"command": command})

        try:
            args_json = json.dumps(args or {})
        except (TypeError, ValueError) as exc:
            raise UsageError(f"Timer args must be JSON-serializable: {exc}") from exc

        timer_id = new_id("tmr")
        now_ts = time.time()
        next_run_at = now_ts if start_immediately else now_ts + float(interval_s)
        now_iso = utc_now_iso()

        with self.ctx.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO timers (
                    timer_id, name, agent_id, interval_s, command, args_json,
                    enabled, next_run_at, last_run_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, NULL, ?)
                """,
                (
                    timer_id,
                    name.strip(),
                    agent_id,
                    float(interval_s),
                    command,
                    args_json,
                    next_run_at,
                    now_iso,
                ),
            )
            row = conn.execute("SELECT * FROM timers WHERE timer_id = ?", (timer_id,)).fetchone()
        assert row is not None
        return _row_to_timer(row)

    def list_timers(self) -> list[dict[str, Any]]:
        rows = self.ctx.store.fetchall(
            "SELECT * FROM timers ORDER BY created_at DESC, timer_id DESC"
        )
        return [_row_to_timer(row) for row in rows]

    def delete_timer(self, timer_id: str) -> bool:
        with self.ctx.store.transaction(immediate=True) as conn:
            cur = conn.execute("DELETE FROM timers WHERE timer_id = ?", (timer_id,))
            return cur.rowcount > 0

    def tick_timers(self) -> list[dict[str, Any]]:
        now_ts = time.time()
        now_iso = utc_now_iso()
        due_timers: list[dict[str, Any]] = []

        with self.ctx.store.transaction(immediate=True) as conn:
            rows = conn.execute(
                """
                SELECT * FROM timers
                WHERE enabled = 1 AND next_run_at <= ?
                ORDER BY next_run_at ASC
                """,
                (now_ts,),
            ).fetchall()
            for row in rows:
                interval_s = float(row["interval_s"])
                next_run = max(now_ts + interval_s, float(row["next_run_at"]) + interval_s)
                conn.execute(
                    "UPDATE timers SET next_run_at = ?, last_run_at = ? WHERE timer_id = ?",
                    (next_run, now_iso, row["timer_id"]),
                )
                due_timers.append(_row_to_timer(row))

        enqueued_jobs: list[dict[str, Any]] = []
        for timer in due_timers:
            try:
                job = self.submit(
                    command=timer["command"],
                    args=timer["args"],
                    agent_id=timer["agent_id"],
                )
                enqueued_jobs.append(job)
                self._emit_event(
                    "timer.triggered",
                    {
                        "timer_id": timer["timer_id"],
                        "name": timer["name"],
                        "job_id": job["job_id"],
                    },
                    agent_id=timer["agent_id"],
                )
            except Exception:
                pass
        return enqueued_jobs


class JobSubmitArgs(BaseModel):
    command: str = Field(..., min_length=1, description="Kernel command name to enqueue.")
    args: dict[str, Any] = Field(default_factory=dict, description="Command arguments.")
    agent_id: Optional[str] = Field(default=None, description="Agent ID executing the job.")
    delay_s: float = Field(default=0.0, ge=0.0, description="Delay before execution in seconds.")
    max_attempts: int = Field(default=1, ge=1, description="Maximum execution attempts.")
    priority: int = Field(default=0, description="Job priority (higher runs first).")


class JobGetArgs(BaseModel):
    job_id: str = Field(..., min_length=1, description="Job identifier.")


class JobListArgs(BaseModel):
    status: Optional[str] = Field(default=None, description="Filter by job status.")
    limit: int = Field(default=50, ge=1, le=1000, description="Maximum jobs to return.")


class JobCancelArgs(BaseModel):
    job_id: str = Field(..., min_length=1, description="Job identifier to cancel.")


class JobRunPendingArgs(BaseModel):
    limit: int = Field(default=10, ge=1, le=500, description="Maximum queued jobs to execute.")


class TimerCreateArgs(BaseModel):
    name: str = Field(..., min_length=1, description="Human-readable timer name.")
    interval_s: float = Field(..., gt=0.0, description="Interval in seconds between runs.")
    command: str = Field(..., min_length=1, description="Kernel command to run on each tick.")
    args: dict[str, Any] = Field(default_factory=dict, description="Command arguments.")
    agent_id: Optional[str] = Field(default=None, description="Agent ID owning the timer.")
    start_immediately: bool = Field(default=False, description="Trigger immediately on next tick.")


class _EmptyTimerArgs(BaseModel):
    pass


class TimerDeleteArgs(BaseModel):
    timer_id: str = Field(..., min_length=1, description="Timer identifier to delete.")


def _resolve_job_manager(ctx: Any) -> JobManager:
    jm = getattr(ctx, "jobs", None)
    if jm is not None:
        return jm
    from aios.kernel.dispatcher import CommandDispatcher

    return JobManager(ctx, CommandDispatcher(ctx))


def _resolve_caller_agent(ctx: Any, requested: Optional[str]) -> str:
    caller = getattr(ctx, "agent_id", "root")
    if requested is None or requested == caller:
        return caller
    if caller != "root":
        raise PolicyDeniedError(
            f"Agent '{caller}' cannot schedule work as '{requested}'",
            details={"caller": caller, "requested_agent_id": requested},
        )
    return requested


def register_job_commands(registry: CommandRegistry) -> None:
    def _handle_job_submit(ctx: Any, args: JobSubmitArgs) -> dict[str, Any]:
        eff_agent = _resolve_caller_agent(ctx, args.agent_id)
        return _resolve_job_manager(ctx).submit(
            command=args.command,
            args=args.args,
            agent_id=eff_agent,
            delay_s=args.delay_s,
            max_attempts=args.max_attempts,
            priority=args.priority,
        )

    def _handle_job_get(ctx: Any, args: JobGetArgs) -> dict[str, Any]:
        return _resolve_job_manager(ctx).get_job(args.job_id)

    def _handle_job_list(ctx: Any, args: JobListArgs) -> dict[str, Any]:
        jobs = _resolve_job_manager(ctx).list_jobs(status=args.status, limit=args.limit)
        return {"jobs": jobs}

    def _handle_job_cancel(ctx: Any, args: JobCancelArgs) -> dict[str, Any]:
        return _resolve_job_manager(ctx).cancel_job(args.job_id)

    async def _handle_job_run_pending(ctx: Any, args: JobRunPendingArgs) -> dict[str, Any]:
        jm = _resolve_job_manager(ctx)
        jm.tick_timers()
        executed = await jm.process_pending_async(limit=args.limit)
        return {"processed": executed, "count": len(executed)}

    def _handle_timer_create(ctx: Any, args: TimerCreateArgs) -> dict[str, Any]:
        eff_agent = _resolve_caller_agent(ctx, args.agent_id)
        return _resolve_job_manager(ctx).create_timer(
            name=args.name,
            interval_s=args.interval_s,
            command=args.command,
            args=args.args,
            agent_id=eff_agent,
            start_immediately=args.start_immediately,
        )

    def _handle_timer_list(ctx: Any, args: _EmptyTimerArgs) -> dict[str, Any]:
        return {"timers": _resolve_job_manager(ctx).list_timers()}

    def _handle_timer_delete(ctx: Any, args: TimerDeleteArgs) -> dict[str, Any]:
        deleted = _resolve_job_manager(ctx).delete_timer(args.timer_id)
        if not deleted:
            raise NotFoundError(f"Timer '{args.timer_id}' not found", details={"timer_id": args.timer_id})
        return {"deleted": True, "timer_id": args.timer_id}

    specs = [
        CommandSpec(
            name="job.submit",
            description="Enqueue a background job to execute a kernel command.",
            args_model=JobSubmitArgs,
            required_capability="job.write",
            handler=_handle_job_submit,
        ),
        CommandSpec(
            name="job.get",
            description="Fetch a background job record by job_id.",
            args_model=JobGetArgs,
            required_capability="job.read",
            read_only=True,
            handler=_handle_job_get,
        ),
        CommandSpec(
            name="job.list",
            description="List background jobs, optionally filtered by status.",
            args_model=JobListArgs,
            required_capability="job.read",
            read_only=True,
            handler=_handle_job_list,
        ),
        CommandSpec(
            name="job.cancel",
            description="Cancel a queued or running background job.",
            args_model=JobCancelArgs,
            required_capability="job.write",
            handler=_handle_job_cancel,
        ),
        CommandSpec(
            name="job.run_pending",
            description="Tick due timers and execute queued background jobs.",
            args_model=JobRunPendingArgs,
            required_capability="job.write",
            handler=_handle_job_run_pending,
        ),
        CommandSpec(
            name="timer.create",
            description="Create a recurring interval timer that enqueues a kernel command.",
            args_model=TimerCreateArgs,
            required_capability="job.write",
            handler=_handle_timer_create,
        ),
        CommandSpec(
            name="timer.list",
            description="List configured interval timers.",
            args_model=_EmptyTimerArgs,
            required_capability="job.read",
            read_only=True,
            handler=_handle_timer_list,
        ),
        CommandSpec(
            name="timer.delete",
            description="Delete an interval timer by timer_id.",
            args_model=TimerDeleteArgs,
            required_capability="job.write",
            handler=_handle_timer_delete,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
