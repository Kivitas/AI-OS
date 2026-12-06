from __future__ import annotations

import asyncio
import json
import re
import sqlite3
from typing import TYPE_CHECKING, Any, Optional

from pydantic import BaseModel, Field

from aios.core.errors import NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import new_id, utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec

if TYPE_CHECKING:
    from aios.kernel.context import KernelContext
    from aios.kernel.dispatcher import CommandDispatcher

_EXPR_FULL_RE = re.compile(r"^\$\{([^{}]+)\}$")
_EXPR_INLINE_RE = re.compile(r"\$\{([^{}]+)\}")


class WorkflowStep(BaseModel):
    id: str = Field(..., min_length=1, description="Unique step identifier within the workflow.")
    command: str = Field(..., min_length=1, description="Kernel command to invoke for this step.")
    args: dict[str, Any] = Field(default_factory=dict, description="Arguments passed to the command.")
    depends_on: list[str] = Field(default_factory=list, description="Step IDs that must complete before this step.")
    when: Optional[str] = Field(default=None, description="Optional expression evaluated to decide whether to run.")
    retries: int = Field(default=0, ge=0, description="Number of retry attempts after initial failure.")
    on_error_command: Optional[str] = Field(default=None, description="Optional compensation command if step fails.")
    on_error_args: dict[str, Any] = Field(default_factory=dict, description="Arguments for on_error_command.")


class WorkflowSpec(BaseModel):
    name: str = Field(..., min_length=1, description="Workflow name.")
    steps: list[WorkflowStep] = Field(..., min_length=1, description="Declarative DAG steps.")
    inputs: dict[str, Any] = Field(default_factory=dict, description="Initial workflow input variables.")


def _lookup_path(root: Any, parts: list[str]) -> Any:
    cur = root
    for part in parts:
        if isinstance(cur, dict):
            if part not in cur:
                raise KeyError(part)
            cur = cur[part]
        elif isinstance(cur, list):
            idx = int(part)
            cur = cur[idx]
        else:
            if hasattr(cur, part):
                cur = getattr(cur, part)
            else:
                raise KeyError(part)
    return cur


def _resolve_expression(expr: str, steps_ctx: dict[str, Any], inputs_ctx: dict[str, Any]) -> Any:
    clean = expr.strip()
    parts = clean.split(".")
    if parts[0] == "inputs":
        if len(parts) == 1:
            return inputs_ctx
        return _lookup_path(inputs_ctx, parts[1:])
    if parts[0] == "steps":
        if len(parts) < 2:
            return steps_ctx
        return _lookup_path(steps_ctx, parts[1:])
    raise UsageError(f"Unsupported workflow interpolation expression '${{{expr}}}'")


def _interpolate_value(val: Any, steps_ctx: dict[str, Any], inputs_ctx: dict[str, Any]) -> Any:
    if isinstance(val, dict):
        return {k: _interpolate_value(v, steps_ctx, inputs_ctx) for k, v in val.items()}
    if isinstance(val, list):
        return [_interpolate_value(item, steps_ctx, inputs_ctx) for item in val]
    if not isinstance(val, str):
        return val

    full_match = _EXPR_FULL_RE.match(val)
    if full_match:
        return _resolve_expression(full_match.group(1), steps_ctx, inputs_ctx)

    def _replace(match: re.Match[str]) -> str:
        resolved = _resolve_expression(match.group(1), steps_ctx, inputs_ctx)
        if isinstance(resolved, (dict, list)):
            return json.dumps(resolved, default=str)
        return str(resolved)

    return _EXPR_INLINE_RE.sub(_replace, val)


def _evaluate_when(
    when_expr: Optional[str],
    steps_ctx: dict[str, Any],
    inputs_ctx: dict[str, Any],
) -> bool:
    if when_expr is None or not when_expr.strip():
        return True
    trimmed = when_expr.strip()
    if trimmed.lower() == "true":
        return True
    if trimmed.lower() == "false":
        return False

    if "==" in trimmed:
        left_raw, right_raw = trimmed.split("==", 1)
        left = _interpolate_value(left_raw.strip(), steps_ctx, inputs_ctx)
        right = _interpolate_value(right_raw.strip().strip("'\""), steps_ctx, inputs_ctx)
        return str(left) == str(right)
    if "!=" in trimmed:
        left_raw, right_raw = trimmed.split("!=", 1)
        left = _interpolate_value(left_raw.strip(), steps_ctx, inputs_ctx)
        right = _interpolate_value(right_raw.strip().strip("'\""), steps_ctx, inputs_ctx)
        return str(left) != str(right)

    resolved = _interpolate_value(trimmed, steps_ctx, inputs_ctx)
    if isinstance(resolved, str):
        lowered = resolved.strip().lower()
        if lowered in {"", "0", "false", "none", "null"}:
            return False
        return True
    return bool(resolved)


def _build_waves(steps: list[WorkflowStep]) -> list[list[WorkflowStep]]:
    by_id: dict[str, WorkflowStep] = {}
    for step in steps:
        if step.id in by_id:
            raise UsageError(f"Duplicate workflow step id '{step.id}'", details={"step_id": step.id})
        by_id[step.id] = step

    in_degree: dict[str, int] = {}
    dependents: dict[str, list[str]] = {sid: [] for sid in by_id}
    for step in steps:
        seen_deps: set[str] = set()
        for dep in step.depends_on:
            if dep == step.id:
                raise UsageError(f"Workflow step '{step.id}' cannot depend on itself")
            if dep not in by_id:
                raise UsageError(
                    f"Workflow step '{step.id}' depends on unknown step '{dep}'",
                    details={"step_id": step.id, "depends_on": dep},
                )
            if dep not in seen_deps:
                seen_deps.add(dep)
                dependents[dep].append(step.id)
        in_degree[step.id] = len(seen_deps)

    ready = [step for step in steps if in_degree[step.id] == 0]
    waves: list[list[WorkflowStep]] = []
    processed = 0

    while ready:
        waves.append(ready)
        processed += len(ready)
        next_ready: list[WorkflowStep] = []
        for step in ready:
            for dep_id in dependents[step.id]:
                in_degree[dep_id] -= 1
                if in_degree[dep_id] == 0:
                    next_ready.append(by_id[dep_id])
        ready = next_ready

    if processed != len(steps):
        raise UsageError("Workflow DAG contains a cycle")
    return waves


def _row_to_workflow(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "run_id": row["run_id"],
        "name": row["name"],
        "agent_id": row["agent_id"],
        "dag": json.loads(row["dag_json"]) if row["dag_json"] else {},
        "results": json.loads(row["results_json"]) if row["results_json"] else {},
        "status": row["status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


class WorkflowEngine:
    """Executes declarative multi-step DAG workflows with wave parallelism, interpolation, retries, and compensation."""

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

    def get_run(self, run_id: str) -> dict[str, Any]:
        row = self.ctx.store.fetchone("SELECT * FROM workflows WHERE run_id = ?", (run_id,))
        if row is None:
            raise NotFoundError(f"Workflow run '{run_id}' not found", details={"run_id": run_id})
        return _row_to_workflow(row)

    def list_runs(self, status: Optional[str] = None, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        if status is not None:
            rows = self.ctx.store.fetchall(
                "SELECT * FROM workflows WHERE status = ? ORDER BY created_at DESC, run_id DESC LIMIT ?",
                (status, safe_limit),
            )
        else:
            rows = self.ctx.store.fetchall(
                "SELECT * FROM workflows ORDER BY created_at DESC, run_id DESC LIMIT ?",
                (safe_limit,),
            )
        return [_row_to_workflow(row) for row in rows]

    async def _run_step(
        self,
        step: WorkflowStep,
        agent_id: str,
        steps_ctx: dict[str, Any],
        inputs_ctx: dict[str, Any],
    ) -> tuple[str, dict[str, Any]]:
        for dep in step.depends_on:
            dep_state = steps_ctx.get(dep, {})
            if dep_state.get("status") == "failed":
                return step.id, {
                    "status": "skipped",
                    "ok": False,
                    "reason": f"upstream_failed:{dep}",
                    "data": None,
                }

        try:
            should_run = _evaluate_when(step.when, steps_ctx, inputs_ctx)
        except Exception as exc:
            return step.id, {
                "status": "failed",
                "ok": False,
                "error": {"code": "ERR_USAGE", "message": f"Invalid 'when' expression: {exc}"},
                "data": None,
            }

        if not should_run:
            return step.id, {
                "status": "skipped",
                "ok": True,
                "reason": "condition_false",
                "data": None,
            }

        try:
            resolved_args = _interpolate_value(step.args, steps_ctx, inputs_ctx)
        except Exception as exc:
            return step.id, {
                "status": "failed",
                "ok": False,
                "error": {"code": "ERR_USAGE", "message": f"Argument interpolation error: {exc}"},
                "data": None,
            }

        attempts = 0
        max_tries = 1 + int(step.retries)
        last_res = None
        while attempts < max_tries:
            attempts += 1
            last_res = await self.dispatcher.dispatch_async(
                step.command,
                resolved_args,
                agent_id=agent_id,
                via="workflow",
            )
            if last_res.ok:
                return step.id, {
                    "status": "completed",
                    "ok": True,
                    "attempts": attempts,
                    "data": last_res.data,
                }

        err_payload = (
            last_res.error.model_dump(mode="json")
            if last_res is not None and last_res.error is not None
            else {"code": "ERR_INTERNAL", "message": "Workflow step failed"}
        )

        compensation_result: Optional[dict[str, Any]] = None
        if step.on_error_command:
            try:
                comp_steps_ctx = dict(steps_ctx)
                comp_steps_ctx[step.id] = {
                    "status": "failed",
                    "ok": False,
                    "error": err_payload,
                    "data": last_res.data if last_res is not None else None,
                }
                comp_args = _interpolate_value(step.on_error_args, comp_steps_ctx, inputs_ctx)
            except Exception:
                comp_args = dict(step.on_error_args)
            comp_res = await self.dispatcher.dispatch_async(
                step.on_error_command,
                comp_args,
                agent_id=agent_id,
                via="workflow_compensation",
            )
            compensation_result = {
                "command": step.on_error_command,
                "ok": comp_res.ok,
                "data": comp_res.data,
                "error": comp_res.error.model_dump(mode="json") if comp_res.error else None,
            }

        return step.id, {
            "status": "failed",
            "ok": False,
            "attempts": attempts,
            "data": last_res.data if last_res is not None else None,
            "error": err_payload,
            "compensation": compensation_result,
        }

    async def run_async(
        self,
        name: str,
        steps: list[dict[str, Any] | WorkflowStep],
        inputs: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        parsed_steps = [
            s if isinstance(s, WorkflowStep) else WorkflowStep.model_validate(s)
            for s in steps
        ]
        spec = WorkflowSpec(name=name, steps=parsed_steps, inputs=inputs or {})
        waves = _build_waves(spec.steps)

        run_id = new_id("wf")
        now_iso = utc_now_iso()
        dag_json = json.dumps(spec.model_dump(mode="json"), default=str)

        with self.ctx.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO workflows (
                    run_id, name, agent_id, dag_json, results_json, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, '{}', 'running', ?, ?)
                """,
                (run_id, spec.name, agent_id, dag_json, now_iso, now_iso),
            )

        self._emit_event(
            "workflow.started",
            {"run_id": run_id, "name": spec.name, "step_count": len(spec.steps)},
            agent_id=agent_id,
        )

        steps_results: dict[str, Any] = {}
        any_failed = False

        for wave in waves:
            coros = [
                self._run_step(step, agent_id=agent_id, steps_ctx=steps_results, inputs_ctx=spec.inputs)
                for step in wave
            ]
            wave_outputs = await asyncio.gather(*coros)
            for step_id, step_result in wave_outputs:
                steps_results[step_id] = step_result
                if step_result.get("status") == "failed":
                    any_failed = True

            with self.ctx.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE workflows SET results_json = ?, updated_at = ? WHERE run_id = ?",
                    (json.dumps(steps_results, default=str), utc_now_iso(), run_id),
                )

        final_status = "failed" if any_failed else "completed"
        with self.ctx.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE workflows SET results_json = ?, status = ?, updated_at = ? WHERE run_id = ?",
                (json.dumps(steps_results, default=str), final_status, utc_now_iso(), run_id),
            )
            row = conn.execute("SELECT * FROM workflows WHERE run_id = ?", (run_id,)).fetchone()

        assert row is not None
        record = _row_to_workflow(row)
        self._emit_event(
            f"workflow.{final_status}",
            {"run_id": run_id, "name": spec.name, "status": final_status},
            agent_id=agent_id,
        )
        return record

    def run(
        self,
        name: str,
        steps: list[dict[str, Any] | WorkflowStep],
        inputs: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.run_async(name=name, steps=steps, inputs=inputs, agent_id=agent_id))
        raise UsageError("run() cannot be called inside a running event loop; use run_async()")


class WorkflowRunArgs(BaseModel):
    name: str = Field(..., min_length=1, description="Workflow name.")
    steps: list[WorkflowStep] = Field(..., min_length=1, description="Ordered/DAG workflow steps.")
    inputs: dict[str, Any] = Field(default_factory=dict, description="Workflow input variables.")
    agent_id: Optional[str] = Field(default=None, description="Agent ID executing the workflow.")


class WorkflowGetArgs(BaseModel):
    run_id: str = Field(..., min_length=1, description="Workflow run ID.")


class WorkflowListArgs(BaseModel):
    status: Optional[str] = Field(default=None, description="Optional workflow status filter.")
    limit: int = Field(default=50, ge=1, le=1000, description="Maximum workflow runs to return.")


def _resolve_workflow_engine(ctx: Any) -> WorkflowEngine:
    wf = getattr(ctx, "workflows", None)
    if wf is not None:
        return wf
    from aios.kernel.dispatcher import CommandDispatcher

    return WorkflowEngine(ctx, CommandDispatcher(ctx))


def register_workflow_commands(registry: CommandRegistry) -> None:
    async def _handle_workflow_run(ctx: Any, args: WorkflowRunArgs) -> dict[str, Any]:
        caller = getattr(ctx, "agent_id", "root")
        eff_agent = caller
        if args.agent_id is not None and args.agent_id != caller:
            if caller != "root":
                raise PolicyDeniedError(
                    f"Agent '{caller}' cannot run workflow as '{args.agent_id}'",
                    details={"caller": caller, "requested_agent_id": args.agent_id},
                )
            eff_agent = args.agent_id
        engine = _resolve_workflow_engine(ctx)
        return await engine.run_async(
            name=args.name,
            steps=args.steps,
            inputs=args.inputs,
            agent_id=eff_agent,
        )

    def _handle_workflow_get(ctx: Any, args: WorkflowGetArgs) -> dict[str, Any]:
        return _resolve_workflow_engine(ctx).get_run(args.run_id)

    def _handle_workflow_list(ctx: Any, args: WorkflowListArgs) -> dict[str, Any]:
        runs = _resolve_workflow_engine(ctx).list_runs(status=args.status, limit=args.limit)
        return {"workflows": runs}

    specs = [
        CommandSpec(
            name="workflow.run",
            description="Execute a declarative multi-step DAG workflow with parallel waves and compensation.",
            args_model=WorkflowRunArgs,
            required_capability="workflow.write",
            handler=_handle_workflow_run,
        ),
        CommandSpec(
            name="workflow.get",
            description="Fetch a workflow run record by run_id.",
            args_model=WorkflowGetArgs,
            required_capability="workflow.read",
            read_only=True,
            handler=_handle_workflow_get,
        ),
        CommandSpec(
            name="workflow.list",
            description="List recorded workflow runs.",
            args_model=WorkflowListArgs,
            required_capability="workflow.read",
            read_only=True,
            handler=_handle_workflow_list,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
