from __future__ import annotations

import json
from typing import Any, Optional

import click

from aios.cli.common import (
    global_options,
    invoke_command,
    parse_json_arg,
    read_text_arg,
)


@click.group(name="jobs")
@global_options
def jobs() -> None:
    """Job queue and scheduling management commands."""
    pass


@jobs.command("submit")
@click.argument("command")
@click.option("--args", help="Job arguments as JSON string.")
@click.option("--stdin", is_flag=True, help="Read job arguments JSON from stdin.")
@click.option("--delay", default=0, type=int, help="Delay in seconds.")
@click.option("--max-attempts", default=1, type=int, help="Max execution attempts.")
@click.option("--priority", default=0, type=int, help="Job priority.")
@global_options
def jobs_submit(
    command: str,
    args: Optional[str],
    stdin: bool,
    delay: int,
    max_attempts: int,
    priority: int,
) -> None:
    """Submit a background job."""
    job_args = parse_json_arg(args, use_stdin=stdin)
    payload: dict[str, Any] = {
        "command": command,
        "args": job_args,
        "delay_s": delay,
        "max_attempts": max_attempts,
        "priority": priority,
    }
    invoke_command(click.get_current_context(), "job.submit", payload, requires_daemon=True)


@jobs.command("get")
@click.argument("job_id")
@global_options
def jobs_get(job_id: str) -> None:
    """Get background job details by ID."""
    invoke_command(click.get_current_context(), "job.get", {"job_id": job_id}, requires_daemon=True)


@jobs.command("list")
@click.option("--status", help="Filter by job status.")
@click.option("--limit", default=50, type=int, help="Max number of jobs to return.")
@global_options
def jobs_list(status: Optional[str], limit: int) -> None:
    """List background jobs."""
    payload: dict[str, Any] = {"limit": limit}
    if status:
        payload["status"] = status
    invoke_command(click.get_current_context(), "job.list", payload, requires_daemon=True)


@jobs.command("cancel")
@click.argument("job_id")
@global_options
def jobs_cancel(job_id: str) -> None:
    """Cancel a pending or running background job."""
    invoke_command(click.get_current_context(), "job.cancel", {"job_id": job_id}, requires_daemon=True)


@jobs.command("run-pending")
@click.option("--limit", default=10, type=int, help="Max pending jobs to run.")
@global_options
def jobs_run_pending(limit: int) -> None:
    """Run pending background jobs."""
    invoke_command(click.get_current_context(), "job.run_pending", {"limit": limit}, requires_daemon=True)


@jobs.command("timer-create")
@click.argument("name")
@click.option("--interval", required=True, type=float, help="Timer interval in seconds.")
@click.option("--command", required=True, help="Command to execute.")
@click.option("--args", help="Command arguments as JSON string.")
@global_options
def jobs_timer_create(
    name: str,
    interval: float,
    command: str,
    args: Optional[str],
) -> None:
    """Create a recurring timer job."""
    timer_args = parse_json_arg(args, use_stdin=False)
    payload: dict[str, Any] = {
        "name": name,
        "interval_s": interval,
        "command": command,
        "args": timer_args,
    }
    invoke_command(click.get_current_context(), "timer.create", payload, requires_daemon=True)


@jobs.command("timer-list")
@global_options
def jobs_timer_list() -> None:
    """List active recurring timer jobs."""
    invoke_command(click.get_current_context(), "timer.list", {}, requires_daemon=True)


@jobs.command("timer-delete")
@click.argument("timer_id")
@global_options
def jobs_timer_delete(timer_id: str) -> None:
    """Delete a recurring timer job."""
    invoke_command(click.get_current_context(), "timer.delete", {"timer_id": timer_id}, requires_daemon=True)


@click.group(name="workflow")
@global_options
def workflow() -> None:
    """Workflow execution and management commands."""
    pass


@workflow.command("run")
@click.argument("name")
@click.option("--steps", help="Steps definition JSON string.")
@click.option("--file", type=click.Path(exists=True), help="Steps definition JSON file.")
@click.option("--stdin", is_flag=True, help="Read steps definition JSON from stdin.")
@click.option("--inputs", help="Workflow inputs JSON string.")
@global_options
def workflow_run(
    name: str,
    steps: Optional[str],
    file: Optional[str],
    stdin: bool,
    inputs: Optional[str],
) -> None:
    """Run a workflow."""
    if file:
        with open(file, "r", encoding="utf-8") as f:
            raw_text = f.read()
    else:
        raw_text = read_text_arg(steps, use_stdin=stdin, required=True)
    assert raw_text is not None

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise click.UsageError(f"Invalid workflow JSON: {exc}") from exc

    step_list: list[dict[str, Any]]
    file_inputs: dict[str, Any] = {}
    if isinstance(parsed, list):
        step_list = parsed
    elif isinstance(parsed, dict) and isinstance(parsed.get("steps"), list):
        step_list = parsed["steps"]
        raw_file_inputs = parsed.get("inputs")
        if raw_file_inputs is not None:
            if not isinstance(raw_file_inputs, dict):
                raise click.UsageError("Workflow 'inputs' field must be a JSON object.")
            file_inputs = raw_file_inputs
    else:
        raise click.UsageError(
            "Workflow definition must be a JSON array of steps or an object with a 'steps' array."
        )

    cli_inputs = parse_json_arg(inputs, use_stdin=False)
    merged_inputs: dict[str, Any] = {**file_inputs, **cli_inputs}

    payload: dict[str, Any] = {
        "name": name,
        "steps": step_list,
        "inputs": merged_inputs,
    }
    invoke_command(click.get_current_context(), "workflow.run", payload, requires_daemon=True)


@workflow.command("get")
@click.argument("run_id")
@global_options
def workflow_get(run_id: str) -> None:
    """Get workflow run details."""
    invoke_command(click.get_current_context(), "workflow.get", {"run_id": run_id}, requires_daemon=True)


@workflow.command("list")
@click.option("--limit", default=50, type=int, help="Max workflow runs to return.")
@global_options
def workflow_list(limit: int) -> None:
    """List workflow runs."""
    invoke_command(click.get_current_context(), "workflow.list", {"limit": limit}, requires_daemon=True)
