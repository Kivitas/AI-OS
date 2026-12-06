from __future__ import annotations

import sys
from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command


@click.group()
@global_options
def task() -> None:
    """Manage hierarchical agent tasks and workflows."""
    pass


@task.command("new")
@click.argument("goal")
@click.option("--to", "--assignee", "assignee_agent", help="Assignee agent ID.")
@click.option("--harness", "harness_id", help="Harness ID.")
@click.option("--model", "model_spec", help="Model specification.")
@click.option("--tier", type=click.Choice(["fast", "balanced", "powerful", "local"]), help="Model tier.")
@click.option("--budget", "budget_usd", type=float, help="Budget limit in USD.")
@click.option("--max-steps", type=int, help="Maximum execution steps.")
@click.option("--priority", type=int, help="Task priority level.")
@click.option("--depends-on", "depends_on", multiple=True, help="Dependency task ID (can be specified multiple times).")
@click.option("--run", "auto_run", is_flag=True, help="Automatically run the task upon creation.")
@global_options
def task_new(
    goal: str,
    assignee_agent: Optional[str],
    harness_id: Optional[str],
    model_spec: Optional[str],
    tier: Optional[str],
    budget_usd: Optional[float],
    max_steps: Optional[int],
    priority: Optional[int],
    depends_on: tuple[str, ...],
    auto_run: bool,
) -> None:
    """Create a new task."""
    payload: dict[str, Any] = {"goal": goal}
    if assignee_agent is not None:
        payload["assignee_agent"] = assignee_agent
    if harness_id is not None:
        payload["harness_id"] = harness_id
    if model_spec is not None:
        payload["model_spec"] = model_spec
    if tier is not None:
        payload["tier"] = tier
    if budget_usd is not None:
        payload["budget_usd"] = budget_usd
    if max_steps is not None:
        payload["max_steps"] = max_steps
    if priority is not None:
        payload["priority"] = priority
    if depends_on:
        payload["depends_on"] = list(depends_on)
    if auto_run:
        payload["auto_run"] = auto_run
    invoke_command(click.get_current_context(), "task.create", payload)


@task.command("list")
@click.option("--status", help="Filter by status.")
@click.option("--assignee", "assignee_agent", help="Filter by assignee.")
@click.option("--created-by", help="Filter by creator.")
@click.option("--parent-id", help="Filter by parent task ID.")
@click.option("--limit", type=int, help="Limit number of items.")
@global_options
def task_list(
    status: Optional[str],
    assignee_agent: Optional[str],
    created_by: Optional[str],
    parent_id: Optional[str],
    limit: Optional[int],
) -> None:
    """List tasks."""
    payload: dict[str, Any] = {}
    if status is not None:
        payload["status"] = status
    if assignee_agent is not None:
        payload["assignee_agent"] = assignee_agent
    if created_by is not None:
        payload["created_by"] = created_by
    if parent_id is not None:
        payload["parent_id"] = parent_id
    if limit is not None:
        payload["limit"] = limit
    invoke_command(click.get_current_context(), "task.list", payload)


@task.command("show")
@click.argument("task_id")
@global_options
def task_show(task_id: str) -> None:
    """Show detailed information for a task."""
    invoke_command(click.get_current_context(), "task.show", {"task_id": task_id})


@task.command("tree")
@click.argument("task_id")
@global_options
def task_tree(task_id: str) -> None:
    """Show subtask tree for a task."""
    invoke_command(click.get_current_context(), "task.tree", {"task_id": task_id})


@task.command("delegate")
@click.argument("parent_task_id")
@click.argument("goal")
@click.option("--to", "--assignee", "assignee_agent", help="Assignee agent ID.")
@click.option("--harness", "harness_id", help="Harness ID.")
@click.option("--model", "model_spec", help="Model specification.")
@click.option("--tier", type=click.Choice(["fast", "balanced", "powerful", "local"]), help="Model tier.")
@click.option("--budget", "budget_usd", type=float, help="Budget limit in USD.")
@click.option("--max-steps", type=int, help="Maximum execution steps.")
@click.option("--run", "auto_run", is_flag=True, help="Automatically run the subtask upon creation.")
@global_options
def task_delegate(
    parent_task_id: str,
    goal: str,
    assignee_agent: Optional[str],
    harness_id: Optional[str],
    model_spec: Optional[str],
    tier: Optional[str],
    budget_usd: Optional[float],
    max_steps: Optional[int],
    auto_run: bool,
) -> None:
    """Delegate a subtask under a parent task."""
    payload: dict[str, Any] = {
        "parent_task_id": parent_task_id,
        "goal": goal,
    }
    if assignee_agent is not None:
        payload["assignee_agent"] = assignee_agent
    if harness_id is not None:
        payload["harness_id"] = harness_id
    if model_spec is not None:
        payload["model_spec"] = model_spec
    if tier is not None:
        payload["tier"] = tier
    if budget_usd is not None:
        payload["budget_usd"] = budget_usd
    if max_steps is not None:
        payload["max_steps"] = max_steps
    if auto_run:
        payload["auto_run"] = auto_run
    invoke_command(click.get_current_context(), "task.delegate", payload)


@task.command("run")
@click.argument("task_id")
@global_options
def task_run(task_id: str) -> None:
    """Run or resume execution of a task."""
    invoke_command(click.get_current_context(), "task.run", {"task_id": task_id})


@task.command("handoff")
@click.argument("task_id")
@click.argument("to_agent")
@click.option("--harness", "harness_id", help="Harness ID.")
@click.option("--model", "model_spec", help="Model specification.")
@click.option("--note", help="Handoff note or context.")
@global_options
def task_handoff(
    task_id: str,
    to_agent: str,
    harness_id: Optional[str],
    model_spec: Optional[str],
    note: Optional[str],
) -> None:
    """Handoff a task to another agent."""
    payload: dict[str, Any] = {
        "task_id": task_id,
        "to_agent": to_agent,
    }
    if harness_id is not None:
        payload["harness_id"] = harness_id
    if model_spec is not None:
        payload["model_spec"] = model_spec
    if note is not None:
        payload["note"] = note
    invoke_command(click.get_current_context(), "task.handoff", payload)


@task.command("approve")
@click.argument("task_id")
@click.option("--reject", is_flag=True, help="Reject instead of approve.")
@click.option("--note", help="Approval or rejection note.")
@global_options
def task_approve(
    task_id: str,
    reject: bool,
    note: Optional[str],
) -> None:
    """Approve or reject a task completion."""
    decision = "reject" if reject else "approve"
    payload: dict[str, Any] = {"task_id": task_id, "decision": decision}
    if note is not None:
        payload["note"] = note
    invoke_command(click.get_current_context(), "task.approve", payload)


@task.command("review")
@click.argument("task_id")
@click.option("--changes-requested", is_flag=True, help="Request changes.")
@click.option("--feedback", help="Review feedback.")
@global_options
def task_review(
    task_id: str,
    changes_requested: bool,
    feedback: Optional[str],
) -> None:
    """Submit a task review."""
    verdict = "changes_requested" if changes_requested else "approve"
    payload: dict[str, Any] = {"task_id": task_id, "verdict": verdict}
    if feedback is not None:
        payload["feedback"] = feedback
    invoke_command(click.get_current_context(), "task.review", payload)


@task.command("synthesize")
@click.argument("parent_task_id")
@global_options
def task_synthesize(parent_task_id: str) -> None:
    """Synthesize results from subtasks under a parent task."""
    invoke_command(click.get_current_context(), "task.synthesize", {"task_id": parent_task_id})


@task.command("ask-human")
@click.argument("task_id")
@click.argument("prompt")
@global_options
def task_ask_human(task_id: str, prompt: str) -> None:
    """Ask a human user a prompt/question for a task."""
    invoke_command(click.get_current_context(), "task.ask_human", {"task_id": task_id, "prompt": prompt})


@task.command("pause")
@click.argument("task_id")
@global_options
def task_pause(task_id: str) -> None:
    """Pause a running task."""
    invoke_command(click.get_current_context(), "task.pause", {"task_id": task_id})


@task.command("kill")
@click.argument("task_id")
@global_options
def task_kill(task_id: str) -> None:
    """Kill/cancel a task."""
    invoke_command(click.get_current_context(), "task.kill", {"task_id": task_id})
