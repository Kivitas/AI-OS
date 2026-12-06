from __future__ import annotations

import sys
from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command


@click.command("run")
@click.argument("goal")
@click.option("--agent", help="Agent ID to execute.")
@click.option("--model", help="Model ID.")
@click.option("--tier", type=click.Choice(["fast", "balanced", "powerful", "local"]), help="Model tier.")
@click.option("--budget-usd", type=float, help="Budget limit in USD.")
@click.option("--max-steps", type=int, help="Maximum execution steps.")
@click.option("--system", help="System prompt override.")
@global_options
def run_cmd(
    goal: str,
    agent: Optional[str],
    model: Optional[str],
    tier: Optional[str],
    budget_usd: Optional[float],
    max_steps: Optional[int],
    system: Optional[str],
) -> None:
    """Run an agentic goal."""
    invoke_command(
        click.get_current_context(),
        "runtime.run",
        {
            "goal": goal,
            "agent_id": agent,
            "model": model,
            "tier": tier,
            "budget_usd": budget_usd,
            "max_steps": max_steps,
            "system": system,
        },
    )


@click.command("chat")
@click.option("--agent", help="Agent ID.")
@click.option("--model", help="Model ID.")
@global_options
def chat_cmd(agent: Optional[str], model: Optional[str]) -> None:
    """Start an interactive chat session with an agent."""
    click.echo("Starting interactive chat session. Type /exit or Ctrl+C to quit.")
    ctx = click.get_current_context()
    run_id: Optional[str] = None
    
    while True:
        try:
            user_input = input("aios-chat> ").strip()
        except (KeyboardInterrupt, EOFError):
            click.echo("\nExiting chat session.")
            break
            
        if not user_input:
            continue
        if user_input.lower() in ("/exit", "/quit"):
            click.echo("Exiting chat session.")
            break
            
        payload: dict[str, Any] = {
            "message": user_input,
            "agent_id": agent,
            "model": model,
        }
        if run_id:
            payload["run_id"] = run_id
            
        res = invoke_command(
            ctx,
            "runtime.chat",
            payload,
            exit_on_finish=False,
        )
        if res and res.data and isinstance(res.data, dict):
            if not run_id:
                run_id = res.data.get("run_id") or res.data.get("id")


@click.group()
@global_options
def runs() -> None:
    """Manage asynchronous and active execution runs."""
    pass


@runs.command("list")
@click.option("--status", help="Filter by run status.")
@global_options
def runs_list(status: Optional[str]) -> None:
    """List execution runs."""
    args = {"status": status} if status else {}
    invoke_command(click.get_current_context(), "runtime.runs.list", args)


@runs.command("show")
@click.argument("run_id")
@global_options
def runs_show(run_id: str) -> None:
    """Show details of a specific run."""
    invoke_command(
        click.get_current_context(),
        "runtime.runs.show",
        {"run_id": run_id},
    )


@runs.command("resume")
@click.argument("run_id")
@global_options
def runs_resume(run_id: str) -> None:
    """Resume a paused or suspended run."""
    invoke_command(
        click.get_current_context(),
        "runtime.runs.resume",
        {"run_id": run_id},
    )


@runs.command("cancel")
@click.argument("run_id")
@global_options
def runs_cancel(run_id: str) -> None:
    """Cancel an active run."""
    invoke_command(
        click.get_current_context(),
        "runtime.runs.cancel",
        {"run_id": run_id},
    )
