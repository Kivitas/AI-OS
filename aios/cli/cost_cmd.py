# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Click CLI command group for AIOS cost analytics (``aios cost ...``)."""

from __future__ import annotations

import click

from aios.cli.common import global_options, invoke_command


@click.group(name="cost")
@global_options
def cost_group() -> None:
    """Inspect LLM spend, token usage, top spenders, and budget utilization."""
    pass


@cost_group.command(name="summary")
@click.option("--days", default=30, type=int, show_default=True, help="Lookback window in days.")
@click.option(
    "--group-by",
    type=click.Choice(["provider", "model", "agent", "day"], case_sensitive=False),
    default="provider",
    show_default=True,
    help="Dimension to group spend by.",
)
@click.option("--top-n", default=10, type=int, show_default=True, help="Maximum top spenders to list.")
@global_options
def cost_summary_cmd(days: int, group_by: str, top_n: int) -> None:
    """Show aggregated LLM cost and token summary."""
    invoke_command(
        click.get_current_context(),
        "cost.summary",
        {"days": days, "group_by": group_by.lower(), "top_n": top_n},
    )
