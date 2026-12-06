# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Click CLI command group for AIOS v4.0 evaluation harness (``aios eval ...``)."""

from __future__ import annotations

import click

from aios.cli.common import global_options, invoke_command


@click.group(name="eval")
@global_options
def eval_group() -> None:
    """Run offline AIOS v4.0 reliability and security evaluation suite."""
    pass


@eval_group.command("run")
@click.option("--steps", default=100, type=int, show_default=True, help="Number of evaluation steps / iterations.")
@global_options
def eval_run(steps: int) -> None:
    """Run the offline AIOS v4.0 reliability & security evaluation harness."""
    invoke_command(
        click.get_current_context(),
        "eval.run",
        {"steps": steps},
    )
