# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import click

from aios.cli.common import global_options, invoke_command
from aios.desktop.manager import VALID_MOUSE_BUTTONS


@click.group("desktop")
@global_options
def desktop_group() -> None:
    """Manage virtual desktops and GUI automation inside AIOS boxes."""
    pass


@desktop_group.command("start")
@click.argument("box_id")
@click.option("--width", type=int, default=1280, show_default=True, help="Display width (320..3840).")
@click.option("--height", type=int, default=720, show_default=True, help="Display height (240..2160).")
@global_options
def desktop_start(box_id: str, width: int, height: int) -> None:
    """Start a virtual desktop display for a sandbox box."""
    invoke_command(
        click.get_current_context(),
        "desktop.start",
        {"box_id": box_id, "width": width, "height": height},
    )


@desktop_group.command("stop")
@click.argument("box_id")
@global_options
def desktop_stop(box_id: str) -> None:
    """Stop the virtual desktop display for a sandbox box."""
    invoke_command(click.get_current_context(), "desktop.stop", {"box_id": box_id})


@desktop_group.command("status")
@click.argument("box_id")
@global_options
def desktop_status(box_id: str) -> None:
    """Show virtual desktop status, resolution, and localhost noVNC URL."""
    invoke_command(click.get_current_context(), "desktop.status", {"box_id": box_id})


@desktop_group.command("screenshot")
@click.argument("box_id")
@click.option(
    "--include-base64/--no-base64",
    "include_base64",
    default=True,
    show_default=True,
    help="Include base64-encoded PNG data in output.",
)
@click.option(
    "--save/--no-save",
    "save",
    default=True,
    show_default=True,
    help="Save PNG screenshot under <box>/screenshots/.",
)
@global_options
def desktop_screenshot(box_id: str, include_base64: bool, save: bool) -> None:
    """Capture a PNG screenshot of a box's virtual desktop."""
    invoke_command(
        click.get_current_context(),
        "desktop.screenshot",
        {"box_id": box_id, "include_base64": include_base64, "save": save},
    )


@desktop_group.command("click")
@click.argument("box_id")
@click.argument("x", type=int)
@click.argument("y", type=int)
@click.option(
    "--button",
    type=click.Choice(list(VALID_MOUSE_BUTTONS)),
    default="left",
    show_default=True,
    help="Mouse button to click.",
)
@click.option("--double", is_flag=True, default=False, help="Perform a double click.")
@global_options
def desktop_click(box_id: str, x: int, y: int, button: str, double: bool) -> None:
    """Send a mouse click at (x, y) on a box's virtual desktop."""
    invoke_command(
        click.get_current_context(),
        "desktop.click",
        {"box_id": box_id, "x": x, "y": y, "button": button, "double": double},
    )


@desktop_group.command("type")
@click.argument("box_id")
@click.argument("text")
@global_options
def desktop_type(box_id: str, text: str) -> None:
    """Type text into a box's virtual desktop."""
    invoke_command(
        click.get_current_context(),
        "desktop.type",
        {"box_id": box_id, "text": text},
    )


@desktop_group.command("key")
@click.argument("box_id")
@click.argument("combo")
@global_options
def desktop_key(box_id: str, combo: str) -> None:
    """Send a validated key combo to a box's virtual desktop."""
    invoke_command(
        click.get_current_context(),
        "desktop.key",
        {"box_id": box_id, "combo": combo},
    )


@desktop_group.command("scroll")
@click.argument("box_id")
@click.option("--dx", type=int, default=0, show_default=True, help="Horizontal scroll delta (-100..100).")
@click.option("--dy", type=int, default=0, show_default=True, help="Vertical scroll delta (-100..100).")
@global_options
def desktop_scroll(box_id: str, dx: int, dy: int) -> None:
    """Send bounded scroll events to a box's virtual desktop."""
    invoke_command(
        click.get_current_context(),
        "desktop.scroll",
        {"box_id": box_id, "dx": dx, "dy": dy},
    )
