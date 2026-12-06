# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

import click

from aios.apps.manifest import AppManifest, VALID_INSTALLERS, parse_simple_yaml
from aios.cli.common import _error_result, emit_result, get_state, global_options, invoke_command
from aios.core.errors import PolicyDeniedError


@click.group("app")
@global_options
def app_group() -> None:
    """Manage applications installed inside AIOS sandbox boxes."""
    pass


@app_group.command("catalog")
@global_options
def app_catalog() -> None:
    """List curated applications available for installation in boxes."""
    invoke_command(click.get_current_context(), "app.catalog", {})


@app_group.command("install")
@click.argument("box_id")
@click.argument("app", required=False, default=None)
@click.option(
    "--installer",
    type=click.Choice(list(VALID_INSTALLERS)),
    default=None,
    help="Installer override (apt, pip, npm, cargo, custom).",
)
@click.option(
    "--package",
    "packages",
    multiple=True,
    help="Package name to install (repeatable).",
)
@click.option(
    "--manifest-file",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help="Optional path to an app.yaml or app.json manifest file.",
)
@click.option(
    "--require-signed",
    is_flag=True,
    default=False,
    help="Require a valid Ed25519 manifest signature from a trusted key.",
)
@click.option(
    "--trusted-key",
    "trusted_key_files",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Path to a trusted Ed25519 public key PEM file (repeatable).",
)
@global_options
def app_install(
    box_id: str,
    app: Optional[str],
    installer: Optional[str],
    packages: tuple[str, ...],
    manifest_file: Optional[str],
    require_signed: bool,
    trusted_key_files: tuple[str, ...],
) -> None:
    """Install a catalog or custom app inside a running sandbox box."""
    if app is None and manifest_file is None:
        raise click.UsageError("Either APP argument or --manifest-file must be provided.")
    payload: dict[str, Any] = {
        "box_id": box_id,
    }
    if manifest_file is not None:
        raw_text = Path(manifest_file).read_text(encoding="utf-8")
        raw_manifest = parse_simple_yaml(raw_text)
        manifest_obj = AppManifest.from_dict(raw_manifest)
        payload["manifest"] = raw_manifest
        payload["app"] = app if app is not None else manifest_obj.name
    else:
        payload["app"] = app
    if installer is not None:
        payload["installer"] = installer
    if packages:
        payload["packages"] = list(packages)
    if require_signed:
        payload["require_signed"] = True
    ctx = click.get_current_context()
    state = get_state(ctx)
    if trusted_key_files:
        if state.agent_id != "root":
            emit_result(
                ctx,
                _error_result(
                    "app.install",
                    state.agent_id,
                    PolicyDeniedError(
                        f"Only 'root' may supply --trusted-key during app install (current agent: '{state.agent_id}'). "
                        "Pin trusted keys out-of-band in <home_dir>/keys/trusted_app_keys.json or AIOS_APP_TRUSTED_KEYS.",
                        details={"agent_id": state.agent_id, "option": "--trusted-key"},
                    ),
                ),
            )
            return
        payload["trusted_keys"] = [
            Path(kf).read_text(encoding="utf-8") for kf in trusted_key_files
        ]
    invoke_command(ctx, "app.install", payload)


@app_group.command("uninstall")
@click.argument("box_id")
@click.argument("app_name")
@global_options
def app_uninstall(box_id: str, app_name: str) -> None:
    """Uninstall an application from a sandbox box."""
    invoke_command(
        click.get_current_context(),
        "app.uninstall",
        {"box_id": box_id, "app_name": app_name},
    )


@app_group.command("ls")
@click.option("--box-id", default=None, help="Filter installed apps by box ID.")
@global_options
def app_ls(box_id: Optional[str]) -> None:
    """List applications installed in sandbox boxes."""
    payload: dict[str, Any] = {}
    if box_id is not None:
        payload["box_id"] = box_id
    invoke_command(click.get_current_context(), "app.ls", payload)


@app_group.command("inspect")
@click.argument("app_name")
@click.option("--box-id", default=None, help="Optional box ID to inspect an installed app.")
@global_options
def app_inspect(app_name: str, box_id: Optional[str]) -> None:
    """Inspect a curated catalog app or an app installed inside a box."""
    payload: dict[str, Any] = {"app_name": app_name}
    if box_id is not None:
        payload["box_id"] = box_id
    invoke_command(click.get_current_context(), "app.inspect", payload)


@app_group.command(
    "run",
    context_settings={
        "ignore_unknown_options": True,
        "allow_extra_args": True,
        "allow_interspersed_args": False,
    },
)
@click.argument("box_id")
@click.argument("app_name")
@click.argument("command_name")
@click.option("--cwd", default=None, help="Working directory inside the box.")
@click.option(
    "--timeout",
    "timeout_s",
    type=float,
    default=None,
    help="Optional execution timeout override in seconds (defaults to command manifest timeout).",
)
@click.argument("extra_args", nargs=-1, type=click.UNPROCESSED)
@global_options
def app_run(
    box_id: str,
    app_name: str,
    command_name: str,
    cwd: Optional[str],
    timeout_s: Optional[float],
    extra_args: tuple[str, ...],
) -> None:
    """Execute an exposed command from an app installed inside a box."""
    payload: dict[str, Any] = {
        "box_id": box_id,
        "app_name": app_name,
        "command_name": command_name,
        "extra_args": list(extra_args),
    }
    if timeout_s is not None:
        payload["timeout_s"] = timeout_s
    if cwd is not None:
        payload["cwd"] = cwd
    invoke_command(click.get_current_context(), "app.run", payload)
