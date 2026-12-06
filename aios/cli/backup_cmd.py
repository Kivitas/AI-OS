# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""CLI subgroup for AIOS backup, verification, safe restore, and schema migration checks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import click

from aios.cli.common import CLIState, get_state, global_options
from aios.core.backup import (
    check_migration_status,
    create_backup,
    restore_backup,
    verify_backup,
)
from aios.core.config import AIOSConfig
from aios.core.errors import AIOSError, ConflictError, ExitCode, PolicyDeniedError, UsageError
from aios.daemon.client import DaemonClient


def _guard_root_and_shell(
    state: CLIState,
    *,
    action: str,
    disallow_in_shell: bool = True,
) -> None:
    if state.agent_id != "root":
        raise PolicyDeniedError(
            f"Only 'root' is permitted to run 'aios backup {action}' (current agent: '{state.agent_id}').",
            details={"agent_id": state.agent_id, "action": action},
        )
    if disallow_in_shell and state.in_shell:
        raise PolicyDeniedError(
            f"'aios backup {action}' cannot be executed from inside an interactive daemon shell. "
            "Run it directly from the host CLI.",
            details={"in_shell": True, "action": action},
        )


def _emit_output(ctx: click.Context, payload: dict[str, Any], human_text: str, exit_code: int = 0) -> None:
    state = get_state(ctx)
    if state.as_json:
        if exit_code != 0 and "exit_code" not in payload:
            payload = {**payload, "exit_code": exit_code}
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
    elif not state.quiet:
        click.echo(human_text)
    if not state.in_shell and exit_code != 0:
        ctx.exit(exit_code)


def _handle_cli_error(ctx: click.Context, exc: Exception) -> None:
    state = get_state(ctx)
    if isinstance(exc, AIOSError):
        code = exc.code
        message = exc.message
        details = exc.details
        exit_code = int(exc.exit_code)
    else:
        code = "ERR_INTERNAL"
        message = str(exc) or exc.__class__.__name__
        details = {"exception_type": exc.__class__.__name__}
        exit_code = int(ExitCode.ERR_INTERNAL)

    payload = {
        "ok": False,
        "exit_code": exit_code,
        "error": {"code": code, "message": message, "details": details},
    }
    if state.as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
    else:
        click.echo(f"Error [{code}]: {message}", err=True)
    if not state.in_shell:
        ctx.exit(exit_code)


@click.group("backup")
@global_options
def backup_group() -> None:
    """Create, verify, and restore AIOS backups and inspect schema migrations."""
    pass


@backup_group.command("create")
@click.argument("output_path", type=click.Path(dir_okay=False))
@click.option("--no-brain", is_flag=True, default=False, help="Exclude Brain Markdown vault files.")
@click.option("--no-vault", is_flag=True, default=False, help="Exclude wallet vault, master keys, and keys/ directory.")
@global_options
def backup_create(output_path: str, no_brain: bool, no_vault: bool) -> None:
    """Create a consistent SQLite + Brain vault .tar.gz backup with a SHA-256 manifest."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    try:
        _guard_root_and_shell(state, action="create", disallow_in_shell=True)
        cfg = AIOSConfig.from_env(state.home)
        if state.dry_run:
            out_resolved = Path(output_path).expanduser().resolve()
            result = {
                "dry_run": True,
                "action": "backup.create",
                "source_home": str(cfg.home_dir),
                "output_path": str(out_resolved),
                "include_brain": not no_brain,
                "include_vault": not no_vault,
            }
            _emit_output(
                ctx,
                {"ok": True, "data": result},
                f"[dry-run] Would create backup: {out_resolved}",
            )
            return
        result = create_backup(
            cfg,
            output_path,
            include_brain=not no_brain,
            include_vault=not no_vault,
        )
        summary = (
            f"Backup created: {result['output_path']}\n"
            f"  Format:  {result['format_version']} (schema {result['schema_version']})\n"
            f"  Files:   {result['file_count']} ({result['size_bytes']} bytes)\n"
            f"  SHA-256: {result['archive_sha256']}"
        )
        _emit_output(ctx, {"ok": True, "data": result}, summary)
    except Exception as exc:
        _handle_cli_error(ctx, exc)


@backup_group.command("verify")
@click.argument("backup_path", type=click.Path(exists=True, dir_okay=False))
@global_options
def backup_verify(backup_path: str) -> None:
    """Verify a backup archive's SHA-256 manifest, archive safety, and schema compatibility."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    try:
        _guard_root_and_shell(state, action="verify", disallow_in_shell=True)
        result = verify_backup(backup_path)
        valid = bool(result.get("valid"))
        if valid:
            summary = (
                f"Backup verified OK: {result['backup_path']}\n"
                f"  Format:  {result.get('format_version')} (schema {result.get('schema_version')})\n"
                f"  Files:   {result.get('file_count')}\n"
                f"  SHA-256: {result.get('archive_sha256')}"
            )
            _emit_output(ctx, {"ok": True, "data": result}, summary, exit_code=0)
        else:
            err_lines = "\n".join(f"  - {e}" for e in result.get("errors", []))
            summary = f"Backup verification FAILED: {result['backup_path']}\n{err_lines}"
            _emit_output(ctx, {"ok": False, "data": result}, summary, exit_code=int(ExitCode.ERR_USAGE))
    except Exception as exc:
        _handle_cli_error(ctx, exc)


@backup_group.command("restore")
@click.argument("backup_path", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--target-home",
    default=None,
    type=click.Path(file_okay=False),
    help="Target AIOS home directory (defaults to --home / AIOS_HOME / ~/.aios).",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Allow overwriting a non-empty target home directory.",
)
@click.option(
    "--no-migrate",
    is_flag=True,
    default=False,
    help="Skip post-restore schema migration check.",
)
@global_options
def backup_restore(
    backup_path: str,
    target_home: Optional[str],
    force: bool,
    no_migrate: bool,
) -> None:
    """Safely verify and restore a backup archive into a target AIOS home directory."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    try:
        _guard_root_and_shell(state, action="restore", disallow_in_shell=True)
        resolved_home = Path(target_home).expanduser().resolve() if target_home else AIOSConfig.from_env(state.home).home_dir
        target_cfg = AIOSConfig(home_dir=resolved_home)
        if DaemonClient(target_cfg).is_running() and not force:
            raise ConflictError(
                f"An AIOS daemon appears to be running against '{resolved_home}'. "
                "Stop the daemon before restoring, or pass --force.",
                details={"target_home_dir": str(resolved_home)},
            )
        if state.dry_run:
            verified = verify_backup(backup_path)
            if not verified.get("valid"):
                errs = verified.get("errors") or ["invalid archive"]
                raise UsageError(
                    f"Backup archive verification failed: {errs[0]}",
                    details={"backup_path": str(backup_path), "errors": errs},
                )
            result = {
                "dry_run": True,
                "action": "backup.restore",
                "backup_path": verified["backup_path"],
                "target_home_dir": str(resolved_home),
                "force": force,
                "run_migrations": not no_migrate,
                "file_count": verified.get("file_count", 0),
                "files": verified.get("files", []),
                "schema_version": verified.get("schema_version"),
            }
            _emit_output(
                ctx,
                {"ok": True, "data": result},
                f"[dry-run] Would restore {result['file_count']} files: {result['backup_path']} -> {resolved_home}",
            )
            return
        result = restore_backup(
            backup_path,
            resolved_home,
            force=force,
            run_migrations=not no_migrate,
        )
        summary = (
            f"Backup restored: {result['backup_path']} -> {result['target_home_dir']}\n"
            f"  Files:  {result['file_count']}\n"
            f"  Schema: {result.get('schema_version')}"
        )
        _emit_output(ctx, {"ok": True, "data": result}, summary)
    except Exception as exc:
        _handle_cli_error(ctx, exc)


@backup_group.command("check-migration")
@click.option("--db", "db_path", default=None, type=click.Path(exists=True, dir_okay=False), help="Path to SQLite DB (defaults to AIOS home aios.db).")
@click.option("--apply", is_flag=True, default=False, help="Apply schema migrations in place.")
@global_options
def backup_check_migration(db_path: Optional[str], apply: bool) -> None:
    """Check (and optionally apply) SQLite schema migration compatibility."""
    ctx = click.get_current_context()
    state = get_state(ctx)
    try:
        action = "check-migration --apply" if apply else "check-migration"
        _guard_root_and_shell(state, action=action, disallow_in_shell=True)
        resolved_db = Path(db_path).expanduser().resolve() if db_path else AIOSConfig.from_env(state.home).db_path
        if apply and state.dry_run:
            result = check_migration_status(resolved_db, apply=False)
            result["dry_run"] = True
            result["would_apply"] = bool(result["compatible"] and result["needs_migration"])
            summary = (
                f"[dry-run] Migration check for {result['db_path']}:\n"
                f"  Detected:   {result['detected_version']} -> Target: {result['target_version']}\n"
                f"  Compatible: {result['compatible']} | Needs migration: {result['needs_migration']} | Would apply: {result['would_apply']}"
            )
            exit_code = 0 if result["compatible"] else int(ExitCode.ERR_USAGE)
            _emit_output(ctx, {"ok": result["compatible"], "data": result}, summary, exit_code=exit_code)
            return
        result = check_migration_status(resolved_db, apply=apply)
        summary = (
            f"Migration status for {result['db_path']}:\n"
            f"  Detected:   {result['detected_version']} -> Target: {result['target_version']}\n"
            f"  Compatible: {result['compatible']} | Needs migration: {result['needs_migration']} | Applied: {result['applied']}"
        )
        exit_code = 0 if result["compatible"] else int(ExitCode.ERR_USAGE)
        _emit_output(ctx, {"ok": result["compatible"], "data": result}, summary, exit_code=exit_code)
    except Exception as exc:
        _handle_cli_error(ctx, exc)
