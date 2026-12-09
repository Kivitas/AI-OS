# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import os
from pathlib import Path
import click

from aios.cli.common import CLIState, get_state, global_options
from aios.core.formatting import format_result
from aios.core.models import CommandResult, utc_now_iso

@click.command(name="completion")
@click.argument("shell", type=click.Choice(["bash", "zsh", "fish"], case_sensitive=False))
@click.option("--install", is_flag=True, default=False, help="Install completion script into shell rc file.")
@click.option("--rc-file", type=click.Path(), default=None, help="Optional custom rc/completion file path for --install.")
@global_options
@click.pass_context
def completion(ctx: click.Context, shell: str, install: bool, rc_file: Optional[str]) -> None:
    """Generate or install shell completion scripts for bash, zsh, or fish."""
    state = get_state(ctx)

    if install and getattr(state, "in_shell", False):
        raise click.ClickException("Cannot install completion script while running inside shell session.")

    shell_lower = shell.lower()

    if shell_lower == "bash":
        snippet = 'eval "$(_AIOS_COMPLETE=bash_source aios)"'
        default_rc = "~/.bashrc"
    elif shell_lower == "zsh":
        snippet = 'eval "$(_AIOS_COMPLETE=zsh_source aios)"'
        default_rc = "~/.zshrc"
    elif shell_lower == "fish":
        snippet = "_AIOS_COMPLETE=fish_source aios | source"
        default_rc = "~/.config/fish/completions/aios.fish"
    else:
        raise click.ClickException(f"Unsupported shell: {shell}")

    if not install:
        if state.as_json:
            res_obj = CommandResult(
                ok=True,
                command="completion",
                exit_code=0,
                agent_id=state.agent_id,
                timestamp=utc_now_iso(),
                duration_ms=0.0,
                data={"shell": shell_lower, "snippet": snippet},
                error=None,
                meta={"via": "cli"},
            )
            click.echo(format_result(res_obj, as_json=True, quiet=state.quiet))
        else:
            click.echo(snippet)
        return

    # Installation logic
    target_path_str = rc_file or default_rc
    target_path = Path(target_path_str).expanduser()

    target_path.parent.mkdir(parents=True, exist_ok=True)

    block_start = "# >>> AIOS completion >>>"
    block_end = "# <<< AIOS completion <<<"
    block_content = f"{block_start}\n{snippet}\n{block_end}\n"

    existing_content = ""
    if target_path.exists():
        existing_content = target_path.read_text(encoding="utf-8")

    if block_start in existing_content and block_end in existing_content:
        # Replace existing block
        start_idx = existing_content.index(block_start)
        end_idx = existing_content.index(block_end) + len(block_end)
        # Include trailing newline if any
        if end_idx < len(existing_content) and existing_content[end_idx] == "\n":
            end_idx += 1
        new_content = existing_content[:start_idx] + block_content + existing_content[end_idx:]
    else:
        # Append block
        separator = "\n" if existing_content and not existing_content.endswith("\n") else ""
        new_content = existing_content + separator + "\n" + block_content

    target_path.write_text(new_content, encoding="utf-8")

    result_data = {
        "installed": True,
        "shell": shell_lower,
        "rc_file": str(target_path),
        "snippet": snippet,
    }

    if state.as_json:
        res_obj = CommandResult(
            ok=True,
            command="completion",
            exit_code=0,
            agent_id=state.agent_id,
            timestamp=utc_now_iso(),
            duration_ms=0.0,
            data=result_data,
            error=None,
            meta={"via": "cli"},
        )
        click.echo(format_result(res_obj, as_json=True, quiet=state.quiet))
    else:
        click.echo(f"Successfully installed AIOS completion for {shell_lower} into {target_path}")
