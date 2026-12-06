from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Optional

import click

from aios.cli.common import CLIState, get_state, global_options
from aios.cli.dsl import ShellDSL, ShellEnv

_SHELL_HELP = """AIOS Shell built-ins:
  help [topic]        Show shell help or command help (e.g. `help wallet`)
  use <agent_id>      Switch active agent ID for subsequent commands
  json on|off         Toggle JSON output mode
  vars                Print current shell DSL variables
  exit | quit         Exit the shell

Pipeline & DSL features:
  $var = <pipeline>   Assign pipeline output to a variable (expand with $var / ${var})
  cmd1 && cmd2        Conditional execution (run cmd2 if cmd1 exits 0)
  cmd1 || cmd2        Fallback execution (run cmd2 if cmd1 exits non-zero)
  cmd1 ; cmd2         Sequential execution
  cmd | pick <path>   Extract dot-path (e.g. .data.agents.0.agent_id)
  cmd | count | first | last | where <field>=<value> | assert-eq <expected>

Any other input is executed as an AIOS CLI command (e.g. `status`, `doctor`, `agent list`).
Lines starting with `#` and blank lines are ignored."""


def _copy_session_state(base: CLIState) -> CLIState:
    return CLIState(
        as_json=base.as_json,
        quiet=base.quiet,
        agent_id=base.agent_id,
        home=base.home,
        standalone=base.standalone,
        in_shell=True,
        dry_run=base.dry_run,
        idempotency_key=base.idempotency_key,
        token=base.token,
    )


def _run_tokens_captured(
    tokens: list[str],
    stdin_text: Optional[str],
    session_state: CLIState,
    root_cli: click.Command,
) -> tuple[bool, int, str]:
    """Execute a single tokenized command stage and return (should_continue, exit_code, captured_stdout)."""
    if not tokens:
        return True, 0, ""

    cmd = tokens[0].lower()
    if cmd in {"exit", "quit"}:
        return False, 0, ""

    if cmd == "help":
        if len(tokens) == 1:
            return True, 0, _SHELL_HELP + "\n"
        # Rewrite `help <topic...>` into `<topic...> --help`
        tokens = [*tokens[1:], "--help"]
        cmd = tokens[0].lower()

    if cmd == "use":
        if len(tokens) != 2 or not tokens[1].strip():
            click.echo("Usage: use <agent_id>", err=True)
            return True, 2, ""
        session_state.agent_id = tokens[1].strip()
        return True, 0, f"Active agent set to '{session_state.agent_id}'\n"

    if cmd == "json":
        if len(tokens) != 2 or tokens[1].lower() not in {"on", "off"}:
            click.echo("Usage: json on|off", err=True)
            return True, 2, ""
        session_state.as_json = tokens[1].lower() == "on"
        return True, 0, f"JSON output {'enabled' if session_state.as_json else 'disabled'}\n"

    if cmd == "aios" and len(tokens) > 1:
        tokens = tokens[1:]

    run_state = _copy_session_state(session_state)
    buf = io.StringIO()
    err_buf = io.StringIO()
    old_stdin = sys.stdin
    try:
        if stdin_text is not None:
            sys.stdin = io.StringIO(stdin_text)
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err_buf):
            root_cli.main(args=tokens, prog_name="aios", standalone_mode=False, obj=run_state)
        captured = buf.getvalue()
        err_captured = err_buf.getvalue()
        if err_captured:
            sys.stderr.write(err_captured)
        # In shell mode, emit_result skips ctx.exit(result.exit_code), so check JSON payload
        # or human-formatted Error output to recover the real exit code.
        exit_code = 0
        stripped_out = captured.strip()
        if stripped_out.startswith("{"):
            try:
                parsed = json.loads(stripped_out)
                if isinstance(parsed, dict) and "ok" in parsed and "exit_code" in parsed:
                    if not parsed["ok"]:
                        exit_code = int(parsed["exit_code"] or 1)
            except (json.JSONDecodeError, ValueError, TypeError):
                pass
        elif err_captured and err_captured.lstrip().startswith("Error"):
            exit_code = 1
        return True, exit_code, captured
    except click.exceptions.Exit as exc:
        if err_buf.getvalue():
            sys.stderr.write(err_buf.getvalue())
        return True, int(exc.exit_code or 0), buf.getvalue()
    except click.ClickException as exc:
        if err_buf.getvalue():
            sys.stderr.write(err_buf.getvalue())
        exc.show()
        return True, int(getattr(exc, "exit_code", 2) or 2), buf.getvalue()
    except SystemExit as exc:
        if err_buf.getvalue():
            sys.stderr.write(err_buf.getvalue())
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        return True, code, buf.getvalue()
    except Exception as exc:
        if err_buf.getvalue():
            sys.stderr.write(err_buf.getvalue())
        click.echo(f"Error: {exc}", err=True)
        return True, 1, buf.getvalue()
    finally:
        sys.stdin = old_stdin


def _execute_shell_line(
    line: str,
    session_state: CLIState,
    root_cli: click.Command,
    dsl: Optional[ShellDSL] = None,
) -> tuple[bool, int]:
    """Execute one shell line through ShellDSL. Returns (should_continue, exit_code)."""
    active_dsl = dsl if dsl is not None else ShellDSL(ShellEnv())
    return active_dsl.execute_line(
        line,
        command_runner=lambda tokens, stdin_text: _run_tokens_captured(
            tokens, stdin_text, session_state=session_state, root_cli=root_cli
        ),
    )


@click.command(name="shell")
@click.option(
    "-s",
    "--script",
    "script_path",
    default=None,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Execute commands from a .aios script file.",
)
@click.option(
    "--stop-on-error",
    is_flag=True,
    help="Abort execution immediately if a command fails.",
)
@global_options
def shell(script_path: Optional[Path], stop_on_error: bool) -> None:
    """Start an interactive AIOS shell or run a batch script."""
    ctx = click.get_current_context()
    base_state = get_state(ctx)
    session_state = _copy_session_state(base_state)
    root_cli = ctx.find_root().command
    dsl = ShellDSL(ShellEnv())

    last_code = 0

    if script_path is not None:
        lines = script_path.read_text(encoding="utf-8").splitlines()
        for raw_line in lines:
            cont, code = _execute_shell_line(raw_line, session_state, root_cli, dsl=dsl)
            if code != 0:
                last_code = code
                if stop_on_error:
                    ctx.exit(last_code)
                    return
            if not cont:
                break
        ctx.exit(last_code)
        return

    if not sys.stdin.isatty():
        for raw_line in sys.stdin:
            cont, code = _execute_shell_line(raw_line, session_state, root_cli, dsl=dsl)
            if code != 0:
                last_code = code
                if stop_on_error:
                    ctx.exit(last_code)
                    return
            if not cont:
                break
        ctx.exit(last_code)
        return

    click.echo("AIOS interactive shell. Type 'help' for commands, 'exit' to quit.")
    while True:
        try:
            prompt = f"aios[{session_state.agent_id}]> " if session_state.agent_id != "root" else "aios> "
            raw_line = input(prompt)
        except EOFError:
            click.echo("")
            break
        except KeyboardInterrupt:
            click.echo("")
            continue

        cont, code = _execute_shell_line(raw_line, session_state, root_cli, dsl=dsl)
        if code != 0:
            last_code = code
            if stop_on_error:
                ctx.exit(last_code)
                return
        if not cont:
            break
    ctx.exit(last_code)
