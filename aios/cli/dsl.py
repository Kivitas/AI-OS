from __future__ import annotations

import contextlib
import io
import json
import re
import shlex
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import click

_VAR_BRACED_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_VAR_PLAIN_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
_ASSIGN_RE = re.compile(r"^\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$")


@dataclass
class ShellEnv:
    """Mutable environment holding variables and the last command/pipeline result."""

    vars: dict[str, Any] = field(default_factory=dict)
    last_result: Any = None


def _dot_lookup(value: Any, path: str) -> Any:
    """Resolve a dot-separated path (e.g. '.data.agents.0.agent_id' or 'agents.0.agent_id')."""
    clean = path.strip()
    if clean.startswith("."):
        clean = clean[1:]
    if not clean:
        return value
    cur = value
    for part in clean.split("."):
        if isinstance(cur, dict):
            if part in cur:
                cur = cur[part]
                continue
            raise KeyError(f"Key '{part}' not found")
        if isinstance(cur, (list, tuple)):
            try:
                idx = int(part)
            except ValueError as exc:
                raise KeyError(f"Expected integer list index, got '{part}'") from exc
            try:
                cur = cur[idx]
            except IndexError as exc:
                raise KeyError(f"Index {idx} out of range") from exc
            continue
        if hasattr(cur, part):
            cur = getattr(cur, part)
            continue
        raise KeyError(f"Cannot traverse '{part}' on {type(cur).__name__}")
    return cur


def _split_top_level(line: str) -> list[tuple[str, Optional[str]]]:
    """Split a line on top-level ';', '&&', and '||' respecting quotes and escapes.

    Returns a list of (statement, connector_to_next) where connector_to_next is
    ';', '&&', '||', or None for the final statement.
    """
    segments: list[tuple[str, Optional[str]]] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escape = False
    i = 0
    n = len(line)

    while i < n:
        ch = line[i]
        if escape:
            buf.append(ch)
            escape = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escape = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if ch == "#":
                # Comment starts if at start of buffer or preceded by whitespace
                if not buf or buf[-1].isspace():
                    break
            if ch == "&" and i + 1 < n and line[i + 1] == "&":
                segments.append(("".join(buf).strip(), "&&"))
                buf.clear()
                i += 2
                continue
            if ch == "|" and i + 1 < n and line[i + 1] == "|":
                segments.append(("".join(buf).strip(), "||"))
                buf.clear()
                i += 2
                continue
            if ch == ";":
                segments.append(("".join(buf).strip(), ";"))
                buf.clear()
                i += 1
                continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail or not segments:
        segments.append((tail, None))
    return segments


def _split_pipeline(stmt: str) -> list[str]:
    """Split a single statement on top-level single '|' characters (excluding '||')."""
    stages: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escape = False
    i = 0
    n = len(stmt)

    while i < n:
        ch = stmt[i]
        if escape:
            buf.append(ch)
            escape = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escape = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double and ch == "|":
            if i + 1 < n and stmt[i + 1] == "|":
                buf.append("||")
                i += 2
                continue
            stages.append("".join(buf).strip())
            buf.clear()
            i += 1
            continue

        buf.append(ch)
        i += 1

    stages.append("".join(buf).strip())
    return stages


def _tokenize_with_quote_info(stage: str) -> list[tuple[str, bool]]:
    """Tokenize a shell command stage via shlex while tracking single-quoted segments.

    Returns list of (token_text, allow_var_expansion).
    Note: shlex.split handles escapes and quotes accurately; to respect single-quote
    suppression of `$var`, we perform a lightweight scan that preserves single-quoted
    literalness while matching POSIX shlex behavior.
    """
    tokens: list[tuple[str, bool]] = []
    buf: list[str] = []
    has_token = False
    expandable = False
    in_single = False
    in_double = False
    escape = False
    i = 0
    n = len(stage)

    while i < n:
        ch = stage[i]
        if escape:
            buf.append(ch)
            has_token = True
            expandable = True
            escape = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            has_token = True
            i += 1
            continue
        if in_double:
            if ch == "\\":
                if i + 1 < n and stage[i + 1] in {'"', "\\", "$", "\n"}:
                    buf.append(stage[i + 1])
                    i += 2
                else:
                    buf.append(ch)
                    i += 1
                has_token = True
                expandable = True
                continue
            if ch == '"':
                in_double = False
                has_token = True
                i += 1
                continue
            buf.append(ch)
            has_token = True
            expandable = True
            i += 1
            continue

        if ch.isspace():
            if has_token:
                tokens.append(("".join(buf), expandable))
                buf.clear()
                has_token = False
                expandable = False
            i += 1
            continue
        if ch == "\\":
            escape = True
            has_token = True
            expandable = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            has_token = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            has_token = True
            expandable = True
            i += 1
            continue
        buf.append(ch)
        has_token = True
        expandable = True
        i += 1

    if escape:
        raise ValueError("No escaped character")
    if in_single or in_double:
        raise ValueError("No closing quotation")
    if has_token:
        tokens.append(("".join(buf), expandable))
    return tokens


def _stringify_var(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (dict, list)):
        return json.dumps(val, default=str)
    return str(val)


def _expand_token(token: str, env: ShellEnv) -> str:
    def _repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in env.vars:
            return match.group(0)
        return _stringify_var(env.vars[name])

    expanded = _VAR_BRACED_RE.sub(_repl, token)
    expanded = _VAR_PLAIN_RE.sub(_repl, expanded)
    return expanded


def _parse_output_value(raw_text: str) -> Any:
    trimmed = raw_text.strip()
    if trimmed == "":
        return ""
    try:
        return json.loads(trimmed)
    except json.JSONDecodeError:
        return trimmed


def _value_to_stdin_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(value, default=str)


def _format_stage_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(value, indent=2, default=str)


def _coerce_expected(expected_str: str, actual: Any) -> Any:
    if isinstance(actual, bool):
        low = expected_str.lower()
        if low == "true":
            return True
        if low == "false":
            return False
    if isinstance(actual, int) and not isinstance(actual, bool):
        try:
            return int(expected_str)
        except ValueError:
            pass
    if isinstance(actual, float):
        try:
            return float(expected_str)
        except ValueError:
            pass
    if actual is None and expected_str.lower() in {"null", "none"}:
        return None
    try:
        return json.loads(expected_str)
    except json.JSONDecodeError:
        return expected_str


_PURE_BUILTINS = frozenset({"pick", "count", "first", "last", "where", "assert-eq", "vars"})


class ShellDSL:
    """Safe, eval-free composable pipeline and variable DSL for the AIOS shell."""

    def __init__(self, env: Optional[ShellEnv] = None) -> None:
        self.env = env if env is not None else ShellEnv()

    def _run_pure_stage(
        self,
        tokens: list[str],
        piped_value: Any,
        has_pipe_input: bool,
    ) -> tuple[bool, int, Any, str]:
        """Execute a pure pipeline stage.

        Returns (handled, exit_code, value, rendered_output).
        """
        op = tokens[0].lower()
        if op not in _PURE_BUILTINS:
            return False, 0, piped_value, ""

        if op == "vars":
            if len(tokens) != 1:
                click.echo("Usage: vars", err=True)
                return True, 2, None, ""
            out = json.dumps(self.env.vars, indent=2, default=str)
            return True, 0, dict(self.env.vars), out

        if op == "pick":
            if len(tokens) != 2:
                click.echo("Usage: pick <dot.path>", err=True)
                return True, 2, None, ""
            if not has_pipe_input:
                click.echo("pick requires piped input", err=True)
                return True, 2, None, ""
            try:
                picked = _dot_lookup(piped_value, tokens[1])
            except KeyError as exc:
                click.echo(f"pick error: {exc}", err=True)
                return True, 3, None, ""
            return True, 0, picked, _format_stage_value(picked)

        if op == "count":
            if len(tokens) != 1:
                click.echo("Usage: count", err=True)
                return True, 2, None, ""
            if not has_pipe_input:
                click.echo("count requires piped input", err=True)
                return True, 2, None, ""
            if isinstance(piped_value, (list, dict, tuple, set, str)):
                cnt = len(piped_value)
            elif piped_value is None:
                cnt = 0
            else:
                cnt = 1
            return True, 0, cnt, str(cnt)

        if op == "first":
            if len(tokens) != 1:
                click.echo("Usage: first", err=True)
                return True, 2, None, ""
            if not isinstance(piped_value, (list, tuple)):
                click.echo("first requires a list input", err=True)
                return True, 2, None, ""
            if not piped_value:
                click.echo("first: empty list", err=True)
                return True, 3, None, ""
            item = piped_value[0]
            return True, 0, item, _format_stage_value(item)

        if op == "last":
            if len(tokens) != 1:
                click.echo("Usage: last", err=True)
                return True, 2, None, ""
            if not isinstance(piped_value, (list, tuple)):
                click.echo("last requires a list input", err=True)
                return True, 2, None, ""
            if not piped_value:
                click.echo("last: empty list", err=True)
                return True, 3, None, ""
            item = piped_value[-1]
            return True, 0, item, _format_stage_value(item)

        if op == "where":
            if len(tokens) != 2 or "=" not in tokens[1]:
                click.echo("Usage: where <field>=<value>", err=True)
                return True, 2, None, ""
            if not isinstance(piped_value, (list, tuple)):
                click.echo("where requires a list input", err=True)
                return True, 2, None, ""
            field_path, expected_raw = tokens[1].split("=", 1)
            filtered: list[Any] = []
            for item in piped_value:
                if not isinstance(item, dict):
                    continue
                try:
                    actual = _dot_lookup(item, field_path)
                except KeyError:
                    continue
                expected_val = _coerce_expected(expected_raw, actual)
                if actual == expected_val or str(actual) == expected_raw:
                    filtered.append(item)
            return True, 0, filtered, _format_stage_value(filtered)

        if op == "assert-eq":
            if len(tokens) != 2:
                click.echo("Usage: assert-eq <expected>", err=True)
                return True, 2, None, ""
            if not has_pipe_input:
                click.echo("assert-eq requires piped input", err=True)
                return True, 2, None, ""
            expected_raw = tokens[1]
            expected_val = _coerce_expected(expected_raw, piped_value)
            matched = piped_value == expected_val or _stringify_var(piped_value) == expected_raw
            if not matched:
                click.echo(
                    f"assert-eq failed: expected {_stringify_var(expected_val)!r}, got {_stringify_var(piped_value)!r}",
                    err=True,
                )
                return True, 1, piped_value, ""
            return True, 0, piped_value, _format_stage_value(piped_value)

        return False, 0, piped_value, ""

    def _run_pipeline(
        self,
        pipeline_src: str,
        command_runner: Callable[[list[str], Optional[str]], tuple[bool, int, str]],
        emit_output: bool = True,
    ) -> tuple[bool, int, Any, str]:
        """Execute a pipeline (stage1 | stage2 | ...).

        command_runner(tokens, stdin_text) -> (should_continue, exit_code, captured_stdout)
        Returns (should_continue, exit_code, final_value, final_stdout).
        """
        raw_stages = _split_pipeline(pipeline_src)
        if any(not s for s in raw_stages):
            click.echo("Syntax error: empty pipeline stage", err=True)
            return True, 2, None, ""

        current_val: Any = None
        current_text = ""
        has_pipe_input = False

        for idx, stage_str in enumerate(raw_stages):
            try:
                tok_pairs = _tokenize_with_quote_info(stage_str)
            except ValueError as exc:
                click.echo(f"Syntax error: {exc}", err=True)
                return True, 2, None, ""
            if not tok_pairs:
                click.echo("Syntax error: empty pipeline stage", err=True)
                return True, 2, None, ""

            tokens = [
                _expand_token(tok, self.env) if expandable else tok
                for tok, expandable in tok_pairs
            ]

            handled, pure_code, pure_val, pure_out = self._run_pure_stage(
                tokens,
                piped_value=current_val,
                has_pipe_input=has_pipe_input,
            )
            if handled:
                if pure_code != 0:
                    return True, pure_code, pure_val, pure_out
                current_val = pure_val
                current_text = pure_out
                has_pipe_input = True
                continue

            stdin_text: Optional[str] = _value_to_stdin_text(current_val) if has_pipe_input else None
            cont, code, captured_out = command_runner(tokens, stdin_text)
            if not cont:
                return False, code, current_val, captured_out
            if code != 0:
                if emit_output and captured_out:
                    click.echo(captured_out, nl=captured_out.endswith("\n"))
                return True, code, _parse_output_value(captured_out) if captured_out.strip() else None, captured_out

            current_text = captured_out
            current_val = _parse_output_value(captured_out)
            has_pipe_input = True

        self.env.last_result = current_val
        if emit_output and current_text != "":
            if current_text.endswith("\n"):
                click.echo(current_text, nl=False)
            else:
                click.echo(current_text)
        return True, 0, current_val, current_text

    def execute_line(
        self,
        line: str,
        command_runner: Callable[[list[str], Optional[str]], tuple[bool, int, str]],
    ) -> tuple[bool, int]:
        """Execute a full DSL line supporting `;`, `&&`, `||`, pipelines, and `$var = ...`."""
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            return True, 0

        try:
            statements = _split_top_level(stripped)
        except ValueError as exc:
            click.echo(f"Syntax error: {exc}", err=True)
            return True, 2

        last_code = 0
        skip_next = False
        prev_connector: Optional[str] = None

        for stmt, next_connector in statements:
            if not stmt:
                if next_connector is not None:
                    click.echo("Syntax error: empty statement", err=True)
                    return True, 2
                continue

            if prev_connector == "&&" and last_code != 0:
                skip_next = True
            elif prev_connector == "||" and last_code == 0:
                skip_next = True
            else:
                skip_next = False

            prev_connector = next_connector
            if skip_next:
                continue

            assign_match = _ASSIGN_RE.match(stmt)
            if assign_match:
                var_name = assign_match.group(1)
                rhs_pipeline = assign_match.group(2).strip()
                cont, code, val, _ = self._run_pipeline(
                    rhs_pipeline,
                    command_runner=command_runner,
                    emit_output=False,
                )
                last_code = code
                if code == 0:
                    self.env.vars[var_name] = val
                    self.env.last_result = val
                if not cont:
                    return False, last_code
                continue

            cont, code, _, _ = self._run_pipeline(
                stmt,
                command_runner=command_runner,
                emit_output=True,
            )
            last_code = code
            if not cont:
                return False, last_code

        return True, last_code
