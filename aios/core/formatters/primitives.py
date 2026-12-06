"""Low-level ANSI styling, scalar/table/tree helpers for AIOS CLI formatting."""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any, Callable, Iterable, Sequence


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_A11Y_REF_RE = re.compile(r"(@e\d+)")


# ---------------------------------------------------------------------------
# TTY-aware ANSI styling & text utilities
# ---------------------------------------------------------------------------


def _supports_color() -> bool:
    """Return True when ANSI colors should be emitted to stdout."""
    if os.environ.get("NO_COLOR", "") != "":
        return False
    if os.environ.get("AIOS_NO_COLOR", "") != "":
        return False
    if os.environ.get("FORCE_COLOR", "") == "1":
        return True
    isatty = getattr(sys.stdout, "isatty", None)
    return bool(callable(isatty) and isatty())


def _style(text: Any, code: str) -> str:
    s = str(text)
    if not _supports_color():
        return s
    return f"\x1b[{code}m{s}\x1b[0m"


def _dim(text: Any) -> str:
    return _style(text, "2")


def _bold(text: Any) -> str:
    return _style(text, "1")


def _green(text: Any) -> str:
    return _style(text, "32")


def _amber(text: Any) -> str:
    return _style(text, "33")


def _red(text: Any) -> str:
    return _style(text, "31")


def _cyan(text: Any) -> str:
    return _style(text, "36")


def _blue(text: Any) -> str:
    return _style(text, "34")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _visible_len(text: str) -> int:
    return len(_strip_ansi(text))


def _format_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _truncate(val: Any, max_len: int = 48) -> str:
    """Normalize whitespace and truncate text cleanly to max_len characters."""
    if val is None:
        return "-"
    s = " ".join(str(val).split())
    if max_len <= 0:
        return ""
    if len(s) <= max_len:
        return s
    if max_len <= 3:
        return s[:max_len]
    return s[: max_len - 3] + "..."


def _short_hash(s: Any, head: int = 8, tail: int = 4) -> str:
    """Middle-truncate long hashes, addresses (0x...), or identifiers."""
    if s is None or s == "":
        return "-"
    text = str(s).strip()
    if len(text) <= head + tail + 3:
        return text
    return f"{text[:head]}...{text[-tail:]}"


def _short_time(ts: Any) -> str:
    """Compact an ISO-8601 timestamp to YYYY-MM-DD HH:MM:SS."""
    if ts is None or ts == "":
        return "-"
    s = str(ts).strip()
    if "T" in s:
        s = s.replace("T", " ", 1)
    # Strip timezone suffix and fractional seconds
    for sep in ("+", "Z"):
        idx = s.find(sep)
        if idx > 10:
            s = s[:idx]
    dot = s.find(".")
    if dot > 10:
        s = s[:dot]
    return s


def _format_interval(seconds: Any) -> str:
    if seconds is None:
        return "-"
    try:
        sec = float(seconds)
    except (TypeError, ValueError):
        return str(seconds)
    if sec < 60:
        return f"{int(sec)}s" if sec.is_integer() else f"{sec:.1f}s"
    if sec < 3600:
        mins = sec / 60.0
        return f"{int(mins)}m" if mins.is_integer() else f"{mins:.1f}m"
    hrs = sec / 3600.0
    return f"{int(hrs)}h" if hrs.is_integer() else f"{hrs:.1f}h"


def _format_bytes(size: Any) -> str:
    if size is None:
        return "-"
    try:
        n = float(size)
    except (TypeError, ValueError):
        return str(size)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024.0 or unit == "GB":
            return f"{int(n)}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return str(size)


def _compact_kv(value: Any, max_len: int = 64) -> str:
    """Render dicts/lists as compact human-readable key=value pairs (never raw JSON)."""
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return _truncate(value, max_len)
    if isinstance(value, dict):
        if not value:
            return "-"
        parts: list[str] = []
        for k, v in value.items():
            if isinstance(v, dict):
                sub = _compact_kv(v, max_len=32)
                parts.append(f"{k}=({sub})")
            elif isinstance(v, list):
                if not v:
                    parts.append(f"{k}=[]")
                elif all(not isinstance(x, (dict, list)) for x in v):
                    joined = ",".join(_format_scalar(x) for x in v[:4])
                    if len(v) > 4:
                        joined += f",+{len(v) - 4}"
                    parts.append(f"{k}=[{joined}]")
                else:
                    parts.append(f"{k}=[{len(v)} items]")
            else:
                parts.append(f"{k}={_truncate(_format_scalar(v), 24)}")
        return _truncate(" ".join(parts), max_len)
    if isinstance(value, list):
        if not value:
            return "-"
        if all(not isinstance(x, (dict, list)) for x in value):
            return _truncate(", ".join(_format_scalar(x) for x in value), max_len)
        return _truncate("; ".join(_compact_kv(x, max_len=28) for x in value[:3]), max_len)
    return _truncate(str(value), max_len)


def _status_color(status: Any) -> str:
    text = str(status) if status is not None else "-"
    low = text.lower()
    if low in {
        "ok",
        "pass",
        "active",
        "confirmed",
        "completed",
        "succeeded",
        "success",
        "approved",
        "released",
        "valid",
        "enabled",
        "true",
        "yes",
        "match",
        "alive",
    }:
        return _green(text)
    if low in {
        "pending",
        "queued",
        "running",
        "funded",
        "idle",
        "warning",
        "warn",
        "paused",
        "retrying",
        "dry-run",
    }:
        return _amber(text)
    if low in {
        "fail",
        "failed",
        "error",
        "revoked",
        "rejected",
        "cancelled",
        "canceled",
        "dead",
        "broken",
        "disabled",
        "false",
        "no",
        "mismatch",
        "refunded",
        "blocked",
        "off",
    }:
        return _red(text)
    return text


def _bool_badge(val: Any, true_label: str = "yes", false_label: str = "no") -> str:
    return _green(true_label) if bool(val) else _dim(false_label)


# ---------------------------------------------------------------------------
# Public formatting primitives
# ---------------------------------------------------------------------------


def format_json(data: Any, indent: int = 2) -> str:
    """Serialize any payload to pretty JSON."""
    if hasattr(data, "model_dump"):
        data = data.model_dump(mode="json")
    return json.dumps(data, indent=indent, default=str)


def format_ndjson(items: Iterable[Any]) -> str:
    """Serialize an iterable of records to newline-delimited JSON."""
    lines: list[str] = []
    for item in items:
        if hasattr(item, "model_dump"):
            item = item.model_dump(mode="json")
        lines.append(json.dumps(item, default=str))
    return "\n".join(lines)


def format_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    empty_text: str = "(empty)",
    gap: int = 2,
) -> str:
    """Render an ANSI-aware aligned terminal table."""
    if not rows:
        return _dim(empty_text)

    str_headers = [str(h) for h in headers]
    str_rows: list[list[str]] = []
    col_count = len(str_headers)
    widths = [_visible_len(h) for h in str_headers]

    for row in rows:
        rendered: list[str] = []
        for idx in range(col_count):
            cell = row[idx] if idx < len(row) else ""
            s = "-" if cell is None else str(cell)
            rendered.append(s)
            w = _visible_len(s)
            if w > widths[idx]:
                widths[idx] = w
        str_rows.append(rendered)

    sep = " " * gap

    def _pad(text: str, width: int) -> str:
        pad = width - _visible_len(text)
        return text + (" " * max(0, pad))

    header_line = sep.join(
        _bold(_pad(h, widths[i])) if i < col_count - 1 else _bold(h)
        for i, h in enumerate(str_headers)
    )
    divider_line = _dim(sep.join("-" * widths[i] for i in range(col_count)))

    lines = [header_line, divider_line]
    for row in str_rows:
        line = sep.join(
            _pad(row[i], widths[i]) if i < col_count - 1 else row[i]
            for i in range(col_count)
        )
        lines.append(line)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Generic fallback formatters (zero raw JSON in human output)
# ---------------------------------------------------------------------------


def _format_list_of_dicts(items: list[dict[str, Any]]) -> str:
    if not items:
        return _dim("(empty)")
    keys: list[str] = []
    seen: set[str] = set()
    for item in items:
        for k in item.keys():
            if k not in seen:
                seen.add(k)
                keys.append(k)
    headers = [k.replace("_", " ").upper() for k in keys[:8]]
    use_keys = keys[:8]
    rows: list[list[str]] = []
    for item in items:
        rows.append([_compact_kv(item.get(k), max_len=40) for k in use_keys])
    return format_table(headers, rows)


def _format_human_dict(data: dict[str, Any], indent: int = 0) -> list[str]:
    lines: list[str] = []
    prefix = "  " * indent
    for key, value in data.items():
        label = _cyan(key) if indent == 0 else str(key)
        if isinstance(value, dict):
            lines.append(f"{prefix}{label}:")
            if value:
                lines.extend(_format_human_dict(value, indent=indent + 1))
            else:
                lines.append(f"{prefix}  {_dim('(empty)')}")
        elif isinstance(value, list):
            if not value:
                lines.append(f"{prefix}{label}: {_dim('(none)')}")
            elif all(not isinstance(item, (dict, list)) for item in value):
                lines.append(
                    f"{prefix}{label}: {', '.join(_format_scalar(item) for item in value)}"
                )
            elif all(isinstance(item, dict) for item in value):
                lines.append(f"{prefix}{label}:")
                table = _format_list_of_dicts(value)
                for tline in table.splitlines():
                    lines.append(f"{prefix}  {tline}")
            else:
                lines.append(f"{prefix}{label}:")
                for item in value:
                    lines.append(f"{prefix}  - {_compact_kv(item, max_len=80)}")
        else:
            lines.append(f"{prefix}{label}: {_format_scalar(value)}")
    return lines


# ---------------------------------------------------------------------------
# Dedicated command formatters
# ---------------------------------------------------------------------------


def _extract_list(data: Any, *keys: str) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for k in keys:
            val = data.get(k)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []

