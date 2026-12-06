"""Stdlib-only SKILL.md frontmatter parser supporting Hermes/OpenClaw/Claude skill folders."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from aios.core.errors import UsageError

MAX_SKILL_MD_BYTES = 512 * 1024


@dataclass
class ParsedSkill:
    """Structured representation of a parsed SKILL.md package."""

    name: str
    description: str
    body: str
    version: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    requires: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)
    scripts: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


def _strip_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        inner = s[1:-1]
        if s[0] == '"':
            inner = (
                inner.replace('\\"', '"')
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\\\", "\\")
            )
        else:
            inner = inner.replace("''", "'")
        return inner
    return s


def _parse_inline_list(raw: str) -> list[str]:
    inner = raw.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    in_quote: Optional[str] = None
    escape = False
    for ch in inner:
        if escape:
            buf.append(ch)
            escape = False
            continue
        if in_quote == '"' and ch == "\\":
            buf.append(ch)
            escape = True
            continue
        if in_quote:
            buf.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
            continue
        if ch == ",":
            item = _strip_quotes("".join(buf))
            if item:
                items.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = _strip_quotes("".join(buf))
    if tail:
        items.append(tail)
    return items


def _parse_frontmatter(lines: list[str]) -> dict[str, Any]:
    """Parse simple YAML-like frontmatter using stdlib only.

    Handles scalar key/values, quoted strings, inline lists, block lists,
    block scalars (``|`` / ``>``), and shallow nested mappings (e.g. ``metadata:``).
    """
    result: dict[str, Any] = {}
    i = 0
    n = len(lines)
    while i < n:
        raw_line = lines[i]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent > 0 or ":" not in raw_line:
            i += 1
            continue
        key_part, _, val_part = raw_line.partition(":")
        key = key_part.strip().lower()
        val_raw = val_part.strip()
        if not key:
            i += 1
            continue

        # Block scalar (| or >)
        if val_raw in ("|", ">", "|-", ">-", "|+", ">+"):
            fold = val_raw.startswith(">")
            block_lines: list[str] = []
            i += 1
            block_indent: Optional[int] = None
            while i < n:
                nxt = lines[i]
                if not nxt.strip():
                    block_lines.append("")
                    i += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent == 0:
                    break
                if block_indent is None:
                    block_indent = nxt_indent
                block_lines.append(nxt[min(block_indent, nxt_indent) :])
                i += 1
            text = (" ".join(l.strip() for l in block_lines) if fold else "\n".join(block_lines)).strip()
            result[key] = text
            continue

        # Empty value -> look ahead for indented list or nested mapping
        if val_raw == "":
            i += 1
            list_items: list[str] = []
            nested_map: dict[str, Any] = {}
            while i < n:
                nxt = lines[i]
                nxt_stripped = nxt.strip()
                if not nxt_stripped or nxt_stripped.startswith("#"):
                    i += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent == 0:
                    break
                if nxt_stripped.startswith("- "):
                    item = _strip_quotes(nxt_stripped[2:])
                    if item:
                        list_items.append(item)
                elif ":" in nxt_stripped:
                    nk, _, nv = nxt_stripped.partition(":")
                    nk_clean = nk.strip().lower()
                    nv_clean = nv.strip()
                    if nv_clean.startswith("[") and nv_clean.endswith("]"):
                        nested_map[nk_clean] = _parse_inline_list(nv_clean)
                    else:
                        nested_map[nk_clean] = _strip_quotes(nv_clean)
                i += 1
            if list_items:
                result[key] = list_items
            elif nested_map:
                result[key] = nested_map
            else:
                result[key] = ""
            continue

        # Inline list
        if val_raw.startswith("[") and val_raw.endswith("]"):
            result[key] = _parse_inline_list(val_raw)
            i += 1
            continue

        # Plain scalar (strip trailing inline comment only when unquoted)
        if val_raw[0] not in ("'", '"') and " #" in val_raw:
            val_raw = val_raw.split(" #", 1)[0].strip()
        result[key] = _strip_quotes(val_raw)
        i += 1
    return result


def _coerce_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        out: list[str] = []
        seen: set[str] = set()
        for item in value:
            s = str(item).strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        return out
    if isinstance(value, dict):
        out = []
        seen = set()
        for k, v in value.items():
            if isinstance(v, list):
                for item in v:
                    s = str(item).strip()
                    if s and s not in seen:
                        seen.add(s)
                        out.append(s)
            elif v:
                s = f"{k}:{v}" if str(v).lower() not in ("true", "1") else str(k)
                if s not in seen:
                    seen.add(s)
                    out.append(s)
        return out
    raw = str(value).strip()
    if not raw:
        return []
    if "," in raw:
        return _coerce_str_list([p.strip() for p in raw.split(",")])
    return [raw]


def _first_body_summary(body: str) -> str:
    for line in body.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        return s[:240]
    return ""


def parse_skill_md(text: str, fallback_name: Optional[str] = None) -> ParsedSkill:
    """Parse a ``SKILL.md`` document into a :class:`ParsedSkill`."""
    if not isinstance(text, str):
        raise UsageError("SKILL.md content must be a string.")
    normalized = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")

    meta: dict[str, Any] = {}
    body = normalized.strip()
    if lines and lines[0].strip() == "---":
        end_idx: Optional[int] = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() in ("---", "..."):
                end_idx = idx
                break
        if end_idx is not None:
            meta = _parse_frontmatter(lines[1:end_idx])
            body = "\n".join(lines[end_idx + 1 :]).strip()

    nested_meta = meta.get("metadata") if isinstance(meta.get("metadata"), dict) else {}

    raw_name = meta.get("name") or nested_meta.get("name") or fallback_name or ""
    name = str(raw_name).strip()
    if not name:
        raise UsageError("SKILL.md is missing required 'name' field in frontmatter.")

    raw_desc = meta.get("description") or nested_meta.get("description") or ""
    description = str(raw_desc).strip() or _first_body_summary(body) or f"Skill '{name}'"

    raw_version = meta.get("version") or nested_meta.get("version")
    version = str(raw_version).strip() if raw_version not in (None, "") else None

    tags = _coerce_str_list(meta.get("tags") or nested_meta.get("tags"))
    requires = _coerce_str_list(meta.get("requires") or nested_meta.get("requires"))

    known = {"name", "description", "version", "tags", "requires"}
    extra = {k: v for k, v in meta.items() if k not in known}

    return ParsedSkill(
        name=name,
        description=description,
        body=body,
        version=version,
        tags=tags,
        requires=requires,
        extra=extra,
    )


def _list_subdir_files(root: Path, subdir_name: str) -> list[str]:
    sub = root / subdir_name
    if not sub.is_dir() or sub.is_symlink():
        return []
    found: list[str] = []
    for item in sorted(sub.rglob("*")):
        if item.is_symlink() or not item.is_file():
            continue
        try:
            rel = item.relative_to(root).as_posix()
        except ValueError:
            continue
        found.append(rel)
    return found


def find_skill_md(skill_dir: Path) -> Path:
    """Locate ``SKILL.md`` (or case-insensitive ``skill.md``) inside ``skill_dir``."""
    primary = skill_dir / "SKILL.md"
    if primary.is_file() and not primary.is_symlink():
        return primary
    for entry in sorted(skill_dir.iterdir()):
        if entry.name.lower() == "skill.md" and entry.is_file() and not entry.is_symlink():
            return entry
    raise UsageError(
        f"Skill directory '{skill_dir}' does not contain a SKILL.md file.",
        details={"path": str(skill_dir)},
    )


def parse_skill_dir(skill_dir: Path, fallback_name: Optional[str] = None) -> ParsedSkill:
    """Parse a Hermes/OpenClaw/Claude-style skill folder (``SKILL.md`` + optional ``scripts/``, ``references/``)."""
    root = Path(skill_dir)
    if not root.is_dir():
        raise UsageError(f"Skill path is not a directory: {root}", details={"path": str(root)})
    skill_md = find_skill_md(root)
    size = skill_md.stat().st_size
    if size > MAX_SKILL_MD_BYTES:
        raise UsageError(
            f"SKILL.md exceeds maximum allowed size ({MAX_SKILL_MD_BYTES} bytes).",
            details={"path": str(skill_md), "size": size},
        )
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    parsed = parse_skill_md(text, fallback_name=fallback_name or root.name)
    parsed.scripts = _list_subdir_files(root, "scripts")
    parsed.references = _list_subdir_files(root, "references")
    return parsed
