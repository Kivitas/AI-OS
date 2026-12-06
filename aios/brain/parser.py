# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Obsidian-compatible Markdown parser, serializer, slugifier, and heading-aware chunker."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Optional

_WIKILINK_RE = re.compile(r"(?<!!)\[\[([^\[\]\n]+?)\]\]")
_TAG_RE = re.compile(r"(?<![A-Za-z0-9_:/&])#([A-Za-z][A-Za-z0-9_/-]{0,63})")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_YAML_SPECIAL_RE = re.compile(r"[:#\[\]{},&*!|>'\"%@`]")

_PREFERRED_FM_ORDER = (
    "id",
    "title",
    "kind",
    "space",
    "slug",
    "tags",
    "aliases",
    "pinned",
    "links",
    "valid_from",
    "valid_to",
    "created_by",
    "created_at",
    "updated_at",
)


@dataclass(frozen=True)
class WikiLink:
    """Parsed Obsidian wikilink: ``[[target]]``, ``[[target|alias]]``, ``[[target#heading]]``."""

    target: str
    heading: Optional[str] = None
    alias: Optional[str] = None
    raw: str = ""


@dataclass(frozen=True)
class MarkdownChunk:
    """Heading-aware Markdown chunk for FTS5 and vector indexing."""

    index: int
    heading: str
    text: str
    text_hash: str


@dataclass
class ParsedNote:
    """Structured representation of a parsed Obsidian-compatible Markdown note."""

    title: str
    slug: str
    frontmatter: dict[str, Any] = field(default_factory=dict)
    body: str = ""
    wikilinks: list[WikiLink] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    body_hash: str = ""
    chunks: list[MarkdownChunk] = field(default_factory=list)


def normalize_newlines(text: str) -> str:
    """Normalize CRLF/CR line endings to LF."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def content_hash(text: str) -> str:
    """Return deterministic SHA-256 hex digest of normalized UTF-8 text."""
    return hashlib.sha256(normalize_newlines(text).encode("utf-8")).hexdigest()


def slugify(text: str, fallback: str = "note", max_length: int = 96) -> str:
    """Convert arbitrary text into a safe, deterministic lowercase ASCII filename slug."""
    raw = unicodedata.normalize("NFKD", (text or "").strip())
    ascii_text = raw.encode("ascii", "ignore").decode("ascii").lower()
    slug = _SLUG_NON_ALNUM_RE.sub("-", ascii_text).strip("-")
    if max_length > 0 and len(slug) > max_length:
        slug = slug[:max_length].rstrip("-")
    return slug or fallback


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


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return _strip_quotes(s)
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?[0-9]+", s):
        try:
            return int(s)
        except ValueError:
            return s
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", s):
        try:
            return float(s)
        except ValueError:
            return s
    return s


def _parse_inline_list(raw: str) -> list[Any]:
    inner = raw.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1].strip()
    if not inner:
        return []
    items: list[Any] = []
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
            token = "".join(buf).strip()
            if token:
                items.append(_parse_scalar(token))
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(_parse_scalar(tail))
    return items


def _parse_inline_dict(raw: str) -> dict[str, Any]:
    inner = raw.strip()
    if inner.startswith("{") and inner.endswith("}"):
        inner = inner[1:-1].strip()
    if not inner:
        return {}
    result: dict[str, Any] = {}
    for pair in _parse_inline_list(f"[{inner}]"):
        if isinstance(pair, str) and ":" in pair:
            k, _, v = pair.partition(":")
            key = _strip_quotes(k)
            if key:
                result[key] = _parse_scalar(v)
    return result


def _parse_yaml_lines(lines: list[str]) -> dict[str, Any]:
    """Pure-Python YAML subset parser for Obsidian front matter."""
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
        key = _strip_quotes(key_part)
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
            joined = " ".join(x.strip() for x in block_lines if x.strip()) if fold else "\n".join(block_lines)
            result[key] = joined.strip()
            continue

        # Inline list
        if val_raw.startswith("[") and val_raw.endswith("]"):
            result[key] = _parse_inline_list(val_raw)
            i += 1
            continue

        # Inline dict
        if val_raw.startswith("{") and val_raw.endswith("}"):
            result[key] = _parse_inline_dict(val_raw)
            i += 1
            continue

        # Empty value: could be block list, nested mapping, or empty
        if val_raw == "":
            i += 1
            list_items: list[Any] = []
            nested_map: dict[str, Any] = {}
            is_list = False
            is_map = False
            while i < n:
                nxt = lines[i]
                nxt_s = nxt.strip()
                if not nxt_s or nxt_s.startswith("#"):
                    i += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent == 0 and not nxt_s.startswith("- "):
                    break
                if nxt_s.startswith("- ") or nxt_s == "-":
                    is_list = True
                    item_raw = nxt_s[2:].strip() if nxt_s.startswith("- ") else ""
                    if item_raw.startswith("{") and item_raw.endswith("}"):
                        list_items.append(_parse_inline_dict(item_raw))
                    elif ":" in item_raw and not (item_raw.startswith(("'", '"')) and item_raw.endswith(("'", '"'))):
                        # Possible list-of-dicts item (e.g. "- dst: foo")
                        item_dict: dict[str, Any] = {}
                        k1, _, v1 = item_raw.partition(":")
                        item_dict[_strip_quotes(k1)] = _parse_scalar(v1)
                        item_indent = nxt_indent + 2
                        j = i + 1
                        while j < n:
                            sub = lines[j]
                            sub_s = sub.strip()
                            if not sub_s:
                                j += 1
                                continue
                            sub_indent = len(sub) - len(sub.lstrip(" "))
                            if sub_indent >= item_indent and ":" in sub_s and not sub_s.startswith("- "):
                                sk, _, sv = sub_s.partition(":")
                                item_dict[_strip_quotes(sk)] = _parse_scalar(sv)
                                j += 1
                            else:
                                break
                        list_items.append(item_dict)
                        i = j
                        continue
                    else:
                        list_items.append(_parse_scalar(item_raw))
                    i += 1
                elif ":" in nxt_s and nxt_indent > 0:
                    is_map = True
                    nk, _, nv = nxt_s.partition(":")
                    nkey = _strip_quotes(nk)
                    nval = nv.strip()
                    if nval.startswith("[") and nval.endswith("]"):
                        nested_map[nkey] = _parse_inline_list(nval)
                    else:
                        nested_map[nkey] = _parse_scalar(nval)
                    i += 1
                else:
                    break
            if is_list:
                result[key] = list_items
            elif is_map:
                result[key] = nested_map
            else:
                result[key] = None
            continue

        result[key] = _parse_scalar(val_raw)
        i += 1

    return result


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Split and parse YAML front matter from a Markdown document.

    Returns ``(frontmatter_dict, body_text)``.
    """
    normalized = normalize_newlines(text)
    if not normalized.startswith("---\n") and normalized != "---":
        return {}, normalized

    lines = normalized.split("\n")
    end_idx: Optional[int] = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() in ("---", "..."):
            end_idx = idx
            break

    if end_idx is None:
        return {}, normalized

    fm_lines = lines[1:end_idx]
    body_lines = lines[end_idx + 1 :]
    body = "\n".join(body_lines)
    if body.startswith("\n"):
        body = body[1:]
    return _parse_yaml_lines(fm_lines), body


def _format_yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    s = str(value)
    if s == "":
        return '""'
    low = s.lower()
    needs_quote = (
        s != s.strip()
        or "\n" in s
        or low in ("true", "false", "null", "~", "yes", "no")
        or bool(_YAML_SPECIAL_RE.search(s))
        or bool(re.fullmatch(r"-?[0-9]+(\.[0-9]+)?", s))
        or s.startswith("-")
    )
    if needs_quote:
        escaped = (
            s.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
            .replace("\t", "\\t")
        )
        return f'"{escaped}"'
    return s


def serialize_frontmatter(frontmatter: dict[str, Any]) -> str:
    """Serialize a dictionary into clean Obsidian-compatible YAML front matter."""
    if not frontmatter:
        return ""

    ordered_keys: list[str] = [k for k in _PREFERRED_FM_ORDER if k in frontmatter]
    remaining = sorted(k for k in frontmatter.keys() if k not in ordered_keys)
    all_keys = ordered_keys + remaining

    lines: list[str] = ["---"]
    for key in all_keys:
        val = frontmatter[key]
        if isinstance(val, list):
            if not val:
                lines.append(f"{key}: []")
            elif all(isinstance(item, dict) for item in val):
                lines.append(f"{key}:")
                for item in val:
                    first = True
                    for dk, dv in sorted(item.items()):
                        prefix = "  - " if first else "    "
                        lines.append(f"{prefix}{dk}: {_format_yaml_scalar(dv)}")
                        first = False
            else:
                lines.append(f"{key}:")
                for item in val:
                    lines.append(f"  - {_format_yaml_scalar(item)}")
        elif isinstance(val, dict):
            if not val:
                lines.append(f"{key}: {{}}")
            else:
                lines.append(f"{key}:")
                for dk, dv in sorted(val.items()):
                    if isinstance(dv, list):
                        rendered = "[" + ", ".join(_format_yaml_scalar(x) for x in dv) + "]"
                        lines.append(f"  {dk}: {rendered}")
                    else:
                        lines.append(f"  {dk}: {_format_yaml_scalar(dv)}")
        else:
            lines.append(f"{key}: {_format_yaml_scalar(val)}")
    lines.append("---")
    return "\n".join(lines)


def serialize_note(frontmatter: dict[str, Any], body: str) -> str:
    """Serialize front matter and Markdown body into an Obsidian-compatible ``.md`` string."""
    clean_body = normalize_newlines(body).strip("\n")
    fm_block = serialize_frontmatter(frontmatter)
    if fm_block:
        if clean_body:
            return f"{fm_block}\n\n{clean_body}\n"
        return f"{fm_block}\n"
    if clean_body:
        return f"{clean_body}\n"
    return ""


def strip_code_blocks(text: str) -> str:
    """Remove fenced code blocks and inline code spans while preserving line structure."""
    lines = normalize_newlines(text).split("\n")
    out: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in lines:
        m = _FENCE_RE.match(line)
        if m:
            marker = m.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                out.append("")
                continue
            if marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
                out.append("")
                continue
        if in_fence:
            out.append("")
        else:
            out.append(_INLINE_CODE_RE.sub("", line))
    return "\n".join(out)


def extract_wikilinks(body: str) -> list[WikiLink]:
    """Extract ``[[target]]``, ``[[target|alias]]``, and ``[[target#heading]]`` links outside code blocks."""
    cleaned = strip_code_blocks(body)
    links: list[WikiLink] = []
    for match in _WIKILINK_RE.finditer(cleaned):
        raw_inner = match.group(1).strip()
        if not raw_inner:
            continue
        alias: Optional[str] = None
        target_part = raw_inner
        if "|" in raw_inner:
            target_part, alias_part = raw_inner.split("|", 1)
            alias = alias_part.strip() or None
        heading: Optional[str] = None
        if "#" in target_part:
            target_part, heading_part = target_part.split("#", 1)
            heading = heading_part.strip() or None
        target = target_part.strip()
        if not target:
            continue
        links.append(
            WikiLink(
                target=target,
                heading=heading,
                alias=alias,
                raw=match.group(0),
            )
        )
    return links


def extract_tags(body: str, frontmatter: Optional[dict[str, Any]] = None) -> list[str]:
    """Extract deduplicated lowercase tags from front matter and body (ignoring code blocks)."""
    tags: list[str] = []
    seen: set[str] = set()

    def _add(raw_tag: Any) -> None:
        if raw_tag is None:
            return
        t = str(raw_tag).strip().lstrip("#").strip().lower()
        if t and t not in seen:
            seen.add(t)
            tags.append(t)

    if frontmatter:
        for fm_key in ("tags", "tag"):
            fm_val = frontmatter.get(fm_key)
            if isinstance(fm_val, list):
                for item in fm_val:
                    _add(item)
            elif isinstance(fm_val, str):
                for part in re.split(r"[,\s]+", fm_val):
                    _add(part)

    cleaned = strip_code_blocks(body)
    for match in _TAG_RE.finditer(cleaned):
        _add(match.group(1))

    return tags


def extract_title(
    frontmatter: dict[str, Any],
    body: str,
    filename_stem: Optional[str] = None,
) -> str:
    """Extract note title from front matter ``title``, first ``# Heading``, or filename stem."""
    fm_title = frontmatter.get("title")
    if isinstance(fm_title, str) and fm_title.strip():
        return fm_title.strip()

    cleaned = strip_code_blocks(body)
    for line in cleaned.split("\n"):
        m = _HEADING_RE.match(line)
        if m and len(m.group(1)) == 1:
            heading_text = m.group(2).strip()
            if heading_text:
                return heading_text

    if filename_stem and filename_stem.strip():
        return filename_stem.strip()
    return "Untitled"


def chunk_markdown(
    body: str,
    title: str = "",
    max_chunk_chars: int = 1200,
    overlap_chars: int = 120,
) -> list[MarkdownChunk]:
    """Split Markdown body into heading-aware chunks suitable for FTS5 + vector retrieval."""
    normalized = normalize_newlines(body).strip()
    if not normalized:
        if title:
            return [
                MarkdownChunk(
                    index=0,
                    heading=title,
                    text=title,
                    text_hash=content_hash(title),
                )
            ]
        return []

    lines = normalized.split("\n")
    sections: list[tuple[str, list[str]]] = []
    current_heading = title or "Document"
    current_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in lines:
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
            current_lines.append(line)
            continue

        if not in_fence:
            hm = _HEADING_RE.match(line)
            if hm:
                if any(x.strip() for x in current_lines):
                    sections.append((current_heading, current_lines))
                current_heading = hm.group(2).strip() or current_heading
                current_lines = [line]
                continue
        current_lines.append(line)

    if any(x.strip() for x in current_lines):
        sections.append((current_heading, current_lines))

    chunks: list[MarkdownChunk] = []
    max_chars = max(200, int(max_chunk_chars))
    overlap = max(0, min(int(overlap_chars), max_chars // 3))

    for heading, sec_lines in sections:
        sec_text = "\n".join(sec_lines).strip()
        if not sec_text:
            continue
        if len(sec_text) <= max_chars:
            chunks.append(
                MarkdownChunk(
                    index=len(chunks),
                    heading=heading,
                    text=sec_text,
                    text_hash=content_hash(f"{heading}\n{sec_text}"),
                )
            )
            continue

        # Split long sections on paragraph boundaries, then hard-slice with overlap if needed
        paragraphs = [p.strip() for p in re.split(r"\n{2,}", sec_text) if p.strip()]
        buf: list[str] = []
        buf_len = 0

        def _flush() -> None:
            nonlocal buf, buf_len
            if not buf:
                return
            joined = "\n\n".join(buf).strip()
            if joined:
                chunks.append(
                    MarkdownChunk(
                        index=len(chunks),
                        heading=heading,
                        text=joined,
                        text_hash=content_hash(f"{heading}\n{joined}"),
                    )
                )
            buf = []
            buf_len = 0

        for para in paragraphs:
            if len(para) > max_chars:
                _flush()
                start = 0
                step = max(1, max_chars - overlap)
                while start < len(para):
                    piece = para[start : start + max_chars].strip()
                    if piece:
                        chunks.append(
                            MarkdownChunk(
                                index=len(chunks),
                                heading=heading,
                                text=piece,
                                text_hash=content_hash(f"{heading}\n{piece}"),
                            )
                        )
                    start += step
                continue

            if buf and (buf_len + len(para) + 2) > max_chars:
                _flush()
            buf.append(para)
            buf_len += len(para) + 2

        _flush()

    return chunks


def parse_markdown(
    text: str,
    filename_stem: Optional[str] = None,
    max_chunk_chars: int = 1200,
) -> ParsedNote:
    """Parse an Obsidian-compatible Markdown document into a ``ParsedNote``."""
    frontmatter, body = parse_frontmatter(text)
    title = extract_title(frontmatter, body, filename_stem=filename_stem)
    fm_slug = frontmatter.get("slug")
    if isinstance(fm_slug, str) and fm_slug.strip():
        slug = slugify(fm_slug.strip())
    elif filename_stem and filename_stem.strip():
        slug = slugify(filename_stem.strip())
    else:
        slug = slugify(title)
    wikilinks = extract_wikilinks(body)
    tags = extract_tags(body, frontmatter=frontmatter)
    b_hash = content_hash(body)
    chunks = chunk_markdown(body, title=title, max_chunk_chars=max_chunk_chars)
    return ParsedNote(
        title=title,
        slug=slug,
        frontmatter=frontmatter,
        body=body,
        wikilinks=wikilinks,
        tags=tags,
        body_hash=b_hash,
        chunks=chunks,
    )
