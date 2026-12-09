# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""AIOS Brain Librarian: incremental event-to-knowledge-graph extractor with provenance & conflict tracking."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Callable, Optional, TYPE_CHECKING
from urllib.parse import urlparse

from aios.brain.parser import parse_markdown, slugify
from aios.brain.vault import validate_space
from aios.core.errors import NotFoundError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.fs_sandbox import safe_resolve_within

if TYPE_CHECKING:
    from aios.brain.manager import BrainManager

_LIBRARIAN_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS brain_librarian_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

_IGNORED_EVENT_PREFIXES = ("note.", "edge.", "librarian.")

_URL_RE = re.compile(r"https?://[^\s<>\"'\)\],;]+")
_FILE_PATH_RE = re.compile(
    r"(?:(?<![\w/:])(?:/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)+)|"
    r"(?<![\w/:])(?:\./|\.\./)?(?:[a-zA-Z0-9_.-]+/)+[a-zA-Z0-9_.-]+\.[a-zA-Z0-9]{1,10})"
)
_WIKILINK_RE = re.compile(r"\[\[([^\]|#]+)")

# Explicit key: value or key = value on a line (or bulleted line)
_KV_LINE_RE = re.compile(
    r"^\s*(?:[-*•]\s+)?([A-Za-z][A-Za-z0-9 _.-]{1,48}?)\s*(?::|=)\s+(.+?)\s*$"
)

# Inline "key: value" inside prose when prefixed by markers like "Note:", "Fact:", "Config:", "Remember:"
_INLINE_FACT_PREFIX_RE = re.compile(
    r"(?i)\b(?:fact|note|remember|config|setting|critical(?:\s+fact)?)\s*:\s*([A-Za-z][A-Za-z0-9 _.-]{1,48}?)\s*(?::|=|is)\s+([^.\n;]+)"
)

_DECISION_LINE_RE = re.compile(
    r"(?i)^\s*(?:[-*•]\s+)?(?:decision|decided|agreed|chosen|selected|resolution)\s*[:\-]\s*(.+)$"
)
_DECISION_PROSE_RE = re.compile(
    r"(?i)\b(?:we\s+decided\s+to|decision\s+made\s+to|agreed\s+to|we\s+will\s+use)\s+([^.\n]+)"
)

_SUPERSEDE_KEYWORDS = (
    "updated",
    "update",
    "changed",
    "change",
    "replaced",
    "replace",
    "migrated",
    "migrate",
    "switched",
    "switch",
    "supersedes",
    "supersede",
    "override",
    "overridden",
    "moved to",
    "now ",
    "new ",
)

_NON_FACT_KEYS = {
    "http",
    "https",
    "ftp",
    "mailto",
    "file",
    "ws",
    "wss",
    "aios",
    "decision",
    "decided",
    "agreed",
    "chosen",
    "selected",
    "resolution",
    "role",
    "error",
    "warning",
    "info",
    "debug",
    "note",
    "fact",
    "remember",
    "todo",
    "fixme",
    "example",
    "question",
    "answer",
}

ExtractCallback = Callable[[dict[str, Any]], Optional[list[dict[str, Any]]]]


_LEADING_KEY_VERB_RE = re.compile(
    r"(?i)^(?:updated|update|changed|change|new|set|override|overridden|replaced|replace|migrated|migrate|switched|switch)\s+"
)
_NOISY_STEP_KEY_RE = re.compile(r"(?i)^(?:step|turn|iteration|round|msg|message)\s*\d+$")


def _normalize_fact_key(raw_key: str) -> str:
    stripped = _LEADING_KEY_VERB_RE.sub("", raw_key.strip()).strip()
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", stripped.lower()).strip("_")
    return cleaned


def _extract_event_text(event: dict[str, Any]) -> str:
    payload = event.get("payload")
    if not isinstance(payload, dict):
        return str(payload or "")
    parts: list[str] = []
    for field in ("content", "text", "message", "summary", "body", "value"):
        val = payload.get(field)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())
    if not parts:
        try:
            parts.append(json.dumps(payload, default=str))
        except Exception:
            parts.append(str(payload))
    return "\n".join(parts)


def deterministic_extract(event: dict[str, Any]) -> list[dict[str, Any]]:
    """Zero-network rule-based extractor for facts, decisions, file paths, URLs, and entities."""
    text = _extract_event_text(event)
    if not text.strip():
        return []

    urls = sorted(set(_URL_RE.findall(text)))
    # Strip URLs before scanning file paths so URL paths aren't misidentified as local files
    text_no_urls = _URL_RE.sub(" ", text)
    file_paths = sorted(set(_FILE_PATH_RE.findall(text_no_urls)))
    wikilinks = [m.strip() for m in _WIKILINK_RE.findall(text) if m.strip()]

    entity_links: list[str] = []
    seen_ent: set[str] = set()
    for wl in wikilinks:
        if wl not in seen_ent:
            seen_ent.add(wl)
            entity_links.append(wl)
    for fp in file_paths[:10]:
        slug = f"file-{slugify(fp)}"
        if slug not in seen_ent:
            seen_ent.add(slug)
            entity_links.append(slug)
    for u in urls[:10]:
        host = urlparse(u).netloc or u
        slug = f"url-{slugify(host)}"
        if slug not in seen_ent:
            seen_ent.add(slug)
            entity_links.append(slug)

    items: list[dict[str, Any]] = []
    seen_facts: set[tuple[str, str]] = set()
    seen_decisions: set[str] = set()

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        # 1. Explicit decision lines
        dm = _DECISION_LINE_RE.match(stripped)
        if dm:
            dec_text = dm.group(1).strip()
            if dec_text and dec_text.lower() not in seen_decisions:
                seen_decisions.add(dec_text.lower())
                items.append(
                    {
                        "kind": "decision",
                        "title": f"Decision: {dec_text[:72]}",
                        "summary": dec_text,
                        "entities": list(entity_links),
                        "file_paths": file_paths,
                        "urls": urls,
                    }
                )
            continue

        # 2. Inline "Remember/Fact/Critical: key is/: value"
        for im in _INLINE_FACT_PREFIX_RE.finditer(stripped):
            raw_k = im.group(1).strip()
            raw_v = im.group(2).strip().rstrip(".,;")
            norm_k = _normalize_fact_key(raw_k)
            if norm_k and norm_k not in _NON_FACT_KEYS and raw_v:
                pair = (norm_k, raw_v)
                if pair not in seen_facts:
                    seen_facts.add(pair)
                    items.append(
                        {
                            "kind": "fact",
                            "fact_key": norm_k,
                            "display_key": raw_k,
                            "fact_value": raw_v,
                            "entities": list(entity_links),
                            "file_paths": file_paths,
                            "urls": urls,
                        }
                    )

        # 3. Explicit key: value or key = value lines
        km = _KV_LINE_RE.match(stripped)
        if km:
            raw_k = km.group(1).strip()
            raw_v = km.group(2).strip()
            norm_k = _normalize_fact_key(raw_k)
            # Guard against timestamps, step prefixes, JSON fragments, or prose sentences with colons
            if (
                norm_k
                and norm_k not in _NON_FACT_KEYS
                and not _NOISY_STEP_KEY_RE.match(raw_k)
                and len(raw_k.split()) <= 4
                and not raw_k[0].isdigit()
                and raw_v
                and not raw_v.startswith("{")
                and not raw_v.startswith("[")
            ):
                pair = (norm_k, raw_v)
                if pair not in seen_facts:
                    seen_facts.add(pair)
                    display_k = _LEADING_KEY_VERB_RE.sub("", raw_k).strip() or raw_k
                    items.append(
                        {
                            "kind": "fact",
                            "fact_key": norm_k,
                            "display_key": display_k,
                            "fact_value": raw_v,
                            "entities": list(entity_links),
                            "file_paths": file_paths,
                            "urls": urls,
                        }
                    )

    # 4. Prose decision statements
    for pm in _DECISION_PROSE_RE.finditer(text):
        dec_text = pm.group(1).strip().rstrip(".,;")
        if dec_text and dec_text.lower() not in seen_decisions:
            seen_decisions.add(dec_text.lower())
            items.append(
                {
                    "kind": "decision",
                    "title": f"Decision: {dec_text[:72]}",
                    "summary": dec_text,
                    "entities": list(entity_links),
                    "file_paths": file_paths,
                    "urls": urls,
                }
            )

    # 5. If no facts/decisions were found, still capture standalone file/URL references if present
    if not items and (file_paths or urls):
        items.append(
            {
                "kind": "reference",
                "title": f"References from {event.get('event_id', 'event')}",
                "summary": text[:300].strip(),
                "entities": list(entity_links),
                "file_paths": file_paths,
                "urls": urls,
            }
        )

    return items


class BrainLibrarian:
    """Converts raw ``brain_events`` into structured Markdown notes, wikilinks, and provenance edges.

    Supports two extraction modes:
    - Optional LLM callback (``extract_fn``) for semantic extraction.
    - Deterministic zero-network rule-based fallback extractor.

    Tracks a persistent ``last_event_seq`` high-water mark so repeated ``run_pass()``
    calls are incremental and idempotent.
    """

    def __init__(
        self,
        brain: BrainManager,
        extract_fn: Optional[ExtractCallback] = None,
    ) -> None:
        self.brain = brain
        self.extract_fn = extract_fn
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self.brain.store.transaction(immediate=True):
            self.brain.store.execute(_LIBRARIAN_SCHEMA_SQL)

    @staticmethod
    def _hwm_key(space: Optional[str] = None) -> str:
        if space is not None and space.strip():
            return f"last_event_seq:{space.strip()}"
        return "last_event_seq:__all__"

    def get_last_event_seq(self, space: Optional[str] = None) -> int:
        key = self._hwm_key(space)
        row = self.brain.store.fetchone(
            "SELECT value FROM brain_librarian_state WHERE key = ?",
            (key,),
        )
        if row is None and space is None:
            row = self.brain.store.fetchone(
                "SELECT value FROM brain_librarian_state WHERE key = 'last_event_seq'"
            )
        if row is None:
            return 0
        try:
            return int(row["value"])
        except (TypeError, ValueError):
            return 0

    @property
    def last_event_seq(self) -> int:
        return self.get_last_event_seq(space=None)

    def _set_last_event_seq(self, seq: int, space: Optional[str] = None) -> None:
        key = self._hwm_key(space)
        now_iso = utc_now_iso()
        with self.brain.store.transaction(immediate=True):
            self.brain.store.execute(
                """
                INSERT INTO brain_librarian_state (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (key, str(int(seq)), now_iso),
            )

    def _set_edge_provenance(self, edge_id: str, provenance_event_id: str) -> None:
        with self.brain._lock:
            with self.brain.store.transaction(immediate=True):
                self.brain.store.execute(
                    "UPDATE brain_edges SET provenance_event_id = ? WHERE edge_id = ?",
                    (provenance_event_id, edge_id),
                )

    def _link_with_provenance(
        self,
        src: str,
        dst: str,
        rel: str,
        provenance_event_id: str,
        agent_id: str = "root",
        weight: float = 1.0,
    ) -> dict[str, Any]:
        edge = self.brain.link_nodes(
            src=src,
            dst=dst,
            rel=rel,
            weight=weight,
            agent_id=agent_id,
        )
        self._set_edge_provenance(edge["edge_id"], provenance_event_id)
        edge["provenance_event_id"] = provenance_event_id
        return edge

    def _ensure_source_note(
        self,
        event: dict[str, Any],
        agent_id: str,
    ) -> str:
        space = str(event["space"])
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        run_id = payload.get("run_id")
        if run_id:
            source_slug = slugify(f"source-run-{run_id}")
            title = f"Run Source: {run_id}"
        else:
            source_slug = slugify(f"source-{event['event_id']}")
            title = f"Event Source: {event['event_id']}"

        node_id = f"{space}/{source_slug}"
        existing = self.brain.store.fetchone(
            "SELECT node_id FROM brain_nodes WHERE node_id = ?",
            (node_id,),
        )
        if existing is not None:
            return node_id

        body = (
            f"# {title}\n\n"
            f"Raw lossless event stream anchor.\n"
            f"- Space: `{space}`\n"
            f"- First Event ID: `{event['event_id']}` (seq={event['seq']})\n"
        )
        self.brain.write_note(
            title=title,
            body=body,
            space=space,
            kind="event_source",
            slug=source_slug,
            tags=["librarian", "source"],
            props={
                "provenance_event_id": event["event_id"],
                "source_event_seq": event["seq"],
                "run_id": str(run_id) if run_id else None,
            },
            agent_id=agent_id,
        )
        return node_id

    def _find_existing_fact_nodes(self, space: str, fact_key: str) -> list[dict[str, Any]]:
        rows = self.brain.store.fetchall(
            """
            SELECT node_id, title, slug, props_json, created_at, updated_at
            FROM brain_nodes
            WHERE space = ? AND kind = 'fact'
            ORDER BY created_at ASC
            """,
            (space,),
        )
        matches: list[dict[str, Any]] = []
        for r in rows:
            try:
                props = json.loads(r["props_json"] or "{}")
            except ValueError:
                props = {}
            if str(props.get("fact_key") or "") == fact_key:
                matches.append(
                    {
                        "node_id": str(r["node_id"]),
                        "title": str(r["title"]),
                        "slug": str(r["slug"]),
                        "fact_value": str(props.get("fact_value") or ""),
                        "props": props,
                    }
                )
        return matches

    @staticmethod
    def _classify_conflict_rel(event_text: str) -> str:
        lower = (event_text or "").lower()
        for kw in _SUPERSEDE_KEYWORDS:
            if kw in lower:
                return "supersedes"
        return "contradicts"

    def _format_links_section(
        self,
        entities: list[str],
        file_paths: list[str],
        urls: list[str],
        source_node_id: str,
    ) -> str:
        lines: list[str] = ["## Links & Provenance"]
        lines.append(f"- Source: [[{source_node_id}]]")
        if entities:
            wl_str = ", ".join(f"[[{e}]]" for e in entities[:12])
            lines.append(f"- Entities: {wl_str}")
        if file_paths:
            lines.append("- Files: " + ", ".join(f"`{fp}`" for fp in file_paths[:10]))
        if urls:
            lines.append("- URLs: " + ", ".join(urls[:10]))
        return "\n".join(lines)

    def _extract_items(self, event: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
        if self.extract_fn is not None:
            try:
                res = self.extract_fn(event)
                if isinstance(res, list):
                    return res, "llm"
            except Exception:
                pass
        return deterministic_extract(event), "rule_based"

    def run_pass(
        self,
        limit: int = 200,
        space: Optional[str] = None,
    ) -> dict[str, Any]:
        """Process new raw events since ``last_event_seq`` into Brain notes and provenance edges."""
        eff_space_filter = space.strip() if isinstance(space, str) and space.strip() else None
        hwm = self.get_last_event_seq(space=eff_space_filter)
        conditions = [
            "seq > ?",
            "kind NOT LIKE 'note.%'",
            "kind NOT LIKE 'edge.%'",
            "kind NOT LIKE 'librarian.%'",
        ]
        params: list[Any] = [hwm]
        if eff_space_filter is not None:
            conditions.append("space = ?")
            params.append(eff_space_filter)

        rows = self.brain.store.fetchall(
            f"""
            SELECT event_id, seq, agent_id, kind, space, payload_json, created_at
            FROM brain_events
            WHERE {' AND '.join(conditions)}
            ORDER BY seq ASC
            LIMIT ?
            """,
            [*params, max(1, int(limit))],
        )

        processed_events = 0
        skipped_unauthorized = 0
        notes_created = 0
        edges_created = 0
        conflicts_detected = 0
        max_seq = hwm
        used_mode = "llm" if self.extract_fn is not None else "rule_based"

        for row in rows:
            seq = int(row["seq"])
            if seq > max_seq:
                max_seq = seq
            ev_kind = str(row["kind"])
            if any(ev_kind.startswith(prefix) for prefix in _IGNORED_EVENT_PREFIXES):
                continue

            try:
                payload = json.loads(row["payload_json"] or "{}")
            except ValueError:
                payload = {}

            ev_space = str(row["space"])
            ev_agent = str(row["agent_id"])
            if not self.brain.can_access(ev_space, ev_agent, required="write"):
                skipped_unauthorized += 1
                continue

            event: dict[str, Any] = {
                "event_id": str(row["event_id"]),
                "seq": seq,
                "agent_id": ev_agent,
                "kind": ev_kind,
                "space": ev_space,
                "payload": payload,
                "created_at": str(row["created_at"]),
            }
            processed_events += 1

            items, mode_for_event = self._extract_items(event)
            used_mode = mode_for_event
            if not items:
                continue

            ev_id = event["event_id"]
            ev_text = _extract_event_text(event)
            write_agent = ev_agent
            is_tool_event = (
                ev_kind == "turn.tool"
                or ev_kind.startswith("turn.tool.")
                or (isinstance(payload, dict) and str(payload.get("role") or "").lower() == "tool")
            )
            trust_props: dict[str, Any] = (
                {"tainted": True, "source_trust": "untrusted"} if is_tool_event else {}
            )
            trust_tags: list[str] = ["untrusted", "tainted"] if is_tool_event else []

            source_node_id = self._ensure_source_note(event, agent_id=write_agent)

            for idx, item in enumerate(items):
                kind = str(item.get("kind") or "note").strip().lower()
                entities = [str(e) for e in (item.get("entities") or []) if str(e).strip()]
                file_paths = [str(f) for f in (item.get("file_paths") or []) if str(f).strip()]
                urls = [str(u) for u in (item.get("urls") or []) if str(u).strip()]
                links_md = self._format_links_section(entities, file_paths, urls, source_node_id)

                if kind == "fact" and item.get("fact_key") and item.get("fact_value"):
                    fact_key = _normalize_fact_key(str(item["fact_key"]))
                    display_key = str(item.get("display_key") or fact_key)
                    fact_val = str(item["fact_value"]).strip()

                    existing_facts = self._find_existing_fact_nodes(ev_space, fact_key)
                    # Idempotency: if identical value already recorded, skip duplicate creation
                    if any(ef["fact_value"].strip().lower() == fact_val.lower() for ef in existing_facts):
                        continue

                    if existing_facts:
                        # Conflict / update detected: create a NEW note instead of overwriting!
                        conflicts_detected += 1
                        note_slug = slugify(f"fact-{fact_key}-seq-{seq}")
                        note_title = f"Fact: {display_key} (seq {seq})"
                    else:
                        note_slug = slugify(f"fact-{fact_key}")
                        note_title = f"Fact: {display_key}"

                    body = (
                        f"# {note_title}\n\n"
                        f"**{display_key}**: {fact_val}\n\n"
                        f"Provenance: `event_id={ev_id}` (seq={seq}, agent={ev_agent})\n\n"
                        f"{links_md}\n"
                    )
                    written = self.brain.write_note(
                        title=note_title,
                        body=body,
                        space=ev_space,
                        kind="fact",
                        slug=note_slug,
                        tags=["librarian", "fact", fact_key, *trust_tags],
                        props={
                            "fact_key": fact_key,
                            "fact_value": fact_val,
                            "provenance_event_id": ev_id,
                            "source_event_seq": seq,
                            **trust_props,
                        },
                        agent_id=write_agent,
                    )
                    new_node_id = str(written["node_id"])
                    notes_created += 1

                    # Emit derived_from edge pointing back to source with provenance_event_id = raw event
                    self._link_with_provenance(
                        src=new_node_id,
                        dst=source_node_id,
                        rel="derived_from",
                        provenance_event_id=ev_id,
                        agent_id=write_agent,
                    )
                    edges_created += 1

                    # Emit supersedes or contradicts edge to the most recent prior fact node
                    if existing_facts:
                        prior = existing_facts[-1]
                        conflict_rel = str(item.get("conflict_rel") or self._classify_conflict_rel(ev_text))
                        if conflict_rel not in ("supersedes", "contradicts"):
                            conflict_rel = "contradicts"
                        self._link_with_provenance(
                            src=new_node_id,
                            dst=prior["node_id"],
                            rel=conflict_rel,
                            provenance_event_id=ev_id,
                            agent_id=write_agent,
                        )
                        edges_created += 1

                elif kind == "decision":
                    summary = str(item.get("summary") or item.get("body") or "").strip()
                    if not summary:
                        continue
                    note_title = str(item.get("title") or f"Decision (seq {seq})").strip()
                    note_slug = slugify(f"decision-seq-{seq}-{idx}")
                    body = (
                        f"# {note_title}\n\n"
                        f"{summary}\n\n"
                        f"Provenance: `event_id={ev_id}` (seq={seq}, agent={ev_agent})\n\n"
                        f"{links_md}\n"
                    )
                    written = self.brain.write_note(
                        title=note_title,
                        body=body,
                        space=ev_space,
                        kind="decision",
                        slug=note_slug,
                        tags=["librarian", "decision", *trust_tags],
                        props={
                            "provenance_event_id": ev_id,
                            "source_event_seq": seq,
                            **trust_props,
                        },
                        agent_id=write_agent,
                    )
                    new_node_id = str(written["node_id"])
                    notes_created += 1
                    self._link_with_provenance(
                        src=new_node_id,
                        dst=source_node_id,
                        rel="derived_from",
                        provenance_event_id=ev_id,
                        agent_id=write_agent,
                    )
                    edges_created += 1

                else:
                    summary = str(item.get("summary") or item.get("body") or "").strip()
                    if not summary:
                        continue
                    note_title = str(item.get("title") or f"Note (seq {seq})").strip()
                    note_slug = slugify(f"{kind}-seq-{seq}-{idx}")
                    body = (
                        f"# {note_title}\n\n"
                        f"{summary}\n\n"
                        f"Provenance: `event_id={ev_id}` (seq={seq}, agent={ev_agent})\n\n"
                        f"{links_md}\n"
                    )
                    written = self.brain.write_note(
                        title=note_title,
                        body=body,
                        space=ev_space,
                        kind=kind or "note",
                        slug=note_slug,
                        tags=["librarian", kind or "note", *trust_tags],
                        props={
                            "provenance_event_id": ev_id,
                            "source_event_seq": seq,
                            **trust_props,
                        },
                        agent_id=write_agent,
                    )
                    new_node_id = str(written["node_id"])
                    notes_created += 1
                    self._link_with_provenance(
                        src=new_node_id,
                        dst=source_node_id,
                        rel="derived_from",
                        provenance_event_id=ev_id,
                        agent_id=write_agent,
                    )
                    edges_created += 1

        if max_seq > hwm:
            self._set_last_event_seq(max_seq, space=eff_space_filter)

        return {
            "processed_events": processed_events,
            "skipped_unauthorized": skipped_unauthorized,
            "notes_created": notes_created,
            "edges_created": edges_created,
            "conflicts_detected": conflicts_detected,
            "last_event_seq": max_seq,
            "mode": used_mode,
        }

    @staticmethod
    def _clamp_limit(limit: int, default: int = 50) -> int:
        try:
            return max(1, min(int(limit), 200))
        except (TypeError, ValueError):
            return default

    def recent_activity(
        self,
        limit: int = 50,
        agent_id: str = "root",
        space: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """List recent Librarian-created notes across readable spaces (with conflict & snippet metadata)."""
        eff_limit = self._clamp_limit(limit, default=50)
        eff_agent = (agent_id or "root").strip() or "root"

        eff_space: Optional[str] = None
        if space is not None:
            eff_space = validate_space(space)
            self.brain.assert_access(eff_space, eff_agent, required="read")

        sql_limit = max(eff_limit * 5, 500)
        if eff_space is not None:
            rows = self.brain.store.fetchall(
                """
                SELECT node_id, space, kind, title, slug, path, props_json, created_by, created_at, updated_at
                FROM brain_nodes
                WHERE space = ?
                  AND (props_json LIKE '%"librarian"%' OR props_json LIKE '%"provenance_event_id"%')
                ORDER BY updated_at DESC, created_at DESC
                LIMIT ?
                """,
                (eff_space, sql_limit),
            )
        else:
            space_rows = self.brain.store.fetchall("SELECT DISTINCT space FROM brain_nodes")
            readable_spaces = [
                str(r["space"])
                for r in space_rows
                if self.brain.can_access(str(r["space"]), eff_agent, required="read")
            ]
            if not readable_spaces:
                return []
            marks = ",".join("?" for _ in readable_spaces)
            rows = self.brain.store.fetchall(
                f"""
                SELECT node_id, space, kind, title, slug, path, props_json, created_by, created_at, updated_at
                FROM brain_nodes
                WHERE space IN ({marks})
                  AND (props_json LIKE '%"librarian"%' OR props_json LIKE '%"provenance_event_id"%')
                ORDER BY updated_at DESC, created_at DESC
                LIMIT ?
                """,
                [*readable_spaces, sql_limit],
            )

        selected: list[tuple[sqlite3.Row, dict[str, Any], list[str], Optional[str]]] = []
        for row in rows:
            node_space = str(row["space"])
            if not self.brain.can_access(node_space, eff_agent, required="read"):
                continue
            try:
                props = json.loads(row["props_json"] or "{}")
            except ValueError:
                props = {}
            if not isinstance(props, dict):
                props = {}

            raw_tags = props.get("tags", [])
            tags = (
                [str(t).strip().lower() for t in raw_tags if str(t).strip()]
                if isinstance(raw_tags, list)
                else []
            )
            prov_raw = props.get("provenance_event_id")
            provenance_event_id = (
                str(prov_raw).strip()
                if prov_raw is not None and str(prov_raw).strip()
                else None
            )
            if "librarian" not in tags and not provenance_event_id:
                continue

            selected.append((row, props, tags, provenance_event_id))
            if len(selected) >= eff_limit:
                break

        if not selected:
            return []

        node_ids = [str(r["node_id"]) for r, _, _, _ in selected]
        marks = ",".join("?" for _ in node_ids)

        conflict_map: dict[str, str] = {}
        edge_rows = self.brain.store.fetchall(
            f"""
            SELECT src, rel
            FROM brain_edges
            WHERE src IN ({marks}) AND rel IN ('supersedes', 'contradicts')
            ORDER BY created_at DESC
            """,
            node_ids,
        )
        for er in edge_rows:
            src_id = str(er["src"])
            if src_id not in conflict_map:
                conflict_map[src_id] = str(er["rel"])

        snippet_map: dict[str, str] = {}
        chunk_rows = self.brain.store.fetchall(
            f"""
            SELECT node_id, chunk_index, text
            FROM brain_chunks
            WHERE node_id IN ({marks})
            ORDER BY node_id ASC, chunk_index ASC
            """,
            node_ids,
        )
        for cr in chunk_rows:
            nid = str(cr["node_id"])
            if nid not in snippet_map:
                txt = str(cr["text"] or "").strip()
                if txt:
                    snippet_map[nid] = txt[:280].strip()

        results: list[dict[str, Any]] = []
        for row, props, tags, provenance_event_id in selected:
            nid = str(row["node_id"])
            title = str(row["title"])
            snippet = snippet_map.get(nid, "")
            if not snippet:
                try:
                    raw_md = self.brain.vault.read_note(str(row["path"]))
                    parsed = parse_markdown(raw_md, filename_stem=str(row["slug"]))
                    snippet = parsed.body[:280].strip()
                except Exception:
                    snippet = ""
            if not snippet:
                snippet = title

            fk_raw = props.get("fact_key")
            fact_key = str(fk_raw).strip() if fk_raw is not None and str(fk_raw).strip() else None
            fv_raw = props.get("fact_value")
            fact_value = str(fv_raw) if fv_raw is not None and str(fv_raw) != "" else None
            conflict_rel = conflict_map.get(nid)
            conflict_resolved = bool(props.get("conflict_resolved")) or (conflict_rel is not None)

            results.append(
                {
                    "node_id": nid,
                    "title": title,
                    "space": str(row["space"]),
                    "kind": str(row["kind"]),
                    "tags": tags,
                    "created_at": str(row["created_at"]),
                    "updated_at": str(row["updated_at"]),
                    "provenance_event_id": provenance_event_id,
                    "fact_key": fact_key,
                    "fact_value": fact_value,
                    "conflict_resolved": conflict_resolved,
                    "conflict_rel": conflict_rel,
                    "snippet": snippet,
                }
            )
        return results

    def undo_summary(
        self,
        limit: int = 30,
        agent_id: str = "root",
        space: Optional[str] = None,
    ) -> dict[str, Any]:
        """Return total undone count and recent ``librarian.undo`` summaries visible to ``agent_id``."""
        eff_limit = self._clamp_limit(limit, default=30)
        eff_agent = (agent_id or "root").strip() or "root"

        if space is not None:
            eff_space = validate_space(space)
            self.brain.assert_access(eff_space, eff_agent, required="read")
            rows = self.brain.store.fetchall(
                """
                SELECT event_id, seq, agent_id, space, payload_json, created_at
                FROM brain_events
                WHERE kind = 'librarian.undo' AND space = ?
                ORDER BY seq DESC
                """,
                (eff_space,),
            )
        else:
            rows = self.brain.store.fetchall(
                """
                SELECT event_id, seq, agent_id, space, payload_json, created_at
                FROM brain_events
                WHERE kind = 'librarian.undo'
                ORDER BY seq DESC
                """
            )

        undone_count = 0
        recent_undos: list[dict[str, Any]] = []
        for row in rows:
            ev_space = str(row["space"])
            if not self.brain.can_access(ev_space, eff_agent, required="read"):
                continue
            undone_count += 1
            if len(recent_undos) < eff_limit:
                try:
                    payload = json.loads(row["payload_json"] or "{}")
                except ValueError:
                    payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                recent_undos.append(
                    {
                        "undo_event_id": str(row["event_id"]),
                        "seq": int(row["seq"]),
                        "node_id": str(payload.get("undone_node_id") or ""),
                        "title": str(payload.get("title") or ""),
                        "space": ev_space,
                        "kind": str(payload.get("kind") or "note"),
                        "agent_id": str(row["agent_id"]),
                        "created_at": str(row["created_at"]),
                        "provenance_event_id": payload.get("provenance_event_id"),
                    }
                )
        return {
            "undone_count": undone_count,
            "recent_undos": recent_undos,
        }

    def _resolve_undo_target(
        self,
        node_id: str,
        space: Optional[str],
        agent_id: str,
    ) -> sqlite3.Row:
        ident = (node_id or "").strip()
        if not ident:
            raise UsageError("node_id must be non-empty.")

        if space is not None:
            eff_space = validate_space(space)
            self.brain.assert_access(eff_space, agent_id, required="write")
            slug = slugify(ident)
            row = self.brain.store.fetchone(
                """
                SELECT * FROM brain_nodes
                WHERE space = ? AND (node_id = ? OR slug = ? OR node_id = ?)
                """,
                (eff_space, ident, slug, f"{eff_space}/{slug}"),
            )
            if row is None:
                raise NotFoundError(
                    f"Brain note not found: '{node_id}' in space '{eff_space}'",
                    details={"node_id": node_id, "space": eff_space},
                )
            return row

        # Exact node_id match
        row = self.brain.store.fetchone(
            "SELECT * FROM brain_nodes WHERE node_id = ?",
            (ident,),
        )
        if row is not None:
            return row

        # Bare slug / title match across spaces readable by caller
        slug = slugify(ident)
        candidates = self.brain.store.fetchall(
            """
            SELECT * FROM brain_nodes
            WHERE slug = ? OR lower(title) = lower(?)
            ORDER BY updated_at DESC, created_at DESC
            """,
            (slug, ident),
        )
        accessible = [
            r
            for r in candidates
            if self.brain.can_access(str(r["space"]), agent_id, required="read")
        ]
        if not accessible:
            raise NotFoundError(
                f"Brain note not found: '{node_id}'",
                details={"node_id": node_id},
            )
        if len(accessible) > 1:
            raise UsageError(
                f"Ambiguous note identifier '{node_id}' matched {len(accessible)} notes across spaces; specify 'space'.",
                details={
                    "node_id": node_id,
                    "spaces": [str(r["space"]) for r in accessible],
                },
            )
        return accessible[0]

    def undo_note(
        self,
        node_id: str,
        space: Optional[str] = None,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        """Losslessly undo a Librarian-generated note by snapshotting a ``librarian.undo`` event and removing disk/index entries."""
        eff_agent = (agent_id or "root").strip() or "root"
        target_row = self._resolve_undo_target(node_id=node_id, space=space, agent_id=eff_agent)
        target_id = str(target_row["node_id"])
        target_space = str(target_row["space"])

        self.brain.assert_access(target_space, eff_agent, required="write")

        try:
            note = self.brain.read_note(target_id, space=target_space, agent_id=eff_agent)
        except NotFoundError:
            note = self.brain._row_to_node_dict(target_row)
            chunk_rows = self.brain.store.fetchall(
                "SELECT text FROM brain_chunks WHERE node_id = ? ORDER BY chunk_index ASC",
                (target_id,),
            )
            note["body"] = "\n\n".join(str(r["text"]) for r in chunk_rows if r["text"]).strip()
            note["raw_markdown"] = ""

        tags = [str(t).strip().lower() for t in (note.get("tags") or []) if str(t).strip()]
        props = note.get("props") if isinstance(note.get("props"), dict) else {}
        prov_val = props.get("provenance_event_id")
        has_provenance = prov_val is not None and bool(str(prov_val).strip())

        if "librarian" not in tags and not has_provenance:
            raise UsageError(
                "Only Librarian-generated notes can be undone via librarian.undo",
                details={"node_id": target_id, "space": target_space},
            )

        rel_path = str(target_row["path"] or "")
        if rel_path:
            safe_resolve_within(self.brain.vault.active_root, Path(rel_path))

        note_title = str(note.get("title") or target_row["title"])
        raw_payload: dict[str, Any] = {
            "undone_node_id": target_id,
            "space": target_space,
            "title": note_title,
            "kind": str(note.get("kind") or target_row["kind"]),
            "slug": str(note.get("slug") or target_row["slug"]),
            "path": rel_path,
            "tags": tags,
            "props": props,
            "body": str(note.get("body") or ""),
            "raw_markdown": str(note.get("raw_markdown") or ""),
            "provenance_event_id": str(prov_val).strip() if has_provenance else None,
            "fact_key": props.get("fact_key"),
            "fact_value": props.get("fact_value"),
            "undone_by": eff_agent,
        }
        undo_payload = json.loads(json.dumps(raw_payload, default=str))

        undo_evt = self.brain.append_event(
            kind="librarian.undo",
            payload=undo_payload,
            agent_id=eff_agent,
            space=target_space,
        )

        self.brain.delete_note_index_and_file(node_id=target_id, rel_path=rel_path)

        return {
            "undone": True,
            "node_id": target_id,
            "space": target_space,
            "title": note_title,
            "undo_event_id": undo_evt["event_id"],
        }
