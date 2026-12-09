# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""AIOS Brain Core: Markdown-first knowledge graph, hybrid retrieval, hash-chained events, and ACLs."""

from __future__ import annotations

import hashlib
import json
import math
import operator
import re
import sqlite3
import threading
from array import array
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional, Sequence

from pydantic import BaseModel, Field

from aios.brain.embeddings import BrainEmbedder, cosine_similarity
from aios.brain.obsidian import ObsidianBridge
from aios.brain.parser import (
    ParsedNote,
    parse_markdown,
    serialize_note,
    slugify,
)
from aios.brain.vault import BrainVault, validate_space
from aios.core.config import AIOSConfig
from aios.core.errors import NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import new_id, utc_now_iso
from aios.kernel.fs_sandbox import safe_resolve_within
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore

GENESIS_HASH = "0" * 64
_PERM_RANK = {"none": 0, "read": 1, "write": 2, "admin": 3}
_WORD_RE = re.compile(r"[0-9a-zA-Z_]+")

_BRAIN_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS brain_events (
    event_id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL UNIQUE,
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    space TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS brain_nodes (
    node_id TEXT PRIMARY KEY,
    space TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    slug TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    body_hash TEXT NOT NULL,
    props_json TEXT NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    valid_from TEXT,
    valid_to TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS brain_edges (
    edge_id TEXT PRIMARY KEY,
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    rel TEXT NOT NULL,
    weight REAL NOT NULL DEFAULT 1.0,
    provenance_event_id TEXT,
    created_by TEXT NOT NULL,
    valid_from TEXT,
    valid_to TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS brain_chunks (
    chunk_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    heading TEXT NOT NULL,
    text TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    text_hash TEXT NOT NULL,
    embedding_blob BLOB
);

CREATE TABLE IF NOT EXISTS brain_acl (
    space TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    perm TEXT NOT NULL,
    granted_by TEXT NOT NULL DEFAULT 'root',
    created_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (space, agent_id)
);

CREATE TABLE IF NOT EXISTS brain_obsidian_config (
    id TEXT PRIMARY KEY,
    vault_path TEXT,
    mode TEXT NOT NULL DEFAULT 'mirror',
    mcp_server_id TEXT,
    mcp_transport TEXT,
    mcp_command_json TEXT,
    mcp_url TEXT,
    api_key_ciphertext TEXT,
    api_key_nonce TEXT,
    api_key_hint TEXT,
    last_sync_at TEXT,
    last_sync_summary_json TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS brain_embedding_cache (
    text_hash TEXT NOT NULL,
    model_id TEXT NOT NULL,
    dim INTEGER NOT NULL,
    embedding_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (text_hash, model_id)
);

CREATE INDEX IF NOT EXISTS idx_brain_events_seq ON brain_events(seq);
CREATE INDEX IF NOT EXISTS idx_brain_events_space ON brain_events(space, seq);
CREATE INDEX IF NOT EXISTS idx_brain_nodes_space ON brain_nodes(space);
CREATE INDEX IF NOT EXISTS idx_brain_nodes_slug ON brain_nodes(slug);
CREATE INDEX IF NOT EXISTS idx_brain_edges_src ON brain_edges(src);
CREATE INDEX IF NOT EXISTS idx_brain_edges_dst ON brain_edges(dst);
CREATE INDEX IF NOT EXISTS idx_brain_chunks_node ON brain_chunks(node_id);
"""

_BRAIN_FTS_SQL = """
CREATE VIRTUAL TABLE IF NOT EXISTS brain_chunks_fts USING fts5(
    chunk_id UNINDEXED,
    node_id UNINDEXED,
    heading,
    text,
    tokenize='unicode61'
);
"""


def _unwrap_conn(conn_or_store: sqlite3.Connection | SQLiteStore) -> sqlite3.Connection:
    if isinstance(conn_or_store, sqlite3.Connection):
        return conn_or_store
    raw = getattr(conn_or_store, "_conn", None)
    if isinstance(raw, sqlite3.Connection):
        return raw
    raise TypeError(f"Expected sqlite3.Connection or SQLiteStore, got {type(conn_or_store)!r}")


def ensure_brain_schema(conn: sqlite3.Connection | SQLiteStore) -> bool:
    """Create all Brain SQLite tables and FTS5 index (idempotent).

    Returns ``True`` if FTS5 is available, ``False`` if running in FTS5 fallback mode.
    """
    raw_conn = _unwrap_conn(conn)
    lock = getattr(conn, "_write_lock", None)
    if lock is not None:
        lock.acquire()
    try:
        raw_conn.executescript(_BRAIN_SCHEMA_SQL)
        fts5_ok = True
        try:
            raw_conn.execute(_BRAIN_FTS_SQL)
        except sqlite3.OperationalError:
            fts5_ok = False
        # Migration: pre-normalised float32 vector storage (older DBs only have embedding_json).
        cols = {str(r[1]) for r in raw_conn.execute("PRAGMA table_info(brain_chunks)").fetchall()}
        if "embedding_blob" not in cols:
            raw_conn.execute("ALTER TABLE brain_chunks ADD COLUMN embedding_blob BLOB")
        return fts5_ok
    finally:
        if lock is not None:
            lock.release()


def _compute_event_hash(
    seq: int,
    prev_hash: str,
    created_at: str,
    agent_id: str,
    kind: str,
    space: str,
    payload_json: str,
) -> str:
    canonical = f"{seq}|{prev_hash}|{created_at}|{agent_id}|{kind}|{space}|{payload_json}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _deterministic_edge_id(src: str, dst: str, rel: str) -> str:
    return hashlib.sha256(f"{src}|{dst}|{rel}".encode("utf-8")).hexdigest()[:16]


# Minimum lexical (FTS) candidate chunks required before vector scoring is restricted to them;
# below this the vector channel scans every readable chunk so purely semantic hits are kept.
_VECTOR_PREFILTER_MIN_CANDIDATES = 24
_FTS_CANDIDATE_LIMIT = 300
_SQL_BATCH = 400


def _pack_normalized(vec: Any) -> bytes:
    """L2-normalise ``vec`` and pack as little-endian float32 bytes for BLOB storage."""
    norm = math.sqrt(sum(float(x) * float(x) for x in vec))
    inv = 1.0 / norm if norm > 0.0 else 0.0
    arr = array("f", (float(x) * inv for x in vec))
    return arr.tobytes()


def _unpack_vec(blob: bytes) -> array:
    arr = array("f")
    arr.frombytes(blob)
    return arr


def _dot(a: Any, b: Any) -> float:
    return float(sum(map(operator.mul, a, b)))


def _build_fts5_query(query: str) -> str:
    tokens = _WORD_RE.findall((query or "").lower())
    if not tokens:
        return ""
    seen: set[str] = set()
    uniq: list[str] = []
    for t in tokens:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return " OR ".join(f'"{tok}"' for tok in uniq)


def _recency_decay(updated_at: Optional[str], now_ts: Optional[float] = None) -> float:
    if not updated_at:
        return 0.0
    try:
        iso = updated_at.strip()
        if iso.endswith("Z"):
            iso = iso[:-1] + "+00:00"
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts = dt.timestamp()
    except Exception:
        return 0.0
    ref = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    age_days = max(0.0, (ref - ts) / 86400.0)
    return 0.004 / (1.0 + age_days)


class BrainManager:
    """Markdown-first Brain knowledge graph manager with hybrid retrieval, ACLs, and Obsidian sync."""

    def __init__(
        self,
        config: AIOSConfig,
        store: SQLiteStore,
        bus: Any = None,
        embedder: Optional[BrainEmbedder] = None,
        vault: Optional[BrainVault] = None,
        policy: Any = None,
    ) -> None:
        self.config = config
        self.store = store
        self.bus = bus
        self.policy = policy
        self._lock = threading.RLock()
        self._fts5_available = ensure_brain_schema(store)
        self.vault = vault or BrainVault(config.home_dir)
        self.embedder = embedder or BrainEmbedder(store=store)
        # Restrict vector scoring to FTS candidates when lexical recall is ample (see search()).
        self.vector_prefilter = True
        self.obsidian = ObsidianBridge(
            config=config,
            store=store,
            vault=self.vault,
            on_sync_reindex=self.rebuild_index,
            policy=policy,
        )

    def _emit(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        bus = self.bus
        if bus is None:
            return
        pub = getattr(bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # ACL enforcement
    # ------------------------------------------------------------------

    def _effective_perm(self, space: str, agent_id: str) -> str:
        caller = (agent_id or "root").strip() or "root"
        if caller == "root":
            return "admin"

        sp = validate_space(space)

        # Explicit per-agent ACL overrides default policy
        row = self.store.fetchone(
            "SELECT perm FROM brain_acl WHERE space = ? AND agent_id = ?",
            (sp, caller),
        )
        if row is not None:
            return str(row["perm"]).lower()

        # Wildcard '*' ACL override if present
        wild = self.store.fetchone(
            "SELECT perm FROM brain_acl WHERE space = ? AND agent_id = '*'",
            (sp,),
        )
        if wild is not None:
            return str(wild["perm"]).lower()

        # Private agent space: agent-<id>
        if sp.startswith("agent-"):
            owner = sp[len("agent-") :]
            if caller == owner or caller == sp:
                return "admin"
            return "none"

        # Shared / daily / obsidian spaces default to read+write for all agents
        if sp in ("shared", "daily", "obsidian"):
            return "write"

        # Project or custom spaces fail closed unless explicitly granted in brain_acl
        return "none"

    def can_access(self, space: str, agent_id: str, required: str = "read") -> bool:
        eff = self._effective_perm(space, agent_id)
        return _PERM_RANK.get(eff, 0) >= _PERM_RANK.get(required, 1)

    def assert_access(self, space: str, agent_id: str, required: str = "read") -> None:
        if not self.can_access(space, agent_id, required=required):
            raise PolicyDeniedError(
                f"Agent '{agent_id}' lacks '{required}' permission on brain space '{space}'.",
                details={"agent_id": agent_id, "space": space, "required": required},
            )

    def set_acl(
        self,
        space: str,
        target_agent_id: str,
        perm: str,
        caller: str = "root",
    ) -> dict[str, Any]:
        """Grant or restrict access to a brain space (``read``, ``write``, ``admin``, or ``none``)."""
        sp = validate_space(space)
        target = (target_agent_id or "").strip()
        if not target:
            raise UsageError("target_agent_id must be non-empty.")
        perm_norm = (perm or "").strip().lower()
        if perm_norm not in _PERM_RANK:
            raise UsageError(
                "Permission must be one of: read, write, admin, none.",
                details={"perm": perm},
            )

        self.assert_access(sp, caller, required="admin")

        now_iso = utc_now_iso()
        with self.store.transaction(immediate=True):
            self.store.execute(
                """
                INSERT INTO brain_acl (space, agent_id, perm, granted_by, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(space, agent_id) DO UPDATE SET
                    perm = excluded.perm,
                    granted_by = excluded.granted_by,
                    created_at = excluded.created_at
                """,
                (sp, target, perm_norm, caller, now_iso),
            )

        return {
            "space": sp,
            "agent_id": target,
            "perm": perm_norm,
            "granted_by": caller,
            "created_at": now_iso,
        }

    def list_acl(
        self,
        space: Optional[str] = None,
        caller: str = "root",
    ) -> list[dict[str, Any]]:
        """List ACL entries (filtered to spaces readable by caller)."""
        if space is not None:
            sp = validate_space(space)
            self.assert_access(sp, caller, required="read")
            rows = self.store.fetchall(
                "SELECT space, agent_id, perm, granted_by, created_at FROM brain_acl WHERE space = ? ORDER BY agent_id ASC",
                (sp,),
            )
        else:
            rows = self.store.fetchall(
                "SELECT space, agent_id, perm, granted_by, created_at FROM brain_acl ORDER BY space ASC, agent_id ASC"
            )

        out: list[dict[str, Any]] = []
        for r in rows:
            sp_name = str(r["space"])
            if caller != "root" and not self.can_access(sp_name, caller, required="read"):
                continue
            out.append(
                {
                    "space": sp_name,
                    "agent_id": str(r["agent_id"]),
                    "perm": str(r["perm"]),
                    "granted_by": str(r["granted_by"]),
                    "created_at": str(r["created_at"]),
                }
            )
        return out

    # ------------------------------------------------------------------
    # Append-only hash-chained event log
    # ------------------------------------------------------------------

    def append_event(
        self,
        kind: str,
        payload: dict[str, Any],
        agent_id: str = "root",
        space: str = "shared",
    ) -> dict[str, Any]:
        """Append a lossless, SHA-256 hash-chained event to ``brain_events``."""
        if not kind or not kind.strip():
            raise UsageError("Event kind must be a non-empty string.")
        sp = validate_space(space)
        self.assert_access(sp, agent_id, required="write")

        try:
            payload_json = json.dumps(payload or {}, sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise UsageError(f"Event payload must be JSON-serializable: {exc}") from exc

        event_id = new_id("evt")
        created_at = utc_now_iso()

        with self._lock:
            with self.store.transaction(immediate=True):
                last = self.store.fetchone(
                    "SELECT seq, event_hash FROM brain_events ORDER BY seq DESC LIMIT 1"
                )
                if last is None:
                    seq = 1
                    prev_hash = GENESIS_HASH
                else:
                    seq = int(last["seq"]) + 1
                    prev_hash = str(last["event_hash"])

                event_hash = _compute_event_hash(
                    seq=seq,
                    prev_hash=prev_hash,
                    created_at=created_at,
                    agent_id=agent_id,
                    kind=kind.strip(),
                    space=sp,
                    payload_json=payload_json,
                )

                self.store.execute(
                    """
                    INSERT INTO brain_events (
                        event_id, seq, agent_id, kind, space,
                        payload_json, prev_hash, event_hash, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        seq,
                        agent_id,
                        kind.strip(),
                        sp,
                        payload_json,
                        prev_hash,
                        event_hash,
                        created_at,
                    ),
                )

        record = {
            "event_id": event_id,
            "seq": seq,
            "agent_id": agent_id,
            "kind": kind.strip(),
            "space": sp,
            "payload": json.loads(payload_json),
            "prev_hash": prev_hash,
            "event_hash": event_hash,
            "created_at": created_at,
        }
        self._emit("brain.event", agent_id, {"event_id": event_id, "kind": kind.strip(), "space": sp})
        return record

    def verify_event_chain(self) -> dict[str, Any]:
        """Verify the entire ``brain_events`` SHA-256 hash chain for tamper detection."""
        rows = self.store.fetchall(
            """
            SELECT event_id, seq, agent_id, kind, space, payload_json, prev_hash, event_hash, created_at
            FROM brain_events
            ORDER BY seq ASC
            """
        )
        expected_prev = GENESIS_HASH
        expected_seq = 1

        for row in rows:
            seq = int(row["seq"])
            prev_hash = str(row["prev_hash"])
            event_hash = str(row["event_hash"])

            if seq != expected_seq:
                return {
                    "valid": False,
                    "count": len(rows),
                    "first_invalid_seq": seq,
                    "error": f"Sequence gap or mismatch: expected seq {expected_seq}, got {seq}.",
                }
            if prev_hash != expected_prev:
                return {
                    "valid": False,
                    "count": len(rows),
                    "first_invalid_seq": seq,
                    "error": f"Broken prev_hash link at seq {seq}.",
                }
            recomputed = _compute_event_hash(
                seq=seq,
                prev_hash=prev_hash,
                created_at=str(row["created_at"]),
                agent_id=str(row["agent_id"]),
                kind=str(row["kind"]),
                space=str(row["space"]),
                payload_json=str(row["payload_json"]),
            )
            if recomputed != event_hash:
                return {
                    "valid": False,
                    "count": len(rows),
                    "first_invalid_seq": seq,
                    "error": f"Event hash mismatch (tampered payload or metadata) at seq {seq}.",
                }
            expected_prev = event_hash
            expected_seq += 1

        return {
            "valid": True,
            "count": len(rows),
            "head_hash": expected_prev if rows else GENESIS_HASH,
            "first_invalid_seq": None,
            "error": None,
        }

    def timeline(
        self,
        space: Optional[str] = None,
        kind: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        limit: int = 50,
        agent_id: str = "root",
    ) -> list[dict[str, Any]]:
        """Return chronological event timeline filtered by ACL-readable spaces."""
        if limit < 0:
            raise UsageError("limit must be non-negative.")
        conditions: list[str] = []
        params: list[Any] = []
        if space is not None:
            sp = validate_space(space)
            self.assert_access(sp, agent_id, required="read")
            conditions.append("space = ?")
            params.append(sp)
        if kind is not None:
            conditions.append("kind = ?")
            params.append(kind)
        if since is not None:
            conditions.append("created_at >= ?")
            params.append(since)
        if until is not None:
            conditions.append("created_at <= ?")
            params.append(until)

        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        rows = self.store.fetchall(
            f"""
            SELECT event_id, seq, agent_id, kind, space, payload_json, prev_hash, event_hash, created_at
            FROM brain_events
            {where}
            ORDER BY seq DESC
            LIMIT ?
            """,
            [*params, max(limit * 3, limit)],
        )

        out: list[dict[str, Any]] = []
        for r in rows:
            sp_name = str(r["space"])
            if not self.can_access(sp_name, agent_id, required="read"):
                continue
            try:
                payload = json.loads(r["payload_json"])
            except ValueError:
                payload = {}
            out.append(
                {
                    "event_id": str(r["event_id"]),
                    "seq": int(r["seq"]),
                    "agent_id": str(r["agent_id"]),
                    "kind": str(r["kind"]),
                    "space": sp_name,
                    "payload": payload,
                    "prev_hash": str(r["prev_hash"]),
                    "event_hash": str(r["event_hash"]),
                    "created_at": str(r["created_at"]),
                }
            )
            if len(out) >= limit:
                break
        return out

    # ------------------------------------------------------------------
    # Node indexing & Markdown-first note CRUD
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_node_dict(row: sqlite3.Row) -> dict[str, Any]:
        try:
            props = json.loads(row["props_json"] or "{}")
        except ValueError:
            props = {}
        tags = props.get("tags", []) if isinstance(props, dict) else []
        return {
            "node_id": str(row["node_id"]),
            "space": str(row["space"]),
            "kind": str(row["kind"]),
            "title": str(row["title"]),
            "slug": str(row["slug"]),
            "path": str(row["path"]),
            "body_hash": str(row["body_hash"]),
            "props": props,
            "tags": tags,
            "pinned": bool(row["pinned"]),
            "valid_from": row["valid_from"],
            "valid_to": row["valid_to"],
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _resolve_node_row(
        self,
        identifier: str,
        space: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> sqlite3.Row:
        ident = (identifier or "").strip()
        if not ident:
            raise UsageError("Note identifier (node_id or slug) must be non-empty.")

        # 1. Exact node_id match
        row = self.store.fetchone("SELECT * FROM brain_nodes WHERE node_id = ?", (ident,))
        if row is not None:
            return row

        # 2. If space is specified, try "<space>/<slug>" or slug in that space
        if space is not None:
            sp = validate_space(space)
            slug = slugify(ident)
            row = self.store.fetchone(
                "SELECT * FROM brain_nodes WHERE space = ? AND (slug = ? OR node_id = ?)",
                (sp, slug, f"{sp}/{slug}"),
            )
            if row is not None:
                return row

        # 3. Exact path match
        row = self.store.fetchone("SELECT * FROM brain_nodes WHERE path = ?", (ident,))
        if row is not None:
            return row

        # 4. Slug or title match across spaces (prefer shared first)
        slug = slugify(ident)
        rows = self.store.fetchall(
            """
            SELECT * FROM brain_nodes
            WHERE slug = ? OR lower(title) = lower(?)
            ORDER BY CASE WHEN space = 'shared' THEN 0 ELSE 1 END, updated_at DESC
            """,
            (slug, ident),
        )
        if agent_id is not None:
            rows = [r for r in rows if self.can_access(str(r["space"]), agent_id, required="read")]
        if rows:
            return rows[0]

        raise NotFoundError(
            f"Brain note not found: '{identifier}'",
            details={"identifier": identifier, "space": space},
        )

    def _resolve_wikilink_target(
        self,
        target: str,
        src_space: str,
        node_lookup_by_id: Optional[dict[str, str]] = None,
        node_lookup_by_slug: Optional[dict[str, list[str]]] = None,
    ) -> str:
        raw = target.strip()
        if raw.lower().endswith(".md"):
            raw = raw[:-3]

        if node_lookup_by_id is not None and node_lookup_by_slug is not None:
            if raw in node_lookup_by_id:
                return raw
            if "/" in raw:
                sp_part, slug_part = raw.split("/", 1)
                cand = f"{sp_part}/{slugify(slug_part)}"
                if cand in node_lookup_by_id:
                    return cand
                return cand
            slug = slugify(raw)
            same_space = f"{src_space}/{slug}"
            if same_space in node_lookup_by_id:
                return same_space
            shared_cand = f"shared/{slug}"
            if shared_cand in node_lookup_by_id:
                return shared_cand
            candidates = node_lookup_by_slug.get(slug, [])
            if candidates:
                return candidates[0]
            return same_space

        # Live DB lookup
        row = self.store.fetchone("SELECT node_id FROM brain_nodes WHERE node_id = ?", (raw,))
        if row is not None:
            return str(row["node_id"])
        if "/" in raw:
            sp_part, slug_part = raw.split("/", 1)
            cand = f"{sp_part}/{slugify(slug_part)}"
            row = self.store.fetchone("SELECT node_id FROM brain_nodes WHERE node_id = ?", (cand,))
            return str(row["node_id"]) if row is not None else cand
        slug = slugify(raw)
        for cand_space in (src_space, "shared"):
            row = self.store.fetchone(
                "SELECT node_id FROM brain_nodes WHERE space = ? AND slug = ?",
                (cand_space, slug),
            )
            if row is not None:
                return str(row["node_id"])
        row = self.store.fetchone(
            "SELECT node_id FROM brain_nodes WHERE slug = ? ORDER BY updated_at DESC LIMIT 1",
            (slug,),
        )
        if row is not None:
            return str(row["node_id"])
        return f"{src_space}/{slug}"

    def _index_chunks_for_node(self, node_id: str, parsed: ParsedNote) -> int:
        # Remove previous chunks for this node
        self.store.execute("DELETE FROM brain_chunks WHERE node_id = ?", (node_id,))
        if self._fts5_available:
            self.store.execute("DELETE FROM brain_chunks_fts WHERE node_id = ?", (node_id,))

        if not parsed.chunks:
            return 0

        texts = [f"{c.heading}\n{c.text}" for c in parsed.chunks]
        hashes = [c.text_hash for c in parsed.chunks]
        vectors = self.embedder.embed_batch(texts, text_hashes=hashes)

        for chunk, vec in zip(parsed.chunks, vectors):
            chunk_id = f"{node_id}#c{chunk.index}"
            self.store.execute(
                """
                INSERT INTO brain_chunks (
                    chunk_id, node_id, chunk_index, heading, text, embedding_json, text_hash,
                    embedding_blob
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    chunk_id,
                    node_id,
                    chunk.index,
                    chunk.heading,
                    chunk.text,
                    "[]",
                    chunk.text_hash,
                    _pack_normalized(vec),
                ),
            )
            if self._fts5_available:
                self.store.execute(
                    """
                    INSERT INTO brain_chunks_fts (chunk_id, node_id, heading, text)
                    VALUES (?, ?, ?, ?)
                    """,
                    (chunk_id, node_id, chunk.heading, chunk.text),
                )
        return len(parsed.chunks)

    def _sync_edges_for_node(
        self,
        node_id: str,
        space: str,
        parsed: ParsedNote,
        created_by: str,
        created_at: str,
        provenance_event_id: Optional[str] = None,
        node_lookup_by_id: Optional[dict[str, str]] = None,
        node_lookup_by_slug: Optional[dict[str, list[str]]] = None,
    ) -> int:
        self.store.execute("DELETE FROM brain_edges WHERE src = ?", (node_id,))
        inserted = 0
        seen: set[tuple[str, str, str]] = set()

        # 1. Wikilinks in Markdown body
        for wl in parsed.wikilinks:
            dst = self._resolve_wikilink_target(
                wl.target,
                src_space=space,
                node_lookup_by_id=node_lookup_by_id,
                node_lookup_by_slug=node_lookup_by_slug,
            )
            rel = "wikilink"
            key = (node_id, dst, rel)
            if key in seen:
                continue
            seen.add(key)
            edge_id = _deterministic_edge_id(node_id, dst, rel)
            self.store.execute(
                """
                INSERT OR REPLACE INTO brain_edges (
                    edge_id, src, dst, rel, weight, provenance_event_id,
                    created_by, valid_from, valid_to, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (edge_id, node_id, dst, rel, 1.0, provenance_event_id, created_by, None, None, created_at),
            )
            inserted += 1

        # 2. Explicit typed links persisted in frontmatter `links`
        fm_links = parsed.frontmatter.get("links")
        if isinstance(fm_links, list):
            for item in fm_links:
                if isinstance(item, dict) and item.get("dst"):
                    dst = self._resolve_wikilink_target(
                        str(item["dst"]),
                        src_space=space,
                        node_lookup_by_id=node_lookup_by_id,
                        node_lookup_by_slug=node_lookup_by_slug,
                    )
                    rel = str(item.get("rel") or "relates_to").strip() or "relates_to"
                    weight = float(item.get("weight", 1.0))
                    vf = item.get("valid_from")
                    vt = item.get("valid_to")
                    key = (node_id, dst, rel)
                    if key in seen:
                        continue
                    seen.add(key)
                    edge_id = _deterministic_edge_id(node_id, dst, rel)
                    self.store.execute(
                        """
                        INSERT OR REPLACE INTO brain_edges (
                            edge_id, src, dst, rel, weight, provenance_event_id,
                            created_by, valid_from, valid_to, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            edge_id,
                            node_id,
                            dst,
                            rel,
                            weight,
                            provenance_event_id,
                            created_by,
                            str(vf) if vf else None,
                            str(vt) if vt else None,
                            created_at,
                        ),
                    )
                    inserted += 1
        return inserted

    def write_note(
        self,
        title: str,
        body: str,
        space: str = "shared",
        kind: str = "note",
        slug: Optional[str] = None,
        tags: Optional[list[str]] = None,
        props: Optional[dict[str, Any]] = None,
        pinned: bool = False,
        valid_from: Optional[str] = None,
        valid_to: Optional[str] = None,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        """Write an Obsidian-compatible Markdown note to disk and update the Brain graph & search index."""
        if not title or not title.strip():
            raise UsageError("Note title must be non-empty.")
        sp = validate_space(space)
        self.assert_access(sp, agent_id, required="write")

        clean_title = title.strip()
        note_slug = slugify(slug if slug else clean_title)
        node_id = f"{sp}/{note_slug}"
        now_iso = utc_now_iso()

        existing = self.store.fetchone("SELECT created_at, created_by, props_json FROM brain_nodes WHERE node_id = ?", (node_id,))
        created_at = str(existing["created_at"]) if existing is not None else now_iso
        created_by = str(existing["created_by"]) if existing is not None else agent_id

        # Merge existing explicit frontmatter links if updating an existing note
        existing_links: list[dict[str, Any]] = []
        target_path = self.vault.note_path(sp, f"{note_slug}.md")
        if target_path.is_file():
            try:
                old_parsed = parse_markdown(target_path.read_text(encoding="utf-8"), filename_stem=note_slug)
                if isinstance(old_parsed.frontmatter.get("links"), list):
                    existing_links = list(old_parsed.frontmatter["links"])
            except Exception:
                pass

        fm: dict[str, Any] = dict(props or {})
        fm["id"] = node_id
        fm["title"] = clean_title
        fm["kind"] = (kind or "note").strip() or "note"
        fm["space"] = sp
        fm["slug"] = note_slug
        if tags:
            fm["tags"] = sorted({str(t).strip().lstrip("#").lower() for t in tags if str(t).strip()})
        fm["pinned"] = bool(pinned)
        if existing_links and "links" not in fm:
            fm["links"] = existing_links
        if valid_from is not None:
            fm["valid_from"] = valid_from
        if valid_to is not None:
            fm["valid_to"] = valid_to
        fm["created_by"] = created_by
        fm["created_at"] = created_at
        fm["updated_at"] = now_iso

        markdown_text = serialize_note(fm, body)
        written_path = self.vault.write_note(sp, f"{note_slug}.md", markdown_text)
        rel_path = written_path.relative_to(self.vault.active_root).as_posix()

        parsed = parse_markdown(markdown_text, filename_stem=note_slug)
        stored_props = dict(parsed.frontmatter)
        stored_props["tags"] = parsed.tags

        evt = self.append_event(
            kind="note.write",
            payload={"node_id": node_id, "title": clean_title, "path": rel_path, "body_hash": parsed.body_hash},
            agent_id=agent_id,
            space=sp,
        )

        with self._lock:
            with self.store.transaction(immediate=True):
                self.store.execute(
                    """
                    INSERT INTO brain_nodes (
                        node_id, space, kind, title, slug, path, body_hash,
                        props_json, pinned, valid_from, valid_to,
                        created_by, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(node_id) DO UPDATE SET
                        space = excluded.space,
                        kind = excluded.kind,
                        title = excluded.title,
                        slug = excluded.slug,
                        path = excluded.path,
                        body_hash = excluded.body_hash,
                        props_json = excluded.props_json,
                        pinned = excluded.pinned,
                        valid_from = excluded.valid_from,
                        valid_to = excluded.valid_to,
                        updated_at = excluded.updated_at
                    """,
                    (
                        node_id,
                        sp,
                        fm["kind"],
                        parsed.title,
                        note_slug,
                        rel_path,
                        parsed.body_hash,
                        json.dumps(stored_props, sort_keys=True),
                        1 if pinned else 0,
                        valid_from,
                        valid_to,
                        created_by,
                        created_at,
                        now_iso,
                    ),
                )
                chunk_count = self._index_chunks_for_node(node_id, parsed)
                edge_count = self._sync_edges_for_node(
                    node_id=node_id,
                    space=sp,
                    parsed=parsed,
                    created_by=agent_id,
                    created_at=now_iso,
                    provenance_event_id=evt["event_id"],
                )

        row = self.store.fetchone("SELECT * FROM brain_nodes WHERE node_id = ?", (node_id,))
        node_dict = self._row_to_node_dict(row) if row is not None else {"node_id": node_id}
        node_dict["chunks"] = chunk_count
        node_dict["edges"] = edge_count
        node_dict["event_id"] = evt["event_id"]
        return node_dict

    def read_note(
        self,
        node_id: str,
        space: Optional[str] = None,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        """Read a Brain note with its Markdown body, front matter, outgoing links, and backlinks."""
        row = self._resolve_node_row(node_id, space=space, agent_id=agent_id)
        node_space = str(row["space"])
        self.assert_access(node_space, agent_id, required="read")

        rel_path = str(row["path"])
        raw_md = self.vault.read_note(rel_path)
        parsed = parse_markdown(raw_md, filename_stem=str(row["slug"]))
        node_dict = self._row_to_node_dict(row)
        node_dict["body"] = parsed.body
        node_dict["raw_markdown"] = raw_md
        node_dict["wikilinks"] = [
            {"target": w.target, "heading": w.heading, "alias": w.alias} for w in parsed.wikilinks
        ]
        node_dict["backlinks"] = self.backlinks(str(row["node_id"]), agent_id=agent_id)
        return node_dict

    def delete_note_index_and_file(
        self,
        node_id: str,
        rel_path: Optional[str] = None,
    ) -> None:
        """Delete a note's Markdown file (confined to active vault root) and remove its index rows."""
        with self._lock:
            resolved_target: Optional[Path] = None
            raw_candidate: Optional[Path] = None
            active_resolved = self.vault.active_root.resolve()
            if rel_path:
                candidate = Path(rel_path)
                raw_candidate = candidate if candidate.is_absolute() else (active_resolved / candidate)
                resolved_target = safe_resolve_within(self.vault.active_root, candidate)

            with self.store.transaction(immediate=True):
                if self._fts5_available:
                    self.store.execute("DELETE FROM brain_chunks_fts WHERE node_id = ?", (node_id,))
                self.store.execute("DELETE FROM brain_chunks WHERE node_id = ?", (node_id,))
                self.store.execute(
                    "DELETE FROM brain_edges WHERE src = ? OR dst = ?",
                    (node_id, node_id),
                )
                self.store.execute("DELETE FROM brain_nodes WHERE node_id = ?", (node_id,))

            if raw_candidate is not None and raw_candidate.is_symlink():
                raw_candidate.unlink(missing_ok=True)
            elif (
                resolved_target is not None
                and resolved_target != active_resolved
                and resolved_target.is_file()
            ):
                resolved_target.unlink(missing_ok=True)

    def link_nodes(
        self,
        src: str,
        dst: str,
        rel: str = "relates_to",
        weight: float = 1.0,
        valid_from: Optional[str] = None,
        valid_to: Optional[str] = None,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        """Create a typed directed edge between two Brain nodes and persist it in source front matter."""
        src_row = self._resolve_node_row(src, agent_id=agent_id)
        dst_row = self._resolve_node_row(dst, agent_id=agent_id)
        src_id = str(src_row["node_id"])
        dst_id = str(dst_row["node_id"])
        src_space = str(src_row["space"])
        dst_space = str(dst_row["space"])

        self.assert_access(src_space, agent_id, required="write")
        self.assert_access(dst_space, agent_id, required="read")

        clean_rel = (rel or "relates_to").strip() or "relates_to"
        now_iso = utc_now_iso()
        edge_id = _deterministic_edge_id(src_id, dst_id, clean_rel)

        # Persist link in source note's YAML frontmatter so rebuild_index() restores it deterministically
        src_path = str(src_row["path"])
        raw_md = self.vault.read_note(src_path)
        parsed = parse_markdown(raw_md, filename_stem=str(src_row["slug"]))
        fm = dict(parsed.frontmatter)
        fm_links = list(fm.get("links")) if isinstance(fm.get("links"), list) else []
        link_entry: dict[str, Any] = {"dst": dst_id, "rel": clean_rel, "weight": float(weight)}
        if valid_from is not None:
            link_entry["valid_from"] = valid_from
        if valid_to is not None:
            link_entry["valid_to"] = valid_to
        fm_links = [
            item
            for item in fm_links
            if not (isinstance(item, dict) and item.get("dst") == dst_id and item.get("rel") == clean_rel)
        ]
        fm_links.append(link_entry)
        fm["links"] = fm_links
        fm["updated_at"] = now_iso
        self.vault.write_path(src_path, serialize_note(fm, parsed.body))

        evt = self.append_event(
            kind="edge.link",
            payload={"edge_id": edge_id, "src": src_id, "dst": dst_id, "rel": clean_rel, "weight": float(weight)},
            agent_id=agent_id,
            space=src_space,
        )

        with self._lock:
            with self.store.transaction(immediate=True):
                self.store.execute(
                    """
                    INSERT OR REPLACE INTO brain_edges (
                        edge_id, src, dst, rel, weight, provenance_event_id,
                        created_by, valid_from, valid_to, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        edge_id,
                        src_id,
                        dst_id,
                        clean_rel,
                        float(weight),
                        evt["event_id"],
                        agent_id,
                        valid_from,
                        valid_to,
                        now_iso,
                    ),
                )

        return {
            "edge_id": edge_id,
            "src": src_id,
            "dst": dst_id,
            "rel": clean_rel,
            "weight": float(weight),
            "provenance_event_id": evt["event_id"],
            "created_by": agent_id,
            "valid_from": valid_from,
            "valid_to": valid_to,
            "created_at": now_iso,
        }

    def backlinks(
        self,
        node_id: str,
        space: Optional[str] = None,
        agent_id: str = "root",
    ) -> list[dict[str, Any]]:
        """Return all incoming edges (backlinks) pointing to a node, filtered by ACL."""
        row = self._resolve_node_row(node_id, space=space, agent_id=agent_id)
        target_id = str(row["node_id"])
        self.assert_access(str(row["space"]), agent_id, required="read")

        edges = self.store.fetchall(
            """
            SELECT e.*, n.title AS src_title, n.space AS src_space, n.slug AS src_slug, n.path AS src_path
            FROM brain_edges e
            LEFT JOIN brain_nodes n ON n.node_id = e.src
            WHERE e.dst = ?
            ORDER BY e.weight DESC, e.created_at DESC
            """,
            (target_id,),
        )
        out: list[dict[str, Any]] = []
        for e in edges:
            src_space = str(e["src_space"] or "shared")
            if not self.can_access(src_space, agent_id, required="read"):
                continue
            out.append(
                {
                    "edge_id": str(e["edge_id"]),
                    "src": str(e["src"]),
                    "dst": str(e["dst"]),
                    "rel": str(e["rel"]),
                    "weight": float(e["weight"]),
                    "src_title": e["src_title"],
                    "src_space": src_space,
                    "src_slug": e["src_slug"],
                    "src_path": e["src_path"],
                    "provenance_event_id": e["provenance_event_id"],
                }
            )
        return out

    def neighbors(
        self,
        node_id: str,
        space: Optional[str] = None,
        depth: int = 1,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        """Return outgoing and incoming graph neighbors up to ``depth`` hops (1..3), filtered by ACL."""
        row = self._resolve_node_row(node_id, space=space, agent_id=agent_id)
        root_id = str(row["node_id"])
        self.assert_access(str(row["space"]), agent_id, required="read")

        max_depth = max(1, min(int(depth), 3))
        visited_nodes: dict[str, dict[str, Any]] = {}
        collected_edges: list[dict[str, Any]] = []
        seen_edge_ids: set[str] = set()
        frontier: set[str] = {root_id}
        expanded: set[str] = set()

        for hop in range(1, max_depth + 1):
            next_frontier: set[str] = set()
            for cur_id in list(frontier):
                if cur_id in expanded:
                    continue
                expanded.add(cur_id)
                edge_rows = self.store.fetchall(
                    "SELECT * FROM brain_edges WHERE src = ? OR dst = ?",
                    (cur_id, cur_id),
                )
                for e in edge_rows:
                    other_id = str(e["dst"]) if str(e["src"]) == cur_id else str(e["src"])
                    other_row = self.store.fetchone(
                        "SELECT * FROM brain_nodes WHERE node_id = ?", (other_id,)
                    )
                    if other_row is not None:
                        other_space = str(other_row["space"])
                        if not self.can_access(other_space, agent_id, required="read"):
                            continue
                        if other_id != root_id and other_id not in visited_nodes:
                            nd = self._row_to_node_dict(other_row)
                            nd["hop"] = hop
                            visited_nodes[other_id] = nd
                        next_frontier.add(other_id)
                    else:
                        if "/" in other_id:
                            inferred_space = other_id.split("/", 1)[0]
                            try:
                                inferred_space = validate_space(inferred_space)
                            except UsageError:
                                continue
                            if not self.can_access(inferred_space, agent_id, required="read"):
                                continue
                    eid = str(e["edge_id"])
                    if eid not in seen_edge_ids:
                        seen_edge_ids.add(eid)
                        collected_edges.append(
                            {
                                "edge_id": eid,
                                "src": str(e["src"]),
                                "dst": str(e["dst"]),
                                "rel": str(e["rel"]),
                                "weight": float(e["weight"]),
                                "direction": "outgoing" if str(e["src"]) == cur_id else "incoming",
                                "hop": hop,
                            }
                        )
            frontier = next_frontier

        return {
            "node_id": root_id,
            "depth": max_depth,
            "neighbors": list(visited_nodes.values()),
            "edges": collected_edges,
            "count": len(visited_nodes),
        }

    def pin_note(
        self,
        node_id: str,
        pinned: bool = True,
        space: Optional[str] = None,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        """Pin or unpin a note both in YAML front matter on disk and in SQLite."""
        row = self._resolve_node_row(node_id, space=space, agent_id=agent_id)
        nid = str(row["node_id"])
        sp = str(row["space"])
        self.assert_access(sp, agent_id, required="write")

        rel_path = str(row["path"])
        raw_md = self.vault.read_note(rel_path)
        parsed = parse_markdown(raw_md, filename_stem=str(row["slug"]))
        fm = dict(parsed.frontmatter)
        now_iso = utc_now_iso()
        fm["pinned"] = bool(pinned)
        fm["updated_at"] = now_iso
        self.vault.write_path(rel_path, serialize_note(fm, parsed.body))

        with self._lock:
            with self.store.transaction(immediate=True):
                self.store.execute(
                    "UPDATE brain_nodes SET pinned = ?, updated_at = ? WHERE node_id = ?",
                    (1 if pinned else 0, now_iso, nid),
                )

        updated = self.store.fetchone("SELECT * FROM brain_nodes WHERE node_id = ?", (nid,))
        return self._row_to_node_dict(updated) if updated is not None else {"node_id": nid, "pinned": bool(pinned)}

    def recent(
        self,
        space: Optional[str] = None,
        kind: Optional[str] = None,
        limit: int = 20,
        pinned_first: bool = True,
        agent_id: str = "root",
    ) -> list[dict[str, Any]]:
        """List recently updated notes filtered by ACL."""
        if limit < 0:
            raise UsageError("limit must be non-negative.")
        conditions: list[str] = []
        params: list[Any] = []
        if space is not None:
            sp = validate_space(space)
            self.assert_access(sp, agent_id, required="read")
            conditions.append("space = ?")
            params.append(sp)
        if kind is not None:
            conditions.append("kind = ?")
            params.append(kind)

        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        order = "pinned DESC, updated_at DESC" if pinned_first else "updated_at DESC"
        rows = self.store.fetchall(
            f"SELECT * FROM brain_nodes {where} ORDER BY {order} LIMIT ?",
            [*params, max(limit * 3, limit)],
        )
        out: list[dict[str, Any]] = []
        for r in rows:
            if not self.can_access(str(r["space"]), agent_id, required="read"):
                continue
            out.append(self._row_to_node_dict(r))
            if len(out) >= limit:
                break
        return out

    # ------------------------------------------------------------------
    # Hybrid Retrieval: BM25 (FTS5) + Vector Cosine + 1-Hop Graph + RRF
    # ------------------------------------------------------------------

    def search(
        self,
        query: str,
        space: Optional[str] = None,
        kind: Optional[str] = None,
        tag: Optional[str] = None,
        limit: int = 10,
        agent_id: str = "root",
    ) -> list[dict[str, Any]]:
        """Hybrid search fusing BM25 (FTS5), vector cosine similarity, 1-hop graph walk, and recency via RRF."""
        if limit <= 0:
            return []
        q = (query or "").strip()
        if not q:
            raise UsageError("Search query must be non-empty.")

        if space is not None:
            sp = validate_space(space)
            self.assert_access(sp, agent_id, required="read")
        else:
            sp = None

        tag_norm = tag.strip().lstrip("#").lower() if tag else None

        # 1. ACL: resolve readable spaces once (not per node), then load nodes lazily.
        if sp is not None:
            space_rows = [sp]
        else:
            space_rows = [
                str(r["space"]) for r in self.store.fetchall("SELECT DISTINCT space FROM brain_nodes")
            ]
        readable_spaces = [s_ for s_ in space_rows if self.can_access(s_, agent_id, required="read")]
        if not readable_spaces:
            return []
        space_marks = ",".join("?" for _ in readable_spaces)
        kind_sql = " AND n.kind = ?" if kind is not None else ""
        kind_params: list[Any] = [kind] if kind is not None else []
        tag_sql = " AND n.props_json LIKE ?" if tag_norm is not None else ""
        tag_params: list[Any] = [f'%"{tag_norm}"%'] if tag_norm is not None else []
        scope_sql = f"n.space IN ({space_marks}){kind_sql}{tag_sql}"
        scope_params: list[Any] = [*readable_spaces, *kind_params, *tag_params]
        readable_set = set(readable_spaces)

        allowed_nodes: dict[str, dict[str, Any]] = {}
        rejected_nodes: set[str] = set()

        def load_nodes(ids: Sequence[str]) -> None:
            todo = [i for i in dict.fromkeys(ids) if i not in allowed_nodes and i not in rejected_nodes]
            for off in range(0, len(todo), _SQL_BATCH):
                batch = todo[off : off + _SQL_BATCH]
                marks = ",".join("?" for _ in batch)
                rows = self.store.fetchall(
                    f"SELECT n.* FROM brain_nodes n WHERE n.node_id IN ({marks}) AND {scope_sql}",
                    [*batch, *scope_params],
                )
                for r in rows:
                    nd = self._row_to_node_dict(r)
                    if str(nd["space"]) not in readable_set:
                        continue
                    if tag_norm is not None and tag_norm not in nd.get("tags", []):
                        continue
                    allowed_nodes[nd["node_id"]] = nd
                rejected_nodes.update(i for i in batch if i not in allowed_nodes)

        # 2. BM25 retrieval via FTS5, ACL/kind/tag scoped in SQL (join on node_id)
        bm25_best_by_node: dict[str, tuple[float, str, str, str]] = {}
        fts_chunk_ids: list[str] = []
        fts_query = _build_fts5_query(q)
        if self._fts5_available and fts_query:
            try:
                fts_rows = self.store.fetchall(
                    f"""
                    SELECT f.chunk_id AS chunk_id, f.node_id AS node_id, f.heading AS heading,
                           f.text AS text, bm25(brain_chunks_fts, 0.0, 0.0, 2.0, 1.0) AS bm25_score
                    FROM brain_chunks_fts f
                    JOIN brain_nodes n ON n.node_id = f.node_id
                    WHERE brain_chunks_fts MATCH ? AND {scope_sql}
                    ORDER BY bm25_score ASC
                    LIMIT {_FTS_CANDIDATE_LIMIT}
                    """,
                    [fts_query, *scope_params],
                )
                load_nodes([str(r["node_id"]) for r in fts_rows])
                for r in fts_rows:
                    nid = str(r["node_id"])
                    if nid not in allowed_nodes:
                        continue
                    fts_chunk_ids.append(str(r["chunk_id"]))
                    score = float(r["bm25_score"])
                    if nid not in bm25_best_by_node or score < bm25_best_by_node[nid][0]:
                        bm25_best_by_node[nid] = (
                            score,
                            str(r["chunk_id"]),
                            str(r["heading"]),
                            str(r["text"]),
                        )
            except sqlite3.Error:
                pass

        bm25_ordered = sorted(bm25_best_by_node.keys(), key=lambda nid: bm25_best_by_node[nid][0])
        bm25_ranks: dict[str, int] = {nid: idx + 1 for idx, nid in enumerate(bm25_ordered)}

        # 3. Vector similarity on pre-normalised float32 vectors (dot == cosine).
        #    Candidate prefilter: score only FTS candidate chunks when lexical recall is ample,
        #    otherwise scan all readable chunks so semantic-only matches are not lost.
        query_vec = _unpack_vec(_pack_normalized(self.embedder.embed(q)))
        qdim = len(query_vec)
        vec_best_by_node: dict[str, tuple[float, str]] = {}

        def consider(chunk_id: str, node_id: str, blob: Any, legacy_json: Any) -> None:
            if blob:
                vec = _unpack_vec(blob)
            else:
                try:
                    vec = _unpack_vec(_pack_normalized(json.loads(legacy_json or "[]")))
                except (ValueError, TypeError):
                    return
            if len(vec) != qdim:
                return
            sim = _dot(query_vec, vec)
            if sim > 0.0 and (node_id not in vec_best_by_node or sim > vec_best_by_node[node_id][0]):
                vec_best_by_node[node_id] = (sim, chunk_id)

        if self.vector_prefilter and len(fts_chunk_ids) >= _VECTOR_PREFILTER_MIN_CANDIDATES:
            for off in range(0, len(fts_chunk_ids), _SQL_BATCH):
                batch = fts_chunk_ids[off : off + _SQL_BATCH]
                marks = ",".join("?" for _ in batch)
                for r in self.store.fetchall(
                    f"SELECT chunk_id, node_id, embedding_blob, embedding_json FROM brain_chunks "
                    f"WHERE chunk_id IN ({marks})",
                    batch,
                ):
                    consider(str(r["chunk_id"]), str(r["node_id"]), r["embedding_blob"], r["embedding_json"])
        else:
            for r in self.store.fetchall(
                f"""
                SELECT c.chunk_id AS chunk_id, c.node_id AS node_id,
                       c.embedding_blob AS embedding_blob, c.embedding_json AS embedding_json
                FROM brain_chunks c JOIN brain_nodes n ON n.node_id = c.node_id
                WHERE {scope_sql}
                """,
                scope_params,
            ):
                consider(str(r["chunk_id"]), str(r["node_id"]), r["embedding_blob"], r["embedding_json"])
        load_nodes(list(vec_best_by_node.keys()))
        vec_best_by_node = {k: v for k, v in vec_best_by_node.items() if k in allowed_nodes}

        vec_ordered = sorted(vec_best_by_node.keys(), key=lambda nid: vec_best_by_node[nid][0], reverse=True)
        vec_ranks: dict[str, int] = {nid: idx + 1 for idx, nid in enumerate(vec_ordered)}

        if not bm25_ranks and not vec_ranks:
            return []

        # 4. 1-hop graph walk from top seeds (neighbors + backlinks)
        seeds = list(dict.fromkeys(bm25_ordered[:8] + vec_ordered[:8]))
        graph_scores: dict[str, float] = {}
        if seeds:
            placeholders = ",".join("?" for _ in seeds)
            edge_rows = self.store.fetchall(
                f"""
                SELECT src, dst, weight
                FROM brain_edges
                WHERE src IN ({placeholders}) OR dst IN ({placeholders})
                """,
                [*seeds, *seeds],
            )
            seed_set = set(seeds)
            load_nodes(
                [
                    x
                    for e in edge_rows
                    for x in (str(e["src"]), str(e["dst"]))
                    if x not in seed_set
                ]
            )
            for e in edge_rows:
                s = str(e["src"])
                d = str(e["dst"])
                w = float(e["weight"] or 1.0)
                if s in seed_set and d in allowed_nodes:
                    graph_scores[d] = graph_scores.get(d, 0.0) + w
                if d in seed_set and s in allowed_nodes:
                    graph_scores[s] = graph_scores.get(s, 0.0) + w

        graph_ordered = sorted(graph_scores.keys(), key=lambda nid: graph_scores[nid], reverse=True)
        graph_ranks: dict[str, int] = {nid: idx + 1 for idx, nid in enumerate(graph_ordered)}

        # 5. Reciprocal Rank Fusion (RRF) + recency decay + pinned boost
        k_bm25 = 10.0
        k_vec = 25.0
        k_graph = 25.0
        now_ts = datetime.now(timezone.utc).timestamp()
        candidate_ids = set(bm25_ranks.keys()) | set(vec_ranks.keys()) | set(graph_ranks.keys())
        ranked: list[tuple[float, str]] = []

        for nid in candidate_ids:
            nd = allowed_nodes[nid]
            score = 0.0
            if nid in bm25_ranks:
                score += 1.6 / (k_bm25 + bm25_ranks[nid])
            if nid in vec_ranks:
                score += 1.0 / (k_vec + vec_ranks[nid])
            if nid in graph_ranks:
                score += 0.5 / (k_graph + graph_ranks[nid])
            score += _recency_decay(nd.get("updated_at"), now_ts=now_ts)
            if nd.get("pinned"):
                score += 0.002
            ranked.append((score, nid))

        ranked.sort(key=lambda item: (-item[0], item[1]))

        results: list[dict[str, Any]] = []
        top = ranked[:limit]
        vec_text: dict[str, tuple[float, str, str, str]] = {}
        need_ids = [vec_best_by_node[nid][1] for _, nid in top if nid not in bm25_best_by_node and nid in vec_best_by_node]
        if need_ids:
            marks = ",".join("?" for _ in need_ids)
            by_chunk = {
                str(r["chunk_id"]): r
                for r in self.store.fetchall(
                    f"SELECT chunk_id, heading, text FROM brain_chunks WHERE chunk_id IN ({marks})", need_ids
                )
            }
            for _, nid in top:
                if nid in bm25_best_by_node or nid not in vec_best_by_node:
                    continue
                sim, cid = vec_best_by_node[nid]
                row = by_chunk.get(cid)
                if row is not None:
                    vec_text[nid] = (sim, cid, str(row["heading"]), str(row["text"]))
        for score, nid in top:
            nd = allowed_nodes[nid]
            best_chunk = bm25_best_by_node.get(nid) or vec_text.get(nid)
            matched_chunk_id = best_chunk[1] if best_chunk else None
            heading = best_chunk[2] if best_chunk else nd["title"]
            snippet_raw = best_chunk[3] if best_chunk else nd["title"]
            snippet = snippet_raw[:320].strip()
            results.append(
                {
                    "node_id": nid,
                    "space": nd["space"],
                    "kind": nd["kind"],
                    "title": nd["title"],
                    "slug": nd["slug"],
                    "path": nd["path"],
                    "score": round(score, 6),
                    "heading": heading,
                    "snippet": snippet,
                    "tags": nd.get("tags", []),
                    "pinned": nd.get("pinned", False),
                    "provenance": {
                        "bm25_rank": bm25_ranks.get(nid),
                        "vector_rank": vec_ranks.get(nid),
                        "graph_rank": graph_ranks.get(nid),
                        "cosine": round(vec_best_by_node[nid][0], 6) if nid in vec_best_by_node else 0.0,
                        "matched_chunk_id": matched_chunk_id,
                        "source_path": nd["path"],
                        "updated_at": nd["updated_at"],
                    },
                }
            )
        return results

    def query(
        self,
        query: Optional[str] = None,
        space: Optional[str] = None,
        kind: Optional[str] = None,
        tag: Optional[str] = None,
        rel: Optional[str] = None,
        limit: int = 20,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        """Structured graph + hybrid query across Brain nodes and edges."""
        if query and query.strip():
            hits = self.search(
                query=query,
                space=space,
                kind=kind,
                tag=tag,
                limit=limit,
                agent_id=agent_id,
            )
        else:
            recent_nodes = self.recent(space=space, kind=kind, limit=limit * 2, agent_id=agent_id)
            tag_norm = tag.strip().lstrip("#").lower() if tag else None
            hits = [
                n
                for n in recent_nodes
                if tag_norm is None or tag_norm in n.get("tags", [])
            ][:limit]

        edges: list[dict[str, Any]] = []
        has_node_filters = bool(
            (query and query.strip())
            or space is not None
            or kind is not None
            or tag is not None
        )
        if rel and limit > 0:
            hit_ids = {h["node_id"] for h in hits}
            if not (has_node_filters and not hit_ids):
                edge_rows = self.store.fetchall(
                    """
                    SELECT e.edge_id, e.src, e.dst, e.rel, e.weight,
                           ns.space AS src_space, nd.space AS dst_space
                    FROM brain_edges e
                    JOIN brain_nodes ns ON ns.node_id = e.src
                    JOIN brain_nodes nd ON nd.node_id = e.dst
                    WHERE e.rel = ?
                    ORDER BY e.weight DESC, e.created_at DESC
                    """,
                    (rel.strip(),),
                )
                for e in edge_rows:
                    src_space = str(e["src_space"])
                    dst_space = str(e["dst_space"])
                    if not (
                        self.can_access(src_space, agent_id, required="read")
                        and self.can_access(dst_space, agent_id, required="read")
                    ):
                        continue
                    src_id = str(e["src"])
                    dst_id = str(e["dst"])
                    if has_node_filters and src_id not in hit_ids and dst_id not in hit_ids:
                        continue
                    edges.append(
                        {
                            "edge_id": str(e["edge_id"]),
                            "src": src_id,
                            "dst": dst_id,
                            "rel": str(e["rel"]),
                            "weight": float(e["weight"]),
                        }
                    )
                    if len(edges) >= limit:
                        break

        return {
            "query": query,
            "results": hits,
            "edges": edges,
            "count": len(hits),
        }

    # ------------------------------------------------------------------
    # Full deterministic rebuild from Markdown files on disk
    # ------------------------------------------------------------------

    def rebuild_index(self) -> dict[str, Any]:
        """Drop/clear SQLite index tables and rebuild nodes, edges, and chunks deterministically from disk.

        Note: ``brain_events`` is append-only and is NEVER deleted or modified by ``rebuild_index()``.
        """
        files = self.vault.list_markdown_files()
        parsed_records: list[tuple[str, str, str, ParsedNote, str, str]] = []
        node_lookup_by_id: dict[str, str] = {}
        node_lookup_by_slug: dict[str, list[str]] = {}

        for vf in files:
            try:
                raw_text = vf.abs_path.read_text(encoding="utf-8")
            except OSError:
                continue
            parsed = parse_markdown(raw_text, filename_stem=vf.abs_path.stem)
            fm = parsed.frontmatter

            try:
                space = validate_space(vf.space)
            except UsageError:
                continue

            slug = parsed.slug
            fm_id = fm.get("id")
            prefix = f"{space}/"
            if (
                isinstance(fm_id, str)
                and fm_id.strip().startswith(prefix)
                and len(fm_id.strip()) > len(prefix)
            ):
                candidate_id = fm_id.strip()
                suffix = candidate_id[len(prefix) :]
                if "/" not in suffix and ".." not in suffix:
                    node_id = candidate_id
                else:
                    node_id = f"{space}/{slug}"
            else:
                node_id = f"{space}/{slug}"

            mtime_iso = datetime.fromtimestamp(vf.mtime, tz=timezone.utc).isoformat()
            created_at = str(fm.get("created_at") or mtime_iso)
            updated_at = str(fm.get("updated_at") or mtime_iso)

            parsed_records.append((node_id, space, vf.rel_path, parsed, created_at, updated_at))
            node_lookup_by_id[node_id] = vf.rel_path
            node_lookup_by_slug.setdefault(slug, []).append(node_id)

        total_nodes = 0
        total_chunks = 0
        total_edges = 0

        with self._lock:
            with self.store.transaction(immediate=True):
                if self._fts5_available:
                    self.store.execute("DELETE FROM brain_chunks_fts")
                self.store.execute("DELETE FROM brain_chunks")
                self.store.execute("DELETE FROM brain_edges")
                self.store.execute("DELETE FROM brain_nodes")

                # Pass 1: insert nodes & chunks
                for node_id, space, rel_path, parsed, created_at, updated_at in parsed_records:
                    fm = parsed.frontmatter
                    kind = str(fm.get("kind") or "note").strip() or "note"
                    pinned = 1 if bool(fm.get("pinned", False)) else 0
                    created_by = str(fm.get("created_by") or "root")
                    valid_from = str(fm["valid_from"]) if fm.get("valid_from") is not None else None
                    valid_to = str(fm["valid_to"]) if fm.get("valid_to") is not None else None

                    stored_props = dict(fm)
                    stored_props["space"] = space
                    stored_props["id"] = node_id
                    stored_props["tags"] = parsed.tags

                    self.store.execute(
                        """
                        INSERT OR REPLACE INTO brain_nodes (
                            node_id, space, kind, title, slug, path, body_hash,
                            props_json, pinned, valid_from, valid_to,
                            created_by, created_at, updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            node_id,
                            space,
                            kind,
                            parsed.title,
                            parsed.slug,
                            rel_path,
                            parsed.body_hash,
                            json.dumps(stored_props, sort_keys=True),
                            pinned,
                            valid_from,
                            valid_to,
                            created_by,
                            created_at,
                            updated_at,
                        ),
                    )
                    total_nodes += 1
                    total_chunks += self._index_chunks_for_node(node_id, parsed)

                # Pass 2: resolve wikilinks & frontmatter links deterministically
                for node_id, space, _rel_path, parsed, created_at, _updated_at in parsed_records:
                    created_by = str(parsed.frontmatter.get("created_by") or "root")
                    total_edges += self._sync_edges_for_node(
                        node_id=node_id,
                        space=space,
                        parsed=parsed,
                        created_by=created_by,
                        created_at=created_at,
                        node_lookup_by_id=node_lookup_by_id,
                        node_lookup_by_slug=node_lookup_by_slug,
                    )

        return {
            "ok": True,
            "files_scanned": len(files),
            "nodes": total_nodes,
            "edges": total_edges,
            "chunks": total_chunks,
        }


# ---------------------------------------------------------------------------
# Kernel Command Models & Registration
# ---------------------------------------------------------------------------


class BrainSearchArgs(BaseModel):
    query: str
    space: Optional[str] = None
    kind: Optional[str] = None
    tag: Optional[str] = None
    limit: int = 10


class BrainReadArgs(BaseModel):
    node_id: str
    space: Optional[str] = None


class BrainWriteArgs(BaseModel):
    title: str
    body: str
    space: str = "shared"
    kind: str = "note"
    slug: Optional[str] = None
    tags: list[str] = Field(default_factory=list)
    props: dict[str, Any] = Field(default_factory=dict)
    pinned: bool = False
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None


class BrainLinkArgs(BaseModel):
    src: str
    dst: str
    rel: str = "relates_to"
    weight: float = 1.0
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None


class BrainNodeRefArgs(BaseModel):
    node_id: str
    space: Optional[str] = None


class BrainNeighborsArgs(BaseModel):
    node_id: str
    space: Optional[str] = None
    depth: int = 1


class BrainTimelineArgs(BaseModel):
    space: Optional[str] = None
    kind: Optional[str] = None
    since: Optional[str] = None
    until: Optional[str] = None
    limit: int = 50


class BrainQueryArgs(BaseModel):
    query: Optional[str] = None
    space: Optional[str] = None
    kind: Optional[str] = None
    tag: Optional[str] = None
    rel: Optional[str] = None
    limit: int = 20


class BrainRecentArgs(BaseModel):
    space: Optional[str] = None
    kind: Optional[str] = None
    limit: int = 20
    pinned_first: bool = True


class BrainPinArgs(BaseModel):
    node_id: str
    pinned: bool = True
    space: Optional[str] = None


class BrainEmptyArgs(BaseModel):
    pass


class BrainEventAppendArgs(BaseModel):
    kind: str
    payload: dict[str, Any] = Field(default_factory=dict)
    space: str = "shared"


class BrainAclSetArgs(BaseModel):
    space: str
    target_agent_id: str
    perm: Literal["read", "write", "admin", "none"]


class BrainAclListArgs(BaseModel):
    space: Optional[str] = None


class BrainObsidianConnectArgs(BaseModel):
    vault_path: Optional[str] = None
    mode: Literal["primary", "mirror"] = "mirror"
    mcp_server_id: Optional[str] = None
    mcp_transport: Optional[Literal["stdio", "http"]] = None
    mcp_command: Optional[list[str]] = None
    mcp_url: Optional[str] = None
    api_key: Optional[str] = None


class BrainObsidianSyncArgs(BaseModel):
    direction: Literal["bidirectional", "pull", "push"] = "bidirectional"


class BrainLibrarianActivityArgs(BaseModel):
    space: Optional[str] = None
    limit: int = Field(default=30, ge=1, le=200)


class BrainLibrarianUndoArgs(BaseModel):
    node_id: str = Field(..., min_length=1)
    space: Optional[str] = None


def _resolve_brain(ctx: Any) -> BrainManager:
    mgr = getattr(ctx, "brain", None)
    if mgr is None:
        raise UsageError("Brain manager is not available in this kernel context.")
    return mgr  # type: ignore[no-any-return]


def _resolve_librarian(ctx: Any) -> Any:
    lib = getattr(ctx, "librarian", None)
    if lib is not None:
        return lib
    brain = _resolve_brain(ctx)
    from aios.brain.librarian import BrainLibrarian

    lib = BrainLibrarian(brain)
    try:
        setattr(ctx, "librarian", lib)
    except Exception:
        pass
    return lib


def _caller(ctx: Any) -> str:
    return str(getattr(ctx, "agent_id", "root") or "root")


def _handle_search(ctx: Any, args: BrainSearchArgs) -> dict[str, Any]:
    results = _resolve_brain(ctx).search(
        query=args.query,
        space=args.space,
        kind=args.kind,
        tag=args.tag,
        limit=args.limit,
        agent_id=_caller(ctx),
    )
    return {"query": args.query, "results": results, "count": len(results)}


def _handle_read(ctx: Any, args: BrainReadArgs) -> dict[str, Any]:
    return _resolve_brain(ctx).read_note(
        node_id=args.node_id,
        space=args.space,
        agent_id=_caller(ctx),
    )


def _handle_write(ctx: Any, args: BrainWriteArgs) -> dict[str, Any]:
    return _resolve_brain(ctx).write_note(
        title=args.title,
        body=args.body,
        space=args.space,
        kind=args.kind,
        slug=args.slug,
        tags=args.tags,
        props=args.props,
        pinned=args.pinned,
        valid_from=args.valid_from,
        valid_to=args.valid_to,
        agent_id=_caller(ctx),
    )


def _handle_link(ctx: Any, args: BrainLinkArgs) -> dict[str, Any]:
    return _resolve_brain(ctx).link_nodes(
        src=args.src,
        dst=args.dst,
        rel=args.rel,
        weight=args.weight,
        valid_from=args.valid_from,
        valid_to=args.valid_to,
        agent_id=_caller(ctx),
    )


def _handle_backlinks(ctx: Any, args: BrainNodeRefArgs) -> dict[str, Any]:
    links = _resolve_brain(ctx).backlinks(
        node_id=args.node_id,
        space=args.space,
        agent_id=_caller(ctx),
    )
    return {"node_id": args.node_id, "backlinks": links, "count": len(links)}


def _handle_neighbors(ctx: Any, args: BrainNeighborsArgs) -> dict[str, Any]:
    return _resolve_brain(ctx).neighbors(
        node_id=args.node_id,
        space=args.space,
        depth=args.depth,
        agent_id=_caller(ctx),
    )


def _handle_timeline(ctx: Any, args: BrainTimelineArgs) -> dict[str, Any]:
    events = _resolve_brain(ctx).timeline(
        space=args.space,
        kind=args.kind,
        since=args.since,
        until=args.until,
        limit=args.limit,
        agent_id=_caller(ctx),
    )
    return {"events": events, "count": len(events)}


def _handle_query(ctx: Any, args: BrainQueryArgs) -> dict[str, Any]:
    return _resolve_brain(ctx).query(
        query=args.query,
        space=args.space,
        kind=args.kind,
        tag=args.tag,
        rel=args.rel,
        limit=args.limit,
        agent_id=_caller(ctx),
    )


def _handle_recent(ctx: Any, args: BrainRecentArgs) -> dict[str, Any]:
    notes = _resolve_brain(ctx).recent(
        space=args.space,
        kind=args.kind,
        limit=args.limit,
        pinned_first=args.pinned_first,
        agent_id=_caller(ctx),
    )
    return {"notes": notes, "count": len(notes)}


def _handle_pin(ctx: Any, args: BrainPinArgs) -> dict[str, Any]:
    return _resolve_brain(ctx).pin_note(
        node_id=args.node_id,
        pinned=args.pinned,
        space=args.space,
        agent_id=_caller(ctx),
    )


def _handle_rebuild(ctx: Any, _args: BrainEmptyArgs) -> dict[str, Any]:
    caller = _caller(ctx)
    if caller != "root":
        raise PolicyDeniedError(
            "Only 'root' agent can rebuild the Brain SQLite index.",
            details={"agent_id": caller},
        )
    return _resolve_brain(ctx).rebuild_index()


def _handle_event_append(ctx: Any, args: BrainEventAppendArgs) -> dict[str, Any]:
    return _resolve_brain(ctx).append_event(
        kind=args.kind,
        payload=args.payload,
        agent_id=_caller(ctx),
        space=args.space,
    )


def _handle_event_verify(ctx: Any, _args: BrainEmptyArgs) -> dict[str, Any]:
    return _resolve_brain(ctx).verify_event_chain()


def _handle_acl_set(ctx: Any, args: BrainAclSetArgs) -> dict[str, Any]:
    return _resolve_brain(ctx).set_acl(
        space=args.space,
        target_agent_id=args.target_agent_id,
        perm=args.perm,
        caller=_caller(ctx),
    )


def _handle_acl_list(ctx: Any, args: BrainAclListArgs) -> dict[str, Any]:
    entries = _resolve_brain(ctx).list_acl(space=args.space, caller=_caller(ctx))
    return {"acls": entries, "count": len(entries)}


def _handle_obsidian_connect(ctx: Any, args: BrainObsidianConnectArgs) -> dict[str, Any]:
    caller = _caller(ctx)
    if caller != "root":
        raise PolicyDeniedError(
            "Only 'root' agent can configure Obsidian vault connections.",
            details={"agent_id": caller},
        )
    return _resolve_brain(ctx).obsidian.connect_vault(
        vault_path=args.vault_path,
        mode=args.mode,
        mcp_server_id=args.mcp_server_id,
        mcp_transport=args.mcp_transport,
        mcp_command=args.mcp_command,
        mcp_url=args.mcp_url,
        api_key=args.api_key,
    )


def _handle_obsidian_status(ctx: Any, _args: BrainEmptyArgs) -> dict[str, Any]:
    status = _resolve_brain(ctx).obsidian.status()
    if _caller(ctx) != "root":
        return {
            "connected": bool(status.get("connected", False)),
            "mode": status.get("mode"),
        }
    return status


def _handle_obsidian_sync(ctx: Any, args: BrainObsidianSyncArgs) -> dict[str, Any]:
    caller = _caller(ctx)
    if caller != "root":
        raise PolicyDeniedError(
            "Only 'root' agent can sync the Obsidian vault.",
            details={"agent_id": caller},
        )
    return _resolve_brain(ctx).obsidian.sync_now(direction=args.direction)


def _handle_librarian_activity(ctx: Any, args: BrainLibrarianActivityArgs) -> dict[str, Any]:
    caller = _caller(ctx)
    lib = _resolve_librarian(ctx)
    activity = lib.recent_activity(
        limit=args.limit,
        agent_id=caller,
        space=args.space,
    )
    undo_info = lib.undo_summary(
        limit=args.limit,
        agent_id=caller,
        space=args.space,
    )
    return {
        "activity": activity,
        "count": len(activity),
        "undone_count": undo_info["undone_count"],
        "recent_undos": undo_info["recent_undos"],
    }


def _handle_librarian_undo(ctx: Any, args: BrainLibrarianUndoArgs) -> dict[str, Any]:
    return _resolve_librarian(ctx).undo_note(
        node_id=args.node_id,
        space=args.space,
        agent_id=_caller(ctx),
    )


def register_commands(registry: CommandRegistry) -> None:
    """Register all ``brain.*`` kernel commands (idempotent)."""
    specs = [
        CommandSpec(
            name="brain.search",
            description="Hybrid search across Brain notes (BM25 + vector + 1-hop graph RRF).",
            args_model=BrainSearchArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_search,
        ),
        CommandSpec(
            name="brain.read",
            description="Read a Brain note by node_id or slug with wikilinks and backlinks.",
            args_model=BrainReadArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_read,
        ),
        CommandSpec(
            name="brain.write",
            description="Write an Obsidian-compatible Markdown note and index it into the Brain graph.",
            args_model=BrainWriteArgs,
            required_capability="brain.write",
            handler=_handle_write,
        ),
        CommandSpec(
            name="brain.link",
            description="Create a typed directed edge between two Brain nodes.",
            args_model=BrainLinkArgs,
            required_capability="brain.write",
            handler=_handle_link,
        ),
        CommandSpec(
            name="brain.backlinks",
            description="List incoming backlinks to a Brain node.",
            args_model=BrainNodeRefArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_backlinks,
        ),
        CommandSpec(
            name="brain.neighbors",
            description="Walk 1..3-hop graph neighbors around a Brain node.",
            args_model=BrainNeighborsArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_neighbors,
        ),
        CommandSpec(
            name="brain.timeline",
            description="List chronological append-only Brain events.",
            args_model=BrainTimelineArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_timeline,
        ),
        CommandSpec(
            name="brain.query",
            description="Structured graph and hybrid search query over Brain nodes and edges.",
            args_model=BrainQueryArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_query,
        ),
        CommandSpec(
            name="brain.recent",
            description="List recently updated Brain notes.",
            args_model=BrainRecentArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_recent,
        ),
        CommandSpec(
            name="brain.pin",
            description="Pin or unpin a Brain note.",
            args_model=BrainPinArgs,
            required_capability="brain.write",
            handler=_handle_pin,
        ),
        CommandSpec(
            name="brain.rebuild",
            description="Deterministically rebuild Brain SQLite graph and search index from Markdown files.",
            args_model=BrainEmptyArgs,
            required_capability="brain.admin",
            handler=_handle_rebuild,
        ),
        CommandSpec(
            name="brain.event.append",
            description="Append a hash-chained event to the lossless Brain event log.",
            args_model=BrainEventAppendArgs,
            required_capability="brain.write",
            handler=_handle_event_append,
        ),
        CommandSpec(
            name="brain.event.verify",
            description="Verify SHA-256 hash chain integrity of brain_events.",
            args_model=BrainEmptyArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_event_verify,
        ),
        CommandSpec(
            name="brain.acl.set",
            description="Set per-space ACL permission (read, write, admin, none) for an agent.",
            args_model=BrainAclSetArgs,
            required_capability="brain.admin",
            handler=_handle_acl_set,
        ),
        CommandSpec(
            name="brain.acl.list",
            description="List Brain space ACL entries.",
            args_model=BrainAclListArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_acl_list,
        ),
        CommandSpec(
            name="brain.obsidian.connect",
            description="Connect an external Obsidian vault directory and/or Obsidian MCP server.",
            args_model=BrainObsidianConnectArgs,
            required_capability="brain.admin",
            handler=_handle_obsidian_connect,
        ),
        CommandSpec(
            name="brain.obsidian.status",
            description="Show Obsidian vault and MCP bridge connection status.",
            args_model=BrainEmptyArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_obsidian_status,
        ),
        CommandSpec(
            name="brain.obsidian.sync",
            description="Sync Markdown notes with the connected Obsidian vault and re-index.",
            args_model=BrainObsidianSyncArgs,
            required_capability="brain.admin",
            handler=_handle_obsidian_sync,
        ),
        CommandSpec(
            name="brain.librarian.activity",
            description="List recent Brain Librarian extracted notes and undo summary.",
            args_model=BrainLibrarianActivityArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_librarian_activity,
        ),
        CommandSpec(
            name="brain.librarian.undo",
            description="Losslessly undo a Brain Librarian-generated note while preserving an event snapshot.",
            args_model=BrainLibrarianUndoArgs,
            required_capability="brain.write",
            handler=_handle_librarian_undo,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
