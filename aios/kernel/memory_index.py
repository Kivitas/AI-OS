from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import struct
from abc import ABC, abstractmethod
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Iterable, Optional, Sequence

from aios.core.models import utc_now_iso
from aios.store.sqlite_store import SQLiteStore

_WORD_RE = re.compile(r"[0-9a-zA-Z_]+")


def _normalize_text(text: str) -> str:
    return " ".join(text.lower().split())


def _tokenize_words(text: str) -> list[str]:
    return _WORD_RE.findall(text.lower())


def _build_fts5_query(query: str) -> str:
    tokens = _tokenize_words(query)
    if not tokens:
        return ""
    seen: set[str] = set()
    unique_tokens: list[str] = []
    for tok in tokens:
        if tok not in seen:
            seen.add(tok)
            unique_tokens.append(tok)
    return " OR ".join(f'"{tok}"' for tok in unique_tokens)


def _flatten_to_text(value: Any, max_chars: int = 8192) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    elif isinstance(value, (int, float, bool)):
        text = str(value)
    elif isinstance(value, dict):
        parts: list[str] = []
        for k, v in value.items():
            v_str = _flatten_to_text(v, max_chars=max_chars)
            if v_str:
                parts.append(f"{k} {v_str}")
            else:
                parts.append(str(k))
        text = " ".join(parts)
    elif isinstance(value, (list, tuple, set)):
        parts = [_flatten_to_text(item, max_chars=max_chars) for item in value]
        text = " ".join(p for p in parts if p)
    else:
        try:
            text = json.dumps(value, default=str)
        except Exception:
            text = str(value)
    if len(text) > max_chars:
        return text[:max_chars]
    return text


def cosine_similarity(
    vec_a: Sequence[float],
    vec_b: Sequence[float],
    norm_a: Optional[float] = None,
    norm_b: Optional[float] = None,
) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    na = norm_a if norm_a is not None else math.sqrt(sum(x * x for x in vec_a))
    nb = norm_b if norm_b is not None else math.sqrt(sum(y * y for y in vec_b))
    if na <= 0.0 or nb <= 0.0:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    return dot / (na * nb)


def _recency_boost(updated_at: Optional[str], now_ts: Optional[float] = None) -> float:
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
    ref_ts = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    age_days = max(0.0, (ref_ts - ts) / 86400.0)
    # Gentle bounded boost so exact/semantic matches dominate while fresher records break ties.
    return 0.002 / (1.0 + age_days)


def rrf_fuse(
    bm25_ranks: dict[str, int],
    vector_ranks: dict[str, int],
    *,
    k: int = 60,
    recency_by_id: Optional[dict[str, float]] = None,
    bm25_weight: float = 1.0,
    vector_weight: float = 1.0,
) -> dict[str, float]:
    """Combine BM25 ranks (1-indexed) and vector cosine ranks (1-indexed) via RRF + recency boost."""
    all_ids = set(bm25_ranks.keys()) | set(vector_ranks.keys())
    scores: dict[str, float] = {}
    recency_map = recency_by_id or {}
    for doc_id in all_ids:
        score = 0.0
        b_rank = bm25_ranks.get(doc_id)
        if b_rank is not None and b_rank > 0:
            score += bm25_weight / (k + b_rank)
        v_rank = vector_ranks.get(doc_id)
        if v_rank is not None and v_rank > 0:
            score += vector_weight / (k + v_rank)
        score += recency_map.get(doc_id, 0.0)
        scores[doc_id] = score
    return scores


class EmbeddingProvider(ABC):
    """Abstract interface for text embedding providers."""

    @property
    @abstractmethod
    def dim(self) -> int:
        """Dimensionality of output vectors."""

    @abstractmethod
    def embed(self, text: str) -> list[float]:
        """Embed a single text string into a float vector."""

    def embed_batch(self, texts: Sequence[str]) -> list[list[float]]:
        return [self.embed(t) for t in texts]


class LocalHashNGramEmbedder(EmbeddingProvider):
    """Deterministic zero-dependency signed feature-hashing embedder over word 1-2 grams & char 3-4 grams."""

    def __init__(self, dim: int = 128) -> None:
        if dim <= 0:
            raise ValueError("Embedding dimension must be positive.")
        self._dim = int(dim)

    @property
    def dim(self) -> int:
        return self._dim

    @staticmethod
    def _extract_features(text: str) -> Counter[str]:
        counts: Counter[str] = Counter()
        words = _tokenize_words(text)
        if not words:
            norm = _normalize_text(text)
            if not norm:
                return counts
            words = [norm]

        # Word unigrams (weighted 2x via repeated prefix or direct weight via separate feature channels)
        for w in words:
            counts[f"w1:{w}"] += 2
            # Add bounded character 3-4 grams per word for morphological & typo resilience
            padded = f"^{w}$"
            w_len = len(padded)
            if w_len >= 3:
                for i in range(w_len - 2):
                    counts[f"c3:{padded[i : i + 3]}"] += 1
            if w_len >= 4:
                for i in range(w_len - 3):
                    counts[f"c4:{padded[i : i + 4]}"] += 1

        # Word bigrams for phrase/order affinity
        for i in range(len(words) - 1):
            counts[f"w2:{words[i]}_{words[i + 1]}"] += 2

        return counts

    def embed(self, text: str) -> list[float]:
        features = self._extract_features(text)
        if not features:
            return [0.0] * self._dim

        vec = [0.0] * self._dim
        dim = self._dim
        for feat, tf in features.items():
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            idx_raw, sign_byte = struct.unpack("<IB", digest[:5])
            bucket = idx_raw % dim
            sign = 1.0 if (sign_byte & 1) == 0 else -1.0
            weight = 1.0 + math.log(float(tf))
            vec[bucket] += sign * weight

        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0.0:
            inv = 1.0 / norm
            vec = [v * inv for v in vec]
        return vec


class MemoryIndex:
    """Manages SQLite FTS5 tables, tag index, vector embeddings, and hybrid RRF recall."""

    def __init__(
        self,
        store: SQLiteStore,
        embedder: Optional[EmbeddingProvider] = None,
    ) -> None:
        self.store = store
        self.embedder: EmbeddingProvider = embedder or LocalHashNGramEmbedder(dim=128)
        self.fts5_available: bool = False
        self._init_schema()
        self._backfill_if_needed()

    def _init_schema(self) -> None:
        with self.store.transaction(immediate=True):
            # Ensure base tables exist even if an external custom schema was used
            self.store.execute(
                """
                CREATE TABLE IF NOT EXISTS episode_tags (
                    episode_id INTEGER NOT NULL,
                    tag TEXT NOT NULL,
                    PRIMARY KEY(tag, episode_id)
                )
                """
            )
            self.store.execute(
                "CREATE INDEX IF NOT EXISTS idx_episode_tags_episode_id ON episode_tags(episode_id)"
            )
            self.store.execute(
                """
                CREATE TABLE IF NOT EXISTS memory_vectors (
                    doc_kind TEXT NOT NULL,
                    doc_id TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    dim INTEGER NOT NULL,
                    vec_json TEXT NOT NULL,
                    norm REAL NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(doc_kind, doc_id)
                )
                """
            )
            self.store.execute(
                "CREATE INDEX IF NOT EXISTS idx_memory_vectors_scope ON memory_vectors(doc_kind, namespace, agent_id)"
            )

            try:
                self.store.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS episodes_fts USING fts5(
                        episode_id UNINDEXED,
                        agent_id UNINDEXED,
                        kind UNINDEXED,
                        summary,
                        tags,
                        data_text,
                        tokenize='porter unicode61'
                    )
                    """
                )
                self.store.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS memory_kv_fts USING fts5(
                        doc_id UNINDEXED,
                        namespace UNINDEXED,
                        agent_id UNINDEXED,
                        key,
                        value_text,
                        tokenize='porter unicode61'
                    )
                    """
                )
                self.fts5_available = True
            except sqlite3.OperationalError:
                self.fts5_available = False

    def _backfill_if_needed(self) -> None:
        """Index any pre-existing episodes or KV rows missing from episode_tags / memory_vectors / FTS5."""
        # Backfill episode_tags and missing episode vectors/FTS
        ep_rows = self.store.fetchall(
            """
            SELECT e.id, e.agent_id, e.kind, e.summary, e.tags_json, e.data_json, e.created_at
            FROM episodes e
            WHERE NOT EXISTS (
                SELECT 1 FROM memory_vectors mv
                WHERE mv.doc_kind = 'episode' AND mv.doc_id = CAST(e.id AS TEXT)
            )
            """
        )
        if ep_rows:
            for row in ep_rows:
                try:
                    tags = json.loads(row["tags_json"])
                except Exception:
                    tags = []
                try:
                    data = json.loads(row["data_json"])
                except Exception:
                    data = {}
                self.index_episode(
                    episode_id=int(row["id"]),
                    agent_id=str(row["agent_id"]),
                    kind=str(row["kind"]),
                    summary=str(row["summary"]),
                    tags=tags if isinstance(tags, list) else [],
                    data=data if isinstance(data, dict) else {},
                    updated_at=str(row["created_at"]),
                )

        # Also backfill episode_tags if episodes exist with tags but no episode_tags rows
        missing_tag_rows = self.store.fetchall(
            """
            SELECT e.id, e.tags_json
            FROM episodes e
            WHERE e.tags_json != '[]'
              AND NOT EXISTS (
                  SELECT 1 FROM episode_tags et WHERE et.episode_id = e.id
              )
            """
        )
        if missing_tag_rows:
            with self.store.transaction(immediate=True):
                for row in missing_tag_rows:
                    try:
                        tags = json.loads(row["tags_json"])
                    except Exception:
                        tags = []
                    if isinstance(tags, list):
                        for tag in {str(t) for t in tags if str(t)}:
                            self.store.execute(
                                "INSERT OR IGNORE INTO episode_tags (episode_id, tag) VALUES (?, ?)",
                                (int(row["id"]), tag),
                            )

        # Backfill missing KV vectors/FTS
        kv_rows = self.store.fetchall(
            """
            SELECT k.namespace, k.key, k.value_json, k.agent_id, k.updated_at
            FROM memory_kv k
            WHERE NOT EXISTS (
                SELECT 1 FROM memory_vectors mv
                WHERE mv.doc_kind = 'kv' AND mv.doc_id = (k.namespace || char(31) || k.key)
            )
            """
        )
        if kv_rows:
            for row in kv_rows:
                try:
                    val = json.loads(row["value_json"])
                except Exception:
                    val = row["value_json"]
                self.index_kv(
                    namespace=str(row["namespace"]),
                    key=str(row["key"]),
                    value=val,
                    agent_id=str(row["agent_id"]),
                    updated_at=str(row["updated_at"]),
                )

    @staticmethod
    def kv_doc_id(namespace: str, key: str) -> str:
        return f"{namespace}\x1f{key}"

    @staticmethod
    def parse_kv_doc_id(doc_id: str) -> tuple[str, str]:
        if "\x1f" in doc_id:
            ns, k = doc_id.split("\x1f", 1)
            return ns, k
        return "", doc_id

    def _upsert_vector(
        self,
        doc_kind: str,
        doc_id: str,
        namespace: str,
        agent_id: str,
        text: str,
        updated_at: Optional[str] = None,
    ) -> None:
        vec = self.embedder.embed(text)
        norm = math.sqrt(sum(v * v for v in vec))
        ts = updated_at or utc_now_iso()
        self.store.execute(
            """
            INSERT INTO memory_vectors (doc_kind, doc_id, namespace, agent_id, dim, vec_json, norm, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(doc_kind, doc_id) DO UPDATE SET
                namespace = excluded.namespace,
                agent_id = excluded.agent_id,
                dim = excluded.dim,
                vec_json = excluded.vec_json,
                norm = excluded.norm,
                updated_at = excluded.updated_at
            """,
            (doc_kind, doc_id, namespace, agent_id, len(vec), json.dumps(vec), norm, ts),
        )

    def index_kv(
        self,
        namespace: str,
        key: str,
        value: Any,
        agent_id: str,
        updated_at: Optional[str] = None,
    ) -> None:
        doc_id = self.kv_doc_id(namespace, key)
        value_text = _flatten_to_text(value)
        embed_text = f"{namespace} {key} {value_text}".strip()
        with self.store.transaction(immediate=True):
            self._upsert_vector(
                doc_kind="kv",
                doc_id=doc_id,
                namespace=namespace,
                agent_id=agent_id,
                text=embed_text,
                updated_at=updated_at,
            )
            if self.fts5_available:
                self.store.execute("DELETE FROM memory_kv_fts WHERE doc_id = ?", (doc_id,))
                self.store.execute(
                    """
                    INSERT INTO memory_kv_fts (doc_id, namespace, agent_id, key, value_text)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (doc_id, namespace, agent_id, key, value_text),
                )

    def delete_kv(self, namespace: str, key: str) -> None:
        doc_id = self.kv_doc_id(namespace, key)
        with self.store.transaction(immediate=True):
            self.store.execute(
                "DELETE FROM memory_vectors WHERE doc_kind = 'kv' AND doc_id = ?",
                (doc_id,),
            )
            if self.fts5_available:
                self.store.execute("DELETE FROM memory_kv_fts WHERE doc_id = ?", (doc_id,))

    def index_episode(
        self,
        episode_id: int,
        agent_id: str,
        kind: str,
        summary: str,
        tags: Sequence[str],
        data: dict[str, Any],
        updated_at: Optional[str] = None,
    ) -> None:
        unique_tags = sorted({str(t) for t in tags if str(t)})
        tags_text = " ".join(unique_tags)
        data_text = _flatten_to_text(data)
        embed_text = f"{kind} {summary} {tags_text} {data_text}".strip()
        doc_id = str(episode_id)

        with self.store.transaction(immediate=True):
            self.store.execute("DELETE FROM episode_tags WHERE episode_id = ?", (episode_id,))
            if unique_tags:
                self.store.executemany(
                    "INSERT OR IGNORE INTO episode_tags (episode_id, tag) VALUES (?, ?)",
                    [(episode_id, t) for t in unique_tags],
                )
            self._upsert_vector(
                doc_kind="episode",
                doc_id=doc_id,
                namespace="",
                agent_id=agent_id,
                text=embed_text,
                updated_at=updated_at,
            )
            if self.fts5_available:
                self.store.execute("DELETE FROM episodes_fts WHERE rowid = ?", (episode_id,))
                self.store.execute(
                    """
                    INSERT INTO episodes_fts (rowid, episode_id, agent_id, kind, summary, tags, data_text)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (episode_id, episode_id, agent_id, kind, summary, tags_text, data_text),
                )

    def delete_episodes(self, episode_ids: Iterable[int]) -> None:
        ids = [int(eid) for eid in episode_ids]
        if not ids:
            return
        with self.store.transaction(immediate=True):
            for eid in ids:
                self.store.execute("DELETE FROM episode_tags WHERE episode_id = ?", (eid,))
                self.store.execute(
                    "DELETE FROM memory_vectors WHERE doc_kind = 'episode' AND doc_id = ?",
                    (str(eid),),
                )
                if self.fts5_available:
                    self.store.execute("DELETE FROM episodes_fts WHERE rowid = ?", (eid,))

    def _search_episode_bm25(
        self,
        query: str,
        agent_id: Optional[str],
        candidate_limit: int,
    ) -> dict[str, int]:
        if not self.fts5_available:
            return {}
        fts_query = _build_fts5_query(query)
        if not fts_query:
            return {}
        sql = """
            SELECT episode_id, bm25(episodes_fts) AS rank_score
            FROM episodes_fts
            WHERE episodes_fts MATCH ?
        """
        params: list[Any] = [fts_query]
        if agent_id is not None:
            sql += " AND agent_id = ?"
            params.append(agent_id)
        sql += " ORDER BY rank_score ASC LIMIT ?"
        params.append(candidate_limit)
        try:
            rows = self.store.fetchall(sql, params)
        except sqlite3.OperationalError:
            return {}
        return {str(row["episode_id"]): idx + 1 for idx, row in enumerate(rows)}

    def _search_kv_bm25(
        self,
        query: str,
        namespace: Optional[str],
        agent_id: Optional[str],
        candidate_limit: int,
    ) -> dict[str, int]:
        if not self.fts5_available:
            return {}
        fts_query = _build_fts5_query(query)
        if not fts_query:
            return {}
        sql = """
            SELECT doc_id, bm25(memory_kv_fts) AS rank_score
            FROM memory_kv_fts
            WHERE memory_kv_fts MATCH ?
        """
        params: list[Any] = [fts_query]
        if namespace is not None:
            sql += " AND namespace = ?"
            params.append(namespace)
        if agent_id is not None:
            sql += " AND agent_id = ?"
            params.append(agent_id)
        sql += " ORDER BY rank_score ASC LIMIT ?"
        params.append(candidate_limit)
        try:
            rows = self.store.fetchall(sql, params)
        except sqlite3.OperationalError:
            return {}
        return {str(row["doc_id"]): idx + 1 for idx, row in enumerate(rows)}

    def _search_vectors(
        self,
        doc_kind: str,
        query_vec: list[float],
        query_norm: float,
        *,
        namespace: Optional[str] = None,
        agent_id: Optional[str] = None,
        candidate_limit: int = 50,
    ) -> tuple[dict[str, int], dict[str, float], dict[str, float]]:
        if query_norm <= 0.0:
            return {}, {}, {}

        conditions = ["doc_kind = ?"]
        params: list[Any] = [doc_kind]
        if doc_kind == "kv" and namespace is not None:
            conditions.append("namespace = ?")
            params.append(namespace)
        if agent_id is not None:
            conditions.append("agent_id = ?")
            params.append(agent_id)

        sql = f"""
            SELECT doc_id, dim, vec_json, norm, updated_at
            FROM memory_vectors
            WHERE {' AND '.join(conditions)}
        """
        rows = self.store.fetchall(sql, params)
        scored: list[tuple[str, float, float]] = []
        sim_by_id: dict[str, float] = {}
        recency_by_id: dict[str, float] = {}
        q_dim = len(query_vec)
        for row in rows:
            if int(row["dim"]) != q_dim:
                continue
            try:
                vec = json.loads(row["vec_json"])
            except Exception:
                continue
            sim = cosine_similarity(query_vec, vec, norm_a=query_norm, norm_b=float(row["norm"]))
            doc_id = str(row["doc_id"])
            sim_by_id[doc_id] = sim
            recency_by_id[doc_id] = _recency_boost(row["updated_at"])
            if sim > 0.0:
                scored.append((doc_id, sim, recency_by_id[doc_id]))

        scored.sort(key=lambda item: (item[1], item[2]), reverse=True)
        ranks = {doc_id: idx + 1 for idx, (doc_id, _, _) in enumerate(scored[:candidate_limit])}
        return ranks, sim_by_id, recency_by_id

    def recall_candidates(
        self,
        query: str,
        *,
        scope: str = "all",
        namespace: Optional[str] = None,
        agent_id: Optional[str] = None,
        candidate_limit: int = 50,
    ) -> list[dict[str, Any]]:
        query_vec = self.embedder.embed(query)
        query_norm = math.sqrt(sum(v * v for v in query_vec))
        candidates: list[dict[str, Any]] = []

        if scope in ("all", "episodes"):
            ep_bm25 = self._search_episode_bm25(query, agent_id=agent_id, candidate_limit=candidate_limit)
            ep_vec_ranks, ep_sims, ep_recency = self._search_vectors(
                "episode",
                query_vec,
                query_norm,
                agent_id=agent_id,
                candidate_limit=candidate_limit,
            )
            ep_scores = rrf_fuse(ep_bm25, ep_vec_ranks, recency_by_id=ep_recency)
            for doc_id, score in ep_scores.items():
                candidates.append(
                    {
                        "kind": "episode",
                        "doc_id": doc_id,
                        "score": score,
                        "bm25_rank": ep_bm25.get(doc_id),
                        "vector_rank": ep_vec_ranks.get(doc_id),
                        "vector_similarity": round(ep_sims.get(doc_id, 0.0), 6),
                    }
                )

        if scope in ("all", "kv"):
            kv_bm25 = self._search_kv_bm25(
                query, namespace=namespace, agent_id=agent_id, candidate_limit=candidate_limit
            )
            kv_vec_ranks, kv_sims, kv_recency = self._search_vectors(
                "kv",
                query_vec,
                query_norm,
                namespace=namespace,
                agent_id=agent_id,
                candidate_limit=candidate_limit,
            )
            kv_scores = rrf_fuse(kv_bm25, kv_vec_ranks, recency_by_id=kv_recency)
            for doc_id, score in kv_scores.items():
                candidates.append(
                    {
                        "kind": "kv",
                        "doc_id": doc_id,
                        "score": score,
                        "bm25_rank": kv_bm25.get(doc_id),
                        "vector_rank": kv_vec_ranks.get(doc_id),
                        "vector_similarity": round(kv_sims.get(doc_id, 0.0), 6),
                    }
                )

        candidates.sort(
            key=lambda c: (
                c["score"],
                c["vector_similarity"],
                -(c["bm25_rank"] if c["bm25_rank"] is not None else 10**9),
            ),
            reverse=True,
        )
        return candidates
