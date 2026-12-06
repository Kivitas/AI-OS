# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Embedding engine for AIOS Brain with SQLite content-hash caching and offline hash-ngram fallback."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from typing import Any, Callable, Optional, Sequence

from aios.brain.parser import content_hash
from aios.core.models import utc_now_iso

_WORD_RE = re.compile(r"[0-9a-zA-Z_]+")

ProviderEmbedFn = Callable[[list[str]], list[list[float]]]


def cosine_similarity(
    vec_a: Sequence[float],
    vec_b: Sequence[float],
) -> float:
    """Compute pure-Python cosine similarity between two equal-length float vectors."""
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = 0.0
    norm_a = 0.0
    norm_b = 0.0
    for a, b in zip(vec_a, vec_b):
        dot += a * b
        norm_a += a * a
        norm_b += b * b
    if norm_a <= 0.0 or norm_b <= 0.0:
        return 0.0
    return dot / (math.sqrt(norm_a) * math.sqrt(norm_b))


def local_hash_ngram_embed(text: str, dim: int = 128) -> list[float]:
    """Fast, deterministic zero-dependency signed feature-hashing embedder.

    Combines word unigrams, word bigrams, and character 3-grams, then L2-normalizes.
    """
    if dim <= 0:
        raise ValueError("Embedding dimension must be positive.")
    vec = [0.0] * dim
    words = _WORD_RE.findall((text or "").lower())
    if not words:
        return vec

    features: list[tuple[str, float]] = []
    for w in words:
        features.append((f"w:{w}", 1.5))
        if len(w) >= 3:
            padded = f"<{w}>"
            for idx in range(len(padded) - 2):
                features.append((f"c3:{padded[idx : idx + 3]}", 0.5))
    for i in range(len(words) - 1):
        features.append((f"b:{words[i]}_{words[i + 1]}", 1.0))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "little")
        bucket = val % dim
        sign = 1.0 if ((val >> 63) & 1) == 0 else -1.0
        vec[bucket] += sign * weight

    norm = math.sqrt(sum(x * x for x in vec))
    if norm > 0.0:
        inv = 1.0 / norm
        vec = [round(x * inv, 6) for x in vec]
    return vec


class BrainEmbedder:
    """Brain embedding service with optional provider callable, SQLite cache, and offline fallback."""

    LOCAL_MODEL_ID = "local-hash-ngram-v1"

    def __init__(
        self,
        store: Any = None,
        provider_embed_fn: Optional[ProviderEmbedFn] = None,
        model_id: Optional[str] = None,
        dim: int = 128,
    ) -> None:
        self.store = store
        self.provider_embed_fn = provider_embed_fn
        self.dim = int(dim)
        self.model_id = model_id or (
            "provider-embed" if provider_embed_fn is not None else self.LOCAL_MODEL_ID
        )
        self._mem_cache: dict[tuple[str, str], list[float]] = {}

    def _cache_get(self, text_hash: str, model_id: str) -> Optional[list[float]]:
        key = (text_hash, model_id)
        if key in self._mem_cache:
            return self._mem_cache[key]
        if self.store is None:
            return None
        try:
            row = self.store.fetchone(
                """
                SELECT embedding_json
                FROM brain_embedding_cache
                WHERE text_hash = ? AND model_id = ?
                """,
                (text_hash, model_id),
            )
            if row is not None:
                vec = json.loads(row["embedding_json"])
                if isinstance(vec, list):
                    floats = [float(x) for x in vec]
                    self._mem_cache[key] = floats
                    return floats
        except (sqlite3.Error, ValueError, TypeError):
            return None
        return None

    def _cache_put(self, text_hash: str, model_id: str, vec: list[float]) -> None:
        self._mem_cache[(text_hash, model_id)] = vec
        if self.store is None:
            return
        try:
            self.store.execute(
                """
                INSERT INTO brain_embedding_cache (text_hash, model_id, dim, embedding_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(text_hash, model_id) DO UPDATE SET
                    dim = excluded.dim,
                    embedding_json = excluded.embedding_json,
                    updated_at = excluded.updated_at
                """,
                (text_hash, model_id, len(vec), json.dumps(vec), utc_now_iso()),
            )
        except sqlite3.Error:
            pass

    def _embed_via_provider(self, texts: list[str]) -> Optional[list[list[float]]]:
        if self.provider_embed_fn is None or not texts:
            return None
        try:
            raw = self.provider_embed_fn(texts)
            if isinstance(raw, list) and len(raw) == len(texts):
                parsed = [[float(v) for v in row] for row in raw]
                if all(len(row) > 0 for row in parsed):
                    return parsed
        except Exception:
            return None
        return None

    def embed_batch(
        self,
        texts: Sequence[str],
        text_hashes: Optional[Sequence[str]] = None,
    ) -> list[list[float]]:
        """Embed a batch of texts using SQLite content-hash cache and provider/local fallback."""
        if not texts:
            return []

        hashes = (
            list(text_hashes)
            if text_hashes is not None and len(text_hashes) == len(texts)
            else [content_hash(t) for t in texts]
        )

        active_model = self.model_id if self.provider_embed_fn is not None else self.LOCAL_MODEL_ID
        results: list[Optional[list[float]]] = [None] * len(texts)
        missing_indices: list[int] = []
        missing_texts: list[str] = []

        for idx, (txt, h) in enumerate(zip(texts, hashes)):
            cached = self._cache_get(h, active_model)
            if cached is not None:
                results[idx] = cached
            else:
                missing_indices.append(idx)
                missing_texts.append(txt)

        if missing_indices:
            provider_vecs = self._embed_via_provider(missing_texts)
            if provider_vecs is not None:
                for idx, vec in zip(missing_indices, provider_vecs):
                    self._cache_put(hashes[idx], active_model, vec)
                    results[idx] = vec
            else:
                for idx in missing_indices:
                    fallback_cached = self._cache_get(hashes[idx], self.LOCAL_MODEL_ID)
                    if fallback_cached is not None:
                        results[idx] = fallback_cached
                    else:
                        vec = local_hash_ngram_embed(texts[idx], dim=self.dim)
                        self._cache_put(hashes[idx], self.LOCAL_MODEL_ID, vec)
                        results[idx] = vec

        return [v if v is not None else [0.0] * self.dim for v in results]

    def embed(self, text: str, text_hash: Optional[str] = None) -> list[float]:
        """Embed a single text string."""
        h = text_hash or content_hash(text)
        return self.embed_batch([text], [h])[0]
