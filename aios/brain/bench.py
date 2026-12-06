# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Synthetic Brain scale benchmark: index build, query latency and recall@k on planted facts."""

from __future__ import annotations

import random
import shutil
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from aios.brain.manager import BrainManager
from aios.brain.parser import serialize_note
from aios.core.config import AIOSConfig
from aios.store.sqlite_store import SQLiteStore

_SYLLABLES = (
    "ba be bi bo bu ca ce ci co cu da de di do du fa fe fi fo fu ga ge gi go gu "
    "ka ke ki ko ku la le li lo lu ma me mi mo mu na ne ni no nu pa pe pi po pu "
    "ra re ri ro ru sa se si so su ta te ti to tu va ve vi vo vu za ze zi zo zu"
).split()
_SPACES = ("shared", "daily", "obsidian")


def _make_vocab(rng: random.Random, size: int) -> list[str]:
    words: set[str] = set()
    while len(words) < size:
        words.add("".join(rng.choice(_SYLLABLES) for _ in range(rng.randint(2, 4))))
    return sorted(words)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(pct / 100.0 * (len(ordered) - 1)))))
    return ordered[idx]


MAX_BENCH_NOTES = 100_000
MAX_BENCH_QUERIES = 10_000
MAX_BENCH_TOP_K = 100


def _validate_bench_home(root: Path, allow_existing: bool = False) -> None:
    if not root.exists():
        return
    if not root.is_dir():
        raise ValueError(f"bench home path exists and is not a directory: {root}")
    if not allow_existing:
        if (root / "aios.db").exists() or (root / "brain").exists():
            raise ValueError(
                f"bench home directory looks like an existing AIOS home (contains aios.db or brain/): {root}"
            )
        if any(root.iterdir()):
            raise ValueError(f"bench home directory must be empty: {root}")


def run_brain_bench(
    notes: int = 5000,
    planted: int = 50,
    queries: int = 200,
    top_k: int = 5,
    seed: int = 1337,
    home: Optional[Path] = None,
    agent_id: str = "root",
    allow_existing: bool = False,
) -> dict[str, Any]:
    """Generate ``notes`` synthetic notes (``planted`` carry a unique fact) and measure the Brain.

    Notes are written straight into the Markdown vault and indexed with ``rebuild_index`` (this is the
    "index build" figure). Query latency is measured for ``queries`` searches (planted-fact questions
    plus filler queries) executed through ``BrainManager.search`` as ``agent_id``. Recall@k is the
    fraction of planted-fact questions whose source note appears in the top ``top_k`` results.
    """
    if notes < 0 or notes > MAX_BENCH_NOTES:
        raise ValueError(f"notes must be between 0 and {MAX_BENCH_NOTES} (got {notes})")
    if planted < 0 or planted > notes:
        raise ValueError(f"planted must be between 0 and notes ({notes}) (got {planted})")
    if queries < 0 or queries > MAX_BENCH_QUERIES:
        raise ValueError(f"queries must be between 0 and {MAX_BENCH_QUERIES} (got {queries})")
    if top_k < 1 or top_k > MAX_BENCH_TOP_K:
        raise ValueError(f"top_k must be between 1 and {MAX_BENCH_TOP_K} (got {top_k})")

    rng = random.Random(seed)
    vocab = _make_vocab(rng, 3000)
    own_home = home is None
    if own_home:
        root = Path(tempfile.mkdtemp(prefix="aios-brain-bench-"))
    else:
        root = Path(home).expanduser().resolve()
        _validate_bench_home(root, allow_existing=allow_existing)
    store: Optional[SQLiteStore] = None
    try:
        config = AIOSConfig(home_dir=root)
        config.ensure_dirs()
        store = SQLiteStore(config.db_path)
        brain = BrainManager(config=config, store=store)

        planted_idx = set(rng.sample(range(notes), planted))
        planted_facts: list[tuple[str, str]] = []  # (node_id, question)
        t0 = time.perf_counter()
        for i in range(notes):
            space = _SPACES[i % len(_SPACES)]
            slug = f"note-{i:05d}"
            title = f"{rng.choice(vocab)} {rng.choice(vocab)} {i}"
            paras = [
                " ".join(rng.choice(vocab) for _ in range(rng.randint(30, 60))) for _ in range(rng.randint(2, 4))
            ]
            if i in planted_idx:
                code = f"{rng.choice(vocab)}-{rng.choice(vocab)}-{rng.randint(100, 999)}"
                subject = f"{rng.choice(vocab)}{rng.choice(vocab)} {rng.choice(vocab)}"
                title = f"Fact about {subject}"
                paras.insert(
                    rng.randint(0, len(paras)),
                    f"The activation code for the {subject} gateway is {code}.",
                )
                planted_facts.append((f"{space}/{slug}", f"what is the activation code of the {subject} gateway"))
            fm = {
                "id": f"{space}/{slug}",
                "title": title,
                "kind": "note",
                "space": space,
                "slug": slug,
                "tags": ["bench"],
                "created_by": "root",
            }
            brain.vault.write_note(space, f"{slug}.md", serialize_note(fm, "\n\n".join(paras)))
        gen_s = time.perf_counter() - t0

        t0 = time.perf_counter()
        summary = brain.rebuild_index()
        build_s = time.perf_counter() - t0

        filler = [" ".join(rng.choice(vocab) for _ in range(rng.randint(2, 6))) for _ in range(max(0, queries))]
        qs: list[tuple[Optional[str], str]] = [(nid, qtext) for nid, qtext in planted_facts]
        qs.extend((None, f) for f in filler[: max(0, queries - len(qs))])

        latencies: list[float] = []
        hits = 0
        planted_asked = 0
        brain.search("warmup query", limit=top_k, agent_id=agent_id)
        for expected, qtext in qs:
            t = time.perf_counter()
            res = brain.search(qtext, limit=top_k, agent_id=agent_id)
            latencies.append((time.perf_counter() - t) * 1000.0)
            if expected is not None:
                planted_asked += 1
                if any(r["node_id"] == expected for r in res):
                    hits += 1

        return {
            "notes": notes,
            "chunks": int(summary.get("chunks", 0)),
            "planted": planted_asked,
            "queries": len(latencies),
            "agent_id": agent_id,
            "generate_s": round(gen_s, 3),
            "index_build_s": round(build_s, 3),
            "query_ms_mean": round(statistics.fmean(latencies), 2) if latencies else 0.0,
            "query_ms_p50": round(_percentile(latencies, 50), 2),
            "query_ms_p95": round(_percentile(latencies, 95), 2),
            "query_ms_max": round(max(latencies), 2) if latencies else 0.0,
            f"recall_at_{top_k}": round(hits / planted_asked, 4) if planted_asked else 0.0,
            "top_k": top_k,
        }
    finally:
        if store is not None:
            store.close()
        if own_home:
            shutil.rmtree(root, ignore_errors=True)
