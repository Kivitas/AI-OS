from __future__ import annotations

import math
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Sequence

from aios.core.config import AIOSConfig
from aios.core.errors import PolicyDeniedError, UsageError
from aios.kernel.agents import AgentManager
from aios.kernel.bus import EventBus
from aios.kernel.context import KernelContext, build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.memory import MemoryManager, register_memory_commands
from aios.kernel.memory_index import (
    EmbeddingProvider,
    LocalHashNGramEmbedder,
    MemoryIndex,
    cosine_similarity,
    rrf_fuse,
)
from aios.kernel.policy import AgentPolicy, PolicyEngine
from aios.kernel.registry import CommandRegistry
from aios.store.sqlite_store import SQLiteStore


class _FakeSemanticEmbedder(EmbeddingProvider):
    """Custom external EmbeddingProvider stub proving pluggable embedder support."""

    def __init__(self) -> None:
        self._dim = 4

    @property
    def dim(self) -> int:
        return self._dim

    def embed(self, text: str) -> list[float]:
        low = text.lower()
        if any(w in low for w in ("kubernetes", "k8s", "container", "pod")):
            return [1.0, 0.0, 0.0, 0.0]
        if any(w in low for w in ("invoice", "billing", "payment", "receipt")):
            return [0.0, 1.0, 0.0, 0.0]
        if any(w in low for w in ("postgres", "database", "migration", "sql")):
            return [0.0, 0.0, 1.0, 0.0]
        return [0.0, 0.0, 0.0, 1.0]


class TestPhase5Memory(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        os.environ["AIOS_HOME"] = self.temp_dir.name
        self.config = AIOSConfig.from_env()
        self.ctx: KernelContext = build_kernel(self.config)
        self.dispatcher = CommandDispatcher(self.ctx)
        self.memory: MemoryManager = self.ctx.memory

    def tearDown(self) -> None:
        self.ctx.store.close()

    def test_local_hash_ngram_embedder_deterministic_and_fuzzy(self) -> None:
        embedder = LocalHashNGramEmbedder(dim=128)
        self.assertEqual(embedder.dim, 128)

        v1 = embedder.embed("Kubernetes cluster deployment failed on node-3")
        v2 = embedder.embed("Kubernetes cluster deployment failed on node-3")
        self.assertEqual(len(v1), 128)
        self.assertEqual(v1, v2)
        norm = math.sqrt(sum(x * x for x in v1))
        self.assertAlmostEqual(norm, 1.0, places=5)

        # Inflection/typo similarity should be markedly higher than unrelated text
        v_near = embedder.embed("Kubernets clusters deploying failure node-3")
        v_far = embedder.embed("Quarterly tax invoice reconciliation spreadsheet")
        sim_near = cosine_similarity(v1, v_near)
        sim_far = cosine_similarity(v1, v_far)
        self.assertGreater(sim_near, 0.45)
        self.assertGreater(sim_near, sim_far + 0.25)

    def test_rrf_fuse_ranking_and_recency(self) -> None:
        bm25_ranks = {"docA": 1, "docB": 2}
        vec_ranks = {"docB": 1, "docC": 2}
        recency = {"docA": 0.001, "docB": 0.002, "docC": 0.001}
        scores = rrf_fuse(bm25_ranks, vec_ranks, recency_by_id=recency)
        # docB appears in both rank lists and has higher recency
        self.assertGreater(scores["docB"], scores["docA"])
        self.assertGreater(scores["docA"], scores["docC"])

    def test_hybrid_recall_episodes_and_kv_and_namespace_acl(self) -> None:
        # Register worker agent with restricted memory namespaces
        self.ctx.agents.register(agent_id="worker", name="Worker", role="agent")
        self.ctx.policy.set_policy(
            AgentPolicy(
                agent_id="worker",
                capabilities=["memory.*"],
                allowed_memory_namespaces=["agent.worker.*", "shared.*"],
            )
        )

        # Populate KV across allowed and restricted namespaces
        self.memory.set_kv(
            "shared.ops",
            "k8s-runbook",
            {"steps": ["drain node", "restart kubelet", "uncordon kubernetes pod"]},
            agent_id="root",
        )
        self.memory.set_kv(
            "secret.vault",
            "k8s-admin-token",
            {"note": "kubernetes root admin credential for cluster"},
            agent_id="root",
        )
        self.memory.set_kv(
            "agent.worker.notes",
            "billing-task",
            "Check monthly invoice PDF export",
            agent_id="worker",
        )

        # Populate episodes
        self.memory.add_episode(
            agent_id="worker",
            kind="incident",
            summary="Resolved kubernetes pod crashloop on staging cluster",
            tags=["k8s", "incident"],
            data={"component": "kubelet", "pod": "api-7f9b"},
        )
        self.memory.add_episode(
            agent_id="worker",
            kind="task",
            summary="Generated customer billing receipt summary",
            tags=["billing"],
            data={"total": 42},
        )

        # Root recall across all scopes finds both episode and KV
        res_all = self.dispatcher.dispatch(
            "memory.recall",
            {"query": "kubernetes pod kubelet", "scope": "all", "limit": 10},
            agent_id="root",
        )
        self.assertTrue(res_all.ok, res_all.error)
        payload = res_all.data
        self.assertTrue(payload["fts5_enabled"])
        self.assertGreaterEqual(payload["count"], 3)
        types_found = {item["type"] for item in payload["results"]}
        self.assertEqual(types_found, {"episode", "kv"})
        for r in payload["results"]:
            self.assertIn("score", r)
            self.assertIn("bm25_rank", r)
            self.assertIn("vector_similarity", r)
            self.assertIn("item", r)

        # Worker recall with explicit denied namespace raises PolicyDeniedError
        res_denied = self.dispatcher.dispatch(
            "memory.recall",
            {"query": "kubernetes", "namespace": "secret.vault", "scope": "kv"},
            agent_id="worker",
        )
        self.assertFalse(res_denied.ok)
        self.assertEqual(res_denied.error.code, "ERR_POLICY_DENIED")

        # Worker recall across scope='kv' without namespace filters out secret.vault!
        res_worker_kv = self.dispatcher.dispatch(
            "memory.recall",
            {"query": "kubernetes credential runbook", "scope": "kv", "limit": 10},
            agent_id="worker",
        )
        self.assertTrue(res_worker_kv.ok, res_worker_kv.error)
        returned_namespaces = {r["item"]["namespace"] for r in res_worker_kv.data["results"]}
        self.assertIn("shared.ops", returned_namespaces)
        self.assertNotIn("secret.vault", returned_namespaces)

        # Deleting a KV entry removes it from recall and index tables
        self.memory.delete_kv("shared.ops", "k8s-runbook")
        res_after_del = self.memory.recall("drain node restart kubelet", scope="kv")
        keys_after_del = {(r["item"]["namespace"], r["item"]["key"]) for r in res_after_del["results"]}
        self.assertNotIn(("shared.ops", "k8s-runbook"), keys_after_del)

    def test_indexed_tag_filtering_with_sql_limit(self) -> None:
        # Insert interleaved episodes: 5 with tag 'alpha', 10 with tag 'beta'
        for i in range(15):
            tags = ["alpha", "common"] if i % 3 == 0 else ["beta", "common"]
            self.memory.add_episode(
                agent_id="root",
                kind="log",
                summary=f"Episode #{i}",
                tags=tags,
                data={"seq": i},
            )

        # Verify episode_tags populated
        tag_count = self.ctx.store.fetchone(
            "SELECT COUNT(*) AS cnt FROM episode_tags WHERE tag = ?",
            ("alpha",),
        )["cnt"]
        self.assertEqual(tag_count, 5)

        # Limit 3 on tag='alpha' should return newest 3 alpha episodes (ids for i=12, 9, 6)
        alpha_top3 = self.memory.list_episodes(tag="alpha", limit=3)
        self.assertEqual(len(alpha_top3), 3)
        self.assertEqual([e["data"]["seq"] for e in alpha_top3], [12, 9, 6])

        # Verify SQL EXPLAIN QUERY PLAN uses episode_tags PK/index
        plan_rows = self.ctx.store.fetchall(
            """
            EXPLAIN QUERY PLAN
            SELECT e.id, e.agent_id, e.kind, e.summary, e.tags_json, e.data_json, e.created_at
            FROM episodes e
            INNER JOIN episode_tags et ON et.episode_id = e.id
            WHERE et.tag = ?
            ORDER BY e.id DESC
            LIMIT ?
            """,
            ("alpha", 3),
        )
        plan_text = " ".join(str(row["detail"]) for row in plan_rows)
        self.assertIn("episode_tags", plan_text)

    def test_episode_compaction_and_reindex(self) -> None:
        self.ctx.agents.register(agent_id="mem-agent", name="Mem Agent", role="agent")
        for i in range(1, 9):
            self.memory.add_episode(
                agent_id="mem-agent",
                kind="observation",
                summary=f"Observed metric sample #{i} latency={10 + i}ms",
                tags=[f"tag-{i % 2}", "metrics"],
                data={"sample": i, "latency_ms": 10 + i},
            )

        # Compact leaving keep_recent=3 latest episodes intact
        res = self.dispatcher.dispatch(
            "memory.compact",
            {"agent_id": "mem-agent", "kind": "observation", "keep_recent": 3, "max_batch": 50},
            agent_id="root",
        )
        self.assertTrue(res.ok, res.error)
        out = res.data
        self.assertEqual(out["compacted_count"], 5)
        self.assertEqual(out["kept_count"], 3)
        summary_ep = out["summary_episode"]
        self.assertIsNotNone(summary_ep)
        self.assertEqual(summary_ep["kind"], "compaction_summary")
        self.assertEqual(summary_ep["data"]["compacted_count"], 5)
        self.assertIn("tag-0", summary_ep["tags"])
        self.assertIn("tag-1", summary_ep["tags"])
        self.assertIn("metrics", summary_ep["tags"])

        # Recent 3 observation episodes remain untouched
        remaining_obs = self.memory.list_episodes(agent_id="mem-agent", kind="observation", limit=20)
        self.assertEqual(len(remaining_obs), 3)
        self.assertEqual([e["data"]["sample"] for e in remaining_obs], [8, 7, 6])

        # Compacted raw episode IDs are gone from episodes, episode_tags, memory_vectors, and episodes_fts
        for old_id in out["compacted_ids"]:
            self.assertIsNone(self.ctx.store.fetchone("SELECT id FROM episodes WHERE id = ?", (old_id,)))
            self.assertIsNone(
                self.ctx.store.fetchone("SELECT 1 FROM episode_tags WHERE episode_id = ?", (old_id,))
            )
            self.assertIsNone(
                self.ctx.store.fetchone(
                    "SELECT 1 FROM memory_vectors WHERE doc_kind = 'episode' AND doc_id = ?",
                    (str(old_id),),
                )
            )

        # Summary episode is indexed and searchable via memory.recall
        recall_res = self.memory.recall("Observed metric sample", agent_id="mem-agent", scope="episodes", limit=5)
        kinds_in_recall = [r["item"]["kind"] for r in recall_res["results"]]
        self.assertIn("compaction_summary", kinds_in_recall)

        # Running compact again with keep_recent=3 compacts nothing
        res_noop = self.dispatcher.dispatch(
            "memory.compact",
            {"agent_id": "mem-agent", "kind": "observation", "keep_recent": 3},
            agent_id="root",
        )
        self.assertTrue(res_noop.ok)
        self.assertEqual(res_noop.data["compacted_count"], 0)
        self.assertIsNone(res_noop.data["summary_episode"])

    def test_custom_embedder_and_fts5_fallback(self) -> None:
        # Verify pluggable custom EmbeddingProvider works cleanly (semantic paraphrase with zero shared words)
        db_path = Path(self.temp_dir.name) / "custom_embedder.db"
        store = SQLiteStore(db_path)
        self.addCleanup(store.close)
        mgr = MemoryManager(store, embedder=_FakeSemanticEmbedder())
        mgr.add_episode(
            agent_id="root",
            kind="note",
            summary="Container orchestration cluster upgraded",
            tags=["infra"],
        )
        mgr.add_episode(
            agent_id="root",
            kind="note",
            summary="Database schema migration completed",
            tags=["db"],
        )

        # Query 'k8s' shares zero lexical tokens with 'Container orchestration', only semantic vector match
        res = mgr.recall("k8s", scope="episodes", limit=2)
        self.assertGreaterEqual(res["count"], 1)
        self.assertEqual(res["results"][0]["item"]["summary"], "Container orchestration cluster upgraded")
        self.assertAlmostEqual(res["results"][0]["vector_similarity"], 1.0, places=5)

        # Verify graceful fallback when FTS5 is disabled/unavailable
        mgr.index.fts5_available = False
        res_no_fts = mgr.recall("database migration", scope="episodes", limit=2)
        self.assertFalse(res_no_fts["fts5_enabled"])
        self.assertGreaterEqual(res_no_fts["count"], 1)
        self.assertEqual(res_no_fts["results"][0]["item"]["summary"], "Database schema migration completed")
        self.assertIsNone(res_no_fts["results"][0]["bm25_rank"])

    def test_backfill_preexisting_rows_on_init(self) -> None:
        db_path = Path(self.temp_dir.name) / "legacy.db"
        store = SQLiteStore(db_path)
        self.addCleanup(store.close)

        # Insert raw rows directly into SQLite bypassing MemoryManager
        with store.transaction(immediate=True):
            store.execute(
                """
                INSERT INTO episodes (agent_id, kind, summary, tags_json, data_json, created_at)
                VALUES ('root', 'legacy', 'Legacy episode about websocket reconnects', '["ws","legacy"]', '{}', '2025-01-01T00:00:00Z')
                """
            )
            store.execute(
                """
                INSERT INTO memory_kv (namespace, key, value_json, agent_id, expires_at, created_at, updated_at)
                VALUES ('legacy_ns', 'ws_timeout', '{"seconds": 30}', 'root', NULL, '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z')
                """
            )

        # Initializing MemoryManager automatically backfills FTS5, episode_tags, and memory_vectors
        mgr = MemoryManager(store)
        by_tag = mgr.list_episodes(tag="ws", limit=10)
        self.assertEqual(len(by_tag), 1)
        self.assertEqual(by_tag[0]["kind"], "legacy")

        recall = mgr.recall("websocket reconnects timeout", scope="all", limit=5)
        self.assertEqual(recall["count"], 2)


if __name__ == "__main__":
    unittest.main()
