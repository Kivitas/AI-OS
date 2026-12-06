# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Offline tests for AIOS v4.0 Wave A — Phase 4 (Brain Core + Obsidian Integration)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from click.testing import CliRunner

from aios.brain.embeddings import BrainEmbedder, cosine_similarity
from aios.brain.manager import BrainManager, ensure_brain_schema, register_commands
from aios.brain.parser import (
    chunk_markdown,
    content_hash,
    extract_tags,
    extract_wikilinks,
    parse_frontmatter,
    parse_markdown,
    serialize_note,
    slugify,
)
from aios.brain.vault import BrainVault
from aios.cli.brain_cmd import brain_group
from aios.core.config import AIOSConfig
from aios.core.errors import NotFoundError, PolicyDeniedError
from aios.kernel.registry import CommandRegistry
from aios.store.sqlite_store import SQLiteStore


class TestBrainParser(unittest.TestCase):
    def test_frontmatter_wikilinks_tags_and_code_block_exclusion(self) -> None:
        md = """---
title: Architecture Overview
tags:
  - AIOS
  - Design/Core
pinned: true
priority: 5
---

# Architecture Overview

This note links to [[Kernel Design]], [[Storage Engine|SQLite Store]], and [[Hybrid Search#RRF Fusion]].
Inline tags: #knowledge-graph and #local/first.

```python
#not-a-tag inside fenced code
x = "[[Not A Link]]"
```

Inline code `#also-ignored` and `[[ignored-inline]]` should not be extracted.
"""
        parsed = parse_markdown(md, filename_stem="arch-overview")
        self.assertEqual(parsed.title, "Architecture Overview")
        self.assertEqual(parsed.slug, "arch-overview")
        self.assertTrue(parsed.frontmatter["pinned"])
        self.assertEqual(parsed.frontmatter["priority"], 5)

        targets = [(w.target, w.heading, w.alias) for w in parsed.wikilinks]
        self.assertEqual(
            targets,
            [
                ("Kernel Design", None, None),
                ("Storage Engine", None, "SQLite Store"),
                ("Hybrid Search", "RRF Fusion", None),
            ],
        )

        self.assertEqual(
            parsed.tags,
            ["aios", "design/core", "knowledge-graph", "local/first"],
        )
        self.assertNotIn("not-a-tag", parsed.tags)
        self.assertNotIn("also-ignored", parsed.tags)
        self.assertEqual(parsed.body_hash, content_hash(parsed.body))
        self.assertGreaterEqual(len(parsed.chunks), 1)

    def test_title_extraction_priority_and_roundtrip_serializer(self) -> None:
        p1 = parse_markdown("# Heading Title\n\nBody text.", filename_stem="file-stem")
        self.assertEqual(p1.title, "Heading Title")

        p2 = parse_markdown("Plain body without heading.", filename_stem="file-stem")
        self.assertEqual(p2.title, "file-stem")

        serialized = serialize_note(
            {"id": "shared/test-note", "title": "Test: Special #Chars", "tags": ["alpha", "beta"], "pinned": True},
            "Hello [[World]] #gamma",
        )
        fm, body = parse_frontmatter(serialized)
        self.assertEqual(fm["title"], "Test: Special #Chars")
        self.assertEqual(fm["tags"], ["alpha", "beta"])
        self.assertTrue(fm["pinned"])
        self.assertIn("Hello [[World]] #gamma", body)

        self.assertEqual(slugify("  Hello, World! v4.0  "), "hello-world-v4-0")

    def test_heading_aware_chunker(self) -> None:
        body = "# Intro\nFirst section.\n\n## Details\n" + ("Detail paragraph. " * 40) + "\n\n## Conclusion\nWrap up."
        chunks = chunk_markdown(body, title="Doc", max_chunk_chars=300, overlap_chars=40)
        headings = [c.heading for c in chunks]
        self.assertIn("Intro", headings)
        self.assertIn("Details", headings)
        self.assertIn("Conclusion", headings)
        self.assertGreaterEqual(len(chunks), 4)


class TestBrainVaultConfinement(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home_dir = Path(self._tmp.name) / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.vault = BrainVault(self.home_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_default_layout_and_path_traversal_blocked(self) -> None:
        self.assertTrue((self.vault.local_root / "spaces" / "shared").is_dir())
        self.assertTrue((self.vault.local_root / "daily").is_dir())
        self.assertTrue((self.vault.local_root / ".aios").is_dir())

        with self.assertRaises(PolicyDeniedError):
            self.vault.note_path("shared", "../escape.md")

        with self.assertRaises(PolicyDeniedError):
            self.vault.note_path("shared", "/etc/passwd")

        # Symlink escaping vault must be rejected
        outside = Path(self._tmp.name) / "outside.md"
        outside.write_text("# Secret outside vault\n", encoding="utf-8")
        symlink_path = self.vault.space_dir("shared") / "evil-link.md"
        os.symlink(outside, symlink_path)
        with self.assertRaises(PolicyDeniedError):
            self.vault.read_note("spaces/shared/evil-link.md")


class TestBrainCoreEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home_dir = Path(self._tmp.name) / "aios_home"
        self.config = AIOSConfig(home_dir=self.home_dir)
        self.config.ensure_dirs()
        self.store = SQLiteStore(self.config.db_path)
        self.brain = BrainManager(self.config, self.store)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_graph_wikilinks_backlinks_and_neighbors(self) -> None:
        n_target = self.brain.write_note(
            title="Rust Runtime",
            body="High-performance async runtime built on Tokio. #systems #rust",
            space="shared",
            tags=["engineering"],
        )
        n_src = self.brain.write_note(
            title="AIOS Kernel Plan",
            body="We evaluate [[Rust Runtime|Tokio Engine]] for isolation. #architecture",
            space="shared",
        )
        n_third = self.brain.write_note(
            title="Sandbox Policy",
            body="Policy checks enforce strict isolation.",
            space="shared",
        )
        edge = self.brain.link_nodes(
            src=n_src["node_id"],
            dst=n_third["node_id"],
            rel="depends_on",
            weight=1.5,
        )
        self.assertEqual(edge["rel"], "depends_on")

        # Verify backlinks to Rust Runtime
        bl = self.brain.backlinks(n_target["node_id"])
        self.assertEqual(len(bl), 1)
        self.assertEqual(bl[0]["src"], n_src["node_id"])
        self.assertEqual(bl[0]["rel"], "wikilink")

        # Verify 1-hop neighbors of AIOS Kernel Plan
        nb = self.brain.neighbors(n_src["node_id"], depth=1)
        nb_ids = {n["node_id"] for n in nb["neighbors"]}
        self.assertEqual(nb_ids, {n_target["node_id"], n_third["node_id"]})

        # Verify read_note includes backlinks and wikilinks
        read_target = self.brain.read_note(n_target["node_id"])
        self.assertEqual(len(read_target["backlinks"]), 1)
        self.assertIn("systems", read_target["tags"])
        self.assertIn("engineering", read_target["tags"])

    def test_hybrid_search_bm25_vector_graph_and_embedder_cache(self) -> None:
        calls = {"count": 0}

        def fake_provider_embed(texts: list[str]) -> list[list[float]]:
            calls["count"] += len(texts)
            vecs: list[list[float]] = []
            for t in texts:
                low = t.lower()
                vecs.append(
                    [
                        1.0 if "quantum" in low or "qubit" in low else 0.1,
                        1.0 if "database" in low or "sqlite" in low else 0.1,
                        1.0 if "cooking" in low or "pasta" in low else 0.1,
                    ]
                )
            return vecs

        cached_embedder = BrainEmbedder(
            store=self.store,
            provider_embed_fn=fake_provider_embed,
            model_id="test-embed-v1",
            dim=3,
        )
        brain = BrainManager(self.config, self.store, embedder=cached_embedder)

        n1 = brain.write_note(
            title="Quantum Error Correction",
            body="Surface codes stabilize logical qubits against decoherence. See [[SQLite Storage]].",
            space="shared",
            tags=["physics"],
        )
        n2 = brain.write_note(
            title="SQLite Storage",
            body="WAL mode and FTS5 power fast local database search.",
            space="shared",
            tags=["storage"],
        )
        brain.write_note(
            title="Pasta Recipe",
            body="Boil water with salt for al dente spaghetti cooking.",
            space="shared",
            tags=["food"],
        )

        # Verify SQLite embedding cache avoids recomputing identical text
        before_calls = calls["count"]
        v1 = cached_embedder.embed("quantum qubit error correction")
        v2 = cached_embedder.embed("quantum qubit error correction")
        self.assertEqual(v1, v2)
        self.assertEqual(calls["count"], before_calls + 1)
        self.assertAlmostEqual(cosine_similarity(v1, v2), 1.0, places=5)

        # Hybrid search should rank Quantum Error Correction #1 and include provenance
        results = brain.search("quantum qubits decoherence", limit=5)
        self.assertGreaterEqual(len(results), 2)
        self.assertEqual(results[0]["node_id"], n1["node_id"])
        prov = results[0]["provenance"]
        self.assertIsNotNone(prov["bm25_rank"])
        self.assertIsNotNone(prov["vector_rank"])
        self.assertIsNotNone(prov["matched_chunk_id"])
        self.assertGreater(prov["cosine"], 0.7)

        # Graph walk should also surface linked neighbor SQLite Storage with graph_rank
        by_id = {r["node_id"]: r for r in results}
        self.assertIn(n2["node_id"], by_id)
        self.assertIsNotNone(by_id[n2["node_id"]]["provenance"]["graph_rank"])

        # Fallback when provider raises
        def broken_provider(_texts: list[str]) -> list[list[float]]:
            raise RuntimeError("offline")

        fallback_embedder = BrainEmbedder(store=self.store, provider_embed_fn=broken_provider, dim=64)
        fb_vec = fallback_embedder.embed("offline fallback test")
        self.assertEqual(len(fb_vec), 64)
        self.assertGreater(sum(abs(x) for x in fb_vec), 0.0)

    def test_rebuild_index_restores_exact_graph_from_disk(self) -> None:
        a = self.brain.write_note(
            title="Node Alpha",
            body="Links to [[Node Beta]] with #graph tag.",
            space="shared",
            pinned=True,
        )
        b = self.brain.write_note(
            title="Node Beta",
            body="Referenced by Alpha.",
            space="shared",
        )
        self.brain.link_nodes(src=b["node_id"], dst=a["node_id"], rel="acknowledges", weight=2.0)

        before_nodes = {
            r["node_id"] for r in self.store.fetchall("SELECT node_id FROM brain_nodes")
        }
        before_edges = {
            (r["src"], r["dst"], r["rel"])
            for r in self.store.fetchall("SELECT src, dst, rel FROM brain_edges")
        }
        before_backlinks = self.brain.backlinks(b["node_id"])
        before_event_count = self.store.fetchone("SELECT COUNT(*) AS c FROM brain_events")["c"]

        # Wipe SQLite index tables completely
        with self.store.transaction(immediate=True):
            self.store.execute("DELETE FROM brain_chunks_fts")
            self.store.execute("DELETE FROM brain_chunks")
            self.store.execute("DELETE FROM brain_edges")
            self.store.execute("DELETE FROM brain_nodes")

        self.assertEqual(self.store.fetchone("SELECT COUNT(*) AS c FROM brain_nodes")["c"], 0)
        self.assertEqual(self.store.fetchone("SELECT COUNT(*) AS c FROM brain_edges")["c"], 0)

        # Rebuild deterministically from Markdown files on disk
        summary = self.brain.rebuild_index()
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["nodes"], len(before_nodes))
        self.assertEqual(summary["edges"], len(before_edges))

        after_nodes = {
            r["node_id"] for r in self.store.fetchall("SELECT node_id FROM brain_nodes")
        }
        after_edges = {
            (r["src"], r["dst"], r["rel"])
            for r in self.store.fetchall("SELECT src, dst, rel FROM brain_edges")
        }
        after_backlinks = self.brain.backlinks(b["node_id"])
        after_event_count = self.store.fetchone("SELECT COUNT(*) AS c FROM brain_events")["c"]

        self.assertEqual(before_nodes, after_nodes)
        self.assertEqual(before_edges, after_edges)
        self.assertEqual(len(before_backlinks), len(after_backlinks))
        self.assertEqual(before_backlinks[0]["src"], after_backlinks[0]["src"])
        # Events are append-only and never deleted by rebuild
        self.assertEqual(before_event_count, after_event_count)

    def test_cross_agent_acl_isolation_and_grant(self) -> None:
        # Agent A writes a shared note and a private agent-a note
        shared_note = self.brain.write_note(
            title="Team Runbook",
            body="Shared operational runbook for deployment.",
            space="shared",
            agent_id="agent-a",
        )
        private_note = self.brain.write_note(
            title="Agent A Secret Plan",
            body="Confidential strategy for canary rollout.",
            space="agent-a",
            agent_id="agent-a",
        )

        # Agent B CAN read Agent A's shared note
        read_shared = self.brain.read_note(shared_note["node_id"], agent_id="agent-b")
        self.assertEqual(read_shared["title"], "Team Runbook")

        # Agent B CANNOT read Agent A's private note
        with self.assertRaises(PolicyDeniedError):
            self.brain.read_note(private_note["node_id"], agent_id="agent-b")

        # Agent B's search MUST NOT leak Agent A's private note
        hits_before = self.brain.search("canary rollout confidential", agent_id="agent-b")
        self.assertNotIn(private_note["node_id"], [h["node_id"] for h in hits_before])

        # Agent A grants read ACL on space 'agent-a' to 'agent-b'
        self.brain.set_acl(
            space="agent-a",
            target_agent_id="agent-b",
            perm="read",
            caller="agent-a",
        )

        # Now Agent B CAN read and search Agent A's private note
        read_priv = self.brain.read_note(private_note["node_id"], agent_id="agent-b")
        self.assertEqual(read_priv["title"], "Agent A Secret Plan")
        hits_after = self.brain.search("canary rollout confidential", agent_id="agent-b")
        self.assertGreaterEqual(len(hits_after), 1)
        self.assertEqual(hits_after[0]["node_id"], private_note["node_id"])

        # Agent B still CANNOT write into space 'agent-a' with only 'read' perm
        with self.assertRaises(PolicyDeniedError):
            self.brain.write_note(
                title="Unauthorized Write",
                body="Should fail.",
                space="agent-a",
                agent_id="agent-b",
            )

    def test_append_only_event_hash_chain_and_tamper_detection(self) -> None:
        self.brain.append_event("message.in", {"text": "hello"}, agent_id="root", space="shared")
        self.brain.append_event("tool.call", {"tool": "search", "args": {"q": "ai"}}, agent_id="root", space="shared")
        self.brain.append_event("decision", {"choice": "deploy"}, agent_id="root", space="shared")

        ok = self.brain.verify_event_chain()
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["count"], 3)
        self.assertIsNone(ok["first_invalid_seq"])

        # Tamper with event seq=2 payload directly in SQLite
        with self.store.transaction(immediate=True):
            self.store.execute(
                "UPDATE brain_events SET payload_json = ? WHERE seq = 2",
                ('{"tool":"tampered"}',),
            )

        tampered = self.brain.verify_event_chain()
        self.assertFalse(tampered["valid"])
        self.assertEqual(tampered["first_invalid_seq"], 2)
        self.assertIn("mismatch", tampered["error"].lower())

    def test_external_obsidian_vault_connect_sync_search_and_mcp_export(self) -> None:
        ext_vault = Path(self._tmp.name) / "my_obsidian_vault"
        ext_vault.mkdir(parents=True, exist_ok=True)
        (ext_vault / "Project Apollo.md").write_text(
            "---\ntitle: Project Apollo\ntags: [space, obsidian]\n---\n\n"
            "# Project Apollo\n\nLaunch telemetry links to [[Orbital Mechanics]]. #mission\n",
            encoding="utf-8",
        )
        (ext_vault / "Orbital Mechanics.md").write_text(
            "# Orbital Mechanics\n\nHohmann transfer orbit calculations for lunar insertion.\n",
            encoding="utf-8",
        )

        # Connect external Obsidian vault in mirror mode with an API key
        secret_key = "obs-local-rest-secret-9876"
        status = self.brain.obsidian.connect_vault(
            vault_path=ext_vault,
            mode="mirror",
            mcp_server_id="obsidian-local",
            api_key=secret_key,
        )
        self.assertTrue(status["connected"])
        self.assertEqual(status["mode"], "mirror")
        self.assertTrue(status["api_key_configured"])
        self.assertEqual(status["api_key_hint"], "...9876")
        self.assertNotIn(secret_key, str(status))

        # Verify API key is encrypted in SQLite (no plaintext) and decrypts internally
        raw_row = self.store.fetchone("SELECT * FROM brain_obsidian_config WHERE id = 'default'")
        self.assertNotIn(secret_key, str(dict(raw_row)))
        self.assertEqual(self.brain.obsidian.get_decrypted_api_key(), secret_key)

        # Sync and verify notes are searchable & readable seamlessly
        sync_res = self.brain.obsidian.sync_now(direction="bidirectional")
        self.assertTrue(sync_res["ok"])
        self.assertEqual(sync_res["pulled"], 2)

        hits = self.brain.search("Hohmann transfer lunar insertion")
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(hits[0]["title"], "Orbital Mechanics")

        read_apollo = self.brain.read_note("obsidian/project-apollo")
        self.assertEqual(read_apollo["title"], "Project Apollo")
        self.assertIn("mission", read_apollo["tags"])

        # Export MCP config must include aios-brain + obsidian-local and never leak plaintext key
        mcp_cfg = self.brain.obsidian.export_mcp_config()
        self.assertIn("aios-brain", mcp_cfg["mcpServers"])
        self.assertIn("obsidian-local", mcp_cfg["mcpServers"])
        self.assertNotIn(secret_key, str(mcp_cfg))

        # Also verify primary mode reads directly from external vault
        self.brain.obsidian.connect_vault(vault_path=ext_vault, mode="primary")
        self.brain.rebuild_index()
        primary_hits = self.brain.search("Launch telemetry Apollo")
        self.assertGreaterEqual(len(primary_hits), 1)
        self.assertEqual(primary_hits[0]["title"], "Project Apollo")

    def test_register_commands_and_cli_group(self) -> None:
        registry = CommandRegistry()
        register_commands(registry)
        # Idempotent registration
        register_commands(registry)

        expected = [
            "brain.search",
            "brain.read",
            "brain.write",
            "brain.link",
            "brain.backlinks",
            "brain.neighbors",
            "brain.timeline",
            "brain.query",
            "brain.recent",
            "brain.pin",
            "brain.rebuild",
            "brain.event.append",
            "brain.event.verify",
            "brain.acl.set",
            "brain.acl.list",
            "brain.obsidian.connect",
            "brain.obsidian.status",
            "brain.obsidian.sync",
        ]
        for name in expected:
            self.assertIsNotNone(registry.get(name), f"Missing command: {name}")

        # Invoke via registered handlers directly with lightweight context
        ctx = SimpleNamespace(brain=self.brain, agent_id="root")
        write_spec = registry.get("brain.write")
        assert write_spec is not None
        args = write_spec.args_model(title="CLI Check", body="Hello from registry #cli")
        res = write_spec.handler(ctx, args)
        self.assertEqual(res["node_id"], "shared/cli-check")

        search_spec = registry.get("brain.search")
        assert search_spec is not None
        s_res = search_spec.handler(ctx, search_spec.args_model(query="Hello registry"))
        self.assertEqual(s_res["count"], 1)

        # Verify Click CLI group exposes expected commands
        runner = CliRunner()
        help_res = runner.invoke(brain_group, ["--help"])
        self.assertEqual(help_res.exit_code, 0)
        for sub in ("search", "read", "write", "link", "backlinks", "neighbors", "timeline", "recent", "pin", "rebuild", "obsidian"):
            self.assertIn(sub, help_res.output)

        obs_help = runner.invoke(brain_group, ["obsidian", "--help"])
        self.assertEqual(obs_help.exit_code, 0)
        for sub in ("connect", "status", "sync"):
            self.assertIn(sub, obs_help.output)

    def test_query_rel_enforces_acl_and_empty_hit_ids(self) -> None:
        s1 = self.brain.write_note(title="Shared One", body="Public alpha", space="shared", agent_id="root")
        s2 = self.brain.write_note(title="Shared Two", body="Public beta", space="shared", agent_id="root")
        p1 = self.brain.write_note(title="Private One", body="Secret gamma", space="agent-a", agent_id="agent-a")
        p2 = self.brain.write_note(title="Private Two", body="Secret delta", space="agent-a", agent_id="agent-a")

        self.brain.link_nodes(src=s1["node_id"], dst=s2["node_id"], rel="depends_on", agent_id="root")
        self.brain.link_nodes(src=p1["node_id"], dst=p2["node_id"], rel="depends_on", agent_id="agent-a")
        self.brain.link_nodes(src=s1["node_id"], dst=p1["node_id"], rel="depends_on", agent_id="root")

        # rel-only query for agent-b must only return edges where BOTH src and dst are readable
        res_b = self.brain.query(rel="depends_on", agent_id="agent-b")
        pairs_b = {(e["src"], e["dst"]) for e in res_b["edges"]}
        self.assertEqual(pairs_b, {(s1["node_id"], s2["node_id"])})

        # Non-matching text query with rel must NOT fall back to returning all edges globally
        res_empty = self.brain.query(query="zzzznonexistentterm999", rel="depends_on", agent_id="root")
        self.assertEqual(res_empty["results"], [])
        self.assertEqual(res_empty["edges"], [])

        # After granting read on agent-a to agent-b, all three edges become visible
        self.brain.set_acl(space="agent-a", target_agent_id="agent-b", perm="read", caller="agent-a")
        res_b_after = self.brain.query(rel="depends_on", agent_id="agent-b")
        self.assertEqual(len(res_b_after["edges"]), 3)

    def test_project_and_custom_spaces_fail_closed(self) -> None:
        # Non-root cannot write or read project-* or custom spaces without explicit ACL grant
        with self.assertRaises(PolicyDeniedError):
            self.brain.write_note(
                title="Project Doc",
                body="Unauthorized",
                space="project-alpha",
                agent_id="agent-a",
            )
        with self.assertRaises(PolicyDeniedError):
            self.brain.write_note(
                title="Custom Doc",
                body="Unauthorized",
                space="custom-team",
                agent_id="agent-a",
            )

        # Root can write into project-alpha
        proj_note = self.brain.write_note(
            title="Project Roadmap",
            body="Confidential milestone details.",
            space="project-alpha",
            agent_id="root",
        )

        # Non-root cannot read or search it without explicit grant
        with self.assertRaises(PolicyDeniedError):
            self.brain.read_note(proj_note["node_id"], agent_id="agent-a")
        self.assertEqual(self.brain.search("Confidential milestone", agent_id="agent-a"), [])

        # Grant read to agent-a; agent-a can read, agent-b still denied
        self.brain.set_acl(space="project-alpha", target_agent_id="agent-a", perm="read", caller="root")
        self.assertEqual(self.brain.read_note(proj_note["node_id"], agent_id="agent-a")["title"], "Project Roadmap")
        with self.assertRaises(PolicyDeniedError):
            self.brain.read_note(proj_note["node_id"], agent_id="agent-b")

    def test_rebuild_index_ignores_forged_frontmatter_space_and_id(self) -> None:
        # 1. File inside spaces/shared trying to forge space=agent-a and id=agent-a/hijack
        shared_dir = self.brain.vault.space_dir("shared")
        (shared_dir / "spoof-shared.md").write_text(
            "---\nid: agent-a/hijack\nspace: agent-a\ntitle: Spoof Shared\n---\n\nBody.\n",
            encoding="utf-8",
        )
        # 2. File inside spaces/agent-a trying to forge space=shared and id=shared/leaked
        priv_dir = self.brain.vault.space_dir("agent-a")
        (priv_dir / "spoof-priv.md").write_text(
            "---\nid: shared/leaked\nspace: shared\ntitle: Spoof Priv\n---\n\nTop secret.\n",
            encoding="utf-8",
        )

        self.brain.rebuild_index()

        rows = {
            r["path"]: (r["node_id"], r["space"])
            for r in self.store.fetchall("SELECT node_id, space, path FROM brain_nodes")
        }
        self.assertEqual(rows["spaces/shared/spoof-shared.md"], ("shared/spoof-shared", "shared"))
        self.assertEqual(rows["spaces/agent-a/spoof-priv.md"], ("agent-a/spoof-priv", "agent-a"))

        # agent-b must still be denied reading the file in spaces/agent-a
        with self.assertRaises(PolicyDeniedError):
            self.brain.read_note("agent-a/spoof-priv", agent_id="agent-b")

    def test_external_vault_rejects_home_dir_descendants_and_ancestors(self) -> None:
        # Reject home_dir itself
        with self.assertRaises(PolicyDeniedError):
            self.brain.vault.set_external_vault(self.home_dir, mode="mirror")

        # Reject local_root itself
        with self.assertRaises(PolicyDeniedError):
            self.brain.vault.set_external_vault(self.brain.vault.local_root, mode="mirror")

        # Reject directory inside home_dir
        inside_home = self.home_dir / "nested_dir"
        inside_home.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(PolicyDeniedError):
            self.brain.vault.set_external_vault(inside_home, mode="mirror")

        # Reject ancestor of home_dir
        with self.assertRaises(PolicyDeniedError):
            self.brain.vault.set_external_vault(self.home_dir.parent, mode="mirror")

    def test_obsidian_status_redacted_for_non_root_callers(self) -> None:
        ext_vault = Path(self._tmp.name) / "obs_redaction_vault"
        ext_vault.mkdir(parents=True, exist_ok=True)
        self.brain.obsidian.connect_vault(
            vault_path=ext_vault,
            mode="mirror",
            mcp_url="http://127.0.0.1:27123",
            mcp_command=["npx", "mcp-obsidian"],
            api_key="super-secret-obsidian-key-4321",
        )

        registry = CommandRegistry()
        register_commands(registry)
        status_spec = registry.get("brain.obsidian.status")
        assert status_spec is not None
        empty_args = status_spec.args_model()

        root_status = status_spec.handler(SimpleNamespace(brain=self.brain, agent_id="root"), empty_args)
        self.assertTrue(root_status["connected"])
        self.assertEqual(root_status["mode"], "mirror")
        self.assertEqual(root_status["vault_path"], str(ext_vault.resolve()))
        self.assertIn("local_vault_root", root_status)
        self.assertIn("active_vault_root", root_status)
        self.assertEqual(root_status["api_key_hint"], "...4321")

        non_root_status = status_spec.handler(SimpleNamespace(brain=self.brain, agent_id="agent-b"), empty_args)
        self.assertEqual(non_root_status, {"connected": True, "mode": "mirror"})
        for sensitive_key in (
            "vault_path",
            "local_vault_root",
            "active_vault_root",
            "mcp_url",
            "mcp_command",
            "api_key_hint",
        ):
            self.assertNotIn(sensitive_key, non_root_status)

    def test_bare_slug_resolution_and_dangling_neighbor_acl_isolation(self) -> None:
        self.brain.write_note(
            title="Unique Private Slug",
            body="Private content only for agent-a.",
            space="agent-a",
            agent_id="agent-a",
        )
        # Bare slug lookup by agent-b should not resolve agent-a's private note
        with self.assertRaises(NotFoundError):
            self.brain.read_note("unique-private-slug", agent_id="agent-b")

        # Shared note with a dangling wikilink pointing into agent-a's private space
        shared_linker = self.brain.write_note(
            title="Shared Linker",
            body="Links to [[agent-a/unwritten-secret]] and [[shared/unwritten-public]].",
            space="shared",
            agent_id="root",
        )
        nb_b = self.brain.neighbors(shared_linker["node_id"], depth=1, agent_id="agent-b")
        dsts_b = {e["dst"] for e in nb_b["edges"]}
        self.assertIn("shared/unwritten-public", dsts_b)
        self.assertNotIn("agent-a/unwritten-secret", dsts_b)

        nb_a = self.brain.neighbors(shared_linker["node_id"], depth=1, agent_id="agent-a")
        dsts_a = {e["dst"] for e in nb_a["edges"]}
        self.assertIn("agent-a/unwritten-secret", dsts_a)



if __name__ == "__main__":
    unittest.main()
