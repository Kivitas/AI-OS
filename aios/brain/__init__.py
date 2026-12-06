# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""AIOS Brain Core: Markdown-first knowledge graph, hybrid retrieval, and Obsidian integration."""

from aios.brain.embeddings import BrainEmbedder, cosine_similarity, local_hash_ngram_embed
from aios.brain.manager import BrainManager, ensure_brain_schema, register_commands
from aios.brain.obsidian import ObsidianBridge
from aios.brain.parser import (
    MarkdownChunk,
    ParsedNote,
    WikiLink,
    chunk_markdown,
    content_hash,
    extract_tags,
    extract_title,
    extract_wikilinks,
    parse_frontmatter,
    parse_markdown,
    serialize_note,
    slugify,
)
from aios.brain.vault import BrainVault, VaultFile, validate_space

__all__ = [
    "BrainEmbedder",
    "BrainManager",
    "BrainVault",
    "MarkdownChunk",
    "ObsidianBridge",
    "ParsedNote",
    "VaultFile",
    "WikiLink",
    "chunk_markdown",
    "content_hash",
    "cosine_similarity",
    "ensure_brain_schema",
    "extract_tags",
    "extract_title",
    "extract_wikilinks",
    "local_hash_ngram_embed",
    "parse_frontmatter",
    "parse_markdown",
    "register_commands",
    "serialize_note",
    "slugify",
    "validate_space",
]
