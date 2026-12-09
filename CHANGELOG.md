# Changelog

All notable changes to AIOS will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [5.0.0] - 2026-12-05

### Added
- **User Experience & Security Hardening (Tiers 1–3)**:
  - `aios up` one-command launcher with env-key & local Ollama/LM Studio loopback auto-detection.
  - Categorized `aios --help`, universal `ls`/`list`/`rm`/`remove`/`delete` CLI aliases, and `aios completion`.
  - Persistent SQLite chat threads, Markdown/code-block actions, Brain recall citations, `@` autocomplete & file attachments, and Chat `Tools` toggle.
  - True-color VT100/ANSI WebSocket PTY with backpressure, Box `/work` file browser/upload/zip download, and interactive Virtual Desktop canvas.
  - Consolidated 6-workspace UI shell with sub-tabs, Brain `[[wikilink]]` autocomplete, Split preview, neighborhood graph filters, and Librarian Activity with lossless Undo.
  - Carbon security hardening: `/v1/shell/exec` privilege-escalation guards, `POST /mcp` body/batch/resource-scope caps, dual-app shared scheduler/thread state, and `Dockerfile`/`docker-compose.yml` healthcheck & volume alignment.
- **Enforced Container Isolation & Egress Proxy**: Hardened Podman/Docker container backend and MicroVM backend (`firecracker`/`qemu`/`cloud-hypervisor`) with `allow_lan=False` by default, snapshot/restore lifecycle, and an enforced HTTP/HTTPS egress proxy supporting `open`, `logged`, `allowlist`, and `offline` modes.
- **5k-Note Brain & Obsidian MCP**: High-scale Obsidian-compatible local Markdown knowledge vault (`~/.aios/brain/`) benchmarked to 5,000+ notes with `[[wikilinks]]`, `#tags`, YAML front matter, hybrid BM25 + vector + graph search, lossless context assembly, Git sync, built-in Brain MCP server (`/v1/brain/mcp` & stdio), and external Obsidian MCP integration.
- **Real Agent Harnesses**: Native integration and Box-bridged execution for **Hermes**, **OpenClaw**, **Claude Code**, **Codex**, and **Aider**, backed by 7 native LLM providers (`anthropic`, `openai`, `google`, `qwen`, `openrouter`, `mistral`, `nvidia`) plus `custom` OpenAI-compatible endpoints with live `/models` sync.
- **WebSocket PTY, SSE Chat & PWA Web UI**: Modern responsive v4/v5 Web UI control center (`aios ui`) featuring dark/light themes, mobile PWA support, live WebSocket PTY box terminals, SSE streaming chat, interactive Brain knowledge graph, Wallet governance, Approval Inbox, and Settings.
- **RBAC, Prometheus/OTLP & Cost Dashboard**: Granular Role-Based Access Control (`aios rbac`), Prometheus metrics and OTLP telemetry export, and per-agent/provider LLM token & cost tracking (`aios cost`).
- **Ed25519 Signed Apps & Atomic Backup/Restore**: Curated `app.yaml` app catalog with Ed25519 cryptographic signature verification (`aios app`) and atomic verified state backup/restore (`aios backup`).
- **Swarm, Virtual Desktop & Offline Eval**: Multi-agent swarm coordinator (`aios swarm`), interactive/headless virtual desktop manager (`aios desktop`), and deterministic offline evaluation harness (`aios eval`).

### Changed
- **MIT License**: Relicense the entire AIOS repository under the **MIT License** (`Copyright (c) 2026 kivitas`).

## [2.0.0] - 2026-11-25

### Added
- **MCP Server & Protocol Integration**: Built-in Model Context Protocol server via `aios mcp serve` and `/mcp` endpoints for seamless client connectivity.
- **Jobs & DAG Workflows**: Robust job scheduling and Directed Acyclic Graph (DAG) workflow execution engine.
- **Advanced Browser Automation (v2)**: Added `--diff` for visual state changes, `--annotate` for visual debugging markers, and rigorous `route()` security guardrails.
- **Hybrid HD Crypto Wallet**: BIP-39/44/SLIP-10 hierarchical deterministic wallet support, Solana v0 transaction builders, ABI parsing utilities, and x402 micropayment protocol support.
- **Hybrid FTS5 / Vector Memory Recall**: Advanced semantic and full-text search across KV and episodic memories via `aios memory recall` and `aios memory compact`.
- **Shell Domain-Specific Language (DSL)**: `$vars` interpolation and `| pick` pipeline filtering within the interactive shell.
- **Enterprise Security & Audit Logging**: Scoped `aios_ag_*` tokens and hash-chained cryptographic audit logs.
- **Trace Inspection & Replay Suite**: `aios trace` CLI group with `list`, `tree`, `replay`, and `metrics` commands.

## [0.1.0] - 2026-11-25

### Added
- **Command-First Kernel**: Modular dispatcher, registry, structured exit codes (`0..10`), and SQLite persistence with WAL mode.
- **Multi-Agent, Policy, Memory & Event Bus**: Agent registration and lifecycle management, deterministic policy evaluation engine, hierarchical memory store, and pub/sub event bus with playback.
- **Playwright WAI-ARIA Accessibility Browser**: Semantic browser automation using accessibility tree nodes (`@eN` references) resilient against DOM churn.
- **Multi-Chain Crypto Wallet**: EVM and Solana support, 3-tier spending limits (Autonomous, Approval-Gated, Locked), local simulation chain faucet, and encrypted vault storage (`AES-256-GCM`).
- **Kernel Daemon**: Background Unix Domain Socket and HTTP/SSE server for real-time kernel event streaming.
- **Tool Schema Export**: CLI command export for OpenAI, MCP, and Anthropic tool schemas (`aios tools schema`).
