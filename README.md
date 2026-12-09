# AI Operating System (AIOS v5.0)

[![Version](https://img.shields.io/badge/version-5.0.0-blue.svg)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB.svg)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-400%2B%20passing-brightgreen.svg)](tests/)

**AIOS v5.0** is a command-first kernel and operating system designed for autonomous AI agents — combining enforced container/MicroVM sandboxing, a 5k-note Obsidian-compatible Brain knowledge vault, real agent harnesses (Hermes, OpenClaw, Claude Code, Codex, Aider), a responsive PWA Web UI with live WebSocket PTY & SSE chat, cryptographic HD wallet governance, RBAC, and Prometheus/OTLP observability.

---

## Screenshots

### Control Center — Desktop (Dark & Light)

| Dark Theme | Light Theme |
| :---: | :---: |
| ![AIOS Control Center Dark](docs/screenshots/home-desktop-dark.png) | ![AIOS Control Center Light](docs/screenshots/home-desktop-light.png) |

### Brain Knowledge Graph & Isolated Box Workspace

| Brain Knowledge Graph | Box Workspace & WebSocket PTY Terminal |
| :---: | :---: |
| ![Brain Knowledge Graph](docs/screenshots/brain-knowledge-graph.png) | ![Box Workspace Terminal](docs/screenshots/box-workspace-terminal.png) |

### Wallet Governance & Unified Approval Inbox

| Crypto Wallet & Spending Governance | Unified Approval Inbox |
| :---: | :---: |
| ![Wallet Governance](docs/screenshots/wallet-governance.png) | ![Approval Inbox](docs/screenshots/approvals.png) |

### Settings & Responsive Mobile PWA

| System Settings & Providers | Mobile PWA (Dark) |
| :---: | :---: |
| ![Settings](docs/screenshots/settings.png) | <img src="docs/screenshots/mobile-dark.png" alt="Mobile Dark PWA" width="320" /> |

---

## Architecture Overview

AIOS v5.0 separates the **Host Control Plane** from **Isolated Agent Execution Boxes**:

```text
┌────────────────────────────────────────────────────────────────────┐
│                       Host Control Plane                           │
│  Daemon (UDS / HTTP / SSE / WebSocket PTY) · RBAC · Audit Ledger   │
│  Provider & HD Wallet Vault (AES-256-GCM) · Brain Vault · MCP      │
│  Web UI / PWA · Cost Tracker · Prometheus / OTLP · Atomic Backup   │
└───────────────────────────────┬────────────────────────────────────┘
                                │ Unix-Socket Gateway & Egress Proxy
┌───────────────────────────────▼────────────────────────────────────┐
│                  Isolated Box Runtime (`aios box`)                 │
│  Podman / Docker Containers or MicroVM (Firecracker / QEMU / CH)   │
│  allow_lan=False · Egress Modes (open/logged/allowlist/offline)    │
│  Harnesses: Hermes · OpenClaw · Claude Code · Codex · Aider        │
│  Ed25519 Signed Apps · Optional Virtual Desktop                    │
└────────────────────────────────────────────────────────────────────┘
```

---

## Core Subsystems

### 1. Enforced Box Isolation & Egress Proxy (`aios box ...`)
- **Container & MicroVM Backends**: Hardened Podman/Docker container execution and MicroVM backend (`firecracker`, `qemu`, `cloud-hypervisor`), with automatic local fallback.
- **Network Security**: `allow_lan=False` by default, snapshot/restore lifecycle, and an enforced HTTP/HTTPS egress proxy (`open`, `logged`, `allowlist`, `offline`).
- **Live Terminal**: Interactive WebSocket PTY streaming directly inside the Web UI or CLI.

### 2. The Brain & Obsidian MCP (`aios brain ...`)
- **Obsidian-Compatible Vault**: Local Markdown vault at `~/.aios/brain/` supporting `[[wikilinks]]`, `#tags`, and YAML front matter, benchmarked at 5,000+ notes.
- **Hybrid Search & Lossless Context**: Hybrid BM25 + vector + graph retrieval with lossless context assembly and an append-only hash-chained `brain_events` ledger.
- **MCP & Git Sync**: Built-in Brain MCP server (`/v1/brain/mcp` & stdio), external Obsidian MCP bridge, and Git-versioned vault sync (`aios brain git ...`).

### 3. Real Agent Harnesses & 7 Native LLM Providers (`aios provider ...`)
- **Harnesses**: Native Box-bridged execution for **Hermes**, **OpenClaw**, **Claude Code**, **Codex**, and **Aider**.
- **Providers**: 7 native providers (`anthropic`, `openai`, `google`, `qwen`, `openrouter`, `mistral`, `nvidia`) plus `custom` OpenAI-compatible endpoints, live `/models` sync, and a dedicated `embed` tier.

### 4. Web UI & PWA (`aios ui`)
- Modern responsive control center featuring a **6-workspace sidebar** (`Chat`, `Brain`, `Boxes`, `Agents`, `Governance`, `System`), persistent multi-thread Chat with Markdown code blocks + `"Used N Brain notes"` citations + `@` autocomplete, true-color ANSI WebSocket PTY terminal + `/work` File Explorer + clickable Virtual Desktop, and Brain `[[wikilink]]` autocomplete + Split editor + Librarian Activity & lossless Undo.

### 5. Security, RBAC, Wallet & Observability
- **RBAC & Access Profiles**: Granular Role-Based Access Control (`aios rbac`) alongside access profiles (`observer`, `operator`, `autonomous`, `root`) and scoped `aios_ag_*` tokens.
- **Crypto Wallet Governance**: Multi-chain EVM & Solana HD wallets (`AES-256-GCM` vault) with 3-tier spending limits (Autonomous, Approval-Gated, Locked) and unified Approval Inbox (`aios inbox`).
- **Ed25519 Signed Apps (`aios app`)**: Curated `app.yaml` manifests verified with Ed25519 signatures.
- **Observability & Cost Dashboard**: Prometheus `/metrics`, OTLP export, hash-chained cryptographic audit logs, and per-agent LLM token/cost tracking (`aios cost`).
- **Atomic Backup & Restore (`aios backup`)**: Verified atomic snapshots and restoration of AIOS state.
- **Swarm, Virtual Desktop & Offline Eval**: Multi-agent coordination (`aios swarm`), virtual desktop sessions (`aios desktop`), and deterministic offline benchmarks (`aios eval`).

---

## Quickstart

### Install from Source

```bash
git clone https://github.com/kivitas/aios.git
cd aios
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .
playwright install chromium
```

### Run AIOS

```bash
# 1. Single-command launcher (starts daemon, auto-detects env keys or local Ollama/LM Studio, provisions default Box, prints one-time authenticated login URL)
aios up

# 2. Or use standard commands
aios doctor
aios daemon start
aios ui
aios shell

# 3. Or run with Docker
docker compose up -d
```

---

## Command Reference

| Subsystem | Example Commands |
| :--- | :--- |
| **System & UI** | `aios up`, `aios doctor`, `aios status`, `aios daemon start`, `aios ui`, `aios shell`, `aios completion bash\|zsh\|fish --install`, `aios --help` |
| **Box & Isolation** | `aios box create <id>` (alias `ls`/`list`/`rm`/`remove`), `aios box start <id>`, `aios box snapshot <id>` |
| **Brain & MCP** | `aios brain init`, `aios brain search <query>`, `aios brain mcp`, `aios brain git commit` |
| **Providers & Costs** | `aios provider list`, `aios provider sync`, `aios cost summary` |
| **Apps & Signing** | `aios app install <manifest>`, `aios app run <name>.<cmd>` |
| **Security & RBAC** | `aios profile set <level>`, `aios rbac list`, `aios inbox list`, `aios inbox approve <id>` |
| **Swarm & Eval** | `aios swarm run <task>`, `aios desktop start`, `aios eval run <suite>` |
| **Backup & Restore** | `aios backup create`, `aios backup restore <archive>` |

---

## Deterministic Exit Codes (`0..10`)

| Code | Meaning |
| :--- | :--- |
| `0` | Success / OK |
| `1` | General Error / Unhandled Exception (`ERR_INTERNAL`) |
| `2` | Invalid Command / CLI Syntax Error (`ERR_USAGE`) |
| `3` | Not Found Error (`ERR_NOT_FOUND`) |
| `4` | Policy Violation / Access Denied (`ERR_POLICY_DENIED`) |
| `5` | Approval Required (`ERR_APPROVAL_REQUIRED`) |
| `6` | Locked / Concurrency Error (`ERR_LOCKED`) |
| `7` | Timeout / Cancellation Error (`ERR_TIMEOUT`) |
| `8` | Sandbox / Box Error (`ERR_BOX`) |
| `9` | Conflict Error (`ERR_CONFLICT`) |
| `10` | Provider / Network Error (`ERR_PROVIDER_RPC`) |

---

## Testing & Verification

```bash
# Static syntax, import & type checks
python3 scripts/typecheck.py

# Parallel test suite (400+ tests)
python3 scripts/run_tests_parallel.py --workers 4
```

See [docs/UPGRADE_AND_PACKAGING.md](docs/UPGRADE_AND_PACKAGING.md) for deployment and upgrade instructions, [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines, and [SECURITY.md](SECURITY.md) for vulnerability reporting.

---

## License

MIT License — Copyright (c) 2026 kivitas. See [LICENSE](LICENSE) for details.
