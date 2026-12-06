# Security Policy

## Supported Versions

AIOS is actively maintained. Security updates and patches are applied to the latest stable release.

| Version | Supported          |
| ------- | ------------------ |
| 4.0.x   | :white_check_mark: |
| < 4.0   | :x:                |

---

## Security Architecture & Isolation Primitives

AIOS v4.0 incorporates defense-in-depth security primitives designed for autonomous agent execution:

- **Enforced Box Isolation & Egress Proxy**: Agent execution boxes run inside hardened container (Podman/Docker) or MicroVM (`firecracker`/`qemu`/`cloud-hypervisor`) sandboxes with `allow_lan=False` by default, read-only rootfs options, dropped capabilities, and a controlled HTTP/HTTPS egress proxy (`open`, `logged`, `allowlist`, `offline`).
- **Encrypted Vault (`AES-256-GCM`)**: Sensitive wallet credentials, HD seeds, private keys, and LLM provider API secrets are stored locally within an authenticated encrypted vault (`vault.json`), derived via PBKDF2-HMAC-SHA256.
- **RBAC, Scoped Tokens & Daemon Auth**: The background kernel daemon (Unix Domain Socket and HTTP/SSE/WebSocket) enforces Role-Based Access Control (RBAC), scoped `aios_ag_*` tokens, and per-operation policy evaluation.
- **Ed25519 App Signing & Hash-Chained Audit Logs**: Installed apps are verified with Ed25519 signatures, and all kernel, wallet, and Brain ledger mutations are recorded in append-only hash-chained cryptographic audit logs.
- **3-Tier Wallet Governance**: Crypto wallet operations enforce Autonomous, Approval-Gated, and Locked spending tiers with unified Approval Inbox workflows.

---

## Reporting a Vulnerability

We take the security of AIOS and its ecosystem very seriously. If you discover a security vulnerability, please report it responsibly:

- **Email**: Send details to **security@kivitas.dev**.
- **PGP / Encrypted Reports**: Available upon request.

Please do not disclose security vulnerabilities publicly until our team has addressed and released a patch for the report. We appreciate your cooperation in keeping AIOS secure.
