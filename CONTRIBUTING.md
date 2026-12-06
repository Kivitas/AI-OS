# Contributing to AIOS

Thank you for your interest in contributing to AIOS! We welcome contributions from the community to make AIOS the premier command-first operating system for autonomous AI agents.

## Development Setup

1. **Clone the repository**:
   ```bash
   git clone https://github.com/kivitas/aios.git
   cd aios
   ```

2. **Create and activate a virtual environment**:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies and development tools**:
   ```bash
   pip install --upgrade pip
   pip install -e ".[dev]"
   playwright install chromium
   ```

4. **Verify installation**:
   ```bash
   aios doctor
   ```

---

## Running Checks & Tests

AIOS uses a fast static type/syntax checker and a parallel `unittest` runner:

```bash
# Static syntax, import & type checks
python3 scripts/typecheck.py

# Parallel test suite (400+ tests across isolated modules)
python3 scripts/run_tests_parallel.py --workers 4
```

You can also run a single test module directly:

```bash
python3 -m unittest tests/test_p1_isolation.py -v
```

---

## Architecture Rules

- **Command-First Kernel**: All operations must be accessible via modular CLI commands, daemon API routes, and internal kernel dispatchers.
- **Structured Exit Codes**: Follow deterministic exit codes (`0` success, `1..10` specific error categories).
- **Defense-in-Depth Isolation**: All agent boxes, egress proxy rules, RBAC scopes, and crypto wallet transactions must pass deterministic policy enforcement.
- **Async & WAL SQLite**: Database operations must utilize SQLite in WAL mode with concurrent safety and hash-chained audit logging.

---

## Code Style & Guidelines

- **Python 3.12+**: Utilize modern Python type hints, `tomllib`, and async features where applicable.
- **Linting & Formatting**: Ensure code adheres to PEP 8 standards. Clean imports, explicit error handling, and zero orphan background daemons are required.
- **License Headers**: Include `# Copyright (c) 2026 kivitas` and `# SPDX-License-Identifier: MIT` on new source files.

---

## Licensing

By contributing to AIOS, you agree that your contributions will be licensed under the **MIT License** (`Copyright (c) 2026 kivitas`). See [LICENSE](LICENSE) for full terms.
