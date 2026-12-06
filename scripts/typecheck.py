#!/usr/bin/env python3
"""Static verification script for AIOS.

Checks:
1. Bytecode compilation (`compileall`) across `aios/` and `tests/`.
2. Clean import verification across every module under `aios/` (catches broken & circular imports).
3. AST annotation verification on key public APIs + repo-wide public annotation coverage summary.
4. Automatic `mypy` execution if installed on PATH.
"""

from __future__ import annotations

import argparse
import ast
import compileall
import importlib
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Key public modules whose top-level public functions must carry type annotations.
KEY_ANNOTATED_MODULES: tuple[str, ...] = (
    "aios/core/config.py",
    "aios/core/errors.py",
    "aios/core/models.py",
    "aios/core/formatting.py",
    "aios/core/formatters/primitives.py",
    "aios/daemon/schemas.py",
    "aios/daemon/auth.py",
    "aios/daemon/pty_ws.py",
    "aios/daemon/routes_openai.py",
    "aios/daemon/routes_webhooks.py",
    "aios/daemon/routes_settings.py",
    "aios/daemon/server.py",
    "aios/brain/parser.py",
    "aios/kernel/context.py",
    "aios/kernel/network_guard.py",
)

# Core modules verified by mypy when mypy is installed.
MYPY_CORE_TARGETS: tuple[str, ...] = (
    "aios/core/config.py",
    "aios/core/errors.py",
    "aios/core/models.py",
    "aios/core/formatting.py",
    "aios/core/formatters/primitives.py",
    "aios/daemon/schemas.py",
    "aios/daemon/auth.py",
    "aios/daemon/pty_ws.py",
    "aios/daemon/routes_openai.py",
    "aios/daemon/routes_webhooks.py",
    "aios/daemon/routes_settings.py",
    "aios/daemon/server.py",
    "aios/brain/parser.py",
)


def _check_compileall() -> tuple[bool, str]:
    ok_aios = compileall.compile_dir(str(REPO_ROOT / "aios"), quiet=1, force=False)
    ok_tests = compileall.compile_dir(str(REPO_ROOT / "tests"), quiet=1, force=False)
    if ok_aios and ok_tests:
        return True, "compileall passed for aios/ and tests/"
    return False, f"compileall failed (aios={ok_aios}, tests={ok_tests})"


def _discover_aios_modules() -> list[str]:
    aios_dir = REPO_ROOT / "aios"
    modules: list[str] = []
    for py_file in sorted(aios_dir.rglob("*.py")):
        if "__pycache__" in py_file.parts:
            continue
        rel = py_file.relative_to(REPO_ROOT).with_suffix("")
        parts = list(rel.parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if parts:
            modules.append(".".join(parts))
    return modules


def _check_imports() -> tuple[bool, str]:
    modules = _discover_aios_modules()
    failures: list[str] = []
    for mod_name in modules:
        try:
            importlib.import_module(mod_name)
        except Exception as exc:
            failures.append(f"  - {mod_name}: {type(exc).__name__}: {exc}")
    if failures:
        return False, "Import errors detected:\n" + "\n".join(failures)
    return True, f"All {len(modules)} aios/ modules imported cleanly (0 circular/broken imports)"


def _is_annotated_function(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if node.returns is None:
        return False
    all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
    for arg in all_args:
        if arg.arg in ("self", "cls"):
            continue
        if arg.annotation is None:
            return False
    return True


def _check_annotations() -> tuple[bool, str]:
    missing_key: list[str] = []
    for rel_path in KEY_ANNOTATED_MODULES:
        p = REPO_ROOT / rel_path
        if not p.exists():
            missing_key.append(f"  - {rel_path}: file missing")
            continue
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=rel_path)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("_"):
                    continue
                if not _is_annotated_function(node):
                    missing_key.append(f"  - {rel_path}:{node.lineno} def {node.name}()")

    # Also compute overall public function annotation coverage across aios/
    total_pub = 0
    annotated_pub = 0
    for py_file in sorted((REPO_ROOT / "aios").rglob("*.py")):
        if "__pycache__" in py_file.parts:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
                total_pub += 1
                if _is_annotated_function(node):
                    annotated_pub += 1

    pct = (100.0 * annotated_pub / total_pub) if total_pub else 100.0
    if missing_key:
        return False, (
            f"Unannotated key public functions ({len(missing_key)}):\n"
            + "\n".join(missing_key)
            + f"\nOverall aios/ public function annotation coverage: {annotated_pub}/{total_pub} ({pct:.1f}%)"
        )
    return True, (
        f"All key public functions across {len(KEY_ANNOTATED_MODULES)} core modules are fully annotated "
        f"(overall aios/ public coverage: {annotated_pub}/{total_pub} = {pct:.1f}%)"
    )


def _check_mypy(strict_all: bool = False) -> tuple[bool, str]:
    mypy_bin = shutil.which("mypy")
    if not mypy_bin:
        return True, "mypy not installed; skipped optional mypy check"

    targets = ["aios"] if strict_all else list(MYPY_CORE_TARGETS)
    cmd = [mypy_bin, "--ignore-missing-imports", "--follow-imports=silent", *targets]
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True)
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode == 0:
        summary = out.splitlines()[-1] if out else "mypy passed"
        return True, f"mypy ({len(targets)} target(s)): {summary}"
    combined = "\n".join(part for part in (out, err) if part)
    return False, f"mypy failed (rc={proc.returncode}):\n{combined}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AIOS static verification & typecheck runner")
    parser.add_argument(
        "--strict-all",
        action="store_true",
        help="Run mypy across the entire aios/ package instead of core typed modules.",
    )
    args = parser.parse_args(argv)

    checks = [
        ("compileall", _check_compileall),
        ("imports", _check_imports),
        ("annotations", _check_annotations),
        ("mypy", lambda: _check_mypy(strict_all=args.strict_all)),
    ]

    all_ok = True
    for name, fn in checks:
        ok, msg = fn()
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}: {msg}")
        if not ok:
            all_ok = False

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
