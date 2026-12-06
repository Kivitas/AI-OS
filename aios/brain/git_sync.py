# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Strictly confined Git versioning for AIOS Brain Markdown vaults."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field

from aios.core.errors import PolicyDeniedError, UsageError
from aios.kernel.registry import CommandRegistry, CommandSpec

_DEFAULT_GITIGNORE_LINES: tuple[str, ...] = (
    "# AIOS internal SQLite indexes, caches, and runtime state",
    ".aios/",
    ".aios/*.db*",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.sqlite",
    "*.sqlite3",
    "",
    "# Secrets and credentials (never versioned)",
    ".env",
    ".env.*",
    "*.key",
    "*.pem",
    "*.secret",
    "secrets/",
    "credentials.*",
    "",
    "# Obsidian local workspace state & OS/temp clutter",
    ".obsidian/workspace*.json",
    ".trash/",
    "__pycache__/",
    "*.tmp",
    ".DS_Store",
)

_IGNORED_TOP_DIRS: frozenset[str] = frozenset({".aios", ".git", ".trash", "__pycache__"})
_GIT_TIMEOUT_SECONDS: float = 30.0
_STAGE_CHUNK_SIZE: int = 200


def _validate_vault_root(vault_root: Path | str, home_dir: Optional[Path | str] = None) -> Path:
    """Validate that ``vault_root`` is a safe directory confined away from OS/AIOS home roots."""
    if not str(vault_root or "").strip():
        raise UsageError("vault_root must be a non-empty path.")

    resolved = Path(vault_root).expanduser().resolve()

    # Never allow filesystem root (e.g. '/' or 'C:\\')
    if resolved == Path(resolved.anchor):
        raise PolicyDeniedError(
            "Refusing to run BrainGitSync on filesystem root.",
            details={"vault_root": str(resolved)},
        )

    # Never allow OS user home directory root
    try:
        user_home = Path.home().resolve()
    except Exception:
        user_home = None
    if user_home is not None and resolved == user_home:
        raise PolicyDeniedError(
            "Refusing to run BrainGitSync directly on user home directory root.",
            details={"vault_root": str(resolved)},
        )

    # Never allow AIOS home_dir root (or an ancestor of home_dir)
    if home_dir is not None:
        resolved_home = Path(home_dir).expanduser().resolve()
        if resolved == resolved_home:
            raise PolicyDeniedError(
                "Refusing to run BrainGitSync on AIOS home_dir root; use the brain vault subdirectory.",
                details={"vault_root": str(resolved), "home_dir": str(resolved_home)},
            )
        try:
            resolved_home.relative_to(resolved)
            raise PolicyDeniedError(
                "Refusing to run BrainGitSync on an ancestor of AIOS home_dir.",
                details={"vault_root": str(resolved), "home_dir": str(resolved_home)},
            )
        except ValueError:
            pass

    # Heuristic guard against accidentally pointing directly at an AIOS home_dir root
    if (resolved / "aios.db").exists() and (resolved / "brain").is_dir():
        raise PolicyDeniedError(
            "Refusing to run BrainGitSync on AIOS home_dir root (detected aios.db + brain/).",
            details={"vault_root": str(resolved)},
        )

    if resolved.exists() and not resolved.is_dir():
        raise UsageError(
            "vault_root exists but is not a directory.",
            details={"vault_root": str(resolved)},
        )

    return resolved


def _is_stageable_vault_path(rel_path: str) -> bool:
    """Return True iff ``rel_path`` is a clean vault Markdown note or the root ``.gitignore``."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm:
        return False
    if norm == ".gitignore":
        return True
    parts = norm.split("/")
    if any(p in _IGNORED_TOP_DIRS for p in parts[:-1]):
        return False
    if parts[0] in _IGNORED_TOP_DIRS:
        return False
    return norm.lower().endswith(".md")


def _parse_porcelain_z(raw_output: str) -> list[str]:
    """Parse NUL-delimited ``git status --porcelain=v1 -z`` output into relative file paths."""
    if not raw_output:
        return []
    tokens = raw_output.split("\0")
    paths: list[str] = []
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if not entry:
            continue
        if len(entry) < 4:
            continue
        status_xy = entry[:2]
        path = entry[3:]
        if path:
            paths.append(path)
        # Renames / copies in porcelain -z emit a second NUL-terminated original path
        if "R" in status_xy or "C" in status_xy:
            if idx < len(tokens):
                orig_path = tokens[idx]
                idx += 1
                if orig_path and orig_path not in paths:
                    paths.append(orig_path)
    return paths


class BrainGitSync:
    """Strictly confined Git snapshot manager for an AIOS Brain Obsidian Markdown vault."""

    def __init__(
        self,
        vault_root: Path | str,
        *,
        home_dir: Optional[Path | str] = None,
    ) -> None:
        self.vault_root = _validate_vault_root(vault_root, home_dir=home_dir)

    @property
    def git_dir(self) -> Path:
        return self.vault_root / ".git"

    @property
    def is_initialized(self) -> bool:
        return self.git_dir.is_dir()

    def _git_env(self, extra: Optional[dict[str, str]] = None) -> dict[str, str]:
        env: dict[str, str] = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.vault_root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CEILING_DIRECTORIES": str(self.vault_root.parent),
            "GIT_LITERAL_PATHSPECS": "1",
            "LC_ALL": "C",
        }
        if extra:
            env.update(extra)
        return env

    def _run_git(
        self,
        args: list[str],
        *,
        extra_env: Optional[dict[str, str]] = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "core.autocrlf=false",
            *args,
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self.vault_root),
                env=self._git_env(extra_env),
                shell=False,
                capture_output=True,
                text=True,
                timeout=_GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except FileNotFoundError as exc:
            raise UsageError("git executable is not installed or not on PATH.") from exc
        except subprocess.TimeoutExpired as exc:
            raise UsageError(
                f"git command timed out after {_GIT_TIMEOUT_SECONDS}s.",
                details={"args": args},
            ) from exc

        if check and proc.returncode != 0:
            raise UsageError(
                f"git {' '.join(args[:2])} failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()}",
                details={
                    "returncode": proc.returncode,
                    "stderr": proc.stderr.strip(),
                    "stdout": proc.stdout.strip(),
                },
            )
        return proc

    def _ensure_gitignore(self) -> Path:
        gitignore_path = self.vault_root / ".gitignore"
        if gitignore_path.is_symlink():
            raise PolicyDeniedError(
                "Refusing to read or modify symlinked .gitignore in Brain vault.",
                details={"gitignore_path": str(gitignore_path)},
            )
        if gitignore_path.exists() and not gitignore_path.is_file():
            raise UsageError(
                "Vault .gitignore path exists but is not a regular file.",
                details={"gitignore_path": str(gitignore_path)},
            )
        existing_lines: list[str] = []
        if gitignore_path.is_file():
            existing_lines = gitignore_path.read_text(encoding="utf-8").splitlines()

        existing_set = {line.strip() for line in existing_lines}
        missing = [
            line
            for line in _DEFAULT_GITIGNORE_LINES
            if line and not line.startswith("#") and line.strip() not in existing_set
        ]

        if not gitignore_path.is_file():
            content = "\n".join(_DEFAULT_GITIGNORE_LINES).rstrip() + "\n"
            gitignore_path.write_text(content, encoding="utf-8")
        elif missing:
            merged = existing_lines + ["", "# AIOS BrainVault safety exclusions", *missing]
            gitignore_path.write_text("\n".join(merged).rstrip() + "\n", encoding="utf-8")
        return gitignore_path

    def _head_hash(self) -> Optional[str]:
        if not self.is_initialized:
            return None
        proc = self._run_git(["rev-parse", "--verify", "HEAD"], check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.strip() or None

    def init_repo(self) -> dict[str, Any]:
        """Initialize a Git repository confined to ``vault_root`` with safe ``.gitignore`` rules."""
        self.vault_root.mkdir(parents=True, exist_ok=True)
        already_initialized = self.is_initialized
        if not already_initialized:
            proc = self._run_git(["init", "-b", "main"], check=False)
            if proc.returncode != 0:
                # Fallback for older git versions without -b
                self._run_git(["init"], check=True)

        gitignore_path = self._ensure_gitignore()
        return {
            "initialized": True,
            "already_initialized": already_initialized,
            "vault_root": str(self.vault_root),
            "gitignore_path": str(gitignore_path),
        }

    def status(self) -> dict[str, Any]:
        """Return initialization state, dirtiness, and list of changed vault files."""
        if not self.is_initialized:
            return {
                "initialized": False,
                "dirty": False,
                "changed_files": [],
            }
        proc = self._run_git(["status", "--porcelain=v1", "-z", "-uall"], check=True)
        changed = _parse_porcelain_z(proc.stdout)
        return {
            "initialized": True,
            "dirty": len(changed) > 0,
            "changed_files": changed,
        }

    def commit_snapshot(
        self,
        message: str = "AIOS Brain snapshot",
        author_name: str = "AIOS",
        author_email: str = "aios@local",
    ) -> dict[str, Any]:
        """Stage clean Markdown notes (and ``.gitignore``) and commit if dirty."""
        if not self.is_initialized:
            raise UsageError(
                "Brain vault git repository is not initialized. Call init_repo() first.",
                details={"vault_root": str(self.vault_root)},
            )

        clean_message = (message or "").strip() or "AIOS Brain snapshot"
        clean_author_name = (author_name or "").strip() or "AIOS"
        clean_author_email = (author_email or "").strip() or "aios@local"

        self._ensure_gitignore()

        # Discover candidate modified/untracked/deleted files and filter strictly to .md + .gitignore
        status_proc = self._run_git(["status", "--porcelain=v1", "-z", "-uall"], check=True)
        all_changed = _parse_porcelain_z(status_proc.stdout)
        stageable = [p for p in all_changed if _is_stageable_vault_path(p)]

        for offset in range(0, len(stageable), _STAGE_CHUNK_SIZE):
            chunk = stageable[offset : offset + _STAGE_CHUNK_SIZE]
            self._run_git(["add", "-A", "--", *chunk], check=True)

        # Verify what is actually staged in the index
        diff_proc = self._run_git(["diff", "--cached", "--name-only", "-z"], check=True)
        staged_files = [p for p in diff_proc.stdout.split("\0") if p]

        unsafe_staged = [p for p in staged_files if not _is_stageable_vault_path(p)]
        if unsafe_staged:
            raise PolicyDeniedError(
                "Refusing to commit pre-staged non-vault or restricted files.",
                details={"unsafe_staged_files": unsafe_staged},
            )

        if not staged_files:
            return {
                "committed": False,
                "commit_hash": self._head_hash(),
                "files_changed": 0,
            }

        author_env = {
            "GIT_AUTHOR_NAME": clean_author_name,
            "GIT_AUTHOR_EMAIL": clean_author_email,
            "GIT_COMMITTER_NAME": clean_author_name,
            "GIT_COMMITTER_EMAIL": clean_author_email,
        }
        self._run_git(
            [
                "-c",
                f"user.name={clean_author_name}",
                "-c",
                f"user.email={clean_author_email}",
                "commit",
                "-m",
                clean_message,
            ],
            extra_env=author_env,
            check=True,
        )

        commit_hash = self._head_hash()
        return {
            "committed": True,
            "commit_hash": commit_hash,
            "files_changed": len(staged_files),
            "files": staged_files,
            "message": clean_message,
        }

    def history(self, limit: int = 20) -> list[dict[str, str]]:
        """Return recent vault commit history (``hash``, ``date``, ``message``)."""
        if not self.is_initialized:
            return []
        eff_limit = max(1, min(int(limit or 20), 500))
        proc = self._run_git(
            ["log", "-n", str(eff_limit), "--format=%H%x1f%cI%x1f%s"],
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []

        entries: list[dict[str, str]] = []
        for line in proc.stdout.splitlines():
            if not line.strip():
                continue
            parts = line.split("\x1f", 2)
            if len(parts) != 3:
                continue
            entries.append(
                {
                    "hash": parts[0].strip(),
                    "date": parts[1].strip(),
                    "message": parts[2].strip(),
                }
            )
        return entries


# ---------------------------------------------------------------------------
# Kernel Command Models & Registration
# ---------------------------------------------------------------------------


class BrainGitEmptyArgs(BaseModel):
    pass


class BrainGitCommitArgs(BaseModel):
    message: str = Field(default="AIOS Brain snapshot", min_length=1, max_length=500)
    author_name: str = Field(default="AIOS", min_length=1, max_length=120)
    author_email: str = Field(default="aios@local", min_length=1, max_length=200)


class BrainGitHistoryArgs(BaseModel):
    limit: int = Field(default=20, ge=1, le=500)


def _resolve_git_sync(ctx: Any, override: Optional[BrainGitSync] = None) -> BrainGitSync:
    if override is not None:
        return override
    existing = getattr(ctx, "brain_git_sync", None)
    if isinstance(existing, BrainGitSync):
        return existing
    brain = getattr(ctx, "brain", None)
    if brain is None or getattr(brain, "vault", None) is None:
        raise UsageError("Brain vault is not available in this kernel context.")
    vault = brain.vault
    vault_root = getattr(vault, "active_root", None) or getattr(vault, "local_root", None)
    cfg = getattr(ctx, "config", None)
    home_dir = getattr(cfg, "home_dir", None) if cfg is not None else None
    return BrainGitSync(vault_root=vault_root, home_dir=home_dir)


def _assert_root_caller(ctx: Any, command: str) -> None:
    caller = (getattr(ctx, "agent_id", None) or "root").strip() or "root"
    if caller != "root":
        raise PolicyDeniedError(
            f"Command '{command}' is restricted to 'root' to prevent cross-space vault disclosure.",
            details={"caller": caller, "command": command},
        )


def register_brain_git_commands(
    registry: CommandRegistry,
    git_sync: Optional[BrainGitSync] = None,
) -> None:
    """Register ``brain.git.init``, ``brain.git.commit``, ``brain.git.history``, and ``brain.git.status``."""

    def _handle_init(ctx: Any, _args: BrainGitEmptyArgs) -> dict[str, Any]:
        _assert_root_caller(ctx, "brain.git.init")
        return _resolve_git_sync(ctx, git_sync).init_repo()

    def _handle_commit(ctx: Any, args: BrainGitCommitArgs) -> dict[str, Any]:
        _assert_root_caller(ctx, "brain.git.commit")
        return _resolve_git_sync(ctx, git_sync).commit_snapshot(
            message=args.message,
            author_name=args.author_name,
            author_email=args.author_email,
        )

    def _handle_history(ctx: Any, args: BrainGitHistoryArgs) -> dict[str, Any]:
        _assert_root_caller(ctx, "brain.git.history")
        commits = _resolve_git_sync(ctx, git_sync).history(limit=args.limit)
        return {"commits": commits, "count": len(commits)}

    def _handle_status(ctx: Any, _args: BrainGitEmptyArgs) -> dict[str, Any]:
        _assert_root_caller(ctx, "brain.git.status")
        return _resolve_git_sync(ctx, git_sync).status()

    specs = [
        CommandSpec(
            name="brain.git.init",
            description="Initialize a confined Git repository in the Brain Markdown vault.",
            args_model=BrainGitEmptyArgs,
            required_capability="brain.write",
            read_only=False,
            handler=_handle_init,
        ),
        CommandSpec(
            name="brain.git.commit",
            description="Stage clean Markdown notes and commit a Brain vault snapshot.",
            args_model=BrainGitCommitArgs,
            required_capability="brain.write",
            read_only=False,
            handler=_handle_commit,
        ),
        CommandSpec(
            name="brain.git.history",
            description="List recent Git snapshot commits in the Brain vault.",
            args_model=BrainGitHistoryArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_history,
        ),
        CommandSpec(
            name="brain.git.status",
            description="Show Git initialization and working-tree status for the Brain vault.",
            args_model=BrainGitEmptyArgs,
            required_capability="brain.read",
            read_only=True,
            handler=_handle_status,
        ),
    ]

    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
