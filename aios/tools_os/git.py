from __future__ import annotations

import os
import re
import shutil
from pathlib import Path
from typing import Any, Optional, Sequence
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.kernel.network_guard import (
    _is_cloud_metadata_or_link_local,
    _is_disallowed_private_ip,
    _normalize_ip,
    validate_url_and_resolve,
)
from aios.tools_os.shell import (
    DEFAULT_MAX_OUTPUT,
    ResourceLimits,
    build_child_env,
    redact_output,
    run_bounded,
)
from aios.tools_os.workspace import Workspace, WorkspaceArgs

DEFAULT_GIT_TIMEOUT_S = 60.0
CLONE_GIT_TIMEOUT_S = 180.0
MAX_LOG_LIMIT = 500

_SCP_SSH_RE = re.compile(r"^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+):([^\s]+)$")
_BAD_REF_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\s]")


# --------------------------------------------------------------------------- args


class GitInitArgs(WorkspaceArgs):
    path: str = "."
    initial_branch: Optional[str] = None


class GitCloneArgs(WorkspaceArgs):
    url: str
    path: Optional[str] = None
    branch: Optional[str] = None
    depth: Optional[int] = Field(default=None, ge=1, le=10000)


class GitStatusArgs(WorkspaceArgs):
    path: str = "."


class GitDiffArgs(WorkspaceArgs):
    path: str = "."
    staged: bool = False
    ref: Optional[str] = None
    files: Optional[list[str]] = None


class GitAddArgs(WorkspaceArgs):
    path: Optional[str] = None
    paths: Optional[list[str]] = None
    all: bool = False


class GitCommitArgs(WorkspaceArgs):
    message: str = Field(..., min_length=1)
    path: str = "."
    allow_empty: bool = False


class GitLogArgs(WorkspaceArgs):
    path: str = "."
    limit: int = Field(default=20, ge=1, le=MAX_LOG_LIMIT)
    ref: Optional[str] = None


class GitBranchArgs(WorkspaceArgs):
    path: str = "."
    name: Optional[str] = None
    delete: bool = False


class GitCheckoutArgs(WorkspaceArgs):
    ref: str = Field(..., min_length=1)
    path: str = "."
    create: bool = False


# ------------------------------------------------------------------------ helpers


def _validate_ref(ref: str, *, field_name: str = "ref") -> str:
    cleaned = ref.strip()
    if not cleaned:
        raise UsageError(f"{field_name} must not be empty", details={"field": field_name})
    if cleaned.startswith("-"):
        raise UsageError(
            f"{field_name} must not start with '-'",
            details={"field": field_name, "value": cleaned},
        )
    if _BAD_REF_CHARS_RE.search(cleaned):
        raise UsageError(
            f"{field_name} contains invalid whitespace or control characters",
            details={"field": field_name},
        )
    return cleaned


def _check_ssh_host_ip_policy(policy: Any, agent_id: str, hostname: str, raw_url: str) -> None:
    try:
        ip_obj = _normalize_ip(hostname)
    except ValueError:
        return
    if _is_cloud_metadata_or_link_local(ip_obj):
        raise PolicyDeniedError(
            f"Access to link-local/metadata IP '{ip_obj}' is unconditionally blocked.",
            details={"agent_id": agent_id, "hostname": hostname, "ip": str(ip_obj), "url": raw_url},
        )
    agent_policy = policy.get_policy(agent_id) if policy is not None and hasattr(policy, "get_policy") else None
    allow_private = True if agent_policy is None else bool(getattr(agent_policy, "allow_private_network", True))
    if not allow_private and _is_disallowed_private_ip(ip_obj):
        raise PolicyDeniedError(
            f"Access to private/loopback/reserved IP '{ip_obj}' is blocked by policy.",
            details={"agent_id": agent_id, "hostname": hostname, "ip": str(ip_obj), "url": raw_url},
        )


def validate_git_clone_url(policy: Any, agent_id: str, url: str) -> tuple[str, str]:
    """Validate a git clone URL against scheme allowlist (https/ssh) and network policy.

    Rejects ``file://``, ``ext::``, remote-helper syntaxes, local paths, and leading ``-``.
    Returns ``(normalized_url, hostname)``.
    """
    raw = (url or "").strip()
    if not raw:
        raise UsageError("Clone URL must not be empty")
    if "\x00" in raw:
        raise UsageError("Clone URL must not contain NUL bytes")
    if raw.startswith("-"):
        raise PolicyDeniedError(
            "Clone URL must not start with '-'",
            details={"agent_id": agent_id, "url": raw},
        )
    lower = raw.lower()
    if "::" in raw:
        raise PolicyDeniedError(
            "Git remote helper syntax ('::', e.g. ext::) is forbidden",
            details={"agent_id": agent_id, "url": raw},
        )
    if lower.startswith("file:"):
        raise PolicyDeniedError(
            "Git clone via 'file://' is forbidden",
            details={"agent_id": agent_id, "url": raw},
        )
    if any(ch.isspace() for ch in raw):
        raise UsageError("Clone URL must not contain whitespace")

    if "://" in raw:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").strip().lower()
        if scheme not in {"https", "ssh"}:
            raise PolicyDeniedError(
                f"Git clone URL scheme '{scheme or '<none>'}' is not permitted; only https and ssh are allowed",
                details={"agent_id": agent_id, "url": raw, "scheme": scheme},
            )
        hostname = (parsed.hostname or "").strip().lower()
        if not hostname:
            raise PolicyDeniedError(
                f"Git clone URL '{raw}' is missing a valid hostname",
                details={"agent_id": agent_id, "url": raw},
            )
        if scheme == "https":
            # NetworkGuard validates scheme, policy.check_domain, DNS resolution, and link-local/private IPs.
            validate_url_and_resolve(policy, agent_id, raw, allowed_schemes=("https",))
        else:
            if policy is not None and hasattr(policy, "check_domain"):
                policy.check_domain(agent_id, f"ssh://{hostname}")
            _check_ssh_host_ip_policy(policy, agent_id, hostname, raw)
        return raw, hostname

    scp_match = _SCP_SSH_RE.match(raw)
    if scp_match:
        hostname = scp_match.group(2).strip().lower()
        if policy is not None and hasattr(policy, "check_domain"):
            policy.check_domain(agent_id, f"ssh://{hostname}")
        _check_ssh_host_ip_policy(policy, agent_id, hostname, raw)
        return raw, hostname

    raise PolicyDeniedError(
        "Git clone URL must use https:// or ssh:// (or SCP-style user@host:path)",
        details={"agent_id": agent_id, "url": raw},
    )


def _derive_clone_dirname(url: str) -> str:
    if "://" in url:
        path_part = urlparse(url).path
    else:
        path_part = url.split(":", 1)[1] if ":" in url else url
    segment = path_part.rstrip("/").rsplit("/", 1)[-1]
    if segment.endswith(".git"):
        segment = segment[:-4]
    segment = segment.strip()
    if not segment or segment in {".", ".."} or "/" in segment or "\\" in segment or "\x00" in segment:
        raise UsageError(
            "Could not derive a safe target directory name from clone URL; specify 'path' explicitly"
        )
    return segment


def _find_repo_root(ws: Workspace, start: Path) -> Path:
    """Walk upward from ``start`` to ``ws.root`` to locate the enclosing ``.git`` directory."""
    cur = start if start.is_dir() else start.parent
    while True:
        if (cur / ".git").exists():
            return cur
        if cur == ws.root or not cur.is_relative_to(ws.root):
            break
        cur = cur.parent
    raise UsageError(
        f"Path '{ws.relative(start)}' is not inside a git repository",
        details={"path": ws.relative(start)},
    )


def _git_binary() -> str:
    exe = shutil.which("git")
    if not exe:
        raise UsageError("git executable not found on PATH")
    return exe


# ---------------------------------------------------------------------- the tool


class GitTools:
    """Workspace-confined git operations with hooks disabled and URL policy enforcement."""

    def __init__(self, policy: Any, limits: Optional[ResourceLimits] = None) -> None:
        self.policy = policy
        self.limits = limits or ResourceLimits()

    def _build_git_env(
        self,
        ws: Workspace,
        *,
        author_name: Optional[str] = None,
        author_email: Optional[str] = None,
    ) -> dict[str, str]:
        env = build_child_env(ws.root)
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_CONFIG_GLOBAL"] = "/dev/null"
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_ALLOW_PROTOCOL"] = "https:ssh"
        env["GIT_ASKPASS"] = ""
        if author_name is not None:
            env["GIT_AUTHOR_NAME"] = author_name
            env["GIT_COMMITTER_NAME"] = author_name
        if author_email is not None:
            env["GIT_AUTHOR_EMAIL"] = author_email
            env["GIT_COMMITTER_EMAIL"] = author_email
        return env

    def _run_git(
        self,
        ws: Workspace,
        cwd: Path,
        args: Sequence[str],
        *,
        timeout_s: float = DEFAULT_GIT_TIMEOUT_S,
        author_name: Optional[str] = None,
        author_email: Optional[str] = None,
        extra_config: Sequence[tuple[str, str]] = (),
    ) -> tuple[int, str, str]:
        exe = _git_binary()
        argv: list[str] = [
            exe,
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "protocol.file.allow=never",
        ]
        for key, value in extra_config:
            argv.extend(["-c", f"{key}={value}"])
        argv.extend(args)

        env = self._build_git_env(ws, author_name=author_name, author_email=author_email)
        result = run_bounded(
            argv,
            cwd=cwd,
            env=env,
            timeout_s=timeout_s,
            max_output=DEFAULT_MAX_OUTPUT,
            limits=self.limits.for_timeout(timeout_s),
        )
        if result.timed_out:
            raise UsageError(
                f"git command timed out after {timeout_s}s",
                details={"subcommand": args[0] if args else ""},
            )
        return result.exit_code, result.stdout, result.stderr

    def _ensure_ok(self, code: int, stderr: str, stdout: str, action: str) -> None:
        if code != 0:
            msg = (stderr or stdout or f"git {action} failed with exit code {code}").strip()
            raise UsageError(
                f"git {action} failed: {redact_output(msg)}",
                details={"action": action, "exit_code": code},
            )

    def _resolve_repo_dir(self, ws: Workspace, path: str) -> Path:
        target = ws.resolve(path)
        if not target.exists():
            raise NotFoundError(f"Path not found: {path}", details={"path": path})
        if not target.is_dir():
            raise UsageError(f"'{path}' is not a directory", details={"path": path})
        return _find_repo_root(ws, target)

    # ----------------------------------------------------------------- git.init
    def init(
        self,
        ws: Workspace,
        path: str = ".",
        initial_branch: Optional[str] = None,
    ) -> dict[str, Any]:
        target = ws.resolve(path)
        if ws.is_protected(target):
            raise PolicyDeniedError(
                "Cannot initialize a repository inside '.git'",
                details={"path": ws.relative(target)},
            )
        if target.exists() and not target.is_dir():
            raise ConflictError(f"'{path}' exists and is not a directory")
        target.mkdir(parents=True, exist_ok=True, mode=0o755)
        args = ["init"]
        if initial_branch:
            args.extend(["-b", _validate_ref(initial_branch, field_name="initial_branch")])
        code, stdout, stderr = self._run_git(ws, target, args)
        self._ensure_ok(code, stderr, stdout, "init")
        return {
            "path": ws.relative(target),
            "initialized": True,
            "output": stdout.strip(),
        }

    # ---------------------------------------------------------------- git.clone
    def clone(
        self,
        agent_id: str,
        ws: Workspace,
        url: str,
        path: Optional[str] = None,
        branch: Optional[str] = None,
        depth: Optional[int] = None,
    ) -> dict[str, Any]:
        validated_url, hostname = validate_git_clone_url(self.policy, agent_id, url)
        dest_rel = path if path is not None else _derive_clone_dirname(validated_url)
        dest = ws.resolve(dest_rel)
        ws.guard_mutation(dest)
        if dest.exists():
            if dest.is_dir() and any(dest.iterdir()):
                raise ConflictError(
                    f"Clone destination '{dest_rel}' already exists and is not empty",
                    details={"path": ws.relative(dest)},
                )
            if not dest.is_dir():
                raise ConflictError(
                    f"Clone destination '{dest_rel}' already exists and is not a directory",
                    details={"path": ws.relative(dest)},
                )
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        args: list[str] = ["clone"]
        if branch is not None:
            args.extend(["--branch", _validate_ref(branch, field_name="branch")])
        if depth is not None:
            args.extend(["--depth", str(int(depth))])
        args.extend(["--", validated_url, str(dest)])
        code, stdout, stderr = self._run_git(
            ws,
            dest.parent,
            args,
            timeout_s=CLONE_GIT_TIMEOUT_S,
        )
        self._ensure_ok(code, stderr, stdout, "clone")
        return {
            "url": redact_output(validated_url),
            "hostname": hostname,
            "path": ws.relative(dest),
            "cloned": True,
        }

    # --------------------------------------------------------------- git.status
    def status(self, ws: Workspace, path: str = ".") -> dict[str, Any]:
        repo = self._resolve_repo_dir(ws, path)
        code, stdout, stderr = self._run_git(ws, repo, ["status", "--porcelain=v1", "-b"])
        self._ensure_ok(code, stderr, stdout, "status")
        branch = ""
        staged: list[dict[str, str]] = []
        unstaged: list[dict[str, str]] = []
        untracked: list[str] = []
        for line in stdout.splitlines():
            if line.startswith("## "):
                header = line[3:].strip()
                if header.startswith("No commits yet on "):
                    branch = header[len("No commits yet on ") :].strip()
                elif "..." in header:
                    branch = header.split("...", 1)[0].strip()
                else:
                    branch = header.split(" ", 1)[0].strip()
                continue
            if len(line) < 4:
                continue
            x, y = line[0], line[1]
            entry_path = line[3:]
            if x == "?" and y == "?":
                untracked.append(entry_path)
                continue
            if x != " ":
                staged.append({"status": x, "path": entry_path})
            if y != " ":
                unstaged.append({"status": y, "path": entry_path})
        return {
            "path": ws.relative(repo),
            "branch": branch,
            "clean": not staged and not unstaged and not untracked,
            "staged": staged,
            "unstaged": unstaged,
            "untracked": untracked,
            "raw": stdout,
        }

    # ----------------------------------------------------------------- git.diff
    def diff(
        self,
        ws: Workspace,
        path: str = ".",
        staged: bool = False,
        ref: Optional[str] = None,
        files: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        repo = self._resolve_repo_dir(ws, path)
        args = ["diff"]
        if staged:
            args.append("--cached")
        if ref is not None:
            args.append(_validate_ref(ref, field_name="ref"))
        if files:
            args.append("--")
            for f in files:
                resolved = ws.resolve(f)
                if not resolved.is_relative_to(repo):
                    raise PolicyDeniedError(
                        f"Diff file '{f}' is outside repository '{ws.relative(repo)}'",
                        details={"path": f},
                    )
                args.append(resolved.relative_to(repo).as_posix())
        code, stdout, stderr = self._run_git(ws, repo, args)
        self._ensure_ok(code, stderr, stdout, "diff")
        return {
            "path": ws.relative(repo),
            "staged": staged,
            "ref": ref,
            "diff": stdout,
            "empty": stdout == "",
        }

    # ------------------------------------------------------------------ git.add
    def add(
        self,
        ws: Workspace,
        path: Optional[str] = None,
        paths: Optional[list[str]] = None,
        all: bool = False,
    ) -> dict[str, Any]:
        if paths:
            repo = self._resolve_repo_dir(ws, path or ".")
            rel_targets: list[str] = []
            for p in paths:
                resolved = ws.resolve(p, follow_leaf=False)
                if ws.is_protected(resolved):
                    raise PolicyDeniedError("Cannot stage files inside '.git'")
                if not resolved.is_relative_to(repo):
                    raise PolicyDeniedError(
                        f"Path '{p}' is outside repository '{ws.relative(repo)}'",
                        details={"path": p},
                    )
                rel = resolved.relative_to(repo).as_posix()
                rel_targets.append(rel if rel else ".")
            args = ["add", "--", *rel_targets]
        elif path is not None:
            resolved = ws.resolve(path, follow_leaf=False)
            if ws.is_protected(resolved):
                raise PolicyDeniedError("Cannot stage files inside '.git'")
            if resolved.is_dir() and (resolved / ".git").exists():
                repo = resolved
                args = ["add", "-A"] if all else ["add", "--", "."]
                rel_targets = ["."]
            else:
                repo = _find_repo_root(ws, resolved)
                rel = resolved.relative_to(repo).as_posix()
                rel_targets = [rel if rel else "."]
                args = ["add", "--", *rel_targets]
        else:
            repo = self._resolve_repo_dir(ws, ".")
            args = ["add", "-A"] if all else ["add", "--", "."]
            rel_targets = ["."]

        code, stdout, stderr = self._run_git(ws, repo, args)
        self._ensure_ok(code, stderr, stdout, "add")
        return {
            "path": ws.relative(repo),
            "added": rel_targets,
            "all": all,
        }

    # --------------------------------------------------------------- git.commit
    def commit(
        self,
        agent_id: str,
        ws: Workspace,
        message: str,
        path: str = ".",
        allow_empty: bool = False,
    ) -> dict[str, Any]:
        if not message or not message.strip():
            raise UsageError("Commit message must not be empty")
        if "\x00" in message:
            raise UsageError("Commit message must not contain NUL bytes")
        repo = self._resolve_repo_dir(ws, path)
        author_name = agent_id
        author_email = f"{agent_id}@aios.local"
        args = ["commit", "-m", message]
        if allow_empty:
            args.append("--allow-empty")
        code, stdout, stderr = self._run_git(
            ws,
            repo,
            args,
            author_name=author_name,
            author_email=author_email,
            extra_config=(("user.name", author_name), ("user.email", author_email)),
        )
        self._ensure_ok(code, stderr, stdout, "commit")
        h_code, h_out, _ = self._run_git(ws, repo, ["rev-parse", "HEAD"])
        commit_hash = h_out.strip() if h_code == 0 else ""
        return {
            "path": ws.relative(repo),
            "commit": commit_hash,
            "author": f"{author_name} <{author_email}>",
            "message": message,
            "output": stdout.strip(),
        }

    # ------------------------------------------------------------------ git.log
    def log(
        self,
        ws: Workspace,
        path: str = ".",
        limit: int = 20,
        ref: Optional[str] = None,
    ) -> dict[str, Any]:
        repo = self._resolve_repo_dir(ws, path)
        eff_limit = max(1, min(int(limit), MAX_LOG_LIMIT))
        args = [
            "log",
            f"-n{eff_limit}",
            "--format=%H%x1f%h%x1f%an%x1f%ae%x1f%aI%x1f%s%x1e",
        ]
        if ref is not None:
            args.append(_validate_ref(ref, field_name="ref"))
        code, stdout, stderr = self._run_git(ws, repo, args)
        if code != 0 and "does not have any commits yet" in stderr:
            return {"path": ws.relative(repo), "commits": [], "count": 0}
        self._ensure_ok(code, stderr, stdout, "log")
        commits: list[dict[str, str]] = []
        for record in stdout.split("\x1e"):
            rec = record.strip()
            if not rec:
                continue
            parts = rec.split("\x1f")
            if len(parts) >= 6:
                commits.append(
                    {
                        "hash": parts[0],
                        "short_hash": parts[1],
                        "author_name": parts[2],
                        "author_email": parts[3],
                        "date": parts[4],
                        "subject": parts[5],
                    }
                )
        return {
            "path": ws.relative(repo),
            "commits": commits,
            "count": len(commits),
        }

    # --------------------------------------------------------------- git.branch
    def branch(
        self,
        ws: Workspace,
        path: str = ".",
        name: Optional[str] = None,
        delete: bool = False,
    ) -> dict[str, Any]:
        repo = self._resolve_repo_dir(ws, path)
        if name is not None:
            branch_name = _validate_ref(name, field_name="name")
            if delete:
                code, stdout, stderr = self._run_git(ws, repo, ["branch", "-d", "--", branch_name])
                self._ensure_ok(code, stderr, stdout, "branch")
                return {
                    "path": ws.relative(repo),
                    "branch": branch_name,
                    "deleted": True,
                }
            code, stdout, stderr = self._run_git(ws, repo, ["branch", "--", branch_name])
            self._ensure_ok(code, stderr, stdout, "branch")
            return {
                "path": ws.relative(repo),
                "branch": branch_name,
                "created": True,
            }

        code, stdout, stderr = self._run_git(
            ws, repo, ["branch", "--format=%(HEAD)\x1f%(refname:short)"]
        )
        self._ensure_ok(code, stderr, stdout, "branch")
        current: Optional[str] = None
        branches: list[str] = []
        for line in stdout.splitlines():
            if not line.strip():
                continue
            parts = line.split("\x1f", 1)
            head_marker = parts[0].strip()
            bname = parts[1].strip() if len(parts) > 1 else ""
            if bname:
                branches.append(bname)
                if head_marker == "*":
                    current = bname
        return {
            "path": ws.relative(repo),
            "current": current,
            "branches": branches,
        }

    # ------------------------------------------------------------- git.checkout
    def checkout(
        self,
        ws: Workspace,
        ref: str,
        path: str = ".",
        create: bool = False,
    ) -> dict[str, Any]:
        repo = self._resolve_repo_dir(ws, path)
        target_ref = _validate_ref(ref, field_name="ref")
        args = ["checkout", "-b", target_ref] if create else ["checkout", target_ref]
        code, stdout, stderr = self._run_git(ws, repo, args)
        self._ensure_ok(code, stderr, stdout, "checkout")
        return {
            "path": ws.relative(repo),
            "ref": target_ref,
            "created": create,
            "output": (stdout or stderr).strip(),
        }


__all__ = [
    "GitAddArgs",
    "GitBranchArgs",
    "GitCheckoutArgs",
    "GitCloneArgs",
    "GitCommitArgs",
    "GitDiffArgs",
    "GitInitArgs",
    "GitLogArgs",
    "GitStatusArgs",
    "GitTools",
    "validate_git_clone_url",
]
