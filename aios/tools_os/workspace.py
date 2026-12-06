from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field

from aios.core.config import AIOSConfig
from aios.core.errors import PolicyDeniedError, UsageError
from aios.kernel.fs_sandbox import safe_resolve_within

_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

#: Directory components that may never be mutated through file tools. Git internals
#: (hooks, config) can execute arbitrary programs, so repository state is only
#: changed through the ``git.*`` commands.
PROTECTED_COMPONENTS: frozenset[str] = frozenset({".git"})


class WorkspaceArgs(BaseModel):
    """Base argument model for every OS tool: optionally scope to a task workspace."""

    task_id: Optional[str] = Field(
        default=None,
        description="Optional task id; uses an isolated sub-workspace for that task.",
    )


@dataclass(frozen=True)
class Workspace:
    """A resolved, confined workspace root for one agent (and optional task)."""

    agent_id: str
    root: Path
    task_id: Optional[str] = None

    def resolve(self, rel: str | Path = ".", *, follow_leaf: bool = True) -> Path:
        """Resolve ``rel`` inside the workspace, rejecting traversal and symlink escapes.

        With ``follow_leaf=False`` the final path component is not dereferenced, so
        operations such as ``rm``/``mv`` act on a symlink itself instead of its target.
        """
        raw = str(rel)
        if "\x00" in raw:
            raise UsageError("Path must not contain NUL bytes")
        if raw.strip() == "":
            raw = "."
        path = Path(raw)
        if follow_leaf:
            return safe_resolve_within(self.root, path)
        absolute = path if path.is_absolute() else self.root / path
        normalized = Path(os.path.abspath(str(absolute)))
        if normalized == self.root:
            return self.root
        parent = safe_resolve_within(self.root, normalized.parent)
        return parent / normalized.name

    def relative(self, path: Path) -> str:
        """Workspace-relative POSIX path for display (``.`` for the root)."""
        try:
            rel = path.relative_to(self.root)
        except ValueError:
            return str(path)
        text = rel.as_posix()
        return text if text else "."

    def is_protected(self, path: Path) -> bool:
        try:
            parts = path.relative_to(self.root).parts
        except ValueError:
            return True
        return any(part.lower() in PROTECTED_COMPONENTS for part in parts)

    def guard_mutation(self, path: Path) -> None:
        """Reject mutations to the root itself and to repository internals (``.git``)."""
        if path == self.root:
            raise PolicyDeniedError(
                "Refusing to modify the workspace root itself",
                details={"agent_id": self.agent_id, "path": str(path)},
            )
        if self.is_protected(path):
            raise PolicyDeniedError(
                "Writes inside '.git' (hooks, config, refs) are not permitted; use git.* commands",
                details={"agent_id": self.agent_id, "path": self.relative(path)},
            )


class WorkspaceManager:
    """Maps agents (and tasks) to confined workspace directories."""

    def __init__(self, config: AIOSConfig, policy: Any) -> None:
        self.config = config
        self.policy = policy

    @property
    def base_dir(self) -> Path:
        return self.config.home_dir / "workspaces"

    @staticmethod
    def validate_agent_id(agent_id: str) -> str:
        if not isinstance(agent_id, str) or not _AGENT_ID_RE.match(agent_id) or ".." in agent_id:
            raise PolicyDeniedError(
                f"Agent id '{agent_id}' cannot be mapped to a workspace directory",
                details={"agent_id": str(agent_id)},
            )
        return agent_id

    def root_for(self, agent_id: str) -> Path:
        """Return the (unresolved-creation) workspace root path for an agent."""
        self.validate_agent_id(agent_id)
        policy = self.policy.get_policy(agent_id)
        if policy.workspace_dir:
            configured = Path(policy.workspace_dir).expanduser()
            if not configured.is_absolute():
                configured = self.config.home_dir / configured
            candidate = Path(os.path.abspath(str(configured)))
        else:
            candidate = self.base_dir / agent_id
        return candidate

    def get(
        self,
        agent_id: str,
        task_id: Optional[str] = None,
        *,
        create: bool = True,
    ) -> Workspace:
        root = self.root_for(agent_id)
        if create:
            root.parent.mkdir(parents=True, exist_ok=True)
            root.mkdir(parents=True, exist_ok=True, mode=0o700)
        resolved_root = root.resolve()
        if resolved_root == Path(resolved_root.anchor):
            raise PolicyDeniedError(
                "Workspace root must not be the filesystem root",
                details={"agent_id": agent_id},
            )
        if task_id is not None:
            if not _TASK_ID_RE.match(task_id) or ".." in task_id:
                raise UsageError(
                    f"Invalid task_id '{task_id}'",
                    details={"task_id": task_id},
                )
            task_root = resolved_root / ".tasks" / task_id
            # Make sure ".tasks" itself is not a symlink escaping the agent root.
            safe_resolve_within(resolved_root, task_root)
            if create:
                task_root.mkdir(parents=True, exist_ok=True, mode=0o700)
            return Workspace(agent_id=agent_id, root=task_root.resolve(), task_id=task_id)
        return Workspace(agent_id=agent_id, root=resolved_root, task_id=None)
