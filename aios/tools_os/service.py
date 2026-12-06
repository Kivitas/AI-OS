from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional, TYPE_CHECKING

from aios.core.config import AIOSConfig
from aios.core.errors import InternalError
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.tools_os.files import (
    FileTools,
    FsMkdirArgs,
    FsMvArgs,
    FsPatchArgs,
    FsReadArgs,
    FsRmArgs,
    FsSearchArgs,
    FsTreeArgs,
    FsWriteArgs,
)
from aios.tools_os.git import (
    GitAddArgs,
    GitBranchArgs,
    GitCheckoutArgs,
    GitCloneArgs,
    GitCommitArgs,
    GitDiffArgs,
    GitInitArgs,
    GitLogArgs,
    GitStatusArgs,
    GitTools,
)
from aios.tools_os.shell import (
    DEFAULT_MAX_PROCESSES,
    ProcessManager,
    ResourceLimits,
    ShellKillArgs,
    ShellLogsArgs,
    ShellPsArgs,
    ShellRunArgs,
    ShellSpawnArgs,
    ShellTool,
)
from aios.tools_os.workspace import Workspace, WorkspaceManager

if TYPE_CHECKING:
    from aios.kernel.context import KernelContext


class OSToolsService:
    """Unified service facade for workspace-confined fs.*, sh.*, and git.* OS tools."""

    def __init__(
        self,
        config: AIOSConfig,
        store: Any,
        policy: Any,
        bus: Any = None,
        *,
        max_processes_per_agent: int = DEFAULT_MAX_PROCESSES,
        limits: Optional[ResourceLimits] = None,
    ) -> None:
        self.config = config
        self.store = store
        self.policy = policy
        self.bus = bus

        self.workspaces = WorkspaceManager(config, policy)
        self.files = FileTools()
        logs_dir = Path(config.home_dir) / "logs" / "os_processes"
        self.processes = ProcessManager(
            store=store,
            logs_dir=logs_dir,
            bus=bus,
            max_per_agent=max_processes_per_agent,
        )
        self.shell = ShellTool(
            home_dir=Path(config.home_dir).resolve(),
            processes=self.processes,
            agent_meta=self._get_agent_meta,
            has_capability=self._has_capability,
            limits=limits,
        )
        self.git = GitTools(policy=policy, limits=limits)

    def _get_agent_meta(self, agent_id: str) -> dict[str, Any]:
        try:
            row = self.store.fetchone(
                "SELECT metadata_json FROM agents WHERE agent_id = ?",
                (agent_id,),
            )
            if row is not None and row["metadata_json"]:
                parsed = json.loads(row["metadata_json"])
                if isinstance(parsed, dict):
                    return parsed
        except Exception:
            pass
        return {}

    def _has_capability(self, agent_id: str, capability: str) -> bool:
        return bool(self.policy.has_capability(agent_id, capability))

    def workspace_for(self, agent_id: str, task_id: Optional[str] = None) -> Workspace:
        return self.workspaces.get(agent_id, task_id=task_id, create=True)

    # ----------------------------------------------------------------------- fs
    def fs_read(self, agent_id: str, args: FsReadArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.files.read(
            ws,
            path=args.path,
            offset=args.offset,
            limit=args.limit,
            encoding=args.encoding,
        )

    def fs_write(self, agent_id: str, args: FsWriteArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.files.write(
            ws,
            path=args.path,
            content=args.content,
            encoding=args.encoding,
            mode=args.mode,
            create_dirs=args.create_dirs,
        )

    def fs_patch(self, agent_id: str, args: FsPatchArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.files.patch(
            ws,
            path=args.path,
            search=args.search,
            replace=args.replace,
            replace_all=args.replace_all,
            edits=args.edits,
        )

    def fs_search(self, agent_id: str, args: FsSearchArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.files.search(
            ws,
            pattern=args.pattern,
            glob=args.glob,
            path=args.path,
            ignore_case=args.ignore_case,
            fixed_string=args.fixed_string,
            max_results=args.max_results,
        )

    def fs_tree(self, agent_id: str, args: FsTreeArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.files.tree(
            ws,
            path=args.path,
            max_depth=args.max_depth,
            max_entries=args.max_entries,
            show_hidden=args.show_hidden,
        )

    def fs_rm(self, agent_id: str, args: FsRmArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.files.rm(
            ws,
            path=args.path,
            recursive=args.recursive,
            missing_ok=args.missing_ok,
        )

    def fs_mv(self, agent_id: str, args: FsMvArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.files.mv(
            ws,
            src=args.src,
            dst=args.dst,
            overwrite=args.overwrite,
            create_dirs=args.create_dirs,
        )

    def fs_mkdir(self, agent_id: str, args: FsMkdirArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.files.mkdir(
            ws,
            path=args.path,
            parents=args.parents,
            exist_ok=args.exist_ok,
        )

    # ----------------------------------------------------------------------- sh
    def sh_run(self, agent_id: str, args: ShellRunArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.shell.run(
            agent_id,
            ws,
            argv=args.argv,
            command=args.command,
            cwd=args.cwd,
            timeout_s=args.timeout_s,
            env=args.env,
            stdin=args.stdin,
            max_output_bytes=args.max_output_bytes,
        )

    def sh_spawn(self, agent_id: str, args: ShellSpawnArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.shell.spawn(
            agent_id,
            ws,
            argv=args.argv,
            command=args.command,
            cwd=args.cwd,
            env=args.env,
            name=args.name,
        )

    def sh_ps(self, agent_id: str, args: ShellPsArgs) -> dict[str, Any]:
        return self.processes.ps(
            caller=agent_id,
            agent_filter=args.agent_id,
            status=args.status,
            limit=args.limit,
        )

    def sh_logs(self, agent_id: str, args: ShellLogsArgs) -> dict[str, Any]:
        return self.processes.logs(
            caller=agent_id,
            proc_id=args.proc_id,
            tail_bytes=args.tail_bytes,
            tail=args.tail,
        )

    def sh_kill(self, agent_id: str, args: ShellKillArgs) -> dict[str, Any]:
        return self.processes.kill(
            caller=agent_id,
            proc_id=args.proc_id,
            force=args.force,
            grace_s=args.grace_s,
        )

    # ---------------------------------------------------------------------- git
    def git_init(self, agent_id: str, args: GitInitArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.git.init(ws, path=args.path, initial_branch=args.initial_branch)

    def git_clone(self, agent_id: str, args: GitCloneArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.git.clone(
            agent_id,
            ws,
            url=args.url,
            path=args.path,
            branch=args.branch,
            depth=args.depth,
        )

    def git_status(self, agent_id: str, args: GitStatusArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.git.status(ws, path=args.path)

    def git_diff(self, agent_id: str, args: GitDiffArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.git.diff(
            ws,
            path=args.path,
            staged=args.staged,
            ref=args.ref,
            files=args.files,
        )

    def git_add(self, agent_id: str, args: GitAddArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.git.add(ws, path=args.path, paths=args.paths, all=args.all)

    def git_commit(self, agent_id: str, args: GitCommitArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.git.commit(
            agent_id,
            ws,
            message=args.message,
            path=args.path,
            allow_empty=args.allow_empty,
        )

    def git_log(self, agent_id: str, args: GitLogArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.git.log(ws, path=args.path, limit=args.limit, ref=args.ref)

    def git_branch(self, agent_id: str, args: GitBranchArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.git.branch(ws, path=args.path, name=args.name, delete=args.delete)

    def git_checkout(self, agent_id: str, args: GitCheckoutArgs) -> dict[str, Any]:
        ws = self.workspace_for(agent_id, args.task_id)
        return self.git.checkout(ws, ref=args.ref, path=args.path, create=args.create)

    # ---------------------------------------------------------------- lifecycle
    def shutdown_all(self) -> int:
        """Terminate all tracked background OS processes."""
        return self.processes.shutdown_all()


def _require_os_tools(ctx: KernelContext) -> OSToolsService:
    svc = getattr(ctx, "os_tools", None)
    if svc is None:
        raise InternalError("OS tools service is not initialized in kernel context")
    return svc


def register_os_tool_commands(registry: CommandRegistry) -> None:
    """Register all fs.*, sh.*, and git.* commands on the kernel CommandRegistry."""
    specs = [
        # ---- fs.* ----
        CommandSpec(
            name="fs.read",
            description="Read a file inside the agent workspace.",
            args_model=FsReadArgs,
            required_capability="fs.read",
            read_only=True,
            untrusted_output=True,
            handler=lambda ctx, args: _require_os_tools(ctx).fs_read(ctx.agent_id, args),
        ),
        CommandSpec(
            name="fs.write",
            description="Write content to a file inside the agent workspace.",
            args_model=FsWriteArgs,
            required_capability="fs.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).fs_write(ctx.agent_id, args),
        ),
        CommandSpec(
            name="fs.patch",
            description="Apply search/replace edits to a UTF-8 file inside the agent workspace.",
            args_model=FsPatchArgs,
            required_capability="fs.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).fs_patch(ctx.agent_id, args),
        ),
        CommandSpec(
            name="fs.search",
            description="Search files and contents inside the agent workspace.",
            args_model=FsSearchArgs,
            required_capability="fs.read",
            read_only=True,
            untrusted_output=True,
            handler=lambda ctx, args: _require_os_tools(ctx).fs_search(ctx.agent_id, args),
        ),
        CommandSpec(
            name="fs.tree",
            description="List directory tree inside the agent workspace.",
            args_model=FsTreeArgs,
            required_capability="fs.read",
            read_only=True,
            handler=lambda ctx, args: _require_os_tools(ctx).fs_tree(ctx.agent_id, args),
        ),
        CommandSpec(
            name="fs.rm",
            description="Remove a file, symlink, or directory inside the agent workspace.",
            args_model=FsRmArgs,
            required_capability="fs.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).fs_rm(ctx.agent_id, args),
        ),
        CommandSpec(
            name="fs.mv",
            description="Move or rename a file or directory inside the agent workspace.",
            args_model=FsMvArgs,
            required_capability="fs.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).fs_mv(ctx.agent_id, args),
        ),
        CommandSpec(
            name="fs.mkdir",
            description="Create a directory inside the agent workspace.",
            args_model=FsMkdirArgs,
            required_capability="fs.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).fs_mkdir(ctx.agent_id, args),
        ),
        # ---- sh.* ----
        CommandSpec(
            name="sh.run",
            description="Run a bounded process or shell command inside the agent workspace.",
            args_model=ShellRunArgs,
            required_capability="sh.exec",
            read_only=False,
            untrusted_output=True,
            redact_fields={"env", "stdin"},
            handler=lambda ctx, args: _require_os_tools(ctx).sh_run(ctx.agent_id, args),
        ),
        CommandSpec(
            name="sh.spawn",
            description="Spawn a tracked background process inside the agent workspace.",
            args_model=ShellSpawnArgs,
            required_capability="sh.exec",
            read_only=False,
            redact_fields={"env"},
            handler=lambda ctx, args: _require_os_tools(ctx).sh_spawn(ctx.agent_id, args),
        ),
        CommandSpec(
            name="sh.ps",
            description="List tracked background OS processes.",
            args_model=ShellPsArgs,
            required_capability="sh.exec",
            read_only=True,
            handler=lambda ctx, args: _require_os_tools(ctx).sh_ps(ctx.agent_id, args),
        ),
        CommandSpec(
            name="sh.logs",
            description="Read recent output logs of a tracked background process.",
            args_model=ShellLogsArgs,
            required_capability="sh.exec",
            read_only=True,
            untrusted_output=True,
            handler=lambda ctx, args: _require_os_tools(ctx).sh_logs(ctx.agent_id, args),
        ),
        CommandSpec(
            name="sh.kill",
            description="Terminate a tracked background process.",
            args_model=ShellKillArgs,
            required_capability="sh.exec",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).sh_kill(ctx.agent_id, args),
        ),
        # ---- git.* ----
        CommandSpec(
            name="git.init",
            description="Initialize a git repository inside the agent workspace.",
            args_model=GitInitArgs,
            required_capability="git.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).git_init(ctx.agent_id, args),
        ),
        CommandSpec(
            name="git.clone",
            description="Clone a remote https/ssh git repository into the agent workspace.",
            args_model=GitCloneArgs,
            required_capability="git.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).git_clone(ctx.agent_id, args),
        ),
        CommandSpec(
            name="git.status",
            description="Show git working tree status inside the agent workspace.",
            args_model=GitStatusArgs,
            required_capability="git.read",
            read_only=True,
            untrusted_output=True,
            handler=lambda ctx, args: _require_os_tools(ctx).git_status(ctx.agent_id, args),
        ),
        CommandSpec(
            name="git.diff",
            description="Show git diff inside the agent workspace.",
            args_model=GitDiffArgs,
            required_capability="git.read",
            read_only=True,
            untrusted_output=True,
            handler=lambda ctx, args: _require_os_tools(ctx).git_diff(ctx.agent_id, args),
        ),
        CommandSpec(
            name="git.add",
            description="Stage file changes in a git repository inside the agent workspace.",
            args_model=GitAddArgs,
            required_capability="git.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).git_add(ctx.agent_id, args),
        ),
        CommandSpec(
            name="git.commit",
            description="Commit staged changes with the agent identity as author.",
            args_model=GitCommitArgs,
            required_capability="git.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).git_commit(ctx.agent_id, args),
        ),
        CommandSpec(
            name="git.log",
            description="Show commit history of a git repository inside the agent workspace.",
            args_model=GitLogArgs,
            required_capability="git.read",
            read_only=True,
            untrusted_output=True,
            handler=lambda ctx, args: _require_os_tools(ctx).git_log(ctx.agent_id, args),
        ),
        CommandSpec(
            name="git.branch",
            description="List, create, or delete git branches inside the agent workspace.",
            args_model=GitBranchArgs,
            required_capability="git.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).git_branch(ctx.agent_id, args),
        ),
        CommandSpec(
            name="git.checkout",
            description="Switch git branches or refs inside the agent workspace.",
            args_model=GitCheckoutArgs,
            required_capability="git.write",
            read_only=False,
            handler=lambda ctx, args: _require_os_tools(ctx).git_checkout(ctx.agent_id, args),
        ),
    ]
    for spec in specs:
        registry.register(spec)


__all__ = [
    "OSToolsService",
    "register_os_tool_commands",
]
