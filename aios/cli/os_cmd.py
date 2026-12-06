from __future__ import annotations

import sys
from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command


@click.group()
@global_options
def fs() -> None:
    """Filesystem operations."""
    pass


@fs.command("read")
@click.argument("path")
@click.option("--offset", type=int, help="Byte/line offset.")
@click.option("--limit", type=int, help="Limit number of lines/bytes.")
@global_options
def fs_read(path: str, offset: Optional[int], limit: Optional[int]) -> None:
    """Read file content."""
    payload: dict[str, Any] = {"path": path}
    if offset is not None:
        payload["offset"] = offset
    if limit is not None:
        payload["limit"] = limit
    invoke_command(click.get_current_context(), "fs.read", payload)


@fs.command("write")
@click.argument("path")
@click.option("--content", help="File content string.")
@click.option("--stdin", is_flag=True, help="Read content from stdin.")
@click.option("--file", "file_path", help="Read content from local file.")
@click.option("--create-dirs", is_flag=True, help="Create parent directories if missing.")
@global_options
def fs_write(
    path: str,
    content: Optional[str],
    stdin: bool,
    file_path: Optional[str],
    create_dirs: bool,
) -> None:
    """Write content to a file."""
    if stdin:
        content = sys.stdin.read()
    elif file_path:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
    elif content is None:
        content = ""

    payload: dict[str, Any] = {
        "path": path,
        "content": content,
    }
    if create_dirs:
        payload["create_dirs"] = True
    invoke_command(click.get_current_context(), "fs.write", payload)


@fs.command("patch")
@click.argument("path")
@click.option("--search", required=True, help="Text to search for.")
@click.option("--replace", required=True, help="Replacement text.")
@global_options
def fs_patch(path: str, search: str, replace: str) -> None:
    """Patch a file by replacing search text."""
    payload: dict[str, Any] = {
        "path": path,
        "search": search,
        "replace": replace,
    }
    invoke_command(click.get_current_context(), "fs.patch", payload)


@fs.command("search")
@click.argument("pattern")
@click.option("--path", help="Path to search within.")
@click.option("--glob", "glob_pattern", help="Glob pattern filter.")
@global_options
def fs_search(pattern: str, path: Optional[str], glob_pattern: Optional[str]) -> None:
    """Search for a pattern in files."""
    payload: dict[str, Any] = {"pattern": pattern}
    if path is not None:
        payload["path"] = path
    if glob_pattern is not None:
        payload["glob"] = glob_pattern
    invoke_command(click.get_current_context(), "fs.search", payload)


@fs.command("tree")
@click.argument("path", required=False, default=".")
@click.option("--depth", type=int, help="Maximum tree depth.")
@global_options
def fs_tree(path: str, depth: Optional[int]) -> None:
    """Display directory tree."""
    payload: dict[str, Any] = {"path": path}
    if depth is not None:
        payload["depth"] = depth
    invoke_command(click.get_current_context(), "fs.tree", payload)


@fs.command("rm")
@click.argument("path")
@click.option("--recursive", is_flag=True, help="Remove recursively.")
@global_options
def fs_rm(path: str, recursive: bool) -> None:
    """Remove file or directory."""
    payload: dict[str, Any] = {"path": path}
    if recursive:
        payload["recursive"] = True
    invoke_command(click.get_current_context(), "fs.rm", payload)


@fs.command("mv")
@click.argument("src")
@click.argument("dst")
@global_options
def fs_mv(src: str, dst: str) -> None:
    """Move or rename file/directory."""
    invoke_command(click.get_current_context(), "fs.mv", {"src": src, "dst": dst})


@fs.command("mkdir")
@click.argument("path")
@global_options
def fs_mkdir(path: str) -> None:
    """Create directory."""
    invoke_command(click.get_current_context(), "fs.mkdir", {"path": path})


@click.group()
@global_options
def sh() -> None:
    """Shell and process operations."""
    pass


@sh.command("run", context_settings={"ignore_unknown_options": True, "allow_extra_args": True})
@click.option("--command", help="Command string to run.")
@click.option("--cwd", help="Working directory.")
@click.option("--timeout", type=float, help="Timeout in seconds.")
@click.argument("argv_args", nargs=-1, type=click.UNPROCESSED)
@global_options
def sh_run(
    command: Optional[str],
    cwd: Optional[str],
    timeout: Optional[float],
    argv_args: tuple[str, ...],
) -> None:
    """Run a shell command or executable argv."""
    payload: dict[str, Any] = {}
    if command is not None:
        payload["command"] = command
    if argv_args:
        clean_argv = list(argv_args)
        if clean_argv and clean_argv[0] == "--":
            clean_argv = clean_argv[1:]
        if clean_argv:
            payload["argv"] = clean_argv
    if cwd is not None:
        payload["cwd"] = cwd
    if timeout is not None:
        payload["timeout_s"] = timeout
    invoke_command(click.get_current_context(), "sh.run", payload)


@sh.command("spawn", context_settings={"ignore_unknown_options": True, "allow_extra_args": True})
@click.option("--cwd", help="Working directory.")
@click.argument("argv", nargs=-1, required=True, type=click.UNPROCESSED)
@global_options
def sh_spawn(cwd: Optional[str], argv: tuple[str, ...]) -> None:
    """Spawn a background process."""
    payload: dict[str, Any] = {"argv": list(argv)}
    if cwd is not None:
        payload["cwd"] = cwd
    invoke_command(click.get_current_context(), "sh.spawn", payload)


@sh.command("ps")
@global_options
def sh_ps() -> None:
    """List background processes."""
    invoke_command(click.get_current_context(), "sh.ps", {})


@sh.command("logs")
@click.argument("proc_id")
@click.option("--tail", type=int, help="Number of tail lines.")
@global_options
def sh_logs(proc_id: str, tail: Optional[int]) -> None:
    """Get logs for a background process."""
    payload: dict[str, Any] = {"proc_id": proc_id}
    if tail is not None:
        payload["tail"] = tail
    invoke_command(click.get_current_context(), "sh.logs", payload)


@sh.command("kill")
@click.argument("proc_id")
@global_options
def sh_kill(proc_id: str) -> None:
    """Kill a background process."""
    invoke_command(click.get_current_context(), "sh.kill", {"proc_id": proc_id})


@click.group()
@global_options
def git() -> None:
    """Git version control operations."""
    pass


@git.command("init")
@click.argument("path", required=False, default=".")
@global_options
def git_init(path: str) -> None:
    """Initialize a git repository."""
    invoke_command(click.get_current_context(), "git.init", {"path": path})


@git.command("clone")
@click.argument("url")
@click.argument("path", required=False)
@global_options
def git_clone(url: str, path: Optional[str]) -> None:
    """Clone a git repository."""
    payload: dict[str, Any] = {"url": url}
    if path is not None:
        payload["path"] = path
    invoke_command(click.get_current_context(), "git.clone", payload)


@git.command("status")
@click.argument("path", required=False, default=".")
@global_options
def git_status(path: str) -> None:
    """Show git status."""
    invoke_command(click.get_current_context(), "git.status", {"path": path})


@git.command("diff")
@click.argument("path", required=False, default=".")
@global_options
def git_diff(path: str) -> None:
    """Show git diff."""
    invoke_command(click.get_current_context(), "git.diff", {"path": path})


@git.command("add")
@click.argument("path", required=False)
@click.option("--path", "paths", multiple=True, help="Files to add.")
@global_options
def git_add(path: Optional[str], paths: tuple[str, ...]) -> None:
    """Add file contents to the index."""
    all_paths = []
    if path:
        all_paths.append(path)
    if paths:
        all_paths.extend(paths)
    payload: dict[str, Any] = {}
    if len(all_paths) == 1:
        payload["path"] = all_paths[0]
    elif len(all_paths) > 1:
        payload["paths"] = all_paths
    invoke_command(click.get_current_context(), "git.add", payload)


@git.command("commit")
@click.option("-m", "--message", required=True, help="Commit message.")
@click.argument("path", required=False, default=".")
@global_options
def git_commit(message: str, path: str) -> None:
    """Record changes to the repository."""
    invoke_command(click.get_current_context(), "git.commit", {"path": path, "message": message})


@git.command("log")
@click.option("--limit", type=int, help="Limit number of commits.")
@click.argument("path", required=False, default=".")
@global_options
def git_log(limit: Optional[int], path: str) -> None:
    """Show commit logs."""
    payload: dict[str, Any] = {"path": path}
    if limit is not None:
        payload["limit"] = limit
    invoke_command(click.get_current_context(), "git.log", payload)


@git.command("branch")
@click.argument("name", required=False)
@click.argument("path", required=False, default=".")
@global_options
def git_branch(name: Optional[str], path: str) -> None:
    """List or create branches."""
    payload: dict[str, Any] = {"path": path}
    if name is not None:
        payload["name"] = name
    invoke_command(click.get_current_context(), "git.branch", payload)


@git.command("checkout")
@click.argument("ref")
@click.argument("path", required=False, default=".")
@global_options
def git_checkout(ref: str, path: str) -> None:
    """Switch branches or restore worktree files."""
    invoke_command(click.get_current_context(), "git.checkout", {"path": path, "ref": ref})
