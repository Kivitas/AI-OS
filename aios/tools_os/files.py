from __future__ import annotations

import base64
import codecs
import errno
import os
import re
import shutil
import stat
import tempfile
import time
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, model_validator

from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.tools_os.workspace import PROTECTED_COMPONENTS, Workspace, WorkspaceArgs

DEFAULT_READ_BYTES = 1_048_576
MAX_READ_BYTES = 8 * 1024 * 1024
MAX_WRITE_BYTES = 5 * 1024 * 1024
MAX_PATCH_FILE_BYTES = 5 * 1024 * 1024
BINARY_SNIFF_BYTES = 8192
MAX_SEARCH_RESULTS = 1000
MAX_SEARCH_FILE_BYTES = 1_048_576
MAX_SEARCH_LINE_CHARS = 2000
MAX_SEARCH_SECONDS = 10.0
MAX_TREE_ENTRIES = 5000
MAX_TREE_DEPTH = 10


# --------------------------------------------------------------------------- args


class FsReadArgs(WorkspaceArgs):
    path: str
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=DEFAULT_READ_BYTES, ge=1, le=MAX_READ_BYTES)
    encoding: Literal["utf-8", "base64"] = "utf-8"


class FsWriteArgs(WorkspaceArgs):
    path: str
    content: str
    encoding: Literal["utf-8", "base64"] = "utf-8"
    mode: Literal["overwrite", "create", "append"] = "overwrite"
    create_dirs: bool = False


class FsEdit(BaseModel):
    search: str
    replace: str = ""


class FsPatchArgs(WorkspaceArgs):
    path: str
    search: Optional[str] = None
    replace: str = ""
    replace_all: bool = False
    edits: Optional[list[FsEdit]] = None

    @model_validator(mode="after")
    def _one_form(self) -> "FsPatchArgs":
        if self.edits is not None and self.search is not None:
            raise ValueError("Provide either 'search'/'replace' or 'edits', not both")
        if self.edits is None and self.search is None:
            raise ValueError("Provide 'search' (and 'replace') or a non-empty 'edits' list")
        if self.edits is not None and not self.edits:
            raise ValueError("'edits' must not be empty")
        return self


class FsSearchArgs(WorkspaceArgs):
    pattern: Optional[str] = Field(default=None, description="Regex to search file contents.")
    glob: str = Field(default="**/*", description="Glob filter on workspace-relative paths.")
    path: str = "."
    ignore_case: bool = False
    fixed_string: bool = False
    max_results: int = Field(default=200, ge=1, le=MAX_SEARCH_RESULTS)


class FsTreeArgs(WorkspaceArgs):
    path: str = "."
    max_depth: int = Field(default=3, ge=0, le=MAX_TREE_DEPTH)
    depth: Optional[int] = Field(default=None, ge=0, le=MAX_TREE_DEPTH)
    max_entries: int = Field(default=500, ge=1, le=MAX_TREE_ENTRIES)
    show_hidden: bool = False

    @model_validator(mode="after")
    def _sync_depth(self) -> "FsTreeArgs":
        if self.depth is not None:
            self.max_depth = self.depth
        return self


class FsRmArgs(WorkspaceArgs):
    path: str
    recursive: bool = False
    missing_ok: bool = False


class FsMvArgs(WorkspaceArgs):
    src: str
    dst: str
    overwrite: bool = False
    create_dirs: bool = False


class FsMkdirArgs(WorkspaceArgs):
    path: str
    parents: bool = True
    exist_ok: bool = True


# ------------------------------------------------------------------------ helpers


def _glob_to_regex(glob: str) -> re.Pattern[str]:
    """Translate a gitignore-like glob (supports ``**``) to a regex on POSIX rel paths.

    A glob without a slash matches the basename at any depth.
    """
    g = glob.strip() or "**/*"
    anchored = "/" in g.strip("/")
    g = g.lstrip("/")
    out: list[str] = []
    i = 0
    while i < len(g):
        c = g[i]
        if c == "*":
            if g[i : i + 3] == "**/":
                out.append("(?:.*/)?")
                i += 3
                continue
            if g[i : i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = g.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                body = g[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    body_re = "".join(out)
    if anchored:
        return re.compile("^" + body_re + "$")
    return re.compile("^(?:.*/)?" + body_re + "$")


def _looks_binary(sample: bytes) -> bool:
    if b"\x00" in sample:
        return True
    if not sample:
        return False
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError as exc:
        # A multi-byte char cut at the sample boundary is not evidence of binary data.
        return not (exc.start >= len(sample) - 3 and exc.reason == "unexpected end of data")


def _open_regular(path: Path, flags: int = os.O_RDONLY) -> int:
    try:
        fd = os.open(str(path), flags | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError as exc:
        raise NotFoundError(f"File not found: {path.name}", details={"path": str(path)}) from exc
    except IsADirectoryError as exc:
        raise UsageError(f"'{path.name}' is a directory", details={"path": str(path)}) from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EACCES, errno.EPERM):
            raise PolicyDeniedError(
                f"Cannot open '{path.name}': {exc.strerror}",
                details={"path": str(path)},
            ) from exc
        raise UsageError(f"Cannot open '{path.name}': {exc.strerror}") from exc
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise UsageError(
            f"'{path.name}' is not a regular file", details={"path": str(path)}
        )
    return fd


def _decode_chunk(data: bytes) -> tuple[str, int]:
    """Decode UTF-8 without splitting a trailing multi-byte char; returns (text, consumed)."""
    dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
    text = dec.decode(data, final=False)
    pending = dec.getstate()[0]
    return text, len(data) - len(pending)


def atomic_write_bytes(path: Path, data: bytes, *, mode_from: Optional[Path] = None) -> None:
    """Write ``data`` to ``path`` via temp file + fsync + rename in the same directory."""
    parent = path.parent
    fd, tmp_name = tempfile.mkstemp(prefix=".aios-tmp-", dir=str(parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode_from is not None and mode_from.exists():
            os.chmod(tmp_name, stat.S_IMODE(mode_from.stat().st_mode))
        else:
            os.chmod(tmp_name, 0o644 & ~_current_umask())
        os.replace(tmp_name, str(path))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _current_umask() -> int:
    mask = os.umask(0)
    os.umask(mask)
    return mask


def _entry_type(path: Path) -> str:
    if path.is_symlink():
        return "symlink"
    if path.is_dir():
        return "dir"
    return "file"


# ---------------------------------------------------------------------- the tools


class FileTools:
    """Workspace-confined file operations. All paths pass the symlink-safe sandbox."""

    # ------------------------------------------------------------------ fs.read
    def read(
        self,
        ws: Workspace,
        path: str,
        offset: int = 0,
        limit: int = DEFAULT_READ_BYTES,
        encoding: str = "utf-8",
    ) -> dict[str, Any]:
        target = ws.resolve(path)
        fd = _open_regular(target)
        try:
            size = os.fstat(fd).st_size
            os.lseek(fd, offset, os.SEEK_SET)
            data = b""
            want = min(limit, MAX_READ_BYTES)
            while len(data) < want:
                chunk = os.read(fd, want - len(data))
                if not chunk:
                    break
                data += chunk
        finally:
            os.close(fd)

        sniff = data[:BINARY_SNIFF_BYTES]
        if offset > 0 and not sniff:
            binary = False
        else:
            binary = _looks_binary(sniff)
        result: dict[str, Any] = {
            "path": ws.relative(target),
            "size": size,
            "offset": offset,
            "binary": binary,
        }
        if encoding == "base64":
            result.update(
                content=base64.b64encode(data).decode("ascii"),
                encoding="base64",
                bytes_read=len(data),
                next_offset=offset + len(data),
                eof=offset + len(data) >= size,
            )
            return result
        if binary:
            result.update(
                content=None,
                encoding=None,
                bytes_read=0,
                next_offset=offset,
                eof=False,
                note="Binary file; request encoding='base64' to read raw bytes.",
            )
            return result
        text, consumed = _decode_chunk(data)
        if consumed == 0 and data:
            text, consumed = data.decode("utf-8", errors="replace"), len(data)
        result.update(
            content=text,
            encoding="utf-8",
            bytes_read=consumed,
            next_offset=offset + consumed,
            eof=offset + consumed >= size,
        )
        return result

    # ----------------------------------------------------------------- fs.write
    def write(
        self,
        ws: Workspace,
        path: str,
        content: str,
        encoding: str = "utf-8",
        mode: str = "overwrite",
        create_dirs: bool = False,
    ) -> dict[str, Any]:
        if encoding == "base64":
            try:
                data = base64.b64decode(content, validate=True)
            except Exception as exc:
                raise UsageError("content is not valid base64") from exc
        else:
            data = content.encode("utf-8")
        if len(data) > MAX_WRITE_BYTES:
            raise UsageError(
                f"Write of {len(data)} bytes exceeds the {MAX_WRITE_BYTES} byte limit",
                details={"size": len(data), "max_bytes": MAX_WRITE_BYTES},
            )
        target = ws.resolve(path)
        ws.guard_mutation(target)
        parent = target.parent
        if not parent.exists():
            if not create_dirs:
                raise NotFoundError(
                    f"Parent directory of '{path}' does not exist (use create_dirs)",
                    details={"path": str(path)},
                )
            parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        if not parent.is_dir():
            raise UsageError(f"Parent of '{path}' is not a directory")
        if target.is_dir():
            raise UsageError(f"'{path}' is a directory")
        existed = target.exists()

        if mode == "create":
            if existed:
                raise ConflictError(
                    f"'{path}' already exists", details={"path": ws.relative(target)}
                )
            try:
                fd = os.open(
                    str(target),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o644,
                )
            except FileExistsError as exc:
                raise ConflictError(f"'{path}' already exists") from exc
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        elif mode == "append":
            current = target.stat().st_size if existed else 0
            if current + len(data) > MAX_WRITE_BYTES * 4:
                raise UsageError("Append would exceed the maximum file size")
            fd = os.open(
                str(target),
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
                0o644,
            )
            with os.fdopen(fd, "ab") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        else:
            atomic_write_bytes(target, data, mode_from=target if existed else None)
        return {
            "path": ws.relative(target),
            "bytes_written": len(data),
            "created": not existed,
            "mode": mode,
        }

    # ----------------------------------------------------------------- fs.patch
    def patch(
        self,
        ws: Workspace,
        path: str,
        search: Optional[str] = None,
        replace: str = "",
        replace_all: bool = False,
        edits: Optional[list[FsEdit]] = None,
    ) -> dict[str, Any]:
        target = ws.resolve(path)
        ws.guard_mutation(target)
        fd = _open_regular(target)
        try:
            size = os.fstat(fd).st_size
            if size > MAX_PATCH_FILE_BYTES:
                raise UsageError(
                    f"File is {size} bytes; fs.patch supports at most {MAX_PATCH_FILE_BYTES}",
                )
            with os.fdopen(os.dup(fd), "rb") as fh:
                raw = fh.read()
        finally:
            os.close(fd)
        if _looks_binary(raw[:BINARY_SNIFF_BYTES]):
            raise UsageError("Refusing to patch a binary file", details={"path": path})
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UsageError("File is not valid UTF-8; cannot patch") from exc

        edit_list: list[FsEdit] = (
            list(edits) if edits is not None else [FsEdit(search=search or "", replace=replace)]
        )
        total = 0
        for index, edit in enumerate(edit_list):
            if edit.search == "":
                raise UsageError(
                    "search string must not be empty", details={"edit_index": index}
                )
            count = text.count(edit.search)
            if count == 0:
                raise NotFoundError(
                    "Search text not found in file",
                    details={"path": ws.relative(target), "edit_index": index},
                )
            if count > 1 and not (replace_all and edits is None):
                raise ConflictError(
                    f"Search text is ambiguous ({count} occurrences); add context or set replace_all",
                    details={
                        "path": ws.relative(target),
                        "edit_index": index,
                        "occurrences": count,
                    },
                )
            text = text.replace(edit.search, edit.replace)
            total += count
        new_data = text.encode("utf-8")
        if len(new_data) > MAX_WRITE_BYTES:
            raise UsageError("Patched file would exceed the maximum size")
        atomic_write_bytes(target, new_data, mode_from=target)
        return {
            "path": ws.relative(target),
            "replacements": total,
            "edits": len(edit_list),
            "bytes": len(new_data),
        }

    # ---------------------------------------------------------------- fs.search
    def search(
        self,
        ws: Workspace,
        pattern: Optional[str] = None,
        glob: str = "**/*",
        path: str = ".",
        ignore_case: bool = False,
        fixed_string: bool = False,
        max_results: int = 200,
    ) -> dict[str, Any]:
        base = ws.resolve(path)
        if not base.exists():
            raise NotFoundError(f"Path not found: {path}", details={"path": path})
        if pattern is not None:
            if len(pattern) > 500:
                raise UsageError("pattern is too long (max 500 chars)")
            flags = re.IGNORECASE if ignore_case else 0
            try:
                regex = re.compile(re.escape(pattern) if fixed_string else pattern, flags)
            except re.error as exc:
                raise UsageError(f"Invalid regex: {exc}") from exc
        else:
            regex = None
        glob_re = _glob_to_regex(glob)
        deadline = time.monotonic() + MAX_SEARCH_SECONDS
        matches: list[dict[str, Any]] = []
        files: list[str] = []
        truncated = False
        scanned = 0

        def candidates() -> Any:
            if base.is_file():
                yield base
                return
            for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d.lower() not in PROTECTED_COMPONENTS)
                for name in sorted(filenames):
                    yield Path(dirpath) / name

        for file_path in candidates():
            if time.monotonic() > deadline:
                truncated = True
                break
            rel = ws.relative(file_path)
            if not glob_re.match(rel):
                continue
            if file_path.is_symlink() or not file_path.is_file():
                continue
            if regex is None:
                files.append(rel)
                if len(files) >= max_results:
                    truncated = True
                    break
                continue
            try:
                fd = _open_regular(file_path)
            except (OSError, NotFoundError, PolicyDeniedError, UsageError):
                continue
            try:
                with os.fdopen(fd, "rb") as fh:
                    if os.fstat(fh.fileno()).st_size > MAX_SEARCH_FILE_BYTES:
                        continue
                    raw = fh.read(MAX_SEARCH_FILE_BYTES)
            except OSError:
                continue
            if _looks_binary(raw[:BINARY_SNIFF_BYTES]):
                continue
            scanned += 1
            for lineno, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
                if regex.search(line[:MAX_SEARCH_LINE_CHARS]):
                    matches.append({"path": rel, "line": lineno, "text": line[:300]})
                    if len(matches) >= max_results:
                        truncated = True
                        break
            if truncated:
                break
        out: dict[str, Any] = {
            "base": ws.relative(base),
            "truncated": truncated,
            "files_scanned": scanned,
        }
        if regex is None:
            out["files"] = files
            out["count"] = len(files)
        else:
            out["matches"] = matches
            out["count"] = len(matches)
        return out

    # ------------------------------------------------------------------ fs.tree
    def tree(
        self,
        ws: Workspace,
        path: str = ".",
        max_depth: int = 3,
        max_entries: int = 500,
        show_hidden: bool = False,
    ) -> dict[str, Any]:
        base = ws.resolve(path)
        if not base.is_dir():
            raise NotFoundError(f"Directory not found: {path}", details={"path": path})
        entries: list[dict[str, Any]] = []
        lines: list[str] = [ws.relative(base) + "/"]
        truncated = False

        def walk(directory: Path, depth: int) -> None:
            nonlocal truncated
            try:
                children = sorted(
                    os.scandir(directory),
                    key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()),
                )
            except OSError:
                return
            for entry in children:
                if truncated:
                    return
                if not show_hidden and entry.name.startswith("."):
                    continue
                if len(entries) >= max_entries:
                    truncated = True
                    return
                child = Path(entry.path)
                is_link = entry.is_symlink()
                is_dir = entry.is_dir(follow_symlinks=False)
                kind = "symlink" if is_link else ("dir" if is_dir else "file")
                item: dict[str, Any] = {
                    "path": ws.relative(child),
                    "type": kind,
                    "depth": depth,
                }
                if kind == "file":
                    try:
                        item["size"] = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        item["size"] = None
                elif is_link:
                    try:
                        item["target"] = os.readlink(entry.path)
                    except OSError:
                        item["target"] = None
                entries.append(item)
                lines.append("  " * depth + "- " + entry.name + ("/" if is_dir else ""))
                if is_dir and depth < max_depth and entry.name.lower() not in PROTECTED_COMPONENTS:
                    walk(child, depth + 1)

        walk(base, 0)
        return {
            "path": ws.relative(base),
            "entries": entries,
            "count": len(entries),
            "truncated": truncated,
            "text": "\n".join(lines),
        }

    # -------------------------------------------------------------------- fs.rm
    def rm(
        self,
        ws: Workspace,
        path: str,
        recursive: bool = False,
        missing_ok: bool = False,
    ) -> dict[str, Any]:
        target = ws.resolve(path, follow_leaf=False)
        ws.guard_mutation(target)
        if not os.path.lexists(target):
            if missing_ok:
                return {"path": ws.relative(target), "removed": False}
            raise NotFoundError(f"Path not found: {path}", details={"path": path})
        if target.is_symlink() or not target.is_dir():
            kind = "symlink" if target.is_symlink() else "file"
            target.unlink()
            return {"path": ws.relative(target), "removed": True, "type": kind}
        if not recursive:
            try:
                target.rmdir()
            except OSError as exc:
                raise ConflictError(
                    f"Directory '{path}' is not empty (use recursive)",
                    details={"path": path},
                ) from exc
        else:
            shutil.rmtree(target)
        return {"path": ws.relative(target), "removed": True, "type": "dir"}

    # -------------------------------------------------------------------- fs.mv
    def mv(
        self,
        ws: Workspace,
        src: str,
        dst: str,
        overwrite: bool = False,
        create_dirs: bool = False,
    ) -> dict[str, Any]:
        source = ws.resolve(src, follow_leaf=False)
        dest = ws.resolve(dst, follow_leaf=False)
        ws.guard_mutation(source)
        ws.guard_mutation(dest)
        if not os.path.lexists(source):
            raise NotFoundError(f"Source not found: {src}", details={"path": src})
        if dest == source:
            return {"src": ws.relative(source), "dst": ws.relative(dest), "moved": False}
        if source.is_dir() and not source.is_symlink() and dest.is_relative_to(source):
            raise UsageError("Cannot move a directory into itself")
        if not dest.parent.exists():
            if not create_dirs:
                raise NotFoundError(
                    f"Destination parent of '{dst}' does not exist (use create_dirs)",
                    details={"path": dst},
                )
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        if os.path.lexists(dest):
            if not overwrite:
                raise ConflictError(
                    f"Destination '{dst}' already exists", details={"path": dst}
                )
            if dest.is_dir() and not dest.is_symlink():
                raise ConflictError("Refusing to overwrite a directory", details={"path": dst})
        os.replace(str(source), str(dest))
        return {"src": ws.relative(source), "dst": ws.relative(dest), "moved": True}

    # ----------------------------------------------------------------- fs.mkdir
    def mkdir(
        self,
        ws: Workspace,
        path: str,
        parents: bool = True,
        exist_ok: bool = True,
    ) -> dict[str, Any]:
        target = ws.resolve(path)
        ws.guard_mutation(target)
        existed = target.exists()
        if existed and not target.is_dir():
            raise ConflictError(f"'{path}' exists and is not a directory")
        if existed and not exist_ok:
            raise ConflictError(f"'{path}' already exists", details={"path": path})
        try:
            target.mkdir(parents=parents, exist_ok=exist_ok, mode=0o755)
        except FileNotFoundError as exc:
            raise NotFoundError(
                f"Parent directory missing for '{path}' (use parents)", details={"path": path}
            ) from exc
        return {"path": ws.relative(target), "created": not existed}
