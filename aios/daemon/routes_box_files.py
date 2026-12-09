# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Box `/work` file browser, preview, bounded upload/download, and delete daemon routes."""

from __future__ import annotations

import asyncio
import base64
import binascii
import errno
import json
import mimetypes
import os
import posixpath
import re
import stat
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import StreamingResponse

from aios.core.errors import NotFoundError, PolicyDeniedError
from aios.daemon.auth import (
    _dispatch_read_as_principal,
    _is_scope_allowed,
    _read_request_body_capped,
    require_principal,
)
from aios.kernel.context import KernelContext

_MAX_LIST_ENTRIES = 500
_MAX_SCAN_ENTRIES = 5000
_MAX_PREVIEW_BYTES = 256 * 1024  # 256 KiB
_MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MiB decoded
_MAX_UPLOAD_HTTP_BODY_BYTES = 8 * 1024 * 1024  # 8 MiB JSON + base64 envelope
_MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024  # 50 MiB file or uncompressed zip limit
_MAX_ARCHIVE_FILES = 2000
_STREAM_CHUNK_BYTES = 64 * 1024
_WHITESPACE_RE = re.compile(r"\s+")


def _safe_download_filename(name: str, fallback: str = "download") -> str:
    cleaned = name.replace('"', "").replace("'", "").replace("\r", "").replace("\n", "")
    cleaned = cleaned.replace("/", "_").replace("\\", "_").replace("\x00", "").replace(";", "_")
    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 32 and ord(ch) != 127).strip()
    return cleaned or fallback


def _safe_box_path(workspace_dir: Path, rel_path: str) -> Path:
    """Strictly confine ``rel_path`` within ``workspace_dir``, rejecting traversals and symlinks."""
    if not isinstance(rel_path, str):
        raise HTTPException(status_code=400, detail="Path must be a string")
    if "\x00" in rel_path:
        raise HTTPException(status_code=400, detail="NUL bytes are not permitted in path")
    if "\\" in rel_path:
        raise HTTPException(status_code=400, detail="Backslashes are not permitted in path")
    if rel_path.startswith("/"):
        raise HTTPException(status_code=400, detail="Absolute paths are not permitted")

    if workspace_dir.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="Symlinks are not permitted inside Box file browser",
        )

    real_workspace = workspace_dir.resolve()
    raw_parts = rel_path.split("/")
    for part in raw_parts:
        if part == "..":
            raise HTTPException(
                status_code=403,
                detail="Path traversal ('..') is not permitted",
            )

    parts = [p for p in raw_parts if p and p != "."]
    cur = real_workspace
    for seg in parts:
        cur = cur / seg
        if cur.is_symlink():
            raise HTTPException(
                status_code=403,
                detail="Symlinks are not permitted inside Box file browser",
            )

    resolved = cur.resolve()
    if not resolved.is_relative_to(real_workspace):
        raise HTTPException(
            status_code=403,
            detail="Path escapes box workspace",
        )
    if resolved.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="Symlinks are not permitted inside Box file browser",
        )
    return resolved


def _authorize_box_write(
    ctx: KernelContext,
    principal: dict[str, Any],
    box_id: str,
) -> str:
    """Verify active agent, box.write/box.exec scope, and box.exec policy."""
    if principal.get("is_root"):
        return "root"

    caller = str(principal.get("agent_id") or "").strip()
    if not caller:
        raise HTTPException(status_code=403, detail="Missing authenticated agent identity")

    try:
        agent_rec = ctx.agents.get(caller)
    except NotFoundError as exc:
        raise HTTPException(status_code=403, detail=f"Agent '{caller}' not found") from exc
    if agent_rec.status != "active":
        raise HTTPException(
            status_code=403,
            detail=f"Agent '{caller}' is '{agent_rec.status}' and cannot modify box files",
        )

    if not (
        _is_scope_allowed(principal, "box.write", "box.write")
        or _is_scope_allowed(principal, "box.exec", "box.exec")
    ):
        raise HTTPException(
            status_code=403,
            detail="Token scope does not allow box.write or box.exec",
        )

    try:
        ctx.policy.authorize(caller, "box.exec", resource=f"box:{box_id}")
    except PolicyDeniedError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    return caller


async def _resolve_box_workspace(
    request: Request,
    principal: dict[str, Any],
    box_id: str,
) -> Path:
    res = await _dispatch_read_as_principal(
        request,
        principal,
        "box.inspect",
        "box.read",
        {"box_id": box_id},
    )
    box_info = res["data"] if isinstance(res.get("data"), dict) else res
    meta = box_info.get("meta") if isinstance(box_info.get("meta"), dict) else {}
    ws_raw = (
        meta.get("workspace_dir")
        or meta.get("work_dir")
        or box_info.get("workspace_dir")
        or box_info.get("work_dir")
    )
    if not ws_raw or not isinstance(ws_raw, str) or not ws_raw.strip():
        raise HTTPException(
            status_code=404,
            detail=f"Workspace directory is missing for box '{box_id}'",
        )
    ws_path = Path(ws_raw)
    if ws_path.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="Symlinks are not permitted inside Box file browser",
        )
    if not ws_path.exists() or not ws_path.is_dir():
        raise HTTPException(
            status_code=404,
            detail=f"Workspace directory is unavailable for box '{box_id}'",
        )
    return ws_path


def _list_directory_entries(workspace_dir: Path, target: Path) -> tuple[str, list[dict[str, Any]]]:
    real_workspace = workspace_dir.resolve()
    if not target.exists():
        raise HTTPException(status_code=404, detail="Directory not found")
    if target.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="Symlinks are not permitted inside Box file browser",
        )
    if not target.is_dir():
        raise HTTPException(status_code=400, detail="Path is not a directory")

    entries: list[dict[str, Any]] = []
    scanned = 0
    with os.scandir(target) as it:
        for entry in it:
            scanned += 1
            if scanned > _MAX_SCAN_ENTRIES:
                break
            try:
                if entry.is_symlink():
                    continue
                st = entry.stat(follow_symlinks=False)
                is_dir = stat.S_ISDIR(st.st_mode)
                is_reg = stat.S_ISREG(st.st_mode)
                if not is_dir and not is_reg:
                    continue
            except OSError:
                continue
            rel = (target / entry.name).relative_to(real_workspace).as_posix()
            entries.append(
                {
                    "name": entry.name,
                    "path": rel,
                    "is_dir": is_dir,
                    "size": 0 if is_dir else int(st.st_size),
                    "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                }
            )

    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower(), e["name"]))
    rel_dir = "" if target == real_workspace else target.relative_to(real_workspace).as_posix()
    return rel_dir, entries[:_MAX_LIST_ENTRIES]


def _read_file_preview(workspace_dir: Path, target: Path) -> dict[str, Any]:
    real_workspace = workspace_dir.resolve()
    if target == real_workspace:
        raise HTTPException(status_code=400, detail="Path must refer to a regular file")
    if target.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="Symlinks are not permitted inside Box file browser",
        )
    if not target.exists():
        raise HTTPException(status_code=404, detail="File not found")
    if target.is_dir():
        raise HTTPException(status_code=400, detail="Path is a directory, not a regular file")

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise HTTPException(
                status_code=403,
                detail="Symlinks are not permitted inside Box file browser",
            ) from exc
        if exc.errno == errno.ENOENT:
            raise HTTPException(status_code=404, detail="File not found") from exc
        raise HTTPException(status_code=400, detail=f"Cannot open file: {exc.strerror}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HTTPException(status_code=400, detail="Path is not a regular file")
        size = int(st.st_size)
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(_MAX_PREVIEW_BYTES + 1)
    finally:
        os.close(fd)

    truncated = len(raw) > _MAX_PREVIEW_BYTES
    chunk = raw[:_MAX_PREVIEW_BYTES]

    is_binary = False
    content = ""
    if b"\x00" in chunk:
        is_binary = True
    else:
        try:
            content = chunk.decode("utf-8")
        except UnicodeDecodeError as exc:
            # Handle truncation landing inside a multi-byte UTF-8 character at the boundary
            if truncated and exc.start >= max(0, len(chunk) - 3):
                try:
                    content = chunk[: exc.start].decode("utf-8")
                except UnicodeDecodeError:
                    is_binary = True
                    content = ""
            else:
                is_binary = True
                content = ""

    return {
        "path": target.relative_to(real_workspace).as_posix(),
        "size": size,
        "is_binary": is_binary,
        "content": content,
        "truncated": truncated,
    }


def _zip_info_from_stat(arcname: str, st: os.stat_result) -> zipfile.ZipInfo:
    lt = time.localtime(st.st_mtime)
    if lt.tm_year < 1980:
        dt = (1980, 1, 1, 0, 0, 0)
    else:
        dt = (lt.tm_year, lt.tm_mon, lt.tm_mday, lt.tm_hour, lt.tm_min, lt.tm_sec)
    zinfo = zipfile.ZipInfo(filename=arcname, date_time=dt)
    zinfo.compress_type = zipfile.ZIP_DEFLATED
    zinfo.external_attr = (stat.S_IMODE(st.st_mode) & 0xFFFF) << 16
    return zinfo


def _build_bounded_zip(target: Path) -> tempfile.SpooledTemporaryFile[bytes]:
    tmp: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(max_size=4 * 1024 * 1024)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    total_uncompressed = 0
    file_count = 0

    try:
        with zipfile.ZipFile(tmp, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            if target.is_file():
                try:
                    fd = os.open(target, open_flags)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise HTTPException(
                            status_code=403,
                            detail="Symlinks are not permitted inside Box file browser",
                        ) from exc
                    raise HTTPException(status_code=404, detail="File not found") from exc
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise HTTPException(status_code=400, detail="Path is not a regular file")
                    if st.st_size > _MAX_DOWNLOAD_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail=f"File exceeds maximum archive size of {_MAX_DOWNLOAD_BYTES} bytes",
                        )
                    arcname = _safe_download_filename(target.name, fallback="file")
                    zinfo = _zip_info_from_stat(arcname, st)
                    with zf.open(zinfo, mode="w") as zdest, os.fdopen(fd, "rb", closefd=False) as src_fh:
                        while True:
                            buf = src_fh.read(_STREAM_CHUNK_BYTES)
                            if not buf:
                                break
                            zdest.write(buf)
                finally:
                    os.close(fd)
            else:
                for root, dirs, files in os.walk(target, topdown=True, followlinks=False):
                    root_path = Path(root)
                    safe_dirs: list[str] = []
                    for d in sorted(dirs):
                        dp = root_path / d
                        if dp.is_symlink():
                            continue
                        safe_dirs.append(d)
                    dirs[:] = safe_dirs

                    for fname in sorted(files):
                        fpath = root_path / fname
                        if fpath.is_symlink():
                            continue
                        try:
                            fd = os.open(fpath, open_flags)
                        except OSError:
                            continue
                        try:
                            st = os.fstat(fd)
                            if not stat.S_ISREG(st.st_mode):
                                continue
                            file_count += 1
                            if file_count > _MAX_ARCHIVE_FILES:
                                raise HTTPException(
                                    status_code=413,
                                    detail=f"Archive exceeds maximum file count of {_MAX_ARCHIVE_FILES}",
                                )
                            total_uncompressed += int(st.st_size)
                            if total_uncompressed > _MAX_DOWNLOAD_BYTES:
                                raise HTTPException(
                                    status_code=413,
                                    detail=f"Archive exceeds maximum uncompressed size of {_MAX_DOWNLOAD_BYTES} bytes",
                                )
                            rel_arc = fpath.relative_to(target).as_posix()
                            norm_arc = posixpath.normpath(rel_arc).lstrip("/")
                            if (
                                not norm_arc
                                or norm_arc == "."
                                or norm_arc.startswith("../")
                                or "/../" in norm_arc
                            ):
                                continue
                            zinfo = _zip_info_from_stat(norm_arc, st)
                            with zf.open(zinfo, mode="w") as zdest, os.fdopen(fd, "rb", closefd=False) as src_fh:
                                while True:
                                    buf = src_fh.read(_STREAM_CHUNK_BYTES)
                                    if not buf:
                                        break
                                    zdest.write(buf)
                        finally:
                            os.close(fd)
        tmp.seek(0)
        return tmp
    except BaseException:
        tmp.close()
        raise


def _upload_file_atomic(
    workspace_dir: Path,
    target: Path,
    raw_bytes: bytes,
) -> dict[str, Any]:
    real_workspace = workspace_dir.resolve()
    if target == real_workspace:
        raise HTTPException(status_code=400, detail="Upload path must refer to a file, not workspace root")
    if target.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="Symlinks are not permitted inside Box file browser",
        )
    if target.exists() and target.is_dir():
        raise HTTPException(status_code=400, detail="Cannot overwrite an existing directory")

    # Safely create parent directories segment by segment, rejecting any symlink ancestor.
    rel_parent = target.parent.relative_to(real_workspace)
    cur = real_workspace
    for seg in rel_parent.parts:
        cur = cur / seg
        if cur.is_symlink():
            raise HTTPException(
                status_code=403,
                detail="Symlinks are not permitted inside Box file browser",
            )
        if cur.exists():
            if not cur.is_dir():
                raise HTTPException(status_code=400, detail=f"Parent path '{seg}' is not a directory")
        else:
            cur.mkdir(mode=0o755, exist_ok=True)

    # Re-check target right before staging & replacing.
    if target.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="Symlinks are not permitted inside Box file browser",
        )
    if target.exists() and target.is_dir():
        raise HTTPException(status_code=400, detail="Cannot overwrite an existing directory")

    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".aios_upload_", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw_bytes)
                fh.flush()
                os.fsync(fh.fileno())
        except BaseException:
            raise

        os.chmod(tmp_path, 0o644)
        if target.is_symlink():
            raise HTTPException(
                status_code=403,
                detail="Symlinks are not permitted inside Box file browser",
            )
        if target.exists() and target.is_dir():
            raise HTTPException(status_code=400, detail="Cannot overwrite an existing directory")
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    return {
        "ok": True,
        "path": target.relative_to(real_workspace).as_posix(),
        "size": len(raw_bytes),
    }


def _delete_regular_file(workspace_dir: Path, target: Path) -> str:
    real_workspace = workspace_dir.resolve()
    if target == real_workspace:
        raise HTTPException(status_code=400, detail="Cannot delete workspace root directory")
    if target.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="Symlinks are not permitted inside Box file browser",
        )
    if not target.exists():
        raise HTTPException(status_code=404, detail="File not found")
    if target.is_dir():
        raise HTTPException(status_code=400, detail="Cannot delete a directory")
    try:
        st = target.lstat()
    except OSError as exc:
        raise HTTPException(status_code=404, detail="File not found") from exc
    if stat.S_ISLNK(st.st_mode):
        raise HTTPException(
            status_code=403,
            detail="Symlinks are not permitted inside Box file browser",
        )
    if not stat.S_ISREG(st.st_mode):
        raise HTTPException(status_code=400, detail="Path is not a regular file")

    rel = target.relative_to(real_workspace).as_posix()
    target.unlink()
    return rel


def register_box_file_routes(app: FastAPI) -> None:
    """Register strictly confined Box `/work` file browser endpoints."""

    @app.get("/v1/boxes/{box_id}/files")
    async def list_box_files_endpoint(
        box_id: str,
        request: Request,
        path: str = Query(default=""),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ws_dir = await _resolve_box_workspace(request, principal, box_id)
        target = _safe_box_path(ws_dir, path)
        rel_dir, entries = await asyncio.to_thread(_list_directory_entries, ws_dir, target)
        return {
            "box_id": box_id,
            "path": rel_dir,
            "entries": entries,
        }

    @app.get("/v1/boxes/{box_id}/files/read")
    async def read_box_file_endpoint(
        box_id: str,
        request: Request,
        path: str = Query(default=""),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ws_dir = await _resolve_box_workspace(request, principal, box_id)
        target = _safe_box_path(ws_dir, path)
        preview = await asyncio.to_thread(_read_file_preview, ws_dir, target)
        return {"box_id": box_id, **preview}

    @app.get("/v1/boxes/{box_id}/files/download")
    async def download_box_file_endpoint(
        box_id: str,
        request: Request,
        path: str = Query(default=""),
        archive: bool = Query(default=False),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> StreamingResponse:
        ws_dir = await _resolve_box_workspace(request, principal, box_id)
        real_workspace = ws_dir.resolve()
        target = _safe_box_path(ws_dir, path)

        if target.is_symlink():
            raise HTTPException(
                status_code=403,
                detail="Symlinks are not permitted inside Box file browser",
            )
        if not target.exists():
            raise HTTPException(status_code=404, detail="Path not found")

        if archive or target.is_dir():
            tmp_zip = await asyncio.to_thread(_build_bounded_zip, target)
            raw_zip_name = (
                f"{box_id}-work.zip"
                if target == real_workspace
                else f"{target.name}.zip"
            )
            safe_zip_name = _safe_download_filename(raw_zip_name, fallback="archive.zip")

            def _iter_zip() -> Iterator[bytes]:
                try:
                    while True:
                        chunk = tmp_zip.read(_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        yield chunk
                finally:
                    tmp_zip.close()

            return StreamingResponse(
                _iter_zip(),
                media_type="application/zip",
                headers={
                    "Content-Disposition": f'attachment; filename="{safe_zip_name}"',
                    "X-Content-Type-Options": "nosniff",
                },
            )

        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, open_flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise HTTPException(
                    status_code=403,
                    detail="Symlinks are not permitted inside Box file browser",
                ) from exc
            if exc.errno == errno.ENOENT:
                raise HTTPException(status_code=404, detail="File not found") from exc
            raise HTTPException(status_code=400, detail=f"Cannot open file: {exc.strerror}") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                raise HTTPException(status_code=400, detail="Path is not a regular file")
            if st.st_size > _MAX_DOWNLOAD_BYTES:
                os.close(fd)
                raise HTTPException(
                    status_code=413,
                    detail=f"File exceeds maximum download size of {_MAX_DOWNLOAD_BYTES} bytes",
                )
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

        safe_name = _safe_download_filename(target.name, fallback="download")
        media_type = mimetypes.guess_type(target.name)[0] or "application/octet-stream"

        def _iter_file() -> Iterator[bytes]:
            try:
                with os.fdopen(fd, "rb") as fh:
                    while True:
                        chunk = fh.read(_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        yield chunk
            except OSError:
                pass

        return StreamingResponse(
            _iter_file(),
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}"',
                "X-Content-Type-Options": "nosniff",
                "Content-Length": str(int(st.st_size)),
            },
        )

    @app.post("/v1/boxes/{box_id}/files/upload")
    async def upload_box_file_endpoint(
        box_id: str,
        request: Request,
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        _authorize_box_write(ctx, principal, box_id)
        ws_dir = await _resolve_box_workspace(request, principal, box_id)

        raw_body = await _read_request_body_capped(request, _MAX_UPLOAD_HTTP_BODY_BYTES)
        if not raw_body.strip():
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")

        rel_path = payload.get("path")
        if not isinstance(rel_path, str) or not rel_path.strip():
            raise HTTPException(status_code=400, detail="path must be a non-empty relative file path")

        content_b64 = payload.get("content_base64")
        if not isinstance(content_b64, str):
            raise HTTPException(status_code=400, detail="content_base64 must be a base64 string")

        compact_b64 = _WHITESPACE_RE.sub("", content_b64)
        # Fast pre-decode bound check (base64 expands 3 bytes -> 4 chars)
        if len(compact_b64) > ((_MAX_UPLOAD_BYTES + 2) // 3) * 4:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size of {_MAX_UPLOAD_BYTES} bytes",
            )
        try:
            raw_bytes = base64.b64decode(compact_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid base64 payload: {exc}") from exc

        if len(raw_bytes) > _MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size of {_MAX_UPLOAD_BYTES} bytes",
            )

        target = _safe_box_path(ws_dir, rel_path)
        result = await asyncio.to_thread(_upload_file_atomic, ws_dir, target, raw_bytes)
        return {"box_id": box_id, **result}

    @app.delete("/v1/boxes/{box_id}/files")
    async def delete_box_file_endpoint(
        box_id: str,
        request: Request,
        path: str = Query(default=""),
        principal: dict[str, Any] = Depends(require_principal),
    ) -> dict[str, Any]:
        ctx: KernelContext = request.app.state.ctx
        _authorize_box_write(ctx, principal, box_id)
        ws_dir = await _resolve_box_workspace(request, principal, box_id)
        target = _safe_box_path(ws_dir, path)
        deleted_rel = await asyncio.to_thread(_delete_regular_file, ws_dir, target)
        return {"deleted": True, "box_id": box_id, "path": deleted_rel}
