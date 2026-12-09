# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Interactive PTY terminal over authenticated WebSocket."""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import fcntl
import json
import os
import pty
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import termios
from collections import deque
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect

from aios.core.errors import NotFoundError, PolicyDeniedError
from aios.daemon.auth import (
    _authenticate_websocket,
    _is_scope_allowed,
    _resolve_request_agent_id,
)
from aios.kernel.context import KernelContext

_PTY_MAX_CONCURRENT_SESSIONS = 8
_PTY_MAX_FRAME_BYTES = 64 * 1024  # 64 KiB
_PTY_HIGH_WATER_CHUNKS = 256
_PTY_LOW_WATER_CHUNKS = 64
_PTY_HIGH_WATER_BYTES = 1024 * 1024  # 1 MiB
_PTY_LOW_WATER_BYTES = 256 * 1024  # 256 KiB
_PTY_CONTAINER_REF_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")


def _is_valid_container_ref(ref: Any) -> bool:
    return isinstance(ref, str) and bool(_PTY_CONTAINER_REF_RE.fullmatch(ref))


def _build_pty_env(home_dir: str) -> dict[str, str]:
    """Build a minimal allowlisted environment for PTY subprocesses."""
    return {
        "PATH": os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin",
        "TERM": "xterm-256color",
        "LANG": os.environ.get("LANG") or "C.UTF-8",
        "LC_ALL": os.environ.get("LC_ALL") or "C.UTF-8",
        "HOME": home_dir,
        "PS1": "$ ",
    }


async def _handle_pty_websocket(websocket: WebSocket, box_id: Optional[str] = None) -> None:
    principal = _authenticate_websocket(websocket)
    if principal is None:
        await websocket.close(code=4401, reason="Unauthorized")
        return

    if not _is_scope_allowed(principal, "box.exec", "box.exec"):
        await websocket.close(code=4403, reason="Token scope does not allow box.exec")
        return

    requested_agent = websocket.query_params.get("agent_id")
    eff_agent_id, deny_msg = _resolve_request_agent_id(
        principal,
        requested_agent,
        explicit_in_payload=bool(requested_agent),
    )
    if deny_msg is not None or eff_agent_id is None:
        await websocket.close(code=4403, reason=deny_msg or "Forbidden")
        return

    eff_box_id = box_id or websocket.query_params.get("box_id")
    if not eff_box_id and not principal.get("is_root"):
        await websocket.close(code=4403, reason="Host PTY is restricted to root principal")
        return

    ctx: KernelContext = websocket.app.state.ctx
    if not principal.get("is_root") or eff_agent_id != "root":
        try:
            agent_rec = ctx.agents.get(eff_agent_id)
        except NotFoundError:
            await websocket.close(code=4403, reason=f"Agent '{eff_agent_id}' not found")
            return
        if agent_rec.status != "active":
            await websocket.close(
                code=4403,
                reason=f"Agent '{eff_agent_id}' is '{agent_rec.status}' and cannot open PTY sessions",
            )
            return

    pty_resource = f"/v1/boxes/{eff_box_id}/pty" if eff_box_id else "/v1/ws/pty"
    try:
        ctx.policy.authorize(eff_agent_id, "box.exec", resource=pty_resource)
    except PolicyDeniedError as exc:
        await websocket.close(code=4403, reason=exc.message)
        return

    mode = "local"
    cwd: str
    cmd: list[str]
    pty_home: str

    if eff_box_id:
        if getattr(ctx, "boxes", None) is None:
            await websocket.close(code=4409, reason="Box subsystem is not available")
            return
        try:
            box_info = ctx.boxes.inspect_box(eff_box_id, caller_agent=eff_agent_id)
        except NotFoundError:
            await websocket.close(code=4404, reason=f"Box '{eff_box_id}' not found")
            return
        except PolicyDeniedError as exc:
            await websocket.close(code=4403, reason=exc.message)
            return
        except Exception as exc:
            await websocket.close(code=4500, reason=str(exc))
            return

        box_status = str(box_info.get("status", "")).strip().lower()
        if box_status != "running":
            await websocket.close(
                code=4409,
                reason=f"Box '{eff_box_id}' is not running (status={box_status or 'unknown'})",
            )
            return

        meta = box_info.get("meta") if isinstance(box_info.get("meta"), dict) else {}
        isolation_level = str(box_info.get("isolation_level") or "").strip().lower()
        backend = str(box_info.get("backend") or meta.get("backend") or "").strip().lower()

        if isolation_level == "container" or backend in ("docker", "podman"):
            container_ref = (
                meta.get("container_id")
                or meta.get("handle")
                or box_info.get("container_id")
                or box_info.get("handle")
            )
            if not _is_valid_container_ref(container_ref):
                await websocket.close(
                    code=4409,
                    reason="Container box has missing or invalid container reference",
                )
                return
            if backend == "podman":
                runtime_bin = shutil.which("podman")
            elif backend == "docker":
                runtime_bin = shutil.which("docker")
            else:
                runtime_bin = shutil.which("docker") or shutil.which("podman")
            if not runtime_bin:
                await websocket.close(
                    code=4409,
                    reason="Container runtime binary not available for container box",
                )
                return
            mode = "container"
            cmd = [runtime_bin, "exec", "-it", str(container_ref), "/bin/sh"]
            cwd = tempfile.gettempdir()
            pty_home = cwd
        elif isolation_level in ("local", "weak_local") or backend == "local":
            workspace_dir = (
                meta.get("workspace_dir")
                or meta.get("work_dir")
                or box_info.get("workspace_dir")
                or box_info.get("work_dir")
            )
            if not isinstance(workspace_dir, str) or not workspace_dir.strip() or "\x00" in workspace_dir:
                await websocket.close(
                    code=4409,
                    reason="Local box workspace_dir is missing or invalid",
                )
                return
            ws_path = Path(workspace_dir)
            if (
                not ws_path.is_absolute()
                or ".." in ws_path.parts
                or ws_path.is_symlink()
                or not ws_path.exists()
                or not ws_path.is_dir()
            ):
                await websocket.close(
                    code=4409,
                    reason="Local box workspace_dir is missing or invalid",
                )
                return
            resolved_ws = ws_path.resolve()
            home_resolved = Path(websocket.app.state.config.home_dir).resolve()
            if not resolved_ws.is_dir() or resolved_ws == home_resolved or resolved_ws == Path("/"):
                await websocket.close(
                    code=4409,
                    reason="Local box workspace_dir is missing or invalid",
                )
                return
            mode = "local"
            cwd = str(resolved_ws)
            pty_home = cwd
            shell_bin = shutil.which("sh") or "/bin/sh"
            cmd = [shell_bin, "-i"]
        else:
            await websocket.close(
                code=4409,
                reason=f"Unsupported box isolation_level/backend ({isolation_level or backend or 'unknown'})",
            )
            return
    else:
        # Root-only host shell
        mode = "local"
        cwd = str(websocket.app.state.config.home_dir)
        pty_home = cwd
        shell_bin = shutil.which("sh") or "/bin/sh"
        cmd = [shell_bin, "-i"]

    pty_counter: dict[str, int] = websocket.app.state.pty_state
    if pty_counter["active"] >= _PTY_MAX_CONCURRENT_SESSIONS:
        await websocket.close(code=4429, reason="Maximum concurrent PTY sessions exceeded")
        return

    pty_counter["active"] += 1
    master_fd = -1
    slave_fd = -1
    proc: Optional[subprocess.Popen[bytes]] = None
    loop = asyncio.get_running_loop()
    out_buffer: deque[tuple[str, int]] = deque()
    buffered_bytes = 0
    eof_reached = False
    data_event = asyncio.Event()
    reader_active = False
    utf8_decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def _set_winsize(rows: int, cols: int) -> None:
        if master_fd < 0:
            return
        r = max(4, min(200, int(rows)))
        c = max(20, min(400, int(cols)))
        try:
            fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, 0, 0))
        except OSError:
            pass

    async def _write_all_pty(fd: int, data: bytes) -> bool:
        view = memoryview(data)
        written = 0
        retries = 0
        while written < len(view):
            try:
                n = os.write(fd, view[written:])
                if n <= 0:
                    return False
                written += n
                retries = 0
            except BlockingIOError:
                retries += 1
                if retries > 200:
                    return False
                await asyncio.sleep(0.005)
            except OSError:
                return False
        return True

    try:
        await websocket.accept()
        master_fd, slave_fd = pty.openpty()
        _set_winsize(24, 80)
        clean_env = _build_pty_env(pty_home)

        proc = subprocess.Popen(
            cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            preexec_fn=os.setsid,
            cwd=cwd,
            env=clean_env,
            close_fds=True,
        )
        os.close(slave_fd)
        slave_fd = -1

        os.set_blocking(master_fd, False)

        def _pause_reader() -> None:
            nonlocal reader_active
            if reader_active and master_fd >= 0:
                with contextlib.suppress(Exception):
                    loop.remove_reader(master_fd)
                reader_active = False

        def _resume_reader() -> None:
            nonlocal reader_active
            if not reader_active and not eof_reached and master_fd >= 0:
                loop.add_reader(master_fd, _on_pty_readable)
                reader_active = True

        def _on_pty_readable() -> None:
            nonlocal buffered_bytes, eof_reached
            try:
                data = os.read(master_fd, 4096)
            except BlockingIOError:
                return
            except OSError:
                data = b""
            if not data:
                tail = utf8_decoder.decode(b"", final=True)
                if tail:
                    tail_bytes = len(tail.encode("utf-8", errors="replace"))
                    out_buffer.append((tail, tail_bytes))
                    buffered_bytes += tail_bytes
                eof_reached = True
                _pause_reader()
                data_event.set()
                return
            text = utf8_decoder.decode(data, final=False)
            if text:
                chunk_bytes = len(data)
                out_buffer.append((text, chunk_bytes))
                buffered_bytes += chunk_bytes
                data_event.set()
            if len(out_buffer) >= _PTY_HIGH_WATER_CHUNKS or buffered_bytes >= _PTY_HIGH_WATER_BYTES:
                _pause_reader()

        _resume_reader()

        await websocket.send_json(
            {
                "type": "ready",
                "box_id": eff_box_id,
                "mode": mode,
                "pid": proc.pid,
                "agent_id": eff_agent_id,
            }
        )

        async def _sender() -> None:
            nonlocal buffered_bytes
            while True:
                if not out_buffer:
                    if eof_reached:
                        break
                    data_event.clear()
                    if not out_buffer and not eof_reached:
                        await data_event.wait()
                    continue
                chunk, chunk_bytes = out_buffer.popleft()
                buffered_bytes = max(0, buffered_bytes - chunk_bytes)
                if (
                    not reader_active
                    and not eof_reached
                    and len(out_buffer) <= _PTY_LOW_WATER_CHUNKS
                    and buffered_bytes <= _PTY_LOW_WATER_BYTES
                ):
                    _resume_reader()
                await websocket.send_json({"type": "output", "data": chunk})
            rc = proc.poll() if proc is not None else 0
            if proc is not None and rc is None:
                with contextlib.suppress(Exception):
                    rc = await asyncio.to_thread(proc.wait, 0.2)
            try:
                await websocket.send_json({"type": "exit", "exit_code": rc if rc is not None else 0})
            except Exception:
                pass

        async def _receiver() -> None:
            while True:
                raw = await websocket.receive_text()
                if len(raw.encode("utf-8", errors="replace")) > _PTY_MAX_FRAME_BYTES:
                    await websocket.close(code=1009, reason="WebSocket frame exceeds maximum allowed size")
                    break
                data_to_write: Optional[bytes] = None
                if raw.startswith("{"):
                    try:
                        msg = json.loads(raw)
                    except json.JSONDecodeError:
                        msg = None
                    if isinstance(msg, dict):
                        mtype = msg.get("type")
                        if mtype == "resize":
                            try:
                                rows_val = int(msg.get("rows", 24))
                                cols_val = int(msg.get("cols", 80))
                            except (TypeError, ValueError):
                                continue
                            _set_winsize(rows_val, cols_val)
                            continue
                        if mtype == "input":
                            data_to_write = str(msg.get("data", "")).encode("utf-8", errors="replace")
                        elif mtype == "ping":
                            await websocket.send_json({"type": "pong"})
                            continue
                if data_to_write is None:
                    data_to_write = raw.encode("utf-8", errors="replace")
                if data_to_write:
                    if not await _write_all_pty(master_fd, data_to_write):
                        break

        sender_task = asyncio.create_task(_sender())
        receiver_task = asyncio.create_task(_receiver())
        done, pending = await asyncio.wait(
            {sender_task, receiver_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        for task in done:
            with contextlib.suppress(WebSocketDisconnect, asyncio.CancelledError, Exception):
                task.result()
    finally:
        pty_counter["active"] = max(0, pty_counter["active"] - 1)
        if reader_active and master_fd >= 0:
            with contextlib.suppress(Exception):
                loop.remove_reader(master_fd)
            reader_active = False
        if slave_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(slave_fd)
        if master_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(master_fd)
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            try:
                await asyncio.to_thread(proc.wait, 0.4)
            except Exception:
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(proc.wait, 0.4)



def register_pty_routes(app: FastAPI) -> None:
    """Register authenticated interactive PTY WebSocket routes."""

    @app.websocket("/v1/ws/pty")
    async def ws_pty_root(websocket: WebSocket) -> None:
        await _handle_pty_websocket(websocket, box_id=None)

    @app.websocket("/v1/boxes/{box_id}/pty")
    async def ws_pty_box(websocket: WebSocket, box_id: str) -> None:
        await _handle_pty_websocket(websocket, box_id=box_id)
