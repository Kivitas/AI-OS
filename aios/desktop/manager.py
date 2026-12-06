# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import threading
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field

from aios.box.backend import validate_box_id
from aios.box.manager import BoxManager, ensure_box_schema
from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, InternalError, NotFoundError, UsageError
from aios.core.models import AuditEntry, new_id, utc_now_iso
from aios.kernel.fs_sandbox import safe_resolve_within
from aios.kernel.policy import PolicyEngine
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore

MIN_WIDTH = 320
MAX_WIDTH = 3840
MIN_HEIGHT = 240
MAX_HEIGHT = 2160
MAX_TYPE_TEXT_LEN = 4096
MAX_SCROLL_DELTA = 100

LOOPBACK_HOST = "127.0.0.1"
VALID_MOUSE_BUTTONS: tuple[str, ...] = ("left", "middle", "right")
_MOUSE_BUTTON_X11: dict[str, str] = {"left": "1", "middle": "2", "right": "3"}
KEY_COMBO_RE = re.compile(r"^[a-zA-Z0-9_+:-]{1,64}$")

DESKTOP_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS box_desktops (
    box_id TEXT PRIMARY KEY,
    display TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    vnc_port INTEGER NOT NULL,
    novnc_port INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'stopped',
    pid INTEGER,
    agent_id TEXT NOT NULL,
    started_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_box_desktops_agent ON box_desktops(agent_id);
CREATE INDEX IF NOT EXISTS idx_box_desktops_status ON box_desktops(status);
"""


def ensure_desktop_schema(conn: sqlite3.Connection) -> None:
    """Idempotently create the ``box_desktops`` table and indexes."""
    for stmt in DESKTOP_SCHEMA_SQL.split(";"):
        sql = stmt.strip()
        if sql:
            conn.execute(sql)


def _validate_resolution(width: int, height: int) -> tuple[int, int]:
    if not isinstance(width, int) or isinstance(width, bool):
        raise UsageError("width must be an integer.", details={"width": width})
    if not isinstance(height, int) or isinstance(height, bool):
        raise UsageError("height must be an integer.", details={"height": height})
    if width < MIN_WIDTH or width > MAX_WIDTH:
        raise UsageError(
            f"Desktop width {width} is out of bounds ({MIN_WIDTH}..{MAX_WIDTH}).",
            details={"width": width, "min": MIN_WIDTH, "max": MAX_WIDTH},
        )
    if height < MIN_HEIGHT or height > MAX_HEIGHT:
        raise UsageError(
            f"Desktop height {height} is out of bounds ({MIN_HEIGHT}..{MAX_HEIGHT}).",
            details={"height": height, "min": MIN_HEIGHT, "max": MAX_HEIGHT},
        )
    return width, height


def _validate_coordinates(x: int, y: int, width: int, height: int) -> tuple[int, int]:
    if not isinstance(x, int) or isinstance(x, bool):
        raise UsageError("x coordinate must be an integer.", details={"x": x})
    if not isinstance(y, int) or isinstance(y, bool):
        raise UsageError("y coordinate must be an integer.", details={"y": y})
    if x < 0 or x >= width:
        raise UsageError(
            f"x coordinate {x} is out of display bounds [0, {width - 1}].",
            details={"x": x, "width": width},
        )
    if y < 0 or y >= height:
        raise UsageError(
            f"y coordinate {y} is out of display bounds [0, {height - 1}].",
            details={"y": y, "height": height},
        )
    return x, y


def _validate_key_combo(combo: str) -> str:
    if not isinstance(combo, str) or not KEY_COMBO_RE.fullmatch(combo):
        raise UsageError(
            f"Invalid key combo {combo!r}. Must match {KEY_COMBO_RE.pattern}.",
            details={"combo": combo},
        )
    return combo


def _validate_text(text: str) -> str:
    if not isinstance(text, str):
        raise UsageError("text must be a string.")
    if "\x00" in text:
        raise UsageError("text must not contain NUL bytes.")
    if len(text) > MAX_TYPE_TEXT_LEN:
        raise UsageError(
            f"Text length {len(text)} exceeds maximum allowed ({MAX_TYPE_TEXT_LEN} chars).",
            details={"length": len(text), "max_length": MAX_TYPE_TEXT_LEN},
        )
    return text


def _validate_button(button: str) -> str:
    clean = (button or "").strip().lower()
    if clean not in VALID_MOUSE_BUTTONS:
        raise UsageError(
            f"Invalid mouse button '{button}'. Must be one of: {', '.join(VALID_MOUSE_BUTTONS)}.",
            details={"button": button, "valid": list(VALID_MOUSE_BUTTONS)},
        )
    return clean


def _validate_scroll(dx: int, dy: int) -> tuple[int, int]:
    if not isinstance(dx, int) or isinstance(dx, bool):
        raise UsageError("dx must be an integer.", details={"dx": dx})
    if not isinstance(dy, int) or isinstance(dy, bool):
        raise UsageError("dy must be an integer.", details={"dy": dy})
    if dx < -MAX_SCROLL_DELTA or dx > MAX_SCROLL_DELTA:
        raise UsageError(
            f"Horizontal scroll dx={dx} out of bounds ({-MAX_SCROLL_DELTA}..{MAX_SCROLL_DELTA}).",
            details={"dx": dx, "max": MAX_SCROLL_DELTA},
        )
    if dy < -MAX_SCROLL_DELTA or dy > MAX_SCROLL_DELTA:
        raise UsageError(
            f"Vertical scroll dy={dy} out of bounds ({-MAX_SCROLL_DELTA}..{MAX_SCROLL_DELTA}).",
            details={"dy": dy, "max": MAX_SCROLL_DELTA},
        )
    return dx, dy


def _allocate_loopback_port() -> int:
    """Bind an ephemeral TCP socket strictly on 127.0.0.1 to pick a free localhost port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((LOOPBACK_HOST, 0))
        return int(sock.getsockname()[1])


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _render_mock_png(width: int, height: int) -> bytes:
    """Generate a valid minimal 8-bit grayscale PNG matching ``width`` x ``height`` using stdlib only."""
    # Single dark-slate scanline repeated height times compresses to a few kilobytes.
    row = b"\x00" + (b"\x20" * width)
    raw = row * height
    compressed = zlib.compress(raw, level=1)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


class DesktopStartArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")
    width: int = Field(
        default=1280,
        ge=MIN_WIDTH,
        le=MAX_WIDTH,
        description=f"Virtual display width ({MIN_WIDTH}..{MAX_WIDTH}).",
    )
    height: int = Field(
        default=720,
        ge=MIN_HEIGHT,
        le=MAX_HEIGHT,
        description=f"Virtual display height ({MIN_HEIGHT}..{MAX_HEIGHT}).",
    )


class DesktopBoxIdArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")


class DesktopScreenshotArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")
    include_base64: bool = Field(default=True, description="Include base64-encoded PNG data in response.")
    save: bool = Field(default=True, description="Save PNG screenshot under <box>/screenshots/.")


class DesktopClickArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")
    x: int = Field(..., ge=0, description="X coordinate within display bounds.")
    y: int = Field(..., ge=0, description="Y coordinate within display bounds.")
    button: str = Field(default="left", description="Mouse button: left, middle, or right.")
    double: bool = Field(default=False, description="Perform a double click.")


class DesktopTypeArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")
    text: str = Field(..., max_length=MAX_TYPE_TEXT_LEN, description="Text to type (max 4096 chars).")


class DesktopKeyArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")
    combo: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Key combo matching ^[a-zA-Z0-9_+:-]{1,64}$ (e.g. 'ctrl+c', 'Return').",
    )


class DesktopScrollArgs(BaseModel):
    box_id: str = Field(..., min_length=1, description="Target sandbox box ID.")
    dx: int = Field(
        default=0,
        ge=-MAX_SCROLL_DELTA,
        le=MAX_SCROLL_DELTA,
        description=f"Horizontal scroll delta ({-MAX_SCROLL_DELTA}..{MAX_SCROLL_DELTA}).",
    )
    dy: int = Field(
        default=0,
        ge=-MAX_SCROLL_DELTA,
        le=MAX_SCROLL_DELTA,
        description=f"Vertical scroll delta ({-MAX_SCROLL_DELTA}..{MAX_SCROLL_DELTA}).",
    )


@dataclass
class _DesktopSession:
    box_id: str
    display: str
    width: int
    height: int
    vnc_port: int
    novnc_port: int
    mode: str  # "xvfb" or "virtual_mock"
    bind_host: str = LOOPBACK_HOST
    processes: list[subprocess.Popen[Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)


class VirtualDesktopManager:
    """Manages optional virtual desktop displays (Xvfb + x11vnc/noVNC) for AIOS boxes.

    Falls back cleanly to ``virtual_mock`` when ``Xvfb`` is unavailable, binds
    VNC/noVNC strictly to ``127.0.0.1``, enforces tenant isolation via
    ``BoxManager.inspect_box``, and taints runs when capturing untrusted GUI pixels.
    """

    def __init__(
        self,
        config: AIOSConfig,
        store: SQLiteStore,
        box_manager: Optional[BoxManager] = None,
        policy: Optional[PolicyEngine] = None,
        bus: Any = None,
        taint_tracker: Any = None,
        prefer_mock: Optional[bool] = None,
    ) -> None:
        self.config = config
        self.store = store
        self.policy = policy
        self.bus = bus
        self.taint_tracker = taint_tracker
        self.prefer_mock = prefer_mock
        self.box_manager = (
            box_manager
            if box_manager is not None
            else BoxManager(config=config, store=store, policy=policy, bus=bus)
        )
        self._lock = threading.RLock()
        self._sessions: dict[str, _DesktopSession] = {}
        self._next_display_num = 99
        with self.store.transaction(immediate=True) as conn:
            ensure_box_schema(conn)
            ensure_desktop_schema(conn)

    # ------------------------------------------------------------------ helpers
    def _emit_event(self, topic: str, payload: dict[str, Any], agent_id: str = "root") -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, payload=payload, agent_id=agent_id)
            except Exception:
                pass

    def _audit(
        self,
        command: str,
        agent_id: str,
        args: dict[str, Any],
        *,
        ok: bool = True,
        exit_code: int = 0,
        duration_ms: float = 0.0,
        error_code: Optional[str] = None,
    ) -> None:
        if self.policy is None:
            return
        recorder = getattr(self.policy, "record_audit", None)
        if not callable(recorder):
            return
        try:
            entry = AuditEntry(
                trace_id=new_id("tr"),
                agent_id=agent_id,
                command=command,
                args_json=json.dumps(args, sort_keys=True, default=str),
                ok=ok,
                exit_code=exit_code,
                duration_ms=round(duration_ms, 2),
                error_code=error_code,
                timestamp=utc_now_iso(),
            )
            recorder(entry)
        except Exception:
            pass

    def _authorize_box(self, box_id: str, caller_agent: str) -> dict[str, Any]:
        clean_id = validate_box_id(box_id)
        return self.box_manager.inspect_box(clean_id, caller_agent=caller_agent)

    def _box_dir_for(self, box_info: dict[str, Any]) -> Path:
        boxes_root = (Path(self.config.home_dir).expanduser().resolve() / "boxes").resolve()
        meta = box_info.get("meta")
        if isinstance(meta, dict):
            raw_dir = meta.get("box_dir")
            if isinstance(raw_dir, str) and raw_dir.strip():
                return safe_resolve_within(boxes_root, Path(raw_dir.strip()))
        clean_id = validate_box_id(str(box_info["box_id"]))
        return safe_resolve_within(boxes_root, boxes_root / clean_id)

    def _allocate_display(self) -> str:
        used_displays = {s.display for s in self._sessions.values()}
        rows = self.store.fetchall("SELECT display FROM box_desktops WHERE status = 'running'")
        for row in rows:
            used_displays.add(str(row["display"]))
        num = self._next_display_num
        while f":{num}" in used_displays or Path(f"/tmp/.X{num}-lock").exists():
            num += 1
        self._next_display_num = num + 1
        return f":{num}"

    def _terminate_processes(self, procs: list[subprocess.Popen[Any]]) -> None:
        for proc in reversed(procs):
            try:
                if proc.poll() is None:
                    proc.terminate()
            except OSError:
                pass
        deadline = time.monotonic() + 2.0
        for proc in reversed(procs):
            remaining = max(0.05, deadline - time.monotonic())
            try:
                if proc.poll() is None:
                    proc.wait(timeout=remaining)
            except (subprocess.TimeoutExpired, OSError):
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except OSError:
                    pass

    def _start_xvfb_stack(
        self,
        display: str,
        width: int,
        height: int,
        vnc_port: int,
        novnc_port: int,
    ) -> tuple[str, list[subprocess.Popen[Any]], Optional[int]]:
        if self.prefer_mock is True:
            return "virtual_mock", [], None
        xvfb_bin = shutil.which("Xvfb")
        if xvfb_bin is None:
            return "virtual_mock", [], None

        procs: list[subprocess.Popen[Any]] = []
        try:
            xvfb_argv = [
                xvfb_bin,
                display,
                "-screen",
                "0",
                f"{width}x{height}x24",
                "-nolisten",
                "tcp",
            ]
            xvfb_proc = subprocess.Popen(
                xvfb_argv,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
            )
            procs.append(xvfb_proc)
            time.sleep(0.15)
            if xvfb_proc.poll() is not None:
                self._terminate_processes(procs)
                if self.prefer_mock is False:
                    raise InternalError(
                        f"Xvfb exited immediately with code {xvfb_proc.returncode}.",
                        details={"display": display, "exit_code": xvfb_proc.returncode},
                    )
                return "virtual_mock", [], None

            x11vnc_bin = shutil.which("x11vnc")
            if x11vnc_bin is not None:
                vnc_argv = [
                    x11vnc_bin,
                    "-display",
                    display,
                    "-listen",
                    LOOPBACK_HOST,
                    "-rfbport",
                    str(vnc_port),
                    "-nopw",
                    "-forever",
                    "-shared",
                    "-quiet",
                ]
                vnc_proc = subprocess.Popen(
                    vnc_argv,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    shell=False,
                )
                procs.append(vnc_proc)

            websockify_bin = shutil.which("websockify")
            if websockify_bin is not None:
                ws_argv = [
                    websockify_bin,
                    f"{LOOPBACK_HOST}:{novnc_port}",
                    f"{LOOPBACK_HOST}:{vnc_port}",
                ]
                ws_proc = subprocess.Popen(
                    ws_argv,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    shell=False,
                )
                procs.append(ws_proc)

            return "xvfb", procs, xvfb_proc.pid
        except OSError:
            self._terminate_processes(procs)
            if self.prefer_mock is False:
                raise
            return "virtual_mock", [], None

    def _row_to_status_dict(
        self,
        row: sqlite3.Row,
        session: Optional[_DesktopSession] = None,
    ) -> dict[str, Any]:
        vnc_port = int(row["vnc_port"])
        novnc_port = int(row["novnc_port"])
        mode = session.mode if session is not None else ("xvfb" if row["pid"] else "virtual_mock")
        return {
            "box_id": str(row["box_id"]),
            "display": str(row["display"]),
            "width": int(row["width"]),
            "height": int(row["height"]),
            "bind_host": LOOPBACK_HOST,
            "vnc_port": vnc_port,
            "novnc_port": novnc_port,
            "vnc_url": f"vnc://{LOOPBACK_HOST}:{vnc_port}",
            "novnc_url": f"http://{LOOPBACK_HOST}:{novnc_port}/vnc.html",
            "status": str(row["status"]),
            "pid": int(row["pid"]) if row["pid"] is not None else None,
            "mode": mode,
            "agent_id": str(row["agent_id"]),
            "started_at": row["started_at"],
            "updated_at": str(row["updated_at"]),
        }

    def _require_running_row(self, box_id: str) -> tuple[sqlite3.Row, Optional[_DesktopSession]]:
        row = self.store.fetchone("SELECT * FROM box_desktops WHERE box_id = ?", (box_id,))
        if row is None or str(row["status"]) != "running":
            raise ConflictError(
                f"Virtual desktop for box '{box_id}' is not running.",
                details={"box_id": box_id, "status": row["status"] if row is not None else "stopped"},
            )
        return row, self._sessions.get(box_id)

    def _run_x11_cmd(self, display: str, argv: list[str], timeout_s: float = 10.0) -> subprocess.CompletedProcess[bytes]:
        env = dict(os.environ)
        env["DISPLAY"] = display
        try:
            return subprocess.run(
                argv,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_s,
                shell=False,
                check=False,
            )
        except OSError as exc:
            raise InternalError(
                f"Failed to execute desktop command '{argv[0]}': {exc}",
                details={"argv": argv},
            ) from exc

    def _run_xdotool(self, display: str, argv: list[str], action: str) -> subprocess.CompletedProcess[bytes]:
        proc = self._run_x11_cmd(display, argv)
        if proc.returncode != 0:
            stderr_text = ""
            if isinstance(proc.stderr, (bytes, bytearray)):
                stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
            elif isinstance(proc.stderr, str):
                stderr_text = proc.stderr.strip()
            raise InternalError(
                f"xdotool failed during desktop.{action} (exit code {proc.returncode})"
                + (f": {stderr_text}" if stderr_text else "."),
                details={
                    "action": action,
                    "exit_code": proc.returncode,
                    "stderr": stderr_text,
                },
            )
        return proc

    # ------------------------------------------------------------------ actions
    def start(
        self,
        box_id: str,
        width: int = 1280,
        height: int = 720,
        *,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        box_info = self._authorize_box(box_id, caller_agent)
        clean_id = str(box_info["box_id"])
        width, height = _validate_resolution(width, height)

        with self._lock:
            existing = self.store.fetchone("SELECT * FROM box_desktops WHERE box_id = ?", (clean_id,))
            if existing is not None and str(existing["status"]) == "running":
                return self._row_to_status_dict(existing, self._sessions.get(clean_id))

            display = self._allocate_display()
            vnc_port = _allocate_loopback_port()
            novnc_port = _allocate_loopback_port()
            while novnc_port == vnc_port:
                novnc_port = _allocate_loopback_port()

            mode, procs, pid = self._start_xvfb_stack(display, width, height, vnc_port, novnc_port)
            now = utc_now_iso()
            agent_id = str(box_info["agent_id"])

            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO box_desktops (
                        box_id, display, width, height, vnc_port, novnc_port,
                        status, pid, agent_id, started_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(box_id) DO UPDATE SET
                        display = excluded.display,
                        width = excluded.width,
                        height = excluded.height,
                        vnc_port = excluded.vnc_port,
                        novnc_port = excluded.novnc_port,
                        status = excluded.status,
                        pid = excluded.pid,
                        agent_id = excluded.agent_id,
                        started_at = excluded.started_at,
                        updated_at = excluded.updated_at
                    """,
                    (
                        clean_id,
                        display,
                        width,
                        height,
                        vnc_port,
                        novnc_port,
                        "running",
                        pid,
                        agent_id,
                        now,
                        now,
                    ),
                )

            session = _DesktopSession(
                box_id=clean_id,
                display=display,
                width=width,
                height=height,
                vnc_port=vnc_port,
                novnc_port=novnc_port,
                mode=mode,
                bind_host=LOOPBACK_HOST,
                processes=procs,
            )
            self._sessions[clean_id] = session
            row = self.store.fetchone("SELECT * FROM box_desktops WHERE box_id = ?", (clean_id,))
            assert row is not None
            result = self._row_to_status_dict(row, session)

        self._audit(
            "desktop.start",
            caller_agent,
            {"box_id": clean_id, "width": width, "height": height, "mode": mode},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        self._emit_event(
            "desktop.started",
            {"box_id": clean_id, "display": display, "width": width, "height": height, "mode": mode},
            agent_id=caller_agent,
        )
        return result

    def stop(self, box_id: str, *, caller_agent: str = "root") -> dict[str, Any]:
        t0 = time.monotonic()
        box_info = self._authorize_box(box_id, caller_agent)
        clean_id = str(box_info["box_id"])

        with self._lock:
            session = self._sessions.pop(clean_id, None)
            if session is not None and session.processes:
                self._terminate_processes(session.processes)

            row = self.store.fetchone("SELECT * FROM box_desktops WHERE box_id = ?", (clean_id,))
            now = utc_now_iso()
            if row is not None:
                with self.store.transaction(immediate=True) as conn:
                    conn.execute(
                        "UPDATE box_desktops SET status = ?, pid = NULL, updated_at = ? WHERE box_id = ?",
                        ("stopped", now, clean_id),
                    )
                updated = self.store.fetchone("SELECT * FROM box_desktops WHERE box_id = ?", (clean_id,))
                assert updated is not None
                result = self._row_to_status_dict(updated, None)
                result["stopped"] = True
            else:
                result = {
                    "box_id": clean_id,
                    "display": None,
                    "width": 0,
                    "height": 0,
                    "bind_host": LOOPBACK_HOST,
                    "vnc_port": 0,
                    "novnc_port": 0,
                    "vnc_url": None,
                    "novnc_url": None,
                    "status": "stopped",
                    "pid": None,
                    "mode": "virtual_mock",
                    "agent_id": str(box_info["agent_id"]),
                    "started_at": None,
                    "updated_at": now,
                    "stopped": True,
                }

        self._audit(
            "desktop.stop",
            caller_agent,
            {"box_id": clean_id},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        self._emit_event("desktop.stopped", {"box_id": clean_id}, agent_id=caller_agent)
        return result

    def status(self, box_id: str, *, caller_agent: str = "root") -> dict[str, Any]:
        box_info = self._authorize_box(box_id, caller_agent)
        clean_id = str(box_info["box_id"])

        with self._lock:
            row = self.store.fetchone("SELECT * FROM box_desktops WHERE box_id = ?", (clean_id,))
            if row is None:
                return {
                    "box_id": clean_id,
                    "display": None,
                    "width": 0,
                    "height": 0,
                    "bind_host": LOOPBACK_HOST,
                    "vnc_port": 0,
                    "novnc_port": 0,
                    "vnc_url": None,
                    "novnc_url": None,
                    "status": "stopped",
                    "pid": None,
                    "mode": "virtual_mock",
                    "agent_id": str(box_info["agent_id"]),
                    "started_at": None,
                    "updated_at": None,
                }
            return self._row_to_status_dict(row, self._sessions.get(clean_id))

    def screenshot(
        self,
        box_id: str,
        *,
        include_base64: bool = True,
        save: bool = True,
        caller_agent: str = "root",
        run_id: Optional[str] = None,
        taint_tracker: Any = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        box_info = self._authorize_box(box_id, caller_agent)
        clean_id = str(box_info["box_id"])

        with self._lock:
            row, session = self._require_running_row(clean_id)
            width = int(row["width"])
            height = int(row["height"])
            display = str(row["display"])
            mode = session.mode if session is not None else "virtual_mock"

        png_bytes: Optional[bytes] = None
        saved_path: Optional[Path] = None

        box_dir = self._box_dir_for(box_info)
        shots_dir = safe_resolve_within(box_dir, box_dir / "screenshots")

        if save:
            shots_dir.mkdir(parents=True, exist_ok=True)
            fname = f"screenshot_{int(time.time() * 1000)}_{new_id('img')}.png"
            saved_path = safe_resolve_within(shots_dir, shots_dir / fname)

        if mode == "xvfb":
            import_bin = shutil.which("import") or shutil.which("scrot")
            if import_bin is not None:
                target_file = saved_path or safe_resolve_within(
                    shots_dir, shots_dir / f"tmp_{new_id('img')}.png"
                )
                target_file.parent.mkdir(parents=True, exist_ok=True)
                if Path(import_bin).name == "import":
                    argv = [import_bin, "-window", "root", str(target_file)]
                else:
                    argv = [import_bin, str(target_file)]
                proc = self._run_x11_cmd(display, argv)
                if proc.returncode == 0 and target_file.exists():
                    png_bytes = target_file.read_bytes()
                    if not save:
                        try:
                            target_file.unlink()
                        except OSError:
                            pass

        if png_bytes is None:
            png_bytes = _render_mock_png(width, height)
            if saved_path is not None:
                saved_path.write_bytes(png_bytes)

        tracker = taint_tracker if taint_tracker is not None else self.taint_tracker
        tainted = False
        if tracker is not None:
            mark_fn = getattr(tracker, "mark_tainted", None)
            if callable(mark_fn):
                mark_fn(
                    caller_agent,
                    run_id,
                    f"desktop.screenshot:{clean_id}",
                    warnings=["Untrusted GUI screenshot pixels captured from virtual desktop."],
                )
                tainted = True

        result: dict[str, Any] = {
            "box_id": clean_id,
            "display": display,
            "width": width,
            "height": height,
            "format": "png",
            "size_bytes": len(png_bytes),
            "mode": mode,
            "path": str(saved_path) if saved_path is not None else None,
            "tainted": tainted,
            "captured_at": utc_now_iso(),
        }
        if include_base64:
            result["image_base64"] = base64.b64encode(png_bytes).decode("ascii")

        self._audit(
            "desktop.screenshot",
            caller_agent,
            {"box_id": clean_id, "size_bytes": len(png_bytes), "tainted": tainted},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        return result

    def click(
        self,
        box_id: str,
        x: int,
        y: int,
        button: str = "left",
        double: bool = False,
        *,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        box_info = self._authorize_box(box_id, caller_agent)
        clean_id = str(box_info["box_id"])
        clean_button = _validate_button(button)

        with self._lock:
            row, session = self._require_running_row(clean_id)
            width = int(row["width"])
            height = int(row["height"])
            display = str(row["display"])
            mode = session.mode if session is not None else "virtual_mock"
            x, y = _validate_coordinates(x, y, width, height)

            if mode == "xvfb":
                xdotool = shutil.which("xdotool")
                if xdotool is not None:
                    btn_num = _MOUSE_BUTTON_X11[clean_button]
                    argv = [
                        xdotool,
                        "mousemove",
                        "--sync",
                        str(x),
                        str(y),
                        "click",
                        "--repeat",
                        "2" if double else "1",
                        btn_num,
                    ]
                    self._run_xdotool(display, argv, "click")
            elif session is not None:
                session.events.append(
                    {"action": "click", "x": x, "y": y, "button": clean_button, "double": bool(double)}
                )

        self._audit(
            "desktop.click",
            caller_agent,
            {"box_id": clean_id, "x": x, "y": y, "button": clean_button, "double": bool(double)},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        return {
            "box_id": clean_id,
            "action": "click",
            "x": x,
            "y": y,
            "button": clean_button,
            "double": bool(double),
            "mode": mode,
            "ok": True,
        }

    def type_text(
        self,
        box_id: str,
        text: str,
        *,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        box_info = self._authorize_box(box_id, caller_agent)
        clean_id = str(box_info["box_id"])
        text = _validate_text(text)

        with self._lock:
            row, session = self._require_running_row(clean_id)
            display = str(row["display"])
            mode = session.mode if session is not None else "virtual_mock"

            if mode == "xvfb":
                xdotool = shutil.which("xdotool")
                if xdotool is not None:
                    argv = [xdotool, "type", "--clearmodifiers", "--delay", "12", "--", text]
                    self._run_xdotool(display, argv, "type")
            elif session is not None:
                session.events.append({"action": "type", "length": len(text), "text": text})

        self._audit(
            "desktop.type",
            caller_agent,
            {"box_id": clean_id, "length": len(text)},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        return {
            "box_id": clean_id,
            "action": "type",
            "length": len(text),
            "mode": mode,
            "ok": True,
        }

    # Convenience alias matching command name `desktop.type`
    type = type_text

    def key(
        self,
        box_id: str,
        combo: str,
        *,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        box_info = self._authorize_box(box_id, caller_agent)
        clean_id = str(box_info["box_id"])
        combo = _validate_key_combo(combo)

        with self._lock:
            row, session = self._require_running_row(clean_id)
            display = str(row["display"])
            mode = session.mode if session is not None else "virtual_mock"

            if mode == "xvfb":
                xdotool = shutil.which("xdotool")
                if xdotool is not None:
                    argv = [xdotool, "key", "--clearmodifiers", "--", combo]
                    self._run_xdotool(display, argv, "key")
            elif session is not None:
                session.events.append({"action": "key", "combo": combo})

        self._audit(
            "desktop.key",
            caller_agent,
            {"box_id": clean_id, "combo": combo},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        return {
            "box_id": clean_id,
            "action": "key",
            "combo": combo,
            "mode": mode,
            "ok": True,
        }

    def scroll(
        self,
        box_id: str,
        dx: int = 0,
        dy: int = 0,
        *,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        box_info = self._authorize_box(box_id, caller_agent)
        clean_id = str(box_info["box_id"])
        dx, dy = _validate_scroll(dx, dy)

        with self._lock:
            row, session = self._require_running_row(clean_id)
            display = str(row["display"])
            mode = session.mode if session is not None else "virtual_mock"

            if mode == "xvfb":
                xdotool = shutil.which("xdotool")
                if xdotool is not None:
                    if dy != 0:
                        btn = "5" if dy > 0 else "4"
                        self._run_xdotool(display, [xdotool, "click", "--repeat", str(abs(dy)), btn], "scroll")
                    if dx != 0:
                        btn = "7" if dx > 0 else "6"
                        self._run_xdotool(display, [xdotool, "click", "--repeat", str(abs(dx)), btn], "scroll")
            elif session is not None:
                session.events.append({"action": "scroll", "dx": dx, "dy": dy})

        self._audit(
            "desktop.scroll",
            caller_agent,
            {"box_id": clean_id, "dx": dx, "dy": dy},
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
        return {
            "box_id": clean_id,
            "action": "scroll",
            "dx": dx,
            "dy": dy,
            "mode": mode,
            "ok": True,
        }

    def get_mock_events(self, box_id: str, *, caller_agent: str = "root") -> list[dict[str, Any]]:
        """Return recorded input events for a running ``virtual_mock`` desktop session."""
        box_info = self._authorize_box(box_id, caller_agent)
        clean_id = str(box_info["box_id"])
        with self._lock:
            session = self._sessions.get(clean_id)
            return list(session.events) if session is not None else []

    def shutdown_all(self) -> None:
        """Terminate all running virtual desktop sessions and update persisted state."""
        with self._lock:
            box_ids = list(self._sessions.keys())
            for bid in box_ids:
                session = self._sessions.pop(bid, None)
                if session is not None and session.processes:
                    self._terminate_processes(session.processes)
            if box_ids:
                now = utc_now_iso()
                with self.store.transaction(immediate=True) as conn:
                    for bid in box_ids:
                        conn.execute(
                            "UPDATE box_desktops SET status = 'stopped', pid = NULL, updated_at = ? WHERE box_id = ?",
                            (now, bid),
                        )

    close = shutdown_all

    # ------------------------------------------------------ command registration
    def register_commands(self, registry: CommandRegistry) -> None:
        """Register all ``desktop.*`` commands bound to this VirtualDesktopManager."""
        _register_desktop_command_specs(registry, bound_manager=self)


def _resolve_taint_tracker(ctx: Any) -> Any:
    sec = getattr(ctx, "security", None)
    if sec is not None:
        tracker = getattr(sec, "taint", None)
        if tracker is not None:
            return tracker
    return getattr(ctx, "taint_tracker", None)


def _resolve_desktop_manager(
    ctx: Any,
    bound_manager: Optional[VirtualDesktopManager] = None,
) -> VirtualDesktopManager:
    if bound_manager is not None:
        return bound_manager
    mgr = getattr(ctx, "desktop", None)
    if mgr is not None:
        return mgr
    return VirtualDesktopManager(
        config=ctx.config,
        store=ctx.store,
        box_manager=getattr(ctx, "boxes", None),
        policy=getattr(ctx, "policy", None),
        bus=getattr(ctx, "bus", None),
        taint_tracker=_resolve_taint_tracker(ctx),
    )


def _register_desktop_command_specs(
    registry: CommandRegistry,
    *,
    bound_manager: Optional[VirtualDesktopManager] = None,
) -> None:
    def _caller(ctx: Any) -> str:
        return str(getattr(ctx, "agent_id", "root") or "root")

    def _mgr(ctx: Any) -> VirtualDesktopManager:
        return _resolve_desktop_manager(ctx, bound_manager=bound_manager)

    def _handle_start(ctx: Any, args: DesktopStartArgs) -> dict[str, Any]:
        return _mgr(ctx).start(
            args.box_id,
            width=args.width,
            height=args.height,
            caller_agent=_caller(ctx),
        )

    def _handle_stop(ctx: Any, args: DesktopBoxIdArgs) -> dict[str, Any]:
        return _mgr(ctx).stop(args.box_id, caller_agent=_caller(ctx))

    def _handle_status(ctx: Any, args: DesktopBoxIdArgs) -> dict[str, Any]:
        return _mgr(ctx).status(args.box_id, caller_agent=_caller(ctx))

    def _handle_screenshot(ctx: Any, args: DesktopScreenshotArgs) -> dict[str, Any]:
        run_id = getattr(ctx, "trace_id", None) or None
        return _mgr(ctx).screenshot(
            args.box_id,
            include_base64=args.include_base64,
            save=args.save,
            caller_agent=_caller(ctx),
            run_id=run_id,
            taint_tracker=_resolve_taint_tracker(ctx),
        )

    def _handle_click(ctx: Any, args: DesktopClickArgs) -> dict[str, Any]:
        return _mgr(ctx).click(
            args.box_id,
            args.x,
            args.y,
            button=args.button,
            double=args.double,
            caller_agent=_caller(ctx),
        )

    def _handle_type(ctx: Any, args: DesktopTypeArgs) -> dict[str, Any]:
        return _mgr(ctx).type_text(
            args.box_id,
            args.text,
            caller_agent=_caller(ctx),
        )

    def _handle_key(ctx: Any, args: DesktopKeyArgs) -> dict[str, Any]:
        return _mgr(ctx).key(
            args.box_id,
            args.combo,
            caller_agent=_caller(ctx),
        )

    def _handle_scroll(ctx: Any, args: DesktopScrollArgs) -> dict[str, Any]:
        return _mgr(ctx).scroll(
            args.box_id,
            dx=args.dx,
            dy=args.dy,
            caller_agent=_caller(ctx),
        )

    specs = [
        CommandSpec(
            name="desktop.start",
            description="Start a virtual desktop display (Xvfb/noVNC or virtual mock) for a box.",
            args_model=DesktopStartArgs,
            required_capability="desktop.write",
            handler=_handle_start,
        ),
        CommandSpec(
            name="desktop.stop",
            description="Stop a running virtual desktop display for a box.",
            args_model=DesktopBoxIdArgs,
            required_capability="desktop.write",
            handler=_handle_stop,
        ),
        CommandSpec(
            name="desktop.status",
            description="Inspect virtual desktop status, resolution, and localhost noVNC URL.",
            args_model=DesktopBoxIdArgs,
            required_capability="desktop.read",
            read_only=True,
            handler=_handle_status,
        ),
        CommandSpec(
            name="desktop.screenshot",
            description="Capture a PNG screenshot of the box's virtual desktop (taints run).",
            args_model=DesktopScreenshotArgs,
            required_capability="desktop.read",
            read_only=True,
            untrusted_output=True,
            handler=_handle_screenshot,
        ),
        CommandSpec(
            name="desktop.click",
            description="Send a mouse click at bounded (x, y) coordinates on the virtual desktop.",
            args_model=DesktopClickArgs,
            required_capability="desktop.write",
            handler=_handle_click,
        ),
        CommandSpec(
            name="desktop.type",
            description="Type text into the virtual desktop (max 4096 chars).",
            args_model=DesktopTypeArgs,
            required_capability="desktop.write",
            handler=_handle_type,
        ),
        CommandSpec(
            name="desktop.key",
            description="Send a validated key combo to the virtual desktop.",
            args_model=DesktopKeyArgs,
            required_capability="desktop.write",
            handler=_handle_key,
        ),
        CommandSpec(
            name="desktop.scroll",
            description="Send bounded horizontal/vertical scroll events to the virtual desktop.",
            args_model=DesktopScrollArgs,
            required_capability="desktop.write",
            handler=_handle_scroll,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)


def register_desktop_commands(registry: CommandRegistry) -> None:
    """Register all ``desktop.*`` commands on ``registry``."""
    _register_desktop_command_specs(registry, bound_manager=None)
