# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import os
import re
import resource
import shutil
import subprocess
import tarfile
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from aios.box.backend import (
    BoxExecResult,
    BoxSnapshotInfo,
    BoxSpec,
    BoxStats,
    SandboxBackend,
    validate_box_id,
    validate_mount_source,
)
from aios.core.errors import ConflictError, InternalError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso

try:
    from aios.harnesses.base import scrub_provider_env
except Exception:  # pragma: no cover - defensive fallback
    def scrub_provider_env(base_env: Optional[dict[str, str]] = None) -> dict[str, str]:
        src = dict(os.environ if base_env is None else base_env)
        sensitive_suffixes = ("_API_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_PASSPHRASE")
        return {
            k: v
            for k, v in src.items()
            if not k.upper().endswith(sensitive_suffixes)
        }

_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FORBIDDEN_ENV_PREFIXES = ("LD_", "DYLD_")
_FORBIDDEN_ENV_KEYS = frozenset(
    {"HOME", "BASH_ENV", "ENV", "PYTHONSTARTUP", "IFS", "SHELLOPTS"}
)
_MAX_OUTPUT_BYTES = 256 * 1024


def _dir_size_bytes(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for root, _dirs, files in os.walk(path):
        for fname in files:
            fpath = Path(root) / fname
            try:
                if not fpath.is_symlink():
                    total += fpath.stat().st_size
            except OSError:
                continue
    return total


def _create_work_tarball(work_dir: Path, archive_path: Path) -> int:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "w:gz") as tf:
        if work_dir.exists():
            for entry in sorted(work_dir.iterdir(), key=lambda p: p.name):
                tf.add(entry, arcname=entry.name)
    return archive_path.stat().st_size


def _safe_extract_tarball(archive_path: Path, target_dir: Path) -> None:
    """Safely extract a tarball into ``target_dir``, blocking path traversal and link escapes."""
    resolved_target = target_dir.resolve()
    with tarfile.open(archive_path, "r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            member_path = Path(member.name)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise PolicyDeniedError(
                    f"Unsafe archive member path '{member.name}'",
                    details={"member": member.name},
                )
            dest = (resolved_target / member_path).resolve()
            if dest != resolved_target and not dest.is_relative_to(resolved_target):
                raise PolicyDeniedError(
                    f"Archive member '{member.name}' escapes target directory",
                    details={"member": member.name},
                )
            if member.issym() or member.islnk():
                link_target = Path(member.linkname)
                if link_target.is_absolute():
                    raise PolicyDeniedError(
                        f"Archive link '{member.name}' points to absolute path '{member.linkname}'",
                        details={"member": member.name, "linkname": member.linkname},
                    )
                base_dir = resolved_target if member.islnk() else dest.parent
                resolved_link = (base_dir / link_target).resolve()
                if resolved_link != resolved_target and not resolved_link.is_relative_to(resolved_target):
                    raise PolicyDeniedError(
                        f"Archive link '{member.name}' escapes target directory",
                        details={"member": member.name, "linkname": member.linkname},
                    )

        # Clear existing contents of target_dir before extracting.
        if resolved_target.exists():
            for child in list(resolved_target.iterdir()):
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink(missing_ok=True)
        else:
            resolved_target.mkdir(parents=True, exist_ok=True)

        tf.extractall(path=resolved_target, members=members, filter="data")


def _validate_no_escaping_symlinks(src_root: Path, *, boundary: Optional[Path] = None) -> None:
    """Reject any symlink inside ``src_root`` whose target escapes ``boundary``."""
    resolved_boundary = (boundary or src_root).resolve()
    for root, dirs, files in os.walk(src_root, followlinks=False):
        root_path = Path(root)
        for name in list(dirs) + list(files):
            entry = root_path / name
            if not entry.is_symlink():
                continue
            raw_target = os.readlink(entry)
            if os.path.isabs(raw_target):
                raise PolicyDeniedError(
                    f"Symlink '{entry}' points to absolute path '{raw_target}' and cannot be copied.",
                    details={"symlink": str(entry), "target": raw_target},
                )
            try:
                resolved_target = entry.resolve()
            except (OSError, RuntimeError) as exc:
                raise PolicyDeniedError(
                    f"Unresolvable symlink '{entry}' cannot be copied.",
                    details={"symlink": str(entry), "target": raw_target},
                ) from exc
            if resolved_target != resolved_boundary and not resolved_target.is_relative_to(resolved_boundary):
                raise PolicyDeniedError(
                    f"Symlink '{entry}' escapes allowed root '{resolved_boundary}'.",
                    details={"symlink": str(entry), "resolved": str(resolved_target), "boundary": str(resolved_boundary)},
                )


class LocalFallbackBackend(SandboxBackend):
    """Weak local directory/rlimit fallback backend for environments without Podman or Docker.

    Clearly labelled ``isolation_level = "weak_local"``. Confines execution to
    ``<home_dir>/boxes/<box_id>/work``, scrubs host secrets from the environment,
    applies POSIX rlimits, and provides tar-based workspace snapshots/restores.
    """

    name: str = "local"
    isolation_level: str = "weak_local"

    def __init__(self, home_dir: str | Path) -> None:
        self.home_dir = Path(home_dir).expanduser().resolve()
        self.boxes_root = (self.home_dir / "boxes").resolve()

    def is_available(self) -> bool:
        return True

    def _box_dir(self, box_id: str) -> Path:
        clean = validate_box_id(box_id)
        return (self.boxes_root / clean).resolve()

    def _work_dir(self, box_id: str) -> Path:
        return self._box_dir(box_id) / "work"

    def _snapshots_dir(self, box_id: str) -> Path:
        return self._box_dir(box_id) / "snapshots"

    def _state_path(self, box_id: str) -> Path:
        return self._box_dir(box_id) / "state.json"

    def _log_path(self, box_id: str) -> Path:
        return self._box_dir(box_id) / "box.log"

    def _load_state(self, box_id: str) -> dict[str, Any]:
        state_path = self._state_path(box_id)
        if not state_path.exists():
            raise NotFoundError(
                f"Box '{box_id}' not found on local backend.",
                details={"box_id": box_id, "backend": self.name},
            )
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError) as exc:
            raise InternalError(
                f"Failed to read state for box '{box_id}': {exc}",
                details={"box_id": box_id},
            ) from exc
        raise InternalError(f"Corrupt state for box '{box_id}'", details={"box_id": box_id})

    def _save_state(self, box_id: str, state: dict[str, Any]) -> None:
        state_path = self._state_path(box_id)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")

    def _append_log(self, box_id: str, line: str) -> None:
        log_path = self._log_path(box_id)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        ts = utc_now_iso()
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] {line}\n")

    def _resolve_box_path(self, box_id: str, box_path: Optional[str]) -> Path:
        work_dir = self._work_dir(box_id).resolve()
        if box_path is None or box_path.strip() in ("", ".", "/work", "/work/"):
            return work_dir
        raw = box_path.strip()
        if raw.startswith("/work/"):
            rel = raw[len("/work/"):]
        elif raw.startswith("/"):
            raise PolicyDeniedError(
                f"Path '{box_path}' is outside the box workspace '/work'.",
                details={"box_id": box_id, "path": box_path},
            )
        else:
            rel = raw

        if ".." in Path(rel).parts:
            raise PolicyDeniedError(
                f"Path '{box_path}' must not contain '..' traversal segments.",
                details={"box_id": box_id, "path": box_path},
            )
        resolved = (work_dir / rel).resolve()
        if resolved != work_dir and not resolved.is_relative_to(work_dir):
            raise PolicyDeniedError(
                f"Path '{box_path}' escapes box workspace '/work'.",
                details={"box_id": box_id, "path": box_path},
            )
        return resolved

    def _build_env(
        self,
        box_id: str,
        work_dir: Path,
        spec_env: dict[str, str],
        call_env: Optional[dict[str, str]],
    ) -> dict[str, str]:
        scrubbed = scrub_provider_env()
        tmp_dir = work_dir / ".tmp"
        tmp_dir.mkdir(mode=0o700, exist_ok=True)
        env: dict[str, str] = {
            "PATH": scrubbed.get("PATH") or _DEFAULT_PATH,
            "HOME": str(work_dir),
            "TMPDIR": str(tmp_dir),
            "LANG": scrubbed.get("LANG") or "C.UTF-8",
            "TERM": "dumb",
            "AIOS_BOX_ID": box_id,
            "AIOS_BOX_ISOLATION": self.isolation_level,
        }
        for key in ("LC_ALL", "LC_CTYPE", "TZ"):
            if key in scrubbed:
                env[key] = scrubbed[key]

        merged: dict[str, str] = {}
        merged.update(spec_env or {})
        if call_env:
            merged.update(call_env)

        for key, value in merged.items():
            if not _ENV_KEY_RE.match(key):
                raise UsageError(f"Invalid environment variable name '{key}'")
            upper = key.upper()
            if upper in _FORBIDDEN_ENV_KEYS or upper.startswith(_FORBIDDEN_ENV_PREFIXES):
                raise PolicyDeniedError(
                    f"Environment variable '{key}' may not be overridden in box exec.",
                    details={"variable": key},
                )
            if "\x00" in value or len(value) > 8192:
                raise UsageError(f"Invalid value for environment variable '{key}'")
            env[key] = value
        return env

    @staticmethod
    def _make_preexec(spec_dict: dict[str, Any], timeout_s: float) -> Callable[[], None]:
        cpu_limit = max(5, int(min(timeout_s, 600.0)) + 5)
        fsize_bytes = max(64, int(spec_dict.get("disk_mb", 10240))) * 1024 * 1024
        # Limit file descriptors and core dumps; cap FSIZE and CPU time.
        pairs: list[tuple[int, int]] = [
            (resource.RLIMIT_CPU, cpu_limit),
            (resource.RLIMIT_FSIZE, min(fsize_bytes, 2 * 1024**3)),
            (resource.RLIMIT_NOFILE, 512),
            (resource.RLIMIT_CORE, 0),
        ]

        def _apply() -> None:
            for res, value in pairs:
                try:
                    _soft, hard = resource.getrlimit(res)
                    target = value if hard == resource.RLIM_INFINITY else min(value, hard)
                    resource.setrlimit(res, (target, target))
                except (ValueError, OSError):
                    continue

        return _apply

    def create(self, spec: BoxSpec) -> dict[str, Any]:
        spec.validate(home_dir=self.home_dir)
        box_dir = self._box_dir(spec.box_id)
        if self._state_path(spec.box_id).exists():
            raise ConflictError(
                f"Box '{spec.box_id}' already exists on local backend.",
                details={"box_id": spec.box_id},
            )
        work_dir = self._work_dir(spec.box_id)
        snaps_dir = self._snapshots_dir(spec.box_id)
        work_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        snaps_dir.mkdir(parents=True, exist_ok=True, mode=0o750)

        now = utc_now_iso()
        state: dict[str, Any] = {
            "box_id": spec.box_id,
            "status": "created",
            "backend": self.name,
            "isolation_level": self.isolation_level,
            "work_dir": str(work_dir),
            "spec": spec.to_dict(),
            "created_at": now,
            "started_at": None,
            "stopped_at": None,
        }
        self._save_state(spec.box_id, state)
        self._append_log(spec.box_id, f"created box '{spec.box_id}' (isolation={self.isolation_level})")
        return {
            "box_id": spec.box_id,
            "status": "created",
            "backend": self.name,
            "isolation_level": self.isolation_level,
            "work_dir": str(work_dir),
        }

    def start(self, box_id: str) -> dict[str, Any]:
        state = self._load_state(box_id)
        self._work_dir(box_id).mkdir(parents=True, exist_ok=True)
        now = utc_now_iso()
        state["status"] = "running"
        state["started_at"] = now
        state["stopped_at"] = None
        self._save_state(box_id, state)
        self._append_log(box_id, f"started box '{box_id}'")
        return {"box_id": box_id, "status": "running", "started_at": now}

    def stop(self, box_id: str) -> dict[str, Any]:
        state = self._load_state(box_id)
        now = utc_now_iso()
        state["status"] = "stopped"
        state["stopped_at"] = now
        self._save_state(box_id, state)
        self._append_log(box_id, f"stopped box '{box_id}'")
        return {"box_id": box_id, "status": "stopped", "stopped_at": now}

    def remove(self, box_id: str) -> dict[str, Any]:
        box_dir = self._box_dir(box_id)
        if not box_dir.exists():
            return {"box_id": box_id, "removed": False}
        shutil.rmtree(box_dir)
        return {"box_id": box_id, "removed": True}

    def exec(
        self,
        box_id: str,
        argv: list[str],
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        timeout_s: float = 60.0,
    ) -> BoxExecResult:
        if not argv or not all(isinstance(a, str) for a in argv):
            raise UsageError("argv must be a non-empty list of strings.")
        state = self._load_state(box_id)
        if state.get("status") != "running":
            raise ConflictError(
                f"Box '{box_id}' is not running (status={state.get('status')}). Start it first.",
                details={"box_id": box_id, "status": state.get("status")},
            )

        work_dir = self._work_dir(box_id).resolve()
        resolved_cwd = self._resolve_box_path(box_id, cwd)
        if not resolved_cwd.exists():
            raise NotFoundError(
                f"Working directory '{cwd}' does not exist inside box '{box_id}'.",
                details={"box_id": box_id, "cwd": cwd},
            )

        spec_dict = state.get("spec") or {}
        child_env = self._build_env(box_id, work_dir, spec_dict.get("env") or {}, env)
        preexec = self._make_preexec(spec_dict, timeout_s)

        t0 = time.monotonic()
        timed_out = False
        try:
            proc = subprocess.run(
                argv,
                cwd=str(resolved_cwd),
                env=child_env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                preexec_fn=preexec,
                check=False,
            )
            exit_code = int(proc.returncode)
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            exit_code = 124
            raw_out = exc.stdout or ""
            raw_err = exc.stderr or ""
            stdout = raw_out.decode("utf-8", errors="replace") if isinstance(raw_out, bytes) else str(raw_out)
            stderr = raw_err.decode("utf-8", errors="replace") if isinstance(raw_err, bytes) else str(raw_err)
        except FileNotFoundError as exc:
            raise UsageError(
                f"Executable '{argv[0]}' not found: {exc}",
                details={"argv": argv},
            ) from exc
        duration_ms = (time.monotonic() - t0) * 1000.0

        truncated = False
        if len(stdout.encode("utf-8", errors="replace")) > _MAX_OUTPUT_BYTES:
            stdout = stdout[:_MAX_OUTPUT_BYTES]
            truncated = True
        if len(stderr.encode("utf-8", errors="replace")) > _MAX_OUTPUT_BYTES:
            stderr = stderr[:_MAX_OUTPUT_BYTES]
            truncated = True

        self._append_log(box_id, f"exec {' '.join(argv)} -> exit={exit_code} ({duration_ms:.1f}ms)")
        if stdout.strip():
            self._append_log(box_id, f"stdout: {stdout.strip()[:500]}")
        if stderr.strip():
            self._append_log(box_id, f"stderr: {stderr.strip()[:500]}")

        return BoxExecResult(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            timed_out=timed_out,
            truncated=truncated,
        )

    def copy_in(self, box_id: str, src_host: str | Path, dst_box: str) -> dict[str, Any]:
        self._load_state(box_id)
        resolved_src = validate_mount_source(src_host, home_dir=self.home_dir)
        if not resolved_src.exists():
            raise NotFoundError(
                f"Host source path '{src_host}' does not exist.",
                details={"src_host": str(src_host)},
            )
        dst = self._resolve_box_path(box_id, dst_box)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if resolved_src.is_dir():
            _validate_no_escaping_symlinks(resolved_src, boundary=resolved_src)
            shutil.copytree(resolved_src, dst, dirs_exist_ok=True, symlinks=True)
        else:
            if dst.exists() and dst.is_dir():
                dst = dst / resolved_src.name
            shutil.copy2(resolved_src, dst)
        self._append_log(box_id, f"copy_in {resolved_src} -> {dst_box}")
        return {"box_id": box_id, "src_host": str(resolved_src), "dst_box": dst_box, "copied": True}

    def copy_out(self, box_id: str, src_box: str, dst_host: str | Path) -> dict[str, Any]:
        self._load_state(box_id)
        resolved_dst = validate_mount_source(dst_host, home_dir=self.home_dir)
        src = self._resolve_box_path(box_id, src_box)
        if not src.exists():
            raise NotFoundError(
                f"Box source path '{src_box}' does not exist in box '{box_id}'.",
                details={"box_id": box_id, "src_box": src_box},
            )
        resolved_dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            _validate_no_escaping_symlinks(src, boundary=self._work_dir(box_id).resolve())
            shutil.copytree(src, resolved_dst, dirs_exist_ok=True, symlinks=True)
        else:
            if resolved_dst.exists() and resolved_dst.is_dir():
                resolved_dst = resolved_dst / src.name
            shutil.copy2(src, resolved_dst)
        self._append_log(box_id, f"copy_out {src_box} -> {resolved_dst}")
        return {"box_id": box_id, "src_box": src_box, "dst_host": str(resolved_dst), "copied": True}

    def snapshot(self, box_id: str, snap_id: str, label: str = "") -> BoxSnapshotInfo:
        self._load_state(box_id)
        clean_snap = validate_box_id(snap_id)
        work_dir = self._work_dir(box_id)
        snaps_dir = self._snapshots_dir(box_id)
        snaps_dir.mkdir(parents=True, exist_ok=True)
        archive_path = snaps_dir / f"{clean_snap}.tar.gz"
        size_bytes = _create_work_tarball(work_dir, archive_path)
        info = BoxSnapshotInfo(
            snap_id=clean_snap,
            box_id=box_id,
            label=label,
            archive_path=str(archive_path),
            image_ref=None,
            size_bytes=size_bytes,
            created_at=utc_now_iso(),
        )
        meta_path = snaps_dir / f"{clean_snap}.json"
        meta_path.write_text(json.dumps(info.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
        self._append_log(box_id, f"snapshot '{clean_snap}' ({size_bytes} bytes)")
        return info

    def restore(self, box_id: str, snap_id: str) -> dict[str, Any]:
        self._load_state(box_id)
        clean_snap = validate_box_id(snap_id)
        archive_path = self._snapshots_dir(box_id) / f"{clean_snap}.tar.gz"
        if not archive_path.exists():
            raise NotFoundError(
                f"Snapshot '{snap_id}' not found for box '{box_id}'.",
                details={"box_id": box_id, "snap_id": snap_id},
            )
        work_dir = self._work_dir(box_id)
        _safe_extract_tarball(archive_path, work_dir)
        self._append_log(box_id, f"restored snapshot '{clean_snap}'")
        return {
            "restored": True,
            "box_id": box_id,
            "snap_id": clean_snap,
            "archive_path": str(archive_path),
        }

    def stats(self, box_id: str) -> BoxStats:
        state = self._load_state(box_id)
        work_dir = self._work_dir(box_id)
        disk_mb = _dir_size_bytes(work_dir) / (1024.0 * 1024.0)
        spec_dict = state.get("spec") or {}
        uptime_s = 0.0
        if state.get("status") == "running" and state.get("started_at"):
            try:
                started = datetime.fromisoformat(str(state["started_at"]))
                uptime_s = max(0.0, (datetime.now(timezone.utc) - started).total_seconds())
            except ValueError:
                uptime_s = 0.0
        return BoxStats(
            box_id=box_id,
            status=str(state.get("status") or "unknown"),
            cpu_percent=0.0,
            mem_usage_mb=0.0,
            mem_limit_mb=float(spec_dict.get("mem_mb", 2048)),
            disk_usage_mb=disk_mb,
            pids=0,
            uptime_s=uptime_s,
            backend=self.name,
            isolation_level=self.isolation_level,
        )

    def logs(self, box_id: str, tail: int = 100) -> str:
        self._load_state(box_id)
        log_path = self._log_path(box_id)
        if not log_path.exists():
            return ""
        safe_tail = max(1, min(int(tail), 10000))
        with log_path.open("r", encoding="utf-8", errors="replace") as fh:
            lines = deque(fh, maxlen=safe_tail)
        return "".join(lines)
