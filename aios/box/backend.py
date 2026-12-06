# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from aios.core.errors import PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso

VALID_NETWORK_MODES: tuple[str, ...] = ("open", "logged", "allowlist", "egress_only", "offline")
VALID_ISOLATION_LEVELS: tuple[str, ...] = ("microvm", "container", "weak_local")
DEFAULT_BOX_IMAGE: str = "aios-box:latest"

_BOX_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_OCI_IMAGE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,255}\Z")

_FORBIDDEN_SOCKET_PATHS: tuple[str, ...] = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/podman",
    "/run/podman",
    "/run/user",
    "/proc",
    "/sys",
    "/dev",
    "/etc",
)
_FORBIDDEN_SOCKET_NAMES: frozenset[str] = frozenset({"docker.sock", "podman.sock"})


def _get_forbidden_runtime_paths() -> list[Path]:
    paths: list[Path] = [Path(p) for p in _FORBIDDEN_SOCKET_PATHS]
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime:
        paths.append(Path(xdg_runtime) / "podman")
    return paths


def validate_box_id(box_id: str) -> str:
    """Validate and return a normalized box identifier."""
    clean = (box_id or "").strip()
    if not clean or clean in (".", "..") or "/" in clean or "\\" in clean:
        raise UsageError(
            f"Invalid box_id '{box_id}'",
            details={"box_id": box_id},
        )
    if not _BOX_ID_RE.match(clean):
        raise UsageError(
            f"Invalid box_id '{box_id}': must match ^[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}$",
            details={"box_id": box_id},
        )
    return clean


def validate_image_name(image: str) -> str:
    """Validate an OCI container image reference against strict syntax rules."""
    if not isinstance(image, str) or not image or image.startswith("-"):
        raise UsageError(
            f"Invalid container image '{image}': must be a valid OCI image reference.",
            details={"image": image},
        )
    if not _OCI_IMAGE_RE.match(image):
        raise UsageError(
            f"Invalid container image '{image}': must match ^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{{0,255}}$",
            details={"image": image},
        )
    return image


def _normalize_raw_path(raw: str) -> str:
    expanded = os.path.expanduser(raw.strip())
    return os.path.normpath(expanded)


def validate_mount_source(src: str | Path, home_dir: Optional[str | Path] = None) -> Path:
    """Validate that a host path is safe to mount or copy into/out of a box.

    Forbidden paths include:
    - ``~/.aios`` and the configured AIOS ``home_dir`` (and any ancestor that would expose them)
    - Container runtime and sensitive host system paths (``/var/run/docker.sock``,
      ``/run/docker.sock``, ``/run/podman``, ``/var/run/podman``, ``/run/user``,
      ``$XDG_RUNTIME_DIR/podman``, ``/proc``, ``/sys``, ``/dev``, ``/etc``) and any
      ancestor directory that would expose them (such as ``/run``, ``/var/run``, ``/var``, ``/``)
    - Any ``docker.sock`` or ``podman.sock`` socket file
    """
    raw_str = str(src).strip()
    if not raw_str or "\x00" in raw_str:
        raise UsageError("Mount source path must be a non-empty valid path.")

    raw_norm = _normalize_raw_path(raw_str)
    raw_abs = Path(os.path.abspath(os.path.expanduser(raw_str)))
    resolved = Path(raw_str).expanduser().resolve()

    # Check explicit forbidden socket / runtime / system paths and their ancestors
    # (both raw and resolved to catch symlinks and ancestor exposure such as /run, /var/run, /var, /).
    for forbidden_entry in _get_forbidden_runtime_paths():
        f_abs = Path(os.path.normpath(str(forbidden_entry)))
        f_resolved = forbidden_entry.expanduser().resolve()
        for candidate in (raw_abs, resolved):
            for f_path in (f_abs, f_resolved):
                if candidate == f_path or candidate.is_relative_to(f_path):
                    raise PolicyDeniedError(
                        f"Mounting or accessing forbidden host path '{raw_str}' is denied.",
                        details={"source": raw_str, "forbidden": str(forbidden_entry)},
                    )
                if f_path.is_relative_to(candidate):
                    raise PolicyDeniedError(
                        f"Mounting or accessing ancestor directory '{raw_str}' that exposes '{forbidden_entry}' is denied.",
                        details={"source": raw_str, "forbidden": str(forbidden_entry)},
                    )

    if resolved.name in _FORBIDDEN_SOCKET_NAMES or Path(raw_norm).name in _FORBIDDEN_SOCKET_NAMES:
        raise PolicyDeniedError(
            f"Mounting container socket '{raw_str}' into a box is forbidden.",
            details={"source": raw_str},
        )

    # Check ~/.aios and configured home_dir (neither inside nor an ancestor exposing them).
    forbidden_homes: list[Path] = [(Path.home() / ".aios").expanduser().resolve()]
    if home_dir is not None and str(home_dir).strip():
        resolved_home = Path(home_dir).expanduser().resolve()
        if resolved_home not in forbidden_homes:
            forbidden_homes.append(resolved_home)

    for f_home in forbidden_homes:
        if resolved == f_home or resolved.is_relative_to(f_home):
            raise PolicyDeniedError(
                f"Mounting AIOS home directory '{raw_str}' into a box is forbidden.",
                details={"source": raw_str, "home_dir": str(f_home)},
            )
        if f_home.is_relative_to(resolved):
            raise PolicyDeniedError(
                f"Mounting ancestor directory '{raw_str}' that exposes AIOS home '{f_home}' is forbidden.",
                details={"source": raw_str, "home_dir": str(f_home)},
            )

    return resolved


def normalize_mounts(
    mounts: list[Any],
    home_dir: Optional[str | Path] = None,
) -> list[dict[str, Any]]:
    """Normalize and validate mount specifications."""
    normalized: list[dict[str, Any]] = []
    for item in mounts:
        if isinstance(item, str):
            parts = item.split(":")
            if len(parts) < 2 or len(parts) > 3:
                raise UsageError(
                    f"Invalid mount spec '{item}'. Expected 'host_path:box_path[:ro|rw]'.",
                    details={"mount": item},
                )
            src = parts[0].strip()
            dst = parts[1].strip()
            mode = parts[2].strip().lower() if len(parts) == 3 else "rw"
            if mode not in ("ro", "rw"):
                raise UsageError(
                    f"Invalid mount mode '{mode}' in '{item}'. Expected 'ro' or 'rw'.",
                    details={"mount": item},
                )
            read_only = mode == "ro"
        elif isinstance(item, dict):
            src = str(item.get("source") or item.get("src") or "").strip()
            dst = str(item.get("target") or item.get("dst") or "").strip()
            read_only = bool(item.get("read_only", False))
        else:
            raise UsageError(
                f"Unsupported mount specification type: {type(item).__name__}",
            )

        if not src or not dst:
            raise UsageError("Mount specification requires both 'source' and 'target'.")
        if ":" in src or "," in src:
            raise UsageError(
                f"Mount source '{src}' must not contain ':' or ','.",
                details={"source": src},
            )
        if ":" in dst or "," in dst:
            raise UsageError(
                f"Mount target '{dst}' must not contain ':' or ','.",
                details={"target": dst},
            )
        if not dst.startswith("/") or ".." in Path(dst).parts:
            raise UsageError(
                f"Mount target '{dst}' must be an absolute path inside the box without '..'.",
                details={"target": dst},
            )
        resolved_src = validate_mount_source(src, home_dir=home_dir)
        resolved_src_str = str(resolved_src)
        if ":" in resolved_src_str or "," in resolved_src_str:
            raise UsageError(
                f"Resolved mount source '{resolved_src_str}' must not contain ':' or ','.",
                details={"source": resolved_src_str},
            )
        normalized.append(
            {
                "source": resolved_src_str,
                "target": dst,
                "read_only": read_only,
            }
        )
    return normalized


@dataclass
class BoxSpec:
    """Declarative specification for an isolated AIOS sandbox box."""

    box_id: str
    name: str = ""
    agent_id: str = "root"
    image: str = DEFAULT_BOX_IMAGE
    workdir: str = "/work"
    network_mode: str = "open"
    allow_lan: bool = False
    allowlist_domains: list[str] = field(default_factory=list)
    cpu: float = 2.0
    mem_mb: int = 2048
    disk_mb: int = 10240
    pids: int = 256
    ttl_s: Optional[int] = None
    mounts: list[dict[str, Any]] = field(default_factory=list)
    brain_mount: Optional[str] = None
    env: dict[str, str] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)
    home_dir: Optional[str] = None

    def __post_init__(self) -> None:
        self.box_id = validate_box_id(self.box_id)
        if not self.name:
            self.name = self.box_id
        self.validate(home_dir=self.home_dir)

    def validate(self, home_dir: Optional[str | Path] = None) -> None:
        """Enforce all BoxSpec security and resource invariants."""
        validate_box_id(self.box_id)
        validate_image_name(self.image)

        if self.network_mode not in VALID_NETWORK_MODES:
            raise UsageError(
                f"Invalid network_mode '{self.network_mode}'. Expected one of: {', '.join(VALID_NETWORK_MODES)}",
                details={"network_mode": self.network_mode, "valid_modes": list(VALID_NETWORK_MODES)},
            )
        if not isinstance(self.allow_lan, bool):
            raise UsageError("allow_lan must be a boolean.")
        if self.cpu <= 0 or self.cpu > 256:
            raise UsageError(f"cpu must be > 0 and <= 256 (got {self.cpu}).", details={"cpu": self.cpu})
        if self.mem_mb < 64:
            raise UsageError(f"mem_mb must be >= 64 (got {self.mem_mb}).", details={"mem_mb": self.mem_mb})
        if self.disk_mb < 64:
            raise UsageError(f"disk_mb must be >= 64 (got {self.disk_mb}).", details={"disk_mb": self.disk_mb})
        if self.pids < 16:
            raise UsageError(f"pids must be >= 16 (got {self.pids}).", details={"pids": self.pids})
        if self.ttl_s is not None and self.ttl_s <= 0:
            raise UsageError(f"ttl_s must be > 0 when specified (got {self.ttl_s}).", details={"ttl_s": self.ttl_s})

        effective_home = home_dir if home_dir is not None else self.home_dir
        self.mounts = normalize_mounts(list(self.mounts), home_dir=effective_home)

        if self.brain_mount is not None and str(self.brain_mount).strip():
            raw_brain = str(self.brain_mount).strip()
            if ":" in raw_brain or "," in raw_brain:
                raise UsageError(
                    f"Brain mount path '{raw_brain}' must not contain ':' or ','.",
                    details={"brain_mount": raw_brain},
                )
            resolved_brain = validate_mount_source(raw_brain, home_dir=effective_home)
            resolved_brain_str = str(resolved_brain)
            if ":" in resolved_brain_str or "," in resolved_brain_str:
                raise UsageError(
                    f"Resolved brain mount path '{resolved_brain_str}' must not contain ':' or ','.",
                    details={"brain_mount": resolved_brain_str},
                )
            self.brain_mount = resolved_brain_str

    def to_dict(self) -> dict[str, Any]:
        return {
            "box_id": self.box_id,
            "name": self.name,
            "agent_id": self.agent_id,
            "image": self.image,
            "workdir": self.workdir,
            "network_mode": self.network_mode,
            "allow_lan": self.allow_lan,
            "allowlist_domains": list(self.allowlist_domains),
            "cpu": self.cpu,
            "mem_mb": self.mem_mb,
            "disk_mb": self.disk_mb,
            "pids": self.pids,
            "ttl_s": self.ttl_s,
            "mounts": list(self.mounts),
            "brain_mount": self.brain_mount,
            "env": dict(self.env),
            "labels": dict(self.labels),
        }


@dataclass
class BoxExecResult:
    """Result of executing a command inside a sandbox box."""

    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float
    timed_out: bool = False
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": round(self.duration_ms, 2),
            "timed_out": self.timed_out,
            "truncated": self.truncated,
        }


@dataclass
class BoxStats:
    """Resource usage statistics for a sandbox box."""

    box_id: str
    status: str
    cpu_percent: float = 0.0
    mem_usage_mb: float = 0.0
    mem_limit_mb: float = 0.0
    disk_usage_mb: float = 0.0
    pids: int = 0
    uptime_s: float = 0.0
    backend: str = ""
    isolation_level: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "box_id": self.box_id,
            "status": self.status,
            "cpu_percent": round(self.cpu_percent, 2),
            "mem_usage_mb": round(self.mem_usage_mb, 2),
            "mem_limit_mb": round(self.mem_limit_mb, 2),
            "disk_usage_mb": round(self.disk_usage_mb, 2),
            "pids": self.pids,
            "uptime_s": round(self.uptime_s, 2),
            "backend": self.backend,
            "isolation_level": self.isolation_level,
        }


@dataclass
class BoxSnapshotInfo:
    """Metadata describing a point-in-time snapshot of a sandbox box."""

    snap_id: str
    box_id: str
    label: str = ""
    archive_path: str = ""
    image_ref: Optional[str] = None
    size_bytes: int = 0
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "snap_id": self.snap_id,
            "box_id": self.box_id,
            "label": self.label,
            "archive_path": self.archive_path,
            "image_ref": self.image_ref,
            "size_bytes": self.size_bytes,
            "created_at": self.created_at,
        }


class SandboxBackend(ABC):
    """Abstract base class for AIOS Box isolation backends."""

    name: str
    isolation_level: str  # "microvm", "container", or "weak_local"

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if this backend can create and run boxes on the current host."""

    @abstractmethod
    def create(self, spec: BoxSpec) -> dict[str, Any]:
        """Provision a new box according to ``spec``."""

    @abstractmethod
    def start(self, box_id: str) -> dict[str, Any]:
        """Start a created or stopped box."""

    @abstractmethod
    def stop(self, box_id: str) -> dict[str, Any]:
        """Stop a running box."""

    @abstractmethod
    def remove(self, box_id: str) -> dict[str, Any]:
        """Destroy a box and clean up its runtime resources."""

    @abstractmethod
    def exec(
        self,
        box_id: str,
        argv: list[str],
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        timeout_s: float = 60.0,
    ) -> BoxExecResult:
        """Execute ``argv`` inside a running box."""

    @abstractmethod
    def copy_in(self, box_id: str, src_host: str | Path, dst_box: str) -> dict[str, Any]:
        """Copy a file or directory from the host into the box."""

    @abstractmethod
    def copy_out(self, box_id: str, src_box: str, dst_host: str | Path) -> dict[str, Any]:
        """Copy a file or directory from the box to the host."""

    @abstractmethod
    def snapshot(self, box_id: str, snap_id: str, label: str = "") -> BoxSnapshotInfo:
        """Capture a restorable snapshot of the box."""

    @abstractmethod
    def restore(self, box_id: str, snap_id: str) -> dict[str, Any]:
        """Restore the box workspace from a previously captured snapshot."""

    @abstractmethod
    def stats(self, box_id: str) -> BoxStats:
        """Return current resource usage statistics for the box."""

    @abstractmethod
    def logs(self, box_id: str, tail: int = 100) -> str:
        """Return the trailing ``tail`` lines of box output logs."""
