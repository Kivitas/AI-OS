# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Optional

from aios.box.backend import (
    BoxExecResult,
    BoxSnapshotInfo,
    BoxSpec,
    BoxStats,
    SandboxBackend,
    validate_box_id,
    validate_image_name,
    validate_mount_source,
)
from aios.box.local_backend import (
    _create_work_tarball,
    _dir_size_bytes,
    _safe_extract_tarball,
)
from aios.core.errors import InternalError, NotFoundError, UsageError
from aios.core.models import utc_now_iso

_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)?\s*$")


def _parse_size_mb(raw: str) -> float:
    """Parse container stats memory strings like '128.5MiB' or '1.2GiB' into MB."""
    if not raw:
        return 0.0
    m = _SIZE_RE.match(raw.strip())
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = (m.group(2) or "B").lower()
    if unit in ("b", "bytes"):
        return val / (1024.0 * 1024.0)
    if unit in ("kb", "kib", "k"):
        return val / 1024.0
    if unit in ("mb", "mib", "m"):
        return val
    if unit in ("gb", "gib", "g"):
        return val * 1024.0
    if unit in ("tb", "tib", "t"):
        return val * 1024.0 * 1024.0
    return val


def _parse_percent(raw: str) -> float:
    if not raw:
        return 0.0
    cleaned = raw.strip().rstrip("%").strip()
    try:
        return float(cleaned)
    except ValueError:
        return 0.0


def needs_internal_network(network_mode: str, allow_lan: bool = False) -> bool:
    """Return True if a container must be attached to an ``--internal`` network + host egress proxy.

    - ``offline`` uses ``--network none`` (no network, no egress proxy).
    - Every other network mode (``open``, ``logged``, ``allowlist``, ``egress_only``),
      regardless of ``allow_lan``, routes through an ``--internal`` network + ``BoxEgressProxy``
      so always-blocked metadata/link-local/loopback protections and egress logging are enforced.
    """
    mode = (network_mode or "").strip().lower()
    return mode != "offline"


_PROXY_BRIDGE_CMD: list[str] = [
    "/bin/sh",
    "-c",
    (
        "if [ -x /usr/local/bin/aios-agent ]; then "
        "exec /usr/local/bin/aios-agent proxy-bridge --host 127.0.0.1 --port 3128 --socket /run/aios/egress.sock; "
        "else exec sleep infinity; fi"
    ),
]


class ContainerBackend(SandboxBackend):
    """Hardened container sandbox backend supporting rootless Podman (preferred) or Docker."""

    isolation_level: str = "container"

    def __init__(
        self,
        home_dir: str | Path,
        runtime: Optional[str] = None,
        runner: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
    ) -> None:
        self.home_dir = Path(home_dir).expanduser().resolve()
        self.boxes_root = (self.home_dir / "boxes").resolve()
        self._explicit_runtime = runtime.strip().lower() if runtime else None
        self._runner = runner
        self._detected_runtime: Optional[str] = None

    def _run_cmd(
        self,
        argv: list[str],
        *,
        timeout_s: float = 30.0,
    ) -> subprocess.CompletedProcess[str]:
        fn = self._runner or subprocess.run
        return fn(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )

    def _probe_runtime(self, binary: str) -> bool:
        if self._runner is None and shutil.which(binary) is None:
            return False
        if self._runner is not None and shutil.which(binary) is None:
            # When a custom runner is injected for tests, still check shutil.which only if not overridden.
            # Allow probe via runner so mocked environments work even if binary isn't installed.
            pass
        try:
            proc = self._run_cmd([binary, "info"], timeout_s=5.0)
            return proc.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def detect_runtime(self) -> Optional[str]:
        """Detect the active container runtime, preferring rootless Podman over Docker."""
        if self._explicit_runtime:
            if self._explicit_runtime not in ("podman", "docker"):
                raise UsageError(
                    f"Unsupported container runtime '{self._explicit_runtime}'. Expected 'podman' or 'docker'."
                )
            if self._probe_runtime(self._explicit_runtime):
                self._detected_runtime = self._explicit_runtime
                return self._detected_runtime
            return None

        for candidate in ("podman", "docker"):
            if self._probe_runtime(candidate):
                self._detected_runtime = candidate
                return candidate
        return None

    @property
    def name(self) -> str:  # type: ignore[override]
        if self._detected_runtime:
            return self._detected_runtime
        if self._explicit_runtime:
            return self._explicit_runtime
        return "container"

    def _binary(self) -> str:
        rt = self._detected_runtime or self.detect_runtime()
        if not rt:
            raise InternalError(
                "No working container runtime found (podman or docker required).",
                details={"explicit_runtime": self._explicit_runtime},
            )
        return rt

    def is_available(self) -> bool:
        return self.detect_runtime() is not None

    @staticmethod
    def container_name(box_id: str) -> str:
        clean = validate_box_id(box_id)
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", clean)
        return f"aios-box-{safe}"

    @staticmethod
    def internal_network_name(box_id: str) -> str:
        clean = validate_box_id(box_id)
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", clean)
        return f"aios-net-{safe}"

    def _box_dir(self, box_id: str) -> Path:
        clean = validate_box_id(box_id)
        return (self.boxes_root / clean).resolve()

    def _work_dir(self, box_id: str) -> Path:
        return self._box_dir(box_id) / "work"

    def _run_dir(self, box_id: str) -> Path:
        return self._box_dir(box_id) / "run"

    def _snapshots_dir(self, box_id: str) -> Path:
        return self._box_dir(box_id) / "snapshots"

    def _ensure_internal_network(self, box_id: str, *, binary: Optional[str] = None) -> str:
        """Create an ``--internal`` per-box container network (no external/LAN routing)."""
        rt = binary or self._binary()
        net_name = self.internal_network_name(box_id)
        proc = self._run_cmd(
            [
                rt,
                "network",
                "create",
                "--internal",
                "--label",
                "aios.managed=true",
                "--label",
                f"aios.box_id={box_id}",
                net_name,
            ],
            timeout_s=30.0,
        )
        if proc.returncode != 0:
            err_text = (proc.stderr or proc.stdout or "").lower()
            if "already exists" not in err_text:
                raise InternalError(
                    f"Failed to create internal network '{net_name}' for box '{box_id}': "
                    f"{(proc.stderr or proc.stdout).strip()}",
                    details={"box_id": box_id, "network": net_name, "runtime": rt},
                )
            insp = self._run_cmd(
                [rt, "network", "inspect", "--format", "{{.Internal}}", net_name],
                timeout_s=15.0,
            )
            if insp.returncode != 0 or (insp.stdout or "").strip().lower() != "true":
                raise InternalError(
                    f"Existing network '{net_name}' for box '{box_id}' is not marked Internal: true.",
                    details={
                        "box_id": box_id,
                        "network": net_name,
                        "runtime": rt,
                        "inspect_stdout": (insp.stdout or "").strip(),
                        "inspect_stderr": (insp.stderr or "").strip(),
                    },
                )
        return net_name

    def _remove_internal_network(self, box_id: str, *, binary: Optional[str] = None) -> None:
        rt = binary or self._binary()
        net_name = self.internal_network_name(box_id)
        self._run_cmd([rt, "network", "rm", net_name], timeout_s=15.0)

    def build_create_args(self, spec: BoxSpec, *, binary: Optional[str] = None) -> list[str]:
        """Build hardened container creation argv for ``spec``."""
        spec.validate(home_dir=self.home_dir)
        for k in spec.labels:
            if str(k).strip().lower().startswith("aios."):
                raise UsageError(
                    f"Label key '{k}' uses reserved 'aios.' prefix.",
                    details={"label": k},
                )
        for k in spec.env:
            if str(k).strip().upper().startswith("AIOS_"):
                raise UsageError(
                    f"Environment variable '{k}' uses reserved 'AIOS_' prefix.",
                    details={"env": k},
                )

        rt = binary or self._binary()
        cname = self.container_name(spec.box_id)
        work_dir = self._work_dir(spec.box_id)
        work_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        run_dir = self._run_dir(spec.box_id)
        run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(run_dir, 0o700)

        use_internal_net = needs_internal_network(spec.network_mode, spec.allow_lan)

        argv: list[str] = [
            rt,
            "create",
            "--name",
            cname,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit",
            str(spec.pids),
            "--memory",
            f"{spec.mem_mb}m",
            "--cpus",
            str(spec.cpu),
            "--workdir",
            spec.workdir or "/work",
        ]

        # Caller-supplied labels first, then reserved aios.* labels last (defense-in-depth).
        for k, v in sorted(spec.labels.items()):
            argv.extend(["--label", f"{k}={v}"])

        argv.extend(
            [
                "--label",
                f"aios.box_id={spec.box_id}",
                "--label",
                "aios.managed=true",
                "--label",
                f"aios.agent_id={spec.agent_id}",
                "--label",
                f"aios.network_mode={spec.network_mode}",
                "--label",
                f"aios.allow_lan={'true' if spec.allow_lan else 'false'}",
            ]
        )

        if spec.network_mode == "offline":
            argv.extend(["--network", "none"])
        elif use_internal_net:
            argv.extend(["--network", self.internal_network_name(spec.box_id)])

        # Run as the host uid:gid (or 1000:1000 if host is root) so custom images
        # defaulting to USER root never run as uid 0, and /work is writable.
        # HOME lives on a bounded tmpfs owned by that uid since /home/agent is image-owned.
        uid, gid = os.getuid(), os.getgid()
        if uid != 0:
            argv.extend(["--user", f"{uid}:{gid}"])
            argv.extend(
                ["--tmpfs", f"/home/agent:rw,nosuid,nodev,size=128m,mode=0700,uid={uid},gid={gid}"]
            )
            if rt == "podman":
                argv.append("--userns=keep-id")
        else:
            argv.extend(["--user", "1000:1000"])
            argv.extend(
                ["--tmpfs", "/home/agent:rw,nosuid,nodev,size=128m,mode=0700,uid=1000,gid=1000"]
            )
            for target_dir in (work_dir, run_dir):
                try:
                    os.chown(target_dir, 1000, 1000)
                except OSError:
                    pass

        # Persistent workspace bind mount and read-only /run/aios runtime socket dir.
        argv.extend(["-v", f"{work_dir}:/work:rw"])
        argv.extend(["-v", f"{run_dir}:/run/aios:ro"])

        # Optional read-only /brain mount.
        if spec.brain_mount:
            resolved_brain = validate_mount_source(spec.brain_mount, home_dir=self.home_dir)
            if ":" in str(resolved_brain) or "," in str(resolved_brain):
                raise UsageError(
                    f"Brain mount path '{resolved_brain}' must not contain ':' or ','.",
                    details={"brain_mount": str(resolved_brain)},
                )
            argv.extend(["-v", f"{resolved_brain}:/brain:ro"])

        # Validated extra mounts (already checked against ~/.aios, home_dir, docker.sock, podman).
        for m in spec.mounts:
            src = validate_mount_source(m["source"], home_dir=self.home_dir)
            dst = str(m["target"])
            if ":" in str(src) or "," in str(src) or ":" in dst or "," in dst:
                raise UsageError(
                    f"Mount source/target must not contain ':' or ',' (got '{src}' -> '{dst}').",
                    details={"source": str(src), "target": dst},
                )
            mode = "ro" if m.get("read_only") else "rw"
            argv.extend(["-v", f"{src}:{dst}:{mode}"])

        # Caller-supplied environment variables first, then AIOS-managed vars last (defense-in-depth).
        for k, v in sorted(spec.env.items()):
            argv.extend(["-e", f"{k}={v}"])

        argv.extend(["-e", f"AIOS_BOX_ID={spec.box_id}"])
        argv.extend(["-e", f"AIOS_BOX_ISOLATION={self.isolation_level}"])
        argv.extend(["-e", "AIOS_GATEWAY_SOCK=/run/aios/gateway.sock"])
        argv.extend(["-e", "AIOS_GATEWAY_TOKEN_FILE=/run/aios/gateway.token"])
        if use_internal_net:
            argv.extend(["-e", "AIOS_EGRESS_SOCK=/run/aios/egress.sock"])
            argv.extend(["-e", "HTTP_PROXY=http://127.0.0.1:3128"])
            argv.extend(["-e", "HTTPS_PROXY=http://127.0.0.1:3128"])
            argv.extend(["-e", "http_proxy=http://127.0.0.1:3128"])
            argv.extend(["-e", "https_proxy=http://127.0.0.1:3128"])
            argv.extend(["-e", "NO_PROXY=localhost,127.0.0.1,::1"])
            argv.extend(["-e", "no_proxy=localhost,127.0.0.1,::1"])

        argv.append(validate_image_name(spec.image))
        if use_internal_net:
            argv.extend(_PROXY_BRIDGE_CMD)
        else:
            argv.extend(["sleep", "infinity"])
        return argv

    def create(self, spec: BoxSpec) -> dict[str, Any]:
        rt = self._binary()
        use_internal_net = needs_internal_network(spec.network_mode, spec.allow_lan)
        net_name: Optional[str] = None
        if use_internal_net:
            net_name = self._ensure_internal_network(spec.box_id, binary=rt)

        argv = self.build_create_args(spec, binary=rt)
        proc = self._run_cmd(argv, timeout_s=60.0)
        if proc.returncode != 0:
            if net_name is not None:
                self._remove_internal_network(spec.box_id, binary=rt)
            raise InternalError(
                f"Failed to create container for box '{spec.box_id}': {(proc.stderr or proc.stdout).strip()}",
                details={"box_id": spec.box_id, "runtime": rt, "returncode": proc.returncode},
            )
        container_id = (proc.stdout or "").strip()
        meta_path = self._box_dir(spec.box_id) / "meta.json"
        meta = {
            "box_id": spec.box_id,
            "container_name": self.container_name(spec.box_id),
            "container_id": container_id,
            "internal_network": net_name,
            "runtime": rt,
            "spec": spec.to_dict(),
            "created_at": utc_now_iso(),
        }
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(meta_path, open_flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(meta, indent=2, sort_keys=True))
        finally:
            try:
                os.chmod(meta_path, 0o600)
            except OSError:
                pass
        return {
            "box_id": spec.box_id,
            "container_id": container_id,
            "container_name": self.container_name(spec.box_id),
            "internal_network": net_name,
            "run_dir": str(self._run_dir(spec.box_id)),
            "backend": rt,
            "isolation_level": self.isolation_level,
            "work_dir": str(self._work_dir(spec.box_id)),
            "status": "created",
        }

    def start(self, box_id: str) -> dict[str, Any]:
        rt = self._binary()
        cname = self.container_name(box_id)
        proc = self._run_cmd([rt, "start", cname], timeout_s=30.0)
        if proc.returncode != 0:
            raise InternalError(
                f"Failed to start box '{box_id}': {(proc.stderr or proc.stdout).strip()}",
                details={"box_id": box_id, "runtime": rt},
            )
        return {"box_id": box_id, "status": "running", "started_at": utc_now_iso()}

    def stop(self, box_id: str) -> dict[str, Any]:
        rt = self._binary()
        cname = self.container_name(box_id)
        proc = self._run_cmd([rt, "stop", "-t", "5", cname], timeout_s=30.0)
        if proc.returncode != 0:
            raise InternalError(
                f"Failed to stop box '{box_id}': {(proc.stderr or proc.stdout).strip()}",
                details={"box_id": box_id, "runtime": rt},
            )
        return {"box_id": box_id, "status": "stopped", "stopped_at": utc_now_iso()}

    def remove(self, box_id: str) -> dict[str, Any]:
        rt = self._binary()
        cname = self.container_name(box_id)
        self._run_cmd([rt, "rm", "-f", cname], timeout_s=30.0)
        self._remove_internal_network(box_id, binary=rt)
        box_dir = self._box_dir(box_id)
        if box_dir.exists():
            shutil.rmtree(box_dir, ignore_errors=True)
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
        rt = self._binary()
        cname = self.container_name(box_id)
        cmd: list[str] = [rt, "exec"]
        if cwd:
            cmd.extend(["-w", cwd])
        if env:
            for k, v in sorted(env.items()):
                cmd.extend(["-e", f"{k}={v}"])
        cmd.append(cname)
        cmd.extend(argv)

        t0 = time.monotonic()
        timed_out = False
        try:
            proc = self._run_cmd(cmd, timeout_s=timeout_s)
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
        duration_ms = (time.monotonic() - t0) * 1000.0
        return BoxExecResult(
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            timed_out=timed_out,
        )

    def copy_in(self, box_id: str, src_host: str | Path, dst_box: str) -> dict[str, Any]:
        resolved_src = validate_mount_source(src_host, home_dir=self.home_dir)
        rt = self._binary()
        cname = self.container_name(box_id)
        proc = self._run_cmd([rt, "cp", str(resolved_src), f"{cname}:{dst_box}"], timeout_s=60.0)
        if proc.returncode != 0:
            raise InternalError(
                f"Failed to copy_in to box '{box_id}': {(proc.stderr or proc.stdout).strip()}",
                details={"box_id": box_id, "src_host": str(resolved_src), "dst_box": dst_box},
            )
        return {"box_id": box_id, "src_host": str(resolved_src), "dst_box": dst_box, "copied": True}

    def copy_out(self, box_id: str, src_box: str, dst_host: str | Path) -> dict[str, Any]:
        resolved_dst = validate_mount_source(dst_host, home_dir=self.home_dir)
        rt = self._binary()
        cname = self.container_name(box_id)
        resolved_dst.parent.mkdir(parents=True, exist_ok=True)
        proc = self._run_cmd([rt, "cp", f"{cname}:{src_box}", str(resolved_dst)], timeout_s=60.0)
        if proc.returncode != 0:
            raise InternalError(
                f"Failed to copy_out from box '{box_id}': {(proc.stderr or proc.stdout).strip()}",
                details={"box_id": box_id, "src_box": src_box, "dst_host": str(resolved_dst)},
            )
        return {"box_id": box_id, "src_box": src_box, "dst_host": str(resolved_dst), "copied": True}

    def snapshot(self, box_id: str, snap_id: str, label: str = "") -> BoxSnapshotInfo:
        clean_snap = validate_box_id(snap_id)
        work_dir = self._work_dir(box_id)
        snaps_dir = self._snapshots_dir(box_id)
        snaps_dir.mkdir(parents=True, exist_ok=True)
        archive_path = snaps_dir / f"{clean_snap}.tar.gz"
        size_bytes = _create_work_tarball(work_dir, archive_path)

        # Also commit container filesystem layer if container is present/running.
        image_ref: Optional[str] = None
        try:
            rt = self._binary()
            cname = self.container_name(box_id)
            ref = f"aios-snap-{box_id.lower()}:{clean_snap.lower()}"
            proc = self._run_cmd([rt, "commit", cname, ref], timeout_s=60.0)
            if proc.returncode == 0:
                image_ref = ref
        except Exception:
            image_ref = None

        info = BoxSnapshotInfo(
            snap_id=clean_snap,
            box_id=box_id,
            label=label,
            archive_path=str(archive_path),
            image_ref=image_ref,
            size_bytes=size_bytes,
            created_at=utc_now_iso(),
        )
        meta_path = snaps_dir / f"{clean_snap}.json"
        meta_path.write_text(json.dumps(info.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
        return info

    def restore(self, box_id: str, snap_id: str) -> dict[str, Any]:
        clean_snap = validate_box_id(snap_id)
        archive_path = self._snapshots_dir(box_id) / f"{clean_snap}.tar.gz"
        if not archive_path.exists():
            raise NotFoundError(
                f"Snapshot '{snap_id}' not found for box '{box_id}'.",
                details={"box_id": box_id, "snap_id": snap_id},
            )
        work_dir = self._work_dir(box_id)
        _safe_extract_tarball(archive_path, work_dir)
        return {
            "restored": True,
            "box_id": box_id,
            "snap_id": clean_snap,
            "archive_path": str(archive_path),
        }

    def stats(self, box_id: str) -> BoxStats:
        rt = self._binary()
        cname = self.container_name(box_id)
        disk_mb = _dir_size_bytes(self._work_dir(box_id)) / (1024.0 * 1024.0)
        proc = self._run_cmd(
            [rt, "stats", "--no-stream", "--format", "{{json .}}", cname],
            timeout_s=15.0,
        )
        cpu_pct = 0.0
        mem_usage_mb = 0.0
        mem_limit_mb = 0.0
        pids = 0
        status = "unknown"
        if proc.returncode == 0 and (proc.stdout or "").strip():
            status = "running"
            line = proc.stdout.strip().splitlines()[0]
            try:
                raw = json.loads(line)
                if isinstance(raw, dict):
                    cpu_pct = _parse_percent(str(raw.get("CPUPerc") or raw.get("cpu_percent") or "0"))
                    mem_str = str(raw.get("MemUsage") or raw.get("mem_usage") or "")
                    if "/" in mem_str:
                        used_part, limit_part = mem_str.split("/", 1)
                        mem_usage_mb = _parse_size_mb(used_part)
                        mem_limit_mb = _parse_size_mb(limit_part)
                    pids_raw = raw.get("PIDs") or raw.get("pids") or 0
                    try:
                        pids = int(str(pids_raw).strip() or 0)
                    except ValueError:
                        pids = 0
            except json.JSONDecodeError:
                pass
        return BoxStats(
            box_id=box_id,
            status=status,
            cpu_percent=cpu_pct,
            mem_usage_mb=mem_usage_mb,
            mem_limit_mb=mem_limit_mb,
            disk_usage_mb=disk_mb,
            pids=pids,
            uptime_s=0.0,
            backend=rt,
            isolation_level=self.isolation_level,
        )

    def logs(self, box_id: str, tail: int = 100) -> str:
        rt = self._binary()
        cname = self.container_name(box_id)
        safe_tail = max(1, min(int(tail), 10000))
        proc = self._run_cmd([rt, "logs", "--tail", str(safe_tail), cname], timeout_s=15.0)
        if proc.returncode != 0:
            raise InternalError(
                f"Failed to read logs for box '{box_id}': {(proc.stderr or proc.stdout).strip()}",
                details={"box_id": box_id, "runtime": rt},
            )
        combined = (proc.stdout or "") + (proc.stderr or "")
        return combined

    def cleanup_orphans(self, known_box_ids: Optional[set[str]] = None) -> list[str]:
        """Remove orphaned ``aios.managed=true`` containers not present in ``known_box_ids``."""
        rt = self._binary()
        proc = self._run_cmd(
            [
                rt,
                "ps",
                "-a",
                "--filter",
                "label=aios.managed=true",
                "--format",
                '{{.ID}}\t{{.Label "aios.box_id"}}\t{{.State}}',
            ],
            timeout_s=15.0,
        )
        if proc.returncode != 0:
            return []

        removed: list[str] = []
        for line in (proc.stdout or "").splitlines():
            parts = line.strip().split("\t")
            if not parts or not parts[0]:
                continue
            cid = parts[0].strip()
            bid = parts[1].strip() if len(parts) > 1 else ""
            state = parts[2].strip().lower() if len(parts) > 2 else ""

            should_remove = False
            if known_box_ids is not None:
                if not bid or bid not in known_box_ids:
                    should_remove = True
            else:
                if state in ("exited", "dead", "created"):
                    should_remove = True

            if should_remove:
                rm_proc = self._run_cmd([rt, "rm", "-f", cid], timeout_s=15.0)
                if rm_proc.returncode == 0:
                    removed.append(cid)
                    if bid:
                        self._remove_internal_network(bid, binary=rt)

        # Best-effort cleanup of orphaned aios.managed=true internal networks.
        net_proc = self._run_cmd(
            [
                rt,
                "network",
                "ls",
                "--filter",
                "label=aios.managed=true",
                "--format",
                '{{.ID}}\t{{.Label "aios.box_id"}}',
            ],
            timeout_s=15.0,
        )
        if net_proc.returncode == 0:
            for line in (net_proc.stdout or "").splitlines():
                parts = line.strip().split("\t")
                if not parts or not parts[0]:
                    continue
                nid = parts[0].strip()
                nbid = parts[1].strip() if len(parts) > 1 else ""
                if known_box_ids is not None and (not nbid or nbid not in known_box_ids):
                    self._run_cmd([rt, "network", "rm", nid], timeout_s=15.0)

        return removed
