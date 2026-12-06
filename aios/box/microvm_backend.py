# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import subprocess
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
from aios.core.errors import InternalError, PolicyDeniedError, UsageError

SUPPORTED_HYPERVISORS: tuple[str, ...] = (
    "firecracker",
    "cloud-hypervisor",
    "qemu-system-x86_64",
    "qemu-system-aarch64",
)

_FORBIDDEN_HOST_SECRET_SUBPATHS: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".config/gcloud",
    ".config/gh",
    ".netrc",
    ".npmrc",
    ".pypirc",
)

_FORBIDDEN_ABSOLUTE_SECRET_PATHS: tuple[str, ...] = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/root/.ssh",
    "/var/run/docker.sock",
    "/run/docker.sock",
)


class BoxError(InternalError):
    """Base error for sandbox box backend failures."""


class UnavailableError(BoxError):
    """Raised when a sandbox backend's host prerequisites are unavailable."""


def _is_forbidden_secret_path(candidate: Path, home_dir: Optional[Path] = None) -> Optional[str]:
    """Return a reason string if ``candidate`` points to or exposes host secret paths."""
    resolved = candidate.expanduser().resolve()
    raw_str = str(resolved)

    for abs_forbidden in _FORBIDDEN_ABSOLUTE_SECRET_PATHS:
        f_path = Path(abs_forbidden)
        f_resolved = f_path.resolve()
        for target in (f_path, f_resolved):
            if resolved == target or resolved.is_relative_to(target):
                return f"Host secret path '{abs_forbidden}' is forbidden in MicroVM mounts."
            if target.is_relative_to(resolved):
                return f"Host path '{raw_str}' exposes secret path '{abs_forbidden}'."

    user_home = Path.home().expanduser().resolve()
    for rel_secret in _FORBIDDEN_HOST_SECRET_SUBPATHS:
        secret_path = (user_home / rel_secret).resolve()
        if resolved == secret_path or resolved.is_relative_to(secret_path):
            return f"Host secret path '~/{rel_secret}' is forbidden in MicroVM mounts."
        if secret_path.is_relative_to(resolved):
            return f"Host path '{raw_str}' exposes secret directory '~/{rel_secret}'."

    if home_dir is not None:
        resolved_aios_home = home_dir.expanduser().resolve()
        if resolved == resolved_aios_home or resolved.is_relative_to(resolved_aios_home):
            return f"AIOS home directory '{resolved_aios_home}' is forbidden in MicroVM mounts."
        if resolved_aios_home.is_relative_to(resolved):
            return f"Host path '{raw_str}' exposes AIOS home directory '{resolved_aios_home}'."

    return None


class MicroVMBackend(SandboxBackend):
    """Hardware-virtualized MicroVM sandbox backend (Firecracker / Cloud Hypervisor / QEMU+KVM).

    Supports full offline VM config generation, security invariant validation, and
    hypervisor command building even on hosts without ``/dev/kvm`` or a hypervisor binary.
    Live lifecycle operations raise :class:`UnavailableError` cleanly when KVM or a
    supported hypervisor is missing.
    """

    name: str = "microvm"
    isolation_level: str = "microvm"

    def __init__(
        self,
        home_dir: str | Path,
        hypervisor: Optional[str] = None,
        kernel_image: Optional[str | Path] = None,
        rootfs_image: Optional[str | Path] = None,
        kvm_device: str | Path = "/dev/kvm",
        which_fn: Optional[Callable[[str], Optional[str]]] = None,
        kvm_check_fn: Optional[Callable[[], bool]] = None,
        runner: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
    ) -> None:
        self.home_dir = Path(home_dir).expanduser().resolve()
        self.boxes_root = (self.home_dir / "boxes").resolve()
        self.microvm_assets_dir = (self.home_dir / "microvm").resolve()
        self.kernel_image = (
            Path(kernel_image).expanduser().resolve()
            if kernel_image is not None
            else (self.microvm_assets_dir / "vmlinux")
        )
        self.rootfs_image = (
            Path(rootfs_image).expanduser().resolve()
            if rootfs_image is not None
            else (self.microvm_assets_dir / "rootfs.ext4")
        )
        self.kvm_device = Path(kvm_device)
        self._explicit_hypervisor = hypervisor.strip() if hypervisor else None
        if self._explicit_hypervisor and self._explicit_hypervisor not in SUPPORTED_HYPERVISORS:
            raise UsageError(
                f"Unsupported MicroVM hypervisor '{self._explicit_hypervisor}'. "
                f"Expected one of: {', '.join(SUPPORTED_HYPERVISORS)}",
                details={
                    "hypervisor": self._explicit_hypervisor,
                    "supported_hypervisors": list(SUPPORTED_HYPERVISORS),
                },
            )
        self._which_fn = which_fn
        self._kvm_check_fn = kvm_check_fn
        self._runner = runner

    def _which(self, binary: str) -> Optional[str]:
        fn = self._which_fn or shutil.which
        return fn(binary)

    def has_kvm(self) -> bool:
        """Return True if ``/dev/kvm`` (or configured KVM device) is present and R/W accessible."""
        if self._kvm_check_fn is not None:
            return bool(self._kvm_check_fn())
        return self.kvm_device.exists() and os.access(self.kvm_device, os.R_OK | os.W_OK)

    def detect_hypervisor(self) -> Optional[str]:
        """Auto-detect an installed hypervisor binary on the host."""
        if self._explicit_hypervisor:
            return self._explicit_hypervisor if self._which(self._explicit_hypervisor) else None
        for candidate in SUPPORTED_HYPERVISORS:
            if self._which(candidate):
                return candidate
        return None

    def is_available(self) -> bool:
        """Return True only when BOTH ``/dev/kvm`` and a supported hypervisor are available."""
        return self.has_kvm() and (self.detect_hypervisor() is not None)

    def capabilities(self) -> dict[str, Any]:
        """Report MicroVM backend capabilities and host virtualization readiness."""
        kvm_ok = self.has_kvm()
        detected = self.detect_hypervisor()
        detected_all = [h for h in SUPPORTED_HYPERVISORS if self._which(h)]
        available = kvm_ok and (detected is not None)
        return {
            "backend": self.name,
            "isolation_level": self.isolation_level,
            "available": available,
            "kvm_available": kvm_ok,
            "kvm_device": str(self.kvm_device),
            "hypervisor": detected,
            "explicit_hypervisor": self._explicit_hypervisor,
            "supported_hypervisors": list(SUPPORTED_HYPERVISORS),
            "detected_hypervisors": detected_all,
            "features": {
                "hardware_virtualization": True,
                "readonly_rootfs": True,
                "dedicated_work_volume": True,
                "vsock_gateway": True,
                "virtio_fs": detected in ("cloud-hypervisor", "qemu-system-x86_64", "qemu-system-aarch64"),
            },
        }

    def _box_dir(self, box_id: str) -> Path:
        clean = validate_box_id(box_id)
        return (self.boxes_root / clean).resolve()

    @staticmethod
    def _deterministic_cid(box_id: str) -> int:
        """Derive a deterministic vsock guest CID (>= 3) from ``box_id``."""
        digest = hashlib.sha256(box_id.encode("utf-8")).digest()
        offset = int.from_bytes(digest[:4], "big") % 60000
        return 3 + offset

    def _validate_microvm_spec(self, spec: BoxSpec) -> None:
        """Enforce all BoxSpec invariants plus strict MicroVM secret/mount hardening."""
        spec.validate(home_dir=self.home_dir)

        if spec.brain_mount:
            resolved_brain = validate_mount_source(spec.brain_mount, home_dir=self.home_dir)
            secret_err = _is_forbidden_secret_path(resolved_brain, home_dir=self.home_dir)
            if secret_err:
                raise PolicyDeniedError(secret_err, details={"brain_mount": str(spec.brain_mount)})

        for mount in spec.mounts:
            src = validate_mount_source(mount["source"], home_dir=self.home_dir)
            secret_err = _is_forbidden_secret_path(src, home_dir=self.home_dir)
            if secret_err:
                raise PolicyDeniedError(secret_err, details={"source": str(mount["source"])})

    def _resolve_target_hypervisor(self, hypervisor: Optional[str] = None) -> str:
        target = (hypervisor or self._explicit_hypervisor or self.detect_hypervisor() or "firecracker").strip()
        if target not in SUPPORTED_HYPERVISORS:
            raise UsageError(
                f"Unsupported MicroVM hypervisor '{target}'. "
                f"Expected one of: {', '.join(SUPPORTED_HYPERVISORS)}",
                details={"hypervisor": target, "supported_hypervisors": list(SUPPORTED_HYPERVISORS)},
            )
        return target

    def build_vm_config(
        self,
        spec: BoxSpec,
        *,
        hypervisor: Optional[str] = None,
    ) -> dict[str, Any]:
        """Build a hardened, offline-verifiable Firecracker / Cloud Hypervisor / QEMU VM config.

        Security invariants enforced:
        - Read-only rootfs (``is_read_only: True``)
        - Dedicated writable ``/work`` ext4 or virtio-fs volume
        - vsock / Unix-socket gateway channel for host<->guest control plane
        - Strict vCPU and RAM limits derived from ``spec``
        - Zero host secret mounts, zero Docker/Podman socket mounts, zero inherited host env
        - ``allow_lan`` metadata preserved (``False`` by default)
        """
        self._validate_microvm_spec(spec)
        target_hv = self._resolve_target_hypervisor(hypervisor)

        box_dir = self._box_dir(spec.box_id)
        vcpu_count = max(1, int(math.ceil(spec.cpu)))
        mem_size_mib = int(spec.mem_mb)
        disk_mb = int(spec.disk_mb)
        guest_cid = self._deterministic_cid(spec.box_id)

        vsock_uds_path = str(box_dir / "vsock.sock")
        api_socket_path = str(box_dir / f"{target_hv}.sock")
        work_volume_path = str(box_dir / "work.ext4")
        work_dir_path = str(box_dir / "work")
        work_fs_type = "ext4" if target_hv == "firecracker" else "virtio-fs"

        boot_args = (
            "console=ttyS0 reboot=k panic=1 pci=off "
            "root=/dev/vda ro init=/sbin/aios-init "
            f"aios.box_id={spec.box_id} aios.vsock_cid={guest_cid}"
        )

        drives: list[dict[str, Any]] = [
            {
                "drive_id": "rootfs",
                "path_on_host": str(self.rootfs_image),
                "mount_point": "/",
                "fs_type": "ext4",
                "is_root_device": True,
                "is_read_only": True,
            },
            {
                "drive_id": "work",
                "path_on_host": work_volume_path if work_fs_type == "ext4" else work_dir_path,
                "mount_point": spec.workdir or "/work",
                "fs_type": work_fs_type,
                "is_root_device": False,
                "is_read_only": False,
                "size_mb": disk_mb,
            },
        ]

        if spec.brain_mount:
            drives.append(
                {
                    "drive_id": "brain",
                    "path_on_host": str(spec.brain_mount),
                    "mount_point": "/brain",
                    "fs_type": "virtio-fs" if target_hv != "firecracker" else "ext4",
                    "is_root_device": False,
                    "is_read_only": True,
                }
            )

        for idx, mount in enumerate(spec.mounts):
            drives.append(
                {
                    "drive_id": f"mount_{idx}",
                    "path_on_host": str(mount["source"]),
                    "mount_point": str(mount["target"]),
                    "fs_type": "virtio-fs" if target_hv != "firecracker" else "ext4",
                    "is_root_device": False,
                    "is_read_only": bool(mount.get("read_only", False)),
                }
            )

        interfaces: list[dict[str, Any]] = []
        if spec.network_mode != "offline":
            tap_suffix = hashlib.sha256(spec.box_id.encode("utf-8")).hexdigest()[:8]
            interfaces.append(
                {
                    "iface_id": "eth0",
                    "host_dev_name": f"aiostap{tap_suffix}",
                    "allow_lan": bool(spec.allow_lan),
                    "block_rfc1918": not bool(spec.allow_lan),
                }
            )

        # Explicit environment only — never inherit host environment or secrets.
        guest_env: dict[str, str] = {
            "AIOS_BOX_ID": spec.box_id,
            "AIOS_BOX_ISOLATION": self.isolation_level,
        }
        for key, value in sorted(spec.env.items()):
            guest_env[str(key)] = str(value)

        return {
            "schema_version": "aios.microvm.v1",
            "box_id": spec.box_id,
            "hypervisor": target_hv,
            "isolation_level": self.isolation_level,
            "api_socket": api_socket_path,
            "boot_source": {
                "kernel_image_path": str(self.kernel_image),
                "boot_args": boot_args,
            },
            "machine_config": {
                "vcpu_count": vcpu_count,
                "mem_size_mib": mem_size_mib,
                "smt": False,
                "track_dirty_pages": False,
            },
            "drives": drives,
            "vsock": {
                "guest_cid": guest_cid,
                "uds_path": vsock_uds_path,
                "gateway_channel": f"unix://{vsock_uds_path}",
            },
            "network": {
                "mode": spec.network_mode,
                "allow_lan": bool(spec.allow_lan),
                "allowlist_domains": list(spec.allowlist_domains),
                "interfaces": interfaces,
            },
            "env": guest_env,
            "metadata": {
                "box_id": spec.box_id,
                "name": spec.name,
                "agent_id": spec.agent_id,
                "managed_by": "aios",
                "isolation_level": self.isolation_level,
                "network_mode": spec.network_mode,
                "allow_lan": bool(spec.allow_lan),
                "readonly_rootfs": True,
                "no_docker_socket": True,
                "no_host_secrets": True,
                "pids_limit": spec.pids,
                "disk_mb": disk_mb,
                "ttl_s": spec.ttl_s,
                "labels": dict(spec.labels),
            },
        }

    def build_launch_command(
        self,
        spec: BoxSpec,
        *,
        hypervisor: Optional[str] = None,
        config_path: Optional[str | Path] = None,
    ) -> list[str]:
        """Build the hardened hypervisor CLI argv for ``spec`` (usable offline)."""
        cfg = self.build_vm_config(spec, hypervisor=hypervisor)
        hv = str(cfg["hypervisor"])
        box_dir = self._box_dir(spec.box_id)
        cfg_file = str(config_path) if config_path is not None else str(box_dir / "vm-config.json")
        mc = cfg["machine_config"]
        boot = cfg["boot_source"]
        vsock = cfg["vsock"]
        rootfs = cfg["drives"][0]
        work = cfg["drives"][1]

        if hv == "firecracker":
            return [
                hv,
                "--api-sock",
                str(cfg["api_socket"]),
                "--config-file",
                cfg_file,
                "--seccomp-level",
                "2",
            ]

        if hv == "cloud-hypervisor":
            argv = [
                hv,
                "--api-socket",
                str(cfg["api_socket"]),
                "--kernel",
                str(boot["kernel_image_path"]),
                "--cmdline",
                str(boot["boot_args"]),
                "--cpus",
                f"boot={mc['vcpu_count']}",
                "--memory",
                f"size={mc['mem_size_mib']}M",
                "--disk",
                f"path={rootfs['path_on_host']},readonly=on",
                "--vsock",
                f"cid={vsock['guest_cid']},socket={vsock['uds_path']}",
            ]
            if work["fs_type"] == "ext4":
                argv.extend(["--disk", f"path={work['path_on_host']}"])
            return argv

        # QEMU (qemu-system-x86_64 / qemu-system-aarch64)
        work_volume_path = (
            str(work["path_on_host"])
            if work.get("fs_type") == "ext4"
            else str(box_dir / "work.ext4")
        )
        argv = [
            hv,
            "-enable-kvm",
            "-nographic",
            "-nodefaults",
            "-no-user-config",
            "-smp",
            str(mc["vcpu_count"]),
            "-m",
            f"{mc['mem_size_mib']}M",
            "-kernel",
            str(boot["kernel_image_path"]),
            "-append",
            str(boot["boot_args"]),
            "-drive",
            f"file={rootfs['path_on_host']},format=raw,if=virtio,readonly=on",
            "-drive",
            f"file={work_volume_path},format=raw,if=virtio",
            "-device",
            f"vhost-vsock-pci,guest-cid={vsock['guest_cid']}",
            "-qmp",
            f"unix:{cfg['api_socket']},server,nowait",
        ]
        if cfg["network"]["mode"] == "offline":
            argv.extend(["-net", "none"])
        return argv

    def _require_available(self, operation: str) -> str:
        """Ensure KVM and a supported hypervisor are present; otherwise raise UnavailableError."""
        kvm_ok = self.has_kvm()
        hv = self.detect_hypervisor()
        if kvm_ok and hv is not None:
            return hv

        reasons: list[str] = []
        if not kvm_ok:
            reasons.append(f"KVM device '{self.kvm_device}' is missing or not accessible")
        if hv is None:
            if self._explicit_hypervisor:
                reasons.append(f"configured hypervisor '{self._explicit_hypervisor}' was not found in PATH")
            else:
                reasons.append(
                    f"no supported hypervisor found in PATH ({', '.join(SUPPORTED_HYPERVISORS)})"
                )
        raise UnavailableError(
            f"MicroVM backend unavailable for '{operation}': {'; '.join(reasons)}.",
            details={
                "operation": operation,
                "kvm_available": kvm_ok,
                "kvm_device": str(self.kvm_device),
                "hypervisor": hv,
                "supported_hypervisors": list(SUPPORTED_HYPERVISORS),
            },
        )

    def create(self, spec: BoxSpec) -> dict[str, Any]:
        self._validate_microvm_spec(spec)
        hv = self._require_available("create")
        box_dir = self._box_dir(spec.box_id)
        box_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        (box_dir / "work").mkdir(parents=True, exist_ok=True, mode=0o750)
        cfg = self.build_vm_config(spec, hypervisor=hv)
        cfg_path = box_dir / "vm-config.json"
        cfg_path.write_text(json.dumps(cfg, indent=2, sort_keys=True), encoding="utf-8")
        return {
            "box_id": spec.box_id,
            "backend": self.name,
            "isolation_level": self.isolation_level,
            "hypervisor": hv,
            "status": "created",
            "config_path": str(cfg_path),
            "config": cfg,
        }

    def start(self, box_id: str) -> dict[str, Any]:
        validate_box_id(box_id)
        hv = self._require_available("start")
        raise UnavailableError(
            f"MicroVM live start for '{box_id}' via '{hv}' requires an active guest agent image.",
            details={"box_id": box_id, "hypervisor": hv, "operation": "start"},
        )

    def stop(self, box_id: str) -> dict[str, Any]:
        validate_box_id(box_id)
        hv = self._require_available("stop")
        raise UnavailableError(
            f"MicroVM live stop for '{box_id}' via '{hv}' is not attached to a running VM process.",
            details={"box_id": box_id, "hypervisor": hv, "operation": "stop"},
        )

    def remove(self, box_id: str) -> dict[str, Any]:
        validate_box_id(box_id)
        self._require_available("remove")
        box_dir = self._box_dir(box_id)
        if box_dir.exists():
            shutil.rmtree(box_dir)
        return {
            "box_id": box_id,
            "backend": self.name,
            "isolation_level": self.isolation_level,
            "removed": True,
        }

    def exec(
        self,
        box_id: str,
        argv: list[str],
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        timeout_s: float = 60.0,
    ) -> BoxExecResult:
        validate_box_id(box_id)
        hv = self._require_available("exec")
        raise UnavailableError(
            f"MicroVM guest exec for '{box_id}' via '{hv}' requires a running vsock guest agent.",
            details={"box_id": box_id, "hypervisor": hv, "operation": "exec"},
        )

    def copy_in(self, box_id: str, src_host: str | Path, dst_box: str) -> dict[str, Any]:
        validate_box_id(box_id)
        resolved = validate_mount_source(src_host, home_dir=self.home_dir)
        secret_err = _is_forbidden_secret_path(resolved, home_dir=self.home_dir)
        if secret_err:
            raise PolicyDeniedError(secret_err, details={"source": str(src_host)})
        hv = self._require_available("copy_in")
        raise UnavailableError(
            f"MicroVM copy_in for '{box_id}' via '{hv}' requires a running vsock guest agent.",
            details={"box_id": box_id, "hypervisor": hv, "operation": "copy_in"},
        )

    def copy_out(self, box_id: str, src_box: str, dst_host: str | Path) -> dict[str, Any]:
        validate_box_id(box_id)
        resolved = validate_mount_source(dst_host, home_dir=self.home_dir)
        secret_err = _is_forbidden_secret_path(resolved, home_dir=self.home_dir)
        if secret_err:
            raise PolicyDeniedError(secret_err, details={"destination": str(dst_host)})
        hv = self._require_available("copy_out")
        raise UnavailableError(
            f"MicroVM copy_out for '{box_id}' via '{hv}' requires a running vsock guest agent.",
            details={"box_id": box_id, "hypervisor": hv, "operation": "copy_out"},
        )

    def snapshot(self, box_id: str, snap_id: str, label: str = "") -> BoxSnapshotInfo:
        validate_box_id(box_id)
        hv = self._require_available("snapshot")
        raise UnavailableError(
            f"MicroVM snapshot for '{box_id}' via '{hv}' requires a running VM instance.",
            details={"box_id": box_id, "snap_id": snap_id, "hypervisor": hv, "operation": "snapshot"},
        )

    def restore(self, box_id: str, snap_id: str) -> dict[str, Any]:
        validate_box_id(box_id)
        hv = self._require_available("restore")
        raise UnavailableError(
            f"MicroVM restore for '{box_id}' via '{hv}' requires a running VM hypervisor.",
            details={"box_id": box_id, "snap_id": snap_id, "hypervisor": hv, "operation": "restore"},
        )

    def stats(self, box_id: str) -> BoxStats:
        validate_box_id(box_id)
        hv = self._require_available("stats")
        raise UnavailableError(
            f"MicroVM stats for '{box_id}' via '{hv}' requires a running VM instance.",
            details={"box_id": box_id, "hypervisor": hv, "operation": "stats"},
        )

    def logs(self, box_id: str, tail: int = 100) -> str:
        validate_box_id(box_id)
        self._require_available("logs")
        log_path = self._box_dir(box_id) / "console.log"
        if not log_path.exists():
            return ""
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if tail <= 0:
            return ""
        return "\n".join(lines[-tail:])


_QEMU_SYSTEM_BINARIES: tuple[str, ...] = (
    "qemu-system-x86_64",
    "qemu-system-aarch64",
    "qemu-system-riscv64",
)


def probe_kvm_capabilities(
    home_dir: Optional[str | Path] = None,
    kvm_device: str | Path = "/dev/kvm",
    kernel_image: Optional[str | Path] = None,
    rootfs_image: Optional[str | Path] = None,
    which_fn: Optional[Callable[[str], Optional[str]]] = None,
    access_fn: Optional[Callable[[str | Path, int], bool]] = None,
) -> dict[str, Any]:
    """Probe host KVM, hypervisor binaries, and MicroVM kernel/rootfs asset readiness.

    Safe to call in unprivileged cloud VMs without ``/dev/kvm``; never raises on missing
    devices or binaries. Returns ``status`` in ``{"ok", "warn", "info"}`` with actionable
    recommendations.
    """
    which = which_fn or shutil.which
    access = access_fn or os.access

    kvm_path = Path(kvm_device)
    kvm_exists = kvm_path.exists()
    kvm_readable = bool(kvm_exists and access(kvm_path, os.R_OK))
    kvm_writable = bool(kvm_exists and access(kvm_path, os.W_OK))
    kvm_rw_ready = kvm_exists and kvm_readable and kvm_writable

    firecracker_path = which("firecracker")
    cloud_hypervisor_path = which("cloud-hypervisor")
    qemu_binaries: dict[str, Optional[str]] = {
        name: which(name) for name in _QEMU_SYSTEM_BINARIES
    }
    detected_qemu = [name for name, p in qemu_binaries.items() if p]

    detected_hypervisors: list[str] = []
    for candidate in SUPPORTED_HYPERVISORS:
        if which(candidate):
            detected_hypervisors.append(candidate)
    for qname in detected_qemu:
        if qname not in detected_hypervisors:
            detected_hypervisors.append(qname)

    preferred_hypervisor: Optional[str] = None
    for candidate in SUPPORTED_HYPERVISORS:
        if which(candidate):
            preferred_hypervisor = candidate
            break
    if preferred_hypervisor is None and detected_qemu:
        preferred_hypervisor = detected_qemu[0]

    base_home = (
        Path(home_dir).expanduser().resolve()
        if home_dir is not None
        else (Path.home() / ".aios").expanduser().resolve()
    )
    assets_dir = base_home / "microvm"
    resolved_kernel = (
        Path(kernel_image).expanduser().resolve()
        if kernel_image is not None
        else (assets_dir / "vmlinux")
    )
    resolved_rootfs = (
        Path(rootfs_image).expanduser().resolve()
        if rootfs_image is not None
        else (assets_dir / "rootfs.ext4")
    )
    kernel_ready = resolved_kernel.is_file() and bool(access(resolved_kernel, os.R_OK))
    rootfs_ready = resolved_rootfs.is_file() and bool(access(resolved_rootfs, os.R_OK))
    assets_ready = kernel_ready and rootfs_ready

    recommendations: list[str] = []
    if not kvm_exists:
        recommendations.append(
            f"{kvm_path} is not present (typical in cloud VMs without nested virtualization); "
            "use Docker container backend or run on a KVM-enabled host for MicroVM isolation."
        )
    elif not kvm_rw_ready:
        recommendations.append(
            f"{kvm_path} exists but is not readable/writable by the current user; "
            "add the user to the 'kvm' group (e.g. `sudo usermod -aG kvm $USER`)."
        )

    if preferred_hypervisor is None:
        recommendations.append(
            "Install a supported hypervisor binary: `firecracker`, `cloud-hypervisor`, "
            "or `qemu-system-x86_64` / `qemu-system-aarch64`."
        )

    if not kernel_ready:
        recommendations.append(
            f"Kernel image missing at {resolved_kernel}; place a Firecracker/QEMU-compatible vmlinux kernel there."
        )
    if not rootfs_ready:
        recommendations.append(
            f"Rootfs image missing at {resolved_rootfs}; build or download a rootfs.ext4 image there."
        )

    if kvm_rw_ready and preferred_hypervisor is not None and assets_ready:
        status = "ok"
        summary = f"KVM and {preferred_hypervisor} ready with kernel/rootfs assets."
    elif kvm_exists:
        status = "warn"
        missing_parts: list[str] = []
        if not kvm_rw_ready:
            missing_parts.append("KVM R/W permissions")
        if preferred_hypervisor is None:
            missing_parts.append("hypervisor binary")
        if not assets_ready:
            missing_parts.append("kernel/rootfs images")
        summary = f"KVM device detected, but missing: {', '.join(missing_parts)}."
    else:
        status = "info"
        summary = (
            f"MicroVM acceleration unavailable ({kvm_path} absent); "
            "container/local backends remain operational."
        )

    return {
        "status": status,
        "ready": status == "ok",
        "summary": summary,
        "kvm": {
            "device": str(kvm_path),
            "exists": kvm_exists,
            "readable": kvm_readable,
            "writable": kvm_writable,
            "rw_ready": kvm_rw_ready,
        },
        "hypervisors": {
            "firecracker": firecracker_path,
            "cloud_hypervisor": cloud_hypervisor_path,
            "qemu": qemu_binaries,
            "detected": detected_hypervisors,
            "preferred": preferred_hypervisor,
        },
        "assets": {
            "assets_dir": str(assets_dir),
            "kernel_path": str(resolved_kernel),
            "kernel_ready": kernel_ready,
            "rootfs_path": str(resolved_rootfs),
            "rootfs_ready": rootfs_ready,
            "ready": assets_ready,
        },
        "recommendations": recommendations,
    }

