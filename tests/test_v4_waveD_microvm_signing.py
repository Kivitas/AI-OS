# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import base64
import os
import tempfile
import unittest
from pathlib import Path

from aios.apps.signing import (
    SIGNATURE_ALGORITHM,
    canonical_manifest_bytes,
    compute_key_id,
    generate_signing_keypair,
    sign_manifest,
    verify_manifest_signature,
)
from aios.box.backend import VALID_ISOLATION_LEVELS, BoxSpec, SandboxBackend
from aios.box.microvm_backend import (
    SUPPORTED_HYPERVISORS,
    BoxError,
    MicroVMBackend,
    UnavailableError,
)
from aios.core.errors import PolicyDeniedError, UsageError


class TestMicroVMBackend(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home_dir = Path(self._tmp.name) / "aios_home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.safe_mount = Path(self._tmp.name) / "shared_data"
        self.safe_mount.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_identity_and_subclass(self) -> None:
        backend = MicroVMBackend(
            self.home_dir,
            which_fn=lambda _: None,
            kvm_check_fn=lambda: False,
        )
        self.assertIsInstance(backend, SandboxBackend)
        self.assertEqual(backend.name, "microvm")
        self.assertEqual(backend.isolation_level, "microvm")
        self.assertIn("microvm", VALID_ISOLATION_LEVELS)

    def test_hypervisor_and_kvm_detection(self) -> None:
        # Neither hypervisor nor KVM
        b_none = MicroVMBackend(
            self.home_dir,
            which_fn=lambda _: None,
            kvm_check_fn=lambda: False,
        )
        self.assertFalse(b_none.is_available())
        caps = b_none.capabilities()
        self.assertFalse(caps["available"])
        self.assertFalse(caps["kvm_available"])
        self.assertIsNone(caps["hypervisor"])
        self.assertEqual(caps["isolation_level"], "microvm")

        # Hypervisor present, KVM missing
        b_no_kvm = MicroVMBackend(
            self.home_dir,
            which_fn=lambda name: "/usr/bin/firecracker" if name == "firecracker" else None,
            kvm_check_fn=lambda: False,
        )
        self.assertFalse(b_no_kvm.is_available())
        self.assertEqual(b_no_kvm.detect_hypervisor(), "firecracker")
        self.assertFalse(b_no_kvm.capabilities()["available"])

        # KVM present, hypervisor missing
        b_no_hv = MicroVMBackend(
            self.home_dir,
            which_fn=lambda _: None,
            kvm_check_fn=lambda: True,
        )
        self.assertFalse(b_no_hv.is_available())
        self.assertIsNone(b_no_hv.detect_hypervisor())

        # Both present — Firecracker preferred over QEMU
        b_both = MicroVMBackend(
            self.home_dir,
            which_fn=lambda name: f"/usr/bin/{name}" if name in ("firecracker", "qemu-system-x86_64") else None,
            kvm_check_fn=lambda: True,
        )
        self.assertTrue(b_both.is_available())
        self.assertEqual(b_both.detect_hypervisor(), "firecracker")
        caps_both = b_both.capabilities()
        self.assertTrue(caps_both["available"])
        self.assertTrue(caps_both["kvm_available"])
        self.assertEqual(caps_both["detected_hypervisors"], ["firecracker", "qemu-system-x86_64"])

        # Explicit hypervisor selection
        b_qemu = MicroVMBackend(
            self.home_dir,
            hypervisor="qemu-system-aarch64",
            which_fn=lambda name: f"/usr/bin/{name}" if name == "qemu-system-aarch64" else None,
            kvm_check_fn=lambda: True,
        )
        self.assertTrue(b_qemu.is_available())
        self.assertEqual(b_qemu.detect_hypervisor(), "qemu-system-aarch64")
        self.assertTrue(b_qemu.capabilities()["features"]["virtio_fs"])

        # Unsupported explicit hypervisor rejected
        with self.assertRaises(UsageError):
            MicroVMBackend(self.home_dir, hypervisor="virtualbox")

    def test_build_vm_config_security_invariants(self) -> None:
        backend = MicroVMBackend(
            self.home_dir,
            which_fn=lambda _: None,
            kvm_check_fn=lambda: False,
        )
        spec = BoxSpec(
            box_id="vm-sec-1",
            agent_id="trader",
            cpu=2.5,
            mem_mb=1024,
            disk_mb=4096,
            pids=128,
            network_mode="offline",
            allow_lan=False,
            mounts=[{"source": str(self.safe_mount), "target": "/data", "read_only": True}],
            env={"APP_MODE": "sandbox"},
            home_dir=str(self.home_dir),
        )

        # Ensure host secret env var is NOT leaked into guest config
        prev = os.environ.get("TEST_HOST_SECRET_TOKEN")
        os.environ["TEST_HOST_SECRET_TOKEN"] = "super-secret-host-value"
        try:
            cfg = backend.build_vm_config(spec, hypervisor="firecracker")
        finally:
            if prev is None:
                os.environ.pop("TEST_HOST_SECRET_TOKEN", None)
            else:
                os.environ["TEST_HOST_SECRET_TOKEN"] = prev

        # vCPU / RAM limits
        self.assertEqual(cfg["machine_config"]["vcpu_count"], 3)
        self.assertEqual(cfg["machine_config"]["mem_size_mib"], 1024)
        self.assertFalse(cfg["machine_config"]["smt"])

        # Read-only rootfs
        drives = {d["drive_id"]: d for d in cfg["drives"]}
        self.assertTrue(drives["rootfs"]["is_root_device"])
        self.assertTrue(drives["rootfs"]["is_read_only"])
        self.assertIn("root=/dev/vda ro", cfg["boot_source"]["boot_args"])

        # Dedicated writable /work volume
        self.assertEqual(drives["work"]["mount_point"], "/work")
        self.assertFalse(drives["work"]["is_root_device"])
        self.assertFalse(drives["work"]["is_read_only"])
        self.assertEqual(drives["work"]["fs_type"], "ext4")
        self.assertEqual(drives["work"]["size_mb"], 4096)

        # vsock / Unix-socket gateway channel
        self.assertGreaterEqual(cfg["vsock"]["guest_cid"], 3)
        self.assertTrue(cfg["vsock"]["uds_path"].endswith("vsock.sock"))
        self.assertTrue(cfg["vsock"]["gateway_channel"].startswith("unix://"))

        # Hardened metadata & allow_lan=False
        meta = cfg["metadata"]
        self.assertEqual(meta["isolation_level"], "microvm")
        self.assertFalse(meta["allow_lan"])
        self.assertTrue(meta["readonly_rootfs"])
        self.assertTrue(meta["no_docker_socket"])
        self.assertTrue(meta["no_host_secrets"])

        # Offline network mode -> zero interfaces
        self.assertEqual(cfg["network"]["mode"], "offline")
        self.assertFalse(cfg["network"]["allow_lan"])
        self.assertEqual(cfg["network"]["interfaces"], [])

        # No host secret env leaked
        self.assertNotIn("TEST_HOST_SECRET_TOKEN", cfg["env"])
        self.assertEqual(cfg["env"]["APP_MODE"], "sandbox")
        self.assertEqual(cfg["env"]["AIOS_BOX_ISOLATION"], "microvm")

    def test_build_vm_config_qemu_and_launch_commands(self) -> None:
        backend = MicroVMBackend(
            self.home_dir,
            which_fn=lambda _: None,
            kvm_check_fn=lambda: False,
        )
        spec = BoxSpec(
            box_id="vm-qemu-1",
            cpu=2.0,
            mem_mb=512,
            network_mode="offline",
            home_dir=str(self.home_dir),
        )
        cfg_qemu = backend.build_vm_config(spec, hypervisor="qemu-system-x86_64")
        drives = {d["drive_id"]: d for d in cfg_qemu["drives"]}
        self.assertEqual(drives["work"]["fs_type"], "virtio-fs")

        for hv in SUPPORTED_HYPERVISORS:
            argv = backend.build_launch_command(spec, hypervisor=hv)
            self.assertEqual(argv[0], hv)
            if hv == "firecracker":
                self.assertIn("--seccomp-level", argv)
                self.assertIn("--config-file", argv)
            elif hv == "cloud-hypervisor":
                self.assertIn("--vsock", argv)
                self.assertTrue(any("readonly=on" in arg for arg in argv))
            else:
                self.assertIn("-enable-kvm", argv)
                self.assertIn("-net", argv)
                self.assertIn("none", argv)
                self.assertTrue(any("readonly=on" in arg for arg in argv))
                self.assertTrue(any("vhost-vsock-pci" in arg for arg in argv))
                # QEMU work drive must reference work.ext4 image path, not raw directory
                work_drive_args = [
                    arg for arg in argv if arg.startswith("file=") and "readonly=on" not in arg
                ]
                self.assertEqual(len(work_drive_args), 1)
                self.assertIn("work.ext4,format=raw,if=virtio", work_drive_args[0])

    def test_forbidden_mounts_and_host_secrets_rejected(self) -> None:
        backend = MicroVMBackend(
            self.home_dir,
            which_fn=lambda _: None,
            kvm_check_fn=lambda: False,
        )

        # Docker socket rejected
        with self.assertRaises(PolicyDeniedError):
            BoxSpec(
                box_id="vm-bad-docker",
                mounts=[{"source": "/var/run/docker.sock", "target": "/sock", "read_only": True}],
                home_dir=str(self.home_dir),
            )

        # AIOS home_dir rejected
        with self.assertRaises(PolicyDeniedError):
            BoxSpec(
                box_id="vm-bad-home",
                mounts=[{"source": str(self.home_dir), "target": "/aios", "read_only": True}],
                home_dir=str(self.home_dir),
            )

        # Host secret directory (~/.ssh) rejected by MicroVMBackend
        ssh_dir = Path.home() / ".ssh"
        spec_ssh = BoxSpec(
            box_id="vm-bad-ssh",
            mounts=[{"source": str(ssh_dir), "target": "/keys", "read_only": True}],
            home_dir=str(self.home_dir),
        )
        with self.assertRaises(PolicyDeniedError):
            backend.build_vm_config(spec_ssh)

        # Host secret directory (~/.aws) rejected in brain_mount
        aws_dir = Path.home() / ".aws"
        spec_aws = BoxSpec(
            box_id="vm-bad-aws",
            brain_mount=str(aws_dir),
            home_dir=str(self.home_dir),
        )
        with self.assertRaises(PolicyDeniedError):
            backend.build_vm_config(spec_aws)

        # Ancestor of forbidden absolute secret path (/root exposes /root/.ssh) rejected
        spec_root = BoxSpec(
            box_id="vm-bad-root",
            mounts=[{"source": "/root", "target": "/hostroot", "read_only": True}],
            home_dir=str(self.home_dir),
        )
        with self.assertRaises(PolicyDeniedError):
            backend.build_vm_config(spec_root)

    def test_lifecycle_methods_raise_unavailable_when_kvm_missing(self) -> None:
        backend = MicroVMBackend(
            self.home_dir,
            which_fn=lambda _: None,
            kvm_check_fn=lambda: False,
        )
        spec = BoxSpec(box_id="vm-unavail", home_dir=str(self.home_dir))

        calls = [
            lambda: backend.create(spec),
            lambda: backend.start("vm-unavail"),
            lambda: backend.stop("vm-unavail"),
            lambda: backend.remove("vm-unavail"),
            lambda: backend.exec("vm-unavail", ["echo", "hi"]),
            lambda: backend.copy_in("vm-unavail", self.safe_mount, "/work/data"),
            lambda: backend.copy_out("vm-unavail", "/work/data", self.safe_mount),
            lambda: backend.snapshot("vm-unavail", "snap-1"),
            lambda: backend.restore("vm-unavail", "snap-1"),
            lambda: backend.stats("vm-unavail"),
            lambda: backend.logs("vm-unavail"),
        ]
        for fn in calls:
            with self.assertRaises(UnavailableError) as ctx:
                fn()
            self.assertIsInstance(ctx.exception, BoxError)
            self.assertIn("MicroVM backend unavailable", str(ctx.exception))


class TestAppManifestSigning(unittest.TestCase):
    def _sample_manifest(self) -> dict:
        return {
            "name": "ripgrep",
            "version": "1.2.0",
            "description": "Fast regex search tool",
            "installer": "apt",
            "packages": ["ripgrep"],
            "commands": {
                "search": {
                    "argv": ["rg", "--json"],
                    "description": "Search workspace files",
                }
            },
        }

    def test_keypair_generation_and_canonical_bytes(self) -> None:
        priv_pem, pub_pem, key_id = generate_signing_keypair()
        self.assertIn("BEGIN PRIVATE KEY", priv_pem)
        self.assertIn("BEGIN PUBLIC KEY", pub_pem)
        self.assertTrue(key_id.startswith("ed25519:"))
        self.assertEqual(key_id, compute_key_id(pub_pem))

        # Canonical bytes are deterministic regardless of dict key order and ignore signature
        m1 = {"b": 2, "a": {"y": 1, "x": 0}, "signature": {"alg": "Ed25519", "key_id": "x", "sig_b64": "abc"}}
        m2 = {"a": {"x": 0, "y": 1}, "b": 2}
        self.assertEqual(canonical_manifest_bytes(m1), canonical_manifest_bytes(m2))

    def test_sign_and_verify_valid_manifest(self) -> None:
        priv_pem, pub_pem, key_id = generate_signing_keypair()
        manifest = self._sample_manifest()

        signed = sign_manifest(manifest, priv_pem)
        # Original dict is not mutated
        self.assertNotIn("signature", manifest)
        self.assertIn("signature", signed)
        self.assertEqual(signed["signature"]["alg"], SIGNATURE_ALGORITHM)
        self.assertEqual(signed["signature"]["key_id"], key_id)

        # Verify with list of trusted PEMs
        valid, reason, verified_kid = verify_manifest_signature(signed, [pub_pem])
        self.assertTrue(valid, reason)
        self.assertEqual(reason, "ok")
        self.assertEqual(verified_kid, key_id)

        # Verify with dict mapping of trusted PEMs
        valid_map, reason_map, verified_kid_map = verify_manifest_signature(signed, {key_id: pub_pem})
        self.assertTrue(valid_map, reason_map)
        self.assertEqual(verified_kid_map, key_id)

    def test_tampered_manifest_fails_verification(self) -> None:
        priv_pem, pub_pem, key_id = generate_signing_keypair()
        signed = sign_manifest(self._sample_manifest(), priv_pem)

        # Tamper top-level field
        tampered_ver = dict(signed)
        tampered_ver["version"] = "1.2.1-evil"
        valid, reason, kid = verify_manifest_signature(tampered_ver, [pub_pem])
        self.assertFalse(valid)
        self.assertEqual(kid, key_id)
        self.assertIn("failed", reason.lower())

        # Tamper nested field
        tampered_cmd = sign_manifest(self._sample_manifest(), priv_pem)
        tampered_cmd["commands"]["search"]["argv"].append("--follow")
        valid_nested, _, _ = verify_manifest_signature(tampered_cmd, [pub_pem])
        self.assertFalse(valid_nested)

    def test_untrusted_key_fails_verification(self) -> None:
        priv_a, pub_a, kid_a = generate_signing_keypair()
        _, pub_b, _ = generate_signing_keypair()

        signed_by_a = sign_manifest(self._sample_manifest(), priv_a)

        # Trust only key B -> must reject key A
        valid, reason, kid = verify_manifest_signature(signed_by_a, [pub_b])
        self.assertFalse(valid)
        self.assertEqual(kid, kid_a)
        self.assertIn("not trusted", reason.lower())

        # Empty trusted key set -> must reject
        valid_empty, _, _ = verify_manifest_signature(signed_by_a, [])
        self.assertFalse(valid_empty)

    def test_malformed_signature_blocks_rejected(self) -> None:
        _, pub_pem, key_id = generate_signing_keypair()
        manifest = self._sample_manifest()

        # Missing signature
        valid, _, kid = verify_manifest_signature(manifest, [pub_pem])
        self.assertFalse(valid)
        self.assertIsNone(kid)

        # Wrong algorithm
        bad_alg = dict(manifest)
        bad_alg["signature"] = {
            "alg": "RS256",
            "key_id": key_id,
            "sig_b64": base64.b64encode(b"\x00" * 64).decode("ascii"),
        }
        valid, reason, _ = verify_manifest_signature(bad_alg, [pub_pem])
        self.assertFalse(valid)
        self.assertIn("unsupported signature algorithm", reason.lower())

        # Corrupted base64
        bad_b64 = dict(manifest)
        bad_b64["signature"] = {
            "alg": "Ed25519",
            "key_id": key_id,
            "sig_b64": "!!!not-base64!!!",
        }
        valid, reason, _ = verify_manifest_signature(bad_b64, [pub_pem])
        self.assertFalse(valid)
        self.assertIn("base64", reason.lower())

        # Wrong byte length
        bad_len = dict(manifest)
        bad_len["signature"] = {
            "alg": "Ed25519",
            "key_id": key_id,
            "sig_b64": base64.b64encode(b"short").decode("ascii"),
        }
        valid, reason, _ = verify_manifest_signature(bad_len, [pub_pem])
        self.assertFalse(valid)
        self.assertIn("length", reason.lower())

    def test_mapping_key_pinning_mismatch_rejected(self) -> None:
        priv_a, pub_a, kid_a = generate_signing_keypair()
        _, _, kid_b = generate_signing_keypair()
        signed = sign_manifest(self._sample_manifest(), priv_a)

        # Mismatched mapping key (pinned to wrong key_id) must be rejected
        valid_wrong_id, _, _ = verify_manifest_signature(signed, {"ed25519:0000000000000000": pub_a})
        self.assertFalse(valid_wrong_id)

        valid_swapped, _, _ = verify_manifest_signature(signed, {kid_b: pub_a})
        self.assertFalse(valid_swapped)

        # Correctly pinned mapping key succeeds
        valid_ok, reason_ok, verified_kid = verify_manifest_signature(signed, {kid_a: pub_a})
        self.assertTrue(valid_ok, reason_ok)
        self.assertEqual(verified_kid, kid_a)

    def test_bare_str_and_bytes_trusted_pems_rejected(self) -> None:
        priv_pem, pub_pem, _ = generate_signing_keypair()
        signed = sign_manifest(self._sample_manifest(), priv_pem)

        with self.assertRaises(TypeError):
            verify_manifest_signature(signed, pub_pem)  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            verify_manifest_signature(signed, pub_pem.encode("utf-8"))  # type: ignore[arg-type]

    def test_canonical_manifest_bytes_rejects_nan_and_infinity(self) -> None:
        manifest_nan = self._sample_manifest()
        manifest_nan["score"] = float("nan")
        with self.assertRaises(UsageError):
            canonical_manifest_bytes(manifest_nan)

        manifest_inf = self._sample_manifest()
        manifest_inf["score"] = float("inf")
        with self.assertRaises(UsageError):
            canonical_manifest_bytes(manifest_inf)


if __name__ == "__main__":
    unittest.main()
