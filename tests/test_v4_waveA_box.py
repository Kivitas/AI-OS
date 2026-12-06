# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from click.testing import CliRunner

from aios.box import (
    BoxManager,
    BoxSpec,
    ContainerBackend,
    LocalFallbackBackend,
    ensure_box_schema,
    register_box_commands,
)
from aios.box.local_backend import _safe_extract_tarball
from aios.cli.box_cmd import box_group
from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.kernel.bus import EventBus
from aios.kernel.policy import AgentPolicy, PolicyEngine
from aios.kernel.registry import CommandRegistry
from aios.store.sqlite_store import SQLiteStore


class _FakeCompleted:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class TestBoxSchemaAndSpec(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.store = SQLiteStore(self.cfg.db_path)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_ensure_box_schema_creates_tables_idempotently(self) -> None:
        with self.store.transaction(immediate=True) as conn:
            ensure_box_schema(conn)
            ensure_box_schema(conn)  # idempotent second call

        rows = self.store.fetchall(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
        tables = {str(r["name"]) for r in rows}
        for expected in ("boxes", "box_snapshots", "box_apps", "box_egress_log"):
            self.assertIn(expected, tables)

    def test_box_spec_defaults_and_invariants(self) -> None:
        spec = BoxSpec(box_id="box-alpha")
        self.assertEqual(spec.network_mode, "open")
        self.assertFalse(spec.allow_lan)
        self.assertEqual(spec.workdir, "/work")

        for mode in ("open", "logged", "allowlist", "offline"):
            s = BoxSpec(box_id=f"box-{mode}", network_mode=mode)
            self.assertEqual(s.network_mode, mode)

        with self.assertRaises(UsageError):
            BoxSpec(box_id="bad-net", network_mode="bridge")

        with self.assertRaises(UsageError):
            BoxSpec(box_id="../escape")

        with self.assertRaises(UsageError):
            BoxSpec(box_id="low-mem", mem_mb=16)

        with self.assertRaises(UsageError):
            BoxSpec(box_id="low-pids", pids=4)

    def test_forbidden_host_mounts_rejected(self) -> None:
        forbidden_sources = [
            str(Path.home() / ".aios"),
            str(Path.home() / ".aios" / "vault.json"),
            str(self.home),
            str(self.home / "aios.db"),
            str(self.home.parent),  # ancestor exposing home_dir
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/run/podman",
            "/run/podman/podman.sock",
            "/var/run/podman",
        ]
        for src in forbidden_sources:
            with self.subTest(src=src):
                with self.assertRaises(PolicyDeniedError):
                    BoxSpec(
                        box_id="bad-mount",
                        mounts=[f"{src}:/mnt/host:ro"],
                        home_dir=str(self.home),
                    )

        # Safe mount outside ~/.aios and home_dir succeeds.
        safe_dir = Path(tempfile.mkdtemp())
        try:
            spec = BoxSpec(
                box_id="good-mount",
                mounts=[f"{safe_dir}:/mnt/data:ro"],
                home_dir=str(self.home),
            )
            self.assertEqual(len(spec.mounts), 1)
            self.assertTrue(spec.mounts[0]["read_only"])
        finally:
            safe_dir.rmdir()


class TestLocalFallbackBackend(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.backend = LocalFallbackBackend(self.home)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_full_lifecycle_and_snapshot_restore_roundtrip(self) -> None:
        self.assertEqual(self.backend.name, "local")
        self.assertEqual(self.backend.isolation_level, "weak_local")
        self.assertTrue(self.backend.is_available())

        spec = BoxSpec(box_id="dev1", home_dir=str(self.home))
        created = self.backend.create(spec)
        self.assertEqual(created["status"], "created")
        self.assertEqual(created["isolation_level"], "weak_local")

        # Exec before start fails.
        with self.assertRaises(ConflictError):
            self.backend.exec("dev1", [sys.executable, "-c", "print(1)"])

        started = self.backend.start("dev1")
        self.assertEqual(started["status"], "running")

        # Exec creates file inside /work.
        res = self.backend.exec(
            "dev1",
            [sys.executable, "-c", "open('hello.txt', 'w').write('v1'); print('ok')"],
        )
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout.strip(), "ok")

        # copy_in and copy_out.
        host_src = Path(tempfile.mkdtemp()) / "in.txt"
        host_dst = Path(tempfile.mkdtemp()) / "out.txt"
        try:
            host_src.write_text("from-host", encoding="utf-8")
            self.backend.copy_in("dev1", host_src, "copied.txt")
            self.backend.copy_out("dev1", "copied.txt", host_dst)
            self.assertEqual(host_dst.read_text(encoding="utf-8"), "from-host")
        finally:
            host_src.unlink(missing_ok=True)
            host_src.parent.rmdir()
            host_dst.unlink(missing_ok=True)
            host_dst.parent.rmdir()

        # Snapshot -> mutate -> restore roundtrip.
        snap = self.backend.snapshot("dev1", "snap-v1", label="before mutation")
        self.assertEqual(snap.snap_id, "snap-v1")
        self.assertGreater(snap.size_bytes, 0)

        mut = self.backend.exec(
            "dev1",
            [
                sys.executable,
                "-c",
                "open('hello.txt', 'w').write('v2-mutated'); open('extra.txt', 'w').write('junk')",
            ],
        )
        self.assertEqual(mut.exit_code, 0)

        restored = self.backend.restore("dev1", "snap-v1")
        self.assertTrue(restored["restored"])

        check = self.backend.exec(
            "dev1",
            [
                sys.executable,
                "-c",
                "import os; print(open('hello.txt').read(), os.path.exists('extra.txt'))",
            ],
        )
        self.assertEqual(check.exit_code, 0)
        self.assertEqual(check.stdout.strip(), "v1 False")

        # Stats & logs.
        st = self.backend.stats("dev1")
        self.assertEqual(st.status, "running")
        self.assertEqual(st.isolation_level, "weak_local")
        self.assertGreater(st.disk_usage_mb, 0.0)

        logs = self.backend.logs("dev1", tail=50)
        self.assertIn("started box 'dev1'", logs)
        self.assertIn("restored snapshot 'snap-v1'", logs)

        # Stop & remove.
        stopped = self.backend.stop("dev1")
        self.assertEqual(stopped["status"], "stopped")
        removed = self.backend.remove("dev1")
        self.assertTrue(removed["removed"])

        with self.assertRaises(NotFoundError):
            self.backend.stats("dev1")

    def test_env_scrubbing_and_cwd_confinement(self) -> None:
        spec = BoxSpec(box_id="sec1", home_dir=str(self.home))
        self.backend.create(spec)
        self.backend.start("sec1")

        # Secret host env var must not leak into box exec.
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-super-secret-value-123456"}):
            res = self.backend.exec(
                "sec1",
                [sys.executable, "-c", "import os; print(os.environ.get('OPENAI_API_KEY', 'MISSING'))"],
            )
            self.assertEqual(res.exit_code, 0)
            self.assertEqual(res.stdout.strip(), "MISSING")

        # Escaping /work via cwd is rejected.
        with self.assertRaises(PolicyDeniedError):
            self.backend.exec("sec1", [sys.executable, "-c", "print(1)"], cwd="/etc")

        with self.assertRaises(PolicyDeniedError):
            self.backend.exec("sec1", [sys.executable, "-c", "print(1)"], cwd="../../..")


class TestBoxManagerTenantAuditEvents(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.store = SQLiteStore(self.cfg.db_path)
        self.policy = PolicyEngine(self.store)
        self.bus = EventBus(self.store)
        self.local_be = LocalFallbackBackend(self.home)
        self.mgr = BoxManager(
            config=self.cfg,
            store=self.store,
            policy=self.policy,
            bus=self.bus,
            backends={"local": self.local_be},
            default_backend="local",
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_manager_lifecycle_events_audit_and_snapshot_restore(self) -> None:
        box = self.mgr.create_box(box_id="proj1", caller_agent="root")
        self.assertEqual(box["status"], "created")
        self.assertFalse(box["allow_lan"])
        self.assertEqual(box["network_mode"], "open")

        self.mgr.start_box("proj1", caller_agent="root")
        exec_res = self.mgr.exec_in_box(
            "proj1",
            [sys.executable, "-c", "open('data.txt', 'w').write('alpha'); print('wrote')"],
            caller_agent="root",
        )
        self.assertEqual(exec_res["exit_code"], 0)

        snap = self.mgr.snapshot_box("proj1", label="checkpoint-1", caller_agent="root")
        self.mgr.exec_in_box(
            "proj1",
            [sys.executable, "-c", "open('data.txt', 'w').write('beta')"],
            caller_agent="root",
        )
        self.mgr.restore_box("proj1", snap["snap_id"], caller_agent="root")

        verify = self.mgr.exec_in_box(
            "proj1",
            [sys.executable, "-c", "print(open('data.txt').read())"],
            caller_agent="root",
        )
        self.assertEqual(verify["stdout"].strip(), "alpha")

        snaps = self.mgr.list_snapshots("proj1", caller_agent="root")
        self.assertEqual(len(snaps), 1)
        self.assertEqual(snaps[0]["label"], "checkpoint-1")

        self.mgr.stop_box("proj1", caller_agent="root")

        # Verify event bus topics emitted.
        events = self.bus.history(topic="box.*", limit=50)
        topics = [ev.topic for ev in events]
        for expected_topic in ("box.created", "box.started", "box.snapshot", "box.restored", "box.stopped"):
            self.assertIn(expected_topic, topics)

        # Verify audit log recorded and hash chain valid.
        audit_entries = self.policy.list_audit(limit=50)
        commands = {e["command"] for e in audit_entries}
        for cmd in ("box.create", "box.start", "box.exec", "box.snapshot", "box.restore", "box.stop"):
            self.assertIn(cmd, commands)
        chain = self.policy.verify_audit_chain()
        self.assertTrue(chain["valid"])

    def test_tenant_isolation(self) -> None:
        # Agent A creates its own box.
        box_a = self.mgr.create_box(box_id="box-a", caller_agent="agent-a", start=True)
        self.assertEqual(box_a["agent_id"], "agent-a")
        self.assertEqual(box_a["owner_agent_id"], "agent-a")

        # Agent A cannot create a box assigned to Agent B.
        with self.assertRaises(PolicyDeniedError):
            self.mgr.create_box(box_id="box-spoof", agent_id="agent-b", caller_agent="agent-a")

        # Agent B cannot inspect, exec, snapshot, stop, stats, logs, or rm Agent A's box.
        with self.assertRaises(PolicyDeniedError):
            self.mgr.inspect_box("box-a", caller_agent="agent-b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.exec_in_box("box-a", [sys.executable, "-c", "print(1)"], caller_agent="agent-b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.snapshot_box("box-a", caller_agent="agent-b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.stop_box("box-a", caller_agent="agent-b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.box_stats("box-a", caller_agent="agent-b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.box_logs("box-a", caller_agent="agent-b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.remove_box("box-a", force=True, caller_agent="agent-b")

        # Agent B sees 0 boxes in ls; Agent A sees 1; root sees 1.
        self.assertEqual(len(self.mgr.list_boxes(caller_agent="agent-b")), 0)
        self.assertEqual(len(self.mgr.list_boxes(caller_agent="agent-a")), 1)
        self.assertEqual(len(self.mgr.list_boxes(caller_agent="root")), 1)

        # Agent B cannot pass agent_id filter for Agent A.
        with self.assertRaises(PolicyDeniedError):
            self.mgr.list_boxes(agent_id="agent-a", caller_agent="agent-b")

    def test_ensure_default_box_idempotent(self) -> None:
        b1 = self.mgr.ensure_default_box("worker-1")
        self.assertEqual(b1["box_id"], "default-worker-1")
        self.assertEqual(b1["status"], "running")
        self.assertFalse(b1["allow_lan"])

        # Second call returns same running box without error.
        b2 = self.mgr.ensure_default_box("worker-1")
        self.assertEqual(b2["box_id"], b1["box_id"])
        self.assertEqual(b2["status"], "running")

    def test_register_commands_and_cli_group(self) -> None:
        reg = CommandRegistry()
        self.mgr.register_commands(reg)

        expected_cmds = {
            "box.create",
            "box.start",
            "box.stop",
            "box.rm",
            "box.ls",
            "box.inspect",
            "box.exec",
            "box.snapshot",
            "box.restore",
            "box.snapshots",
            "box.stats",
            "box.logs",
            "box.backends",
        }
        registered = {s.name for s in reg.list_specs(prefix="box.")}
        self.assertEqual(registered, expected_cmds)

        # Also test standalone register_box_commands.
        reg2 = CommandRegistry()
        register_box_commands(reg2)
        self.assertEqual({s.name for s in reg2.list_specs(prefix="box.")}, expected_cmds)

        # Verify Click CLI group exposes all 13 subcommands.
        expected_cli = {
            "create",
            "start",
            "stop",
            "rm",
            "ls",
            "inspect",
            "exec",
            "snapshot",
            "restore",
            "snapshots",
            "stats",
            "logs",
            "backends",
        }
        self.assertEqual(set(box_group.commands.keys()), expected_cli)


class TestContainerBackendMocked(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.brain = Path(self._tmp.name) / "brain_data"
        self.brain.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_podman_preferred_and_hardened_create_flags(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(argv: list[str], **_kwargs: Any) -> _FakeCompleted:
            calls.append(list(argv))
            if argv[:2] == ["podman", "info"]:
                return _FakeCompleted(0, "podman ok\n")
            if argv[:2] == ["podman", "create"]:
                return _FakeCompleted(0, "cid_12345\n")
            if argv[:2] == ["podman", "start"]:
                return _FakeCompleted(0, "aios-box-cbox1\n")
            if argv[:2] == ["podman", "exec"]:
                return _FakeCompleted(0, "hello-from-container\n")
            if argv[:2] == ["podman", "commit"]:
                return _FakeCompleted(0, "img_snap_1\n")
            if argv[:2] == ["podman", "stats"]:
                return _FakeCompleted(
                    0,
                    json.dumps({"CPUPerc": "12.5%", "MemUsage": "128MiB / 2GiB", "PIDs": "7"}) + "\n",
                )
            if argv[:2] == ["podman", "logs"]:
                return _FakeCompleted(0, "line1\nline2\n")
            if argv[:2] == ["podman", "ps"]:
                return _FakeCompleted(0, "orphan_1\tghost-box\texited\nkeep_1\tcbox1\trunning\n")
            if argv[:2] == ["podman", "rm"]:
                return _FakeCompleted(0, "removed\n")
            if argv[:2] == ["podman", "stop"]:
                return _FakeCompleted(0, "stopped\n")
            return _FakeCompleted(0, "")

        be = ContainerBackend(self.home, runner=fake_runner)  # type: ignore[arg-type]
        self.assertTrue(be.is_available())
        self.assertEqual(be.name, "podman")
        self.assertEqual(be.isolation_level, "container")

        spec = BoxSpec(
            box_id="cbox1",
            agent_id="agent-1",
            network_mode="offline",
            allow_lan=False,
            cpu=1.5,
            mem_mb=1024,
            pids=128,
            brain_mount=str(self.brain),
            home_dir=str(self.home),
        )
        created = be.create(spec)
        self.assertEqual(created["container_id"], "cid_12345")

        create_cmd = [c for c in calls if len(c) >= 2 and c[1] == "create"][0]
        self.assertEqual(create_cmd[0], "podman")
        self.assertIn("--cap-drop=ALL", create_cmd)
        self.assertIn("--security-opt=no-new-privileges", create_cmd)
        self.assertIn("--pids-limit", create_cmd)
        self.assertEqual(create_cmd[create_cmd.index("--pids-limit") + 1], "128")
        self.assertIn("--memory", create_cmd)
        self.assertEqual(create_cmd[create_cmd.index("--memory") + 1], "1024m")
        self.assertIn("--cpus", create_cmd)
        self.assertEqual(create_cmd[create_cmd.index("--cpus") + 1], "1.5")
        self.assertIn("aios.box_id=cbox1", create_cmd)
        self.assertIn("aios.managed=true", create_cmd)
        self.assertIn("--network", create_cmd)
        self.assertEqual(create_cmd[create_cmd.index("--network") + 1], "none")

        # Persistent /work mount and read-only /brain mount present.
        expected_work = f"{(self.home / 'boxes' / 'cbox1' / 'work').resolve()}:/work:rw"
        expected_brain = f"{self.brain.resolve()}:/brain:ro"
        self.assertIn(expected_work, create_cmd)
        self.assertIn(expected_brain, create_cmd)

        # Security invariants: NEVER privileged, NEVER docker.sock, NEVER ~/.aios.
        joined = " ".join(create_cmd)
        self.assertNotIn("--privileged", joined)
        self.assertNotIn("docker.sock", joined)
        self.assertNotIn(f"{self.home.resolve()}:", joined)
        self.assertNotIn(f"{(Path.home() / '.aios').resolve()}:", joined)

        # Exercise start, exec, snapshot, stats, logs, cleanup_orphans, stop, remove.
        be.start("cbox1")
        ex = be.exec("cbox1", ["echo", "hi"], cwd="/work")
        self.assertEqual(ex.exit_code, 0)
        self.assertIn("hello-from-container", ex.stdout)

        snap = be.snapshot("cbox1", "s1", label="test")
        self.assertEqual(snap.image_ref, "aios-snap-cbox1:s1")
        self.assertTrue(Path(snap.archive_path).exists())

        st = be.stats("cbox1")
        self.assertAlmostEqual(st.cpu_percent, 12.5)
        self.assertAlmostEqual(st.mem_usage_mb, 128.0)
        self.assertEqual(st.pids, 7)

        logs = be.logs("cbox1", tail=10)
        self.assertIn("line1", logs)

        removed_orphans = be.cleanup_orphans(known_box_ids={"cbox1"})
        self.assertEqual(removed_orphans, ["orphan_1"])

        be.stop("cbox1")
        be.remove("cbox1")

    def test_docker_fallback_when_podman_unavailable(self) -> None:
        def fake_runner(argv: list[str], **_kwargs: Any) -> _FakeCompleted:
            if argv[:2] == ["podman", "info"]:
                return _FakeCompleted(1, "", "podman not available")
            if argv[:2] == ["docker", "info"]:
                return _FakeCompleted(0, "docker ok\n")
            return _FakeCompleted(0, "")

        be = ContainerBackend(self.home, runner=fake_runner)  # type: ignore[arg-type]
        self.assertTrue(be.is_available())
        self.assertEqual(be.name, "docker")

    def test_dockerfile_exists_and_has_agent_user(self) -> None:
        df = Path("/home/antigravity/aios/aios/box/Dockerfile.aios-box")
        self.assertTrue(df.exists())
        text = df.read_text(encoding="utf-8")
        self.assertIn("USER agent", text)
        self.assertIn("WORKDIR /work", text)
        for pkg in ("git", "build-essential", "python3", "nodejs", "npm", "ripgrep", "jq", "tmux", "curl"):
            self.assertIn(pkg, text)


class TestBoxSecurityRegressions(unittest.TestCase):
    """Regression tests for Wave A Box Runtime audit findings (#1, #4, #5, #13, #15, #17)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.store = SQLiteStore(self.cfg.db_path)
        self.policy = PolicyEngine(self.store)
        self.bus = EventBus(self.store)
        self.local_be = LocalFallbackBackend(self.home)
        self.mgr = BoxManager(
            config=self.cfg,
            store=self.store,
            policy=self.policy,
            bus=self.bus,
            backends={"local": self.local_be},
            default_backend="local",
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_ancestor_and_system_runtime_mounts_rejected(self) -> None:
        forbidden_paths = [
            "/run",
            "/var/run",
            "/var",
            "/",
            "/etc",
            "/etc/passwd",
            "/run/user",
            "/run/user/1000/podman",
            "/proc",
            "/sys",
            "/dev",
        ]
        for path in forbidden_paths:
            with self.subTest(path=path):
                with self.assertRaises(PolicyDeniedError):
                    BoxSpec(
                        box_id="bad-ancestor",
                        mounts=[f"{path}:/mnt/host:ro"],
                        home_dir=str(self.home),
                    )

        # Also verify XDG_RUNTIME_DIR/podman and its ancestor XDG_RUNTIME_DIR are blocked.
        xdg_dir = Path(self._tmp.name) / "custom_xdg"
        (xdg_dir / "podman").mkdir(parents=True, exist_ok=True)
        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(xdg_dir)}):
            for path in (str(xdg_dir / "podman"), str(xdg_dir)):
                with self.subTest(xdg_path=path):
                    with self.assertRaises(PolicyDeniedError):
                        BoxSpec(
                            box_id="bad-xdg",
                            mounts=[f"{path}:/mnt/xdg:ro"],
                            home_dir=str(self.home),
                        )

    def test_non_root_mount_and_brain_mount_policy_enforcement(self) -> None:
        outside_dir = Path(tempfile.mkdtemp())
        ws_dir = Path(tempfile.mkdtemp())
        inside_dir = ws_dir / "project"
        inside_dir.mkdir(parents=True, exist_ok=True)
        try:
            # Non-root agent without workspace_dir cannot mount host dirs or brain_mount.
            with self.assertRaises(PolicyDeniedError):
                self.mgr.create_box(
                    box_id="nr-deny-mount",
                    mounts=[f"{outside_dir}:/mnt/data:ro"],
                    caller_agent="agent-x",
                )
            with self.assertRaises(PolicyDeniedError):
                self.mgr.create_box(
                    box_id="nr-deny-brain",
                    brain_mount=str(outside_dir),
                    caller_agent="agent-x",
                )

            # Configure workspace_dir for agent-x.
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    "INSERT INTO agents (agent_id, name, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    ("agent-x", "Agent X", "worker", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
                )
            self.policy.set_policy(
                AgentPolicy(agent_id="agent-x", workspace_dir=str(ws_dir))
            )

            # Outside workspace_dir is still rejected.
            with self.assertRaises(PolicyDeniedError):
                self.mgr.create_box(
                    box_id="nr-outside-ws",
                    mounts=[f"{outside_dir}:/mnt/out:ro"],
                    caller_agent="agent-x",
                )

            # Inside workspace_dir is allowed.
            box = self.mgr.create_box(
                box_id="nr-inside-ws",
                mounts=[f"{inside_dir}:/mnt/in:ro"],
                brain_mount=str(inside_dir),
                caller_agent="agent-x",
            )
            self.assertEqual(box["box_id"], "nr-inside-ws")
        finally:
            if inside_dir.exists():
                inside_dir.rmdir()
            if ws_dir.exists():
                ws_dir.rmdir()
            if outside_dir.exists():
                outside_dir.rmdir()

    def test_invalid_oci_image_and_mount_delimiters_rejected(self) -> None:
        bad_images = [
            "--privileged",
            "-v",
            "ubuntu:latest --privileged",
            "ubuntu:latest\n--cap-add=ALL",
            "",
            " leading-space:latest",
        ]
        for img in bad_images:
            with self.subTest(image=img):
                with self.assertRaises(UsageError):
                    BoxSpec(box_id="bad-img", image=img, home_dir=str(self.home))

        # Valid OCI image refs pass.
        spec = BoxSpec(
            box_id="good-img",
            image="ghcr.io/kivitas/aios-box:v1.0.0@sha256:abcdef0123456789",
            home_dir=str(self.home),
        )
        self.assertIn("ghcr.io", spec.image)

        safe_dir = Path(tempfile.mkdtemp())
        try:
            # Colon or comma in mount target or source rejected.
            bad_mounts = [
                {"source": str(safe_dir), "target": "/mnt/a:rw"},
                {"source": str(safe_dir), "target": "/mnt/a,z"},
                {"source": f"{safe_dir}:extra", "target": "/mnt/a"},
                {"source": f"{safe_dir},ro", "target": "/mnt/a"},
            ]
            for m in bad_mounts:
                with self.subTest(mount=m):
                    with self.assertRaises(UsageError):
                        BoxSpec(box_id="bad-m", mounts=[m], home_dir=str(self.home))
        finally:
            safe_dir.rmdir()

    def test_copy_out_forbidden_destination_and_symlink_protection(self) -> None:
        spec = BoxSpec(box_id="cp-sec", home_dir=str(self.home))
        self.local_be.create(spec)
        self.local_be.start("cp-sec")
        work_dir = self.home / "boxes" / "cp-sec" / "work"
        (work_dir / "note.txt").write_text("hello", encoding="utf-8")

        # Forbidden copy_out destinations on LocalFallbackBackend.
        for bad_dst in (
            str(self.home / "evil.txt"),
            str(Path.home() / ".aios" / "evil.txt"),
            "/etc/aios_evil.txt",
            "/run/podman/aios_evil.txt",
        ):
            with self.subTest(local_dst=bad_dst):
                with self.assertRaises(PolicyDeniedError):
                    self.local_be.copy_out("cp-sec", "note.txt", bad_dst)

        # Forbidden copy_out destinations on ContainerBackend.
        cbe = ContainerBackend(
            self.home,
            runner=lambda argv, **_kw: _FakeCompleted(0, "ok\n"),  # type: ignore[arg-type]
        )
        with self.assertRaises(PolicyDeniedError):
            cbe.copy_out("cp-sec", "/work/note.txt", str(self.home / "evil.txt"))
        with self.assertRaises(PolicyDeniedError):
            cbe.copy_out("cp-sec", "/work/note.txt", "/etc/aios_evil.txt")

        # Escaping symlink inside directory copied out is rejected.
        sub = work_dir / "sub"
        sub.mkdir()
        (sub / "escape_link").symlink_to("/etc/passwd")
        safe_out = Path(tempfile.mkdtemp()) / "out_sub"
        try:
            with self.assertRaises(PolicyDeniedError):
                self.local_be.copy_out("cp-sec", "sub", safe_out)
        finally:
            if safe_out.parent.exists():
                safe_out.parent.rmdir()

        # Escaping symlink inside directory copied in is rejected.
        host_dir = Path(tempfile.mkdtemp())
        try:
            (host_dir / "host_leak").symlink_to("/etc/passwd")
            with self.assertRaises(PolicyDeniedError):
                self.local_be.copy_in("cp-sec", host_dir, "in_sub")
        finally:
            (host_dir / "host_leak").unlink(missing_ok=True)
            host_dir.rmdir()

    def test_safe_extract_tarball_blocks_hardlink_escape(self) -> None:
        archive = Path(self._tmp.name) / "evil_hardlink.tar.gz"
        extract_dir = Path(self._tmp.name) / "extract_target"
        extract_dir.mkdir(parents=True, exist_ok=True)

        with tarfile.open(archive, "w:gz") as tf:
            # Hardlink at nested path a/b/c/link with linkname="../outside":
            # Relative to dest.parent (extract_dir/a/b/c) it would look inside extract_dir,
            # but tar resolves hardlinks relative to extract_dir -> escapes!
            ti = tarfile.TarInfo(name="a/b/c/evil_hardlink")
            ti.type = tarfile.LNKTYPE
            ti.linkname = "../outside_secret"
            tf.addfile(ti)

        with self.assertRaises(PolicyDeniedError):
            _safe_extract_tarball(archive, extract_dir)

    def test_cli_box_exec_accepts_dashed_args_without_double_dash(self) -> None:
        captured: dict[str, Any] = {}

        def fake_invoke(_ctx: Any, cmd_name: str, payload: dict[str, Any]) -> None:
            captured["command"] = cmd_name
            captured["payload"] = payload

        runner = CliRunner()
        with mock.patch("aios.cli.box_cmd.invoke_command", side_effect=fake_invoke):
            result = runner.invoke(box_group, ["exec", "mybox", "ls", "-la"])
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(captured["command"], "box.exec")
        self.assertEqual(captured["payload"]["box_id"], "mybox")
        self.assertEqual(captured["payload"]["argv"], ["ls", "-la"])


if __name__ == "__main__":
    unittest.main()
