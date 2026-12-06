# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import base64
import struct
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from click.testing import CliRunner

from aios.box import BoxManager
from aios.cli.desktop_cmd import desktop_group
from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, InternalError, NotFoundError, PolicyDeniedError, UsageError
from aios.desktop import (
    DesktopBoxIdArgs,
    DesktopClickArgs,
    DesktopKeyArgs,
    DesktopScreenshotArgs,
    DesktopScrollArgs,
    DesktopStartArgs,
    DesktopTypeArgs,
    LOOPBACK_HOST,
    VirtualDesktopManager,
    ensure_desktop_schema,
    register_desktop_commands,
)
from aios.kernel.bus import EventBus
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy, PolicyEngine
from aios.kernel.registry import CommandRegistry
from aios.security.taint import TaintTracker
from aios.store.sqlite_store import SQLiteStore


def _make_test_env(tmp_dir: str) -> tuple[AIOSConfig, SQLiteStore, BoxManager, TaintTracker, VirtualDesktopManager]:
    cfg = AIOSConfig(home_dir=Path(tmp_dir) / "aios_home")
    cfg.ensure_dirs()
    store = SQLiteStore(cfg.db_path)
    bus = EventBus(store)
    policy = PolicyEngine(store)
    box_mgr = BoxManager(config=cfg, store=store, policy=policy, bus=bus)
    taint = TaintTracker(bus=bus)
    desktop_mgr = VirtualDesktopManager(
        config=cfg,
        store=store,
        box_manager=box_mgr,
        policy=policy,
        bus=bus,
        taint_tracker=taint,
        prefer_mock=True,
    )
    return cfg, store, box_mgr, taint, desktop_mgr


class TestDesktopSchema(unittest.TestCase):
    def test_ensure_desktop_schema_idempotent_and_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "test.db")
            try:
                with store.transaction(immediate=True) as conn:
                    ensure_desktop_schema(conn)
                    ensure_desktop_schema(conn)
                    cols = [row[1] for row in conn.execute("PRAGMA table_info(box_desktops)").fetchall()]
                expected = [
                    "box_id",
                    "display",
                    "width",
                    "height",
                    "vnc_port",
                    "novnc_port",
                    "status",
                    "pid",
                    "agent_id",
                    "started_at",
                    "updated_at",
                ]
                self.assertEqual(cols, expected)
            finally:
                store.close()


class TestVirtualDesktopLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.cfg, self.store, self.box_mgr, self.taint, self.mgr = _make_test_env(self._tmp.name)
        self.box = self.box_mgr.create_box(
            box_id="box_gui_1",
            name="gui-box",
            agent_id="agent_a",
            backend="local",
            start=True,
            caller_agent="root",
        )

    def tearDown(self) -> None:
        self.mgr.shutdown_all()
        self.store.close()
        self._tmp.cleanup()

    def test_full_lifecycle_and_taint_tracking(self) -> None:
        # Initial status before start
        st0 = self.mgr.status("box_gui_1", caller_agent="agent_a")
        self.assertEqual(st0["status"], "stopped")
        self.assertEqual(st0["bind_host"], LOOPBACK_HOST)

        # Start desktop
        started = self.mgr.start("box_gui_1", width=1280, height=720, caller_agent="agent_a")
        self.assertEqual(started["status"], "running")
        self.assertEqual(started["width"], 1280)
        self.assertEqual(started["height"], 720)
        self.assertEqual(started["mode"], "virtual_mock")
        self.assertTrue(started["display"].startswith(":"))
        self.assertEqual(started["bind_host"], "127.0.0.1")
        self.assertTrue(started["vnc_url"].startswith("vnc://127.0.0.1:"))
        self.assertTrue(started["novnc_url"].startswith("http://127.0.0.1:"))
        self.assertNotIn("0.0.0.0", started["vnc_url"])
        self.assertNotIn("0.0.0.0", started["novnc_url"])

        # Idempotent start returns existing running session
        started2 = self.mgr.start("box_gui_1", width=800, height=600, caller_agent="agent_a")
        self.assertEqual(started2["display"], started["display"])
        self.assertEqual(started2["vnc_port"], started["vnc_port"])

        # Status reflects running session
        st1 = self.mgr.status("box_gui_1", caller_agent="agent_a")
        self.assertEqual(st1["status"], "running")
        self.assertEqual(st1["novnc_url"], started["novnc_url"])

        # Screenshot captures valid PNG, saves to <box>/screenshots/, and marks run tainted
        self.assertFalse(self.taint.is_tainted("agent_a", "run_gui_1"))
        shot = self.mgr.screenshot("box_gui_1", caller_agent="agent_a", run_id="run_gui_1")
        self.assertEqual(shot["format"], "png")
        self.assertEqual(shot["width"], 1280)
        self.assertEqual(shot["height"], 720)
        self.assertTrue(shot["tainted"])
        self.assertTrue(self.taint.is_tainted("agent_a", "run_gui_1"))

        raw_png = base64.b64decode(shot["image_base64"])
        self.assertTrue(raw_png.startswith(b"\x89PNG\r\n\x1a\n"))
        ihdr_w, ihdr_h = struct.unpack(">II", raw_png[16:24])
        self.assertEqual((ihdr_w, ihdr_h), (1280, 720))

        saved_path = Path(shot["path"])
        self.assertTrue(saved_path.is_file())
        self.assertEqual(saved_path.parent.name, "screenshots")
        self.assertEqual(saved_path.read_bytes(), raw_png)

        # Input actions: click, type, key, scroll
        c_res = self.mgr.click("box_gui_1", 100, 200, button="left", double=True, caller_agent="agent_a")
        self.assertTrue(c_res["ok"])
        self.assertTrue(c_res["double"])

        t_res = self.mgr.type_text("box_gui_1", "hello world", caller_agent="agent_a")
        self.assertTrue(t_res["ok"])
        self.assertEqual(t_res["length"], 11)

        k_res = self.mgr.key("box_gui_1", "ctrl+c", caller_agent="agent_a")
        self.assertTrue(k_res["ok"])
        self.assertEqual(k_res["combo"], "ctrl+c")

        s_res = self.mgr.scroll("box_gui_1", dx=-2, dy=5, caller_agent="agent_a")
        self.assertTrue(s_res["ok"])
        self.assertEqual((s_res["dx"], s_res["dy"]), (-2, 5))

        events = self.mgr.get_mock_events("box_gui_1", caller_agent="agent_a")
        self.assertEqual([e["action"] for e in events], ["click", "type", "key", "scroll"])

        # Stop desktop
        stopped = self.mgr.stop("box_gui_1", caller_agent="agent_a")
        self.assertTrue(stopped["stopped"])
        self.assertEqual(stopped["status"], "stopped")

        # Subsequent input/screenshot raises ConflictError
        with self.assertRaises(ConflictError):
            self.mgr.click("box_gui_1", 10, 10, caller_agent="agent_a")
        with self.assertRaises(ConflictError):
            self.mgr.screenshot("box_gui_1", caller_agent="agent_a")

    def test_mock_fallback_when_xvfb_missing(self) -> None:
        mgr_auto = VirtualDesktopManager(
            config=self.cfg,
            store=self.store,
            box_manager=self.box_mgr,
            taint_tracker=self.taint,
            prefer_mock=None,
        )
        with mock.patch("aios.desktop.manager.shutil.which", return_value=None):
            res = mgr_auto.start("box_gui_1", caller_agent="agent_a")
        self.assertEqual(res["mode"], "virtual_mock")
        self.assertIsNone(res["pid"])
        mgr_auto.shutdown_all()

    def test_xvfb_mode_binds_localhost_only_and_never_uses_shell_true(self) -> None:
        mgr_xvfb = VirtualDesktopManager(
            config=self.cfg,
            store=self.store,
            box_manager=self.box_mgr,
            taint_tracker=self.taint,
            prefer_mock=False,
        )
        fake_procs: list[mock.MagicMock] = []
        popen_calls: list[tuple[list[str], dict[str, Any]]] = []

        def _fake_popen(argv: list[str], **kwargs: Any) -> mock.MagicMock:
            popen_calls.append((list(argv), dict(kwargs)))
            proc = mock.MagicMock()
            proc.pid = 42000 + len(fake_procs)
            proc.poll.return_value = None
            fake_procs.append(proc)
            return proc

        run_calls: list[tuple[list[str], dict[str, Any]]] = []

        def _fake_run(argv: list[str], **kwargs: Any) -> mock.MagicMock:
            run_calls.append((list(argv), dict(kwargs)))
            cp = mock.MagicMock()
            cp.returncode = 0
            return cp

        def _fake_which(name: str) -> str:
            return f"/usr/bin/{name}"

        with (
            mock.patch("aios.desktop.manager.shutil.which", side_effect=_fake_which),
            mock.patch("aios.desktop.manager.subprocess.Popen", side_effect=_fake_popen),
            mock.patch("aios.desktop.manager.subprocess.run", side_effect=_fake_run),
            mock.patch("aios.desktop.manager.time.sleep", return_value=None),
        ):
            started = mgr_xvfb.start("box_gui_1", width=1024, height=768, caller_agent="agent_a")
            self.assertEqual(started["mode"], "xvfb")
            self.assertEqual(started["bind_host"], "127.0.0.1")

            # Verify every Popen used shell=False and NEVER bound to 0.0.0.0
            self.assertEqual(len(popen_calls), 3)  # Xvfb, x11vnc, websockify
            for argv, kwargs in popen_calls:
                self.assertIs(kwargs.get("shell"), False)
                joined = " ".join(argv)
                self.assertNotIn("0.0.0.0", joined)

            # x11vnc specifically listens on 127.0.0.1
            vnc_argv = popen_calls[1][0]
            self.assertIn("-listen", vnc_argv)
            self.assertEqual(vnc_argv[vnc_argv.index("-listen") + 1], "127.0.0.1")

            # websockify specifically binds on 127.0.0.1
            ws_argv = popen_calls[2][0]
            self.assertTrue(ws_argv[1].startswith("127.0.0.1:"))
            self.assertTrue(ws_argv[2].startswith("127.0.0.1:"))

            # Input commands use shell=False and argv list
            mgr_xvfb.click("box_gui_1", 50, 60, button="right", caller_agent="agent_a")
            mgr_xvfb.type_text("box_gui_1", "--leading-dash", caller_agent="agent_a")
            mgr_xvfb.key("box_gui_1", "ctrl+Alt+t", caller_agent="agent_a")
            mgr_xvfb.scroll("box_gui_1", dx=1, dy=-2, caller_agent="agent_a")

            for argv, kwargs in run_calls:
                self.assertIs(kwargs.get("shell"), False)
                self.assertIsInstance(argv, list)
            # type command places '--' before text to prevent option injection
            type_argv = run_calls[1][0]
            self.assertIn("--", type_argv)
            self.assertEqual(type_argv[-1], "--leading-dash")

            mgr_xvfb.stop("box_gui_1", caller_agent="agent_a")


class TestDesktopValidation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.cfg, self.store, self.box_mgr, self.taint, self.mgr = _make_test_env(self._tmp.name)
        self.box_mgr.create_box(
            box_id="box_val",
            agent_id="agent_a",
            backend="local",
            start=True,
            caller_agent="root",
        )

    def tearDown(self) -> None:
        self.mgr.shutdown_all()
        self.store.close()
        self._tmp.cleanup()

    def test_resolution_bounds_validation(self) -> None:
        for bad_w, bad_h in [(319, 720), (3841, 720), (1280, 239), (1280, 2161), (0, 0), (-100, 720)]:
            with self.subTest(width=bad_w, height=bad_h):
                with self.assertRaises(UsageError):
                    self.mgr.start("box_val", width=bad_w, height=bad_h, caller_agent="agent_a")

        # Valid boundary minima and maxima
        res_min = self.mgr.start("box_val", width=320, height=240, caller_agent="agent_a")
        self.assertEqual((res_min["width"], res_min["height"]), (320, 240))
        self.mgr.stop("box_val", caller_agent="agent_a")

        res_max = self.mgr.start("box_val", width=3840, height=2160, caller_agent="agent_a")
        self.assertEqual((res_max["width"], res_max["height"]), (3840, 2160))

    def test_coordinate_and_button_bounds_validation(self) -> None:
        self.mgr.start("box_val", width=640, height=480, caller_agent="agent_a")

        # Valid corners
        self.assertTrue(self.mgr.click("box_val", 0, 0, caller_agent="agent_a")["ok"])
        self.assertTrue(self.mgr.click("box_val", 639, 479, caller_agent="agent_a")["ok"])

        # Out-of-bounds coordinates
        for bad_x, bad_y in [(-1, 10), (10, -1), (640, 10), (10, 480), (9999, 9999)]:
            with self.subTest(x=bad_x, y=bad_y):
                with self.assertRaises(UsageError):
                    self.mgr.click("box_val", bad_x, bad_y, caller_agent="agent_a")

        # Invalid button
        with self.assertRaises(UsageError):
            self.mgr.click("box_val", 10, 10, button="side", caller_agent="agent_a")

    def test_text_length_and_scroll_bounds(self) -> None:
        self.mgr.start("box_val", width=640, height=480, caller_agent="agent_a")

        self.assertTrue(self.mgr.type_text("box_val", "a" * 4096, caller_agent="agent_a")["ok"])
        with self.assertRaises(UsageError):
            self.mgr.type_text("box_val", "a" * 4097, caller_agent="agent_a")

        self.assertTrue(self.mgr.scroll("box_val", dx=-100, dy=100, caller_agent="agent_a")["ok"])
        with self.assertRaises(UsageError):
            self.mgr.scroll("box_val", dx=101, dy=0, caller_agent="agent_a")
        with self.assertRaises(UsageError):
            self.mgr.scroll("box_val", dx=0, dy=-101, caller_agent="agent_a")

    def test_invalid_key_combo_rejection(self) -> None:
        self.mgr.start("box_val", width=640, height=480, caller_agent="agent_a")

        for valid_combo in ("Return", "ctrl+c", "Alt+F4", "ctrl+shift+Tab", "XF86_Audio:1-2"):
            with self.subTest(valid=valid_combo):
                self.assertTrue(self.mgr.key("box_val", valid_combo, caller_agent="agent_a")["ok"])

        for bad_combo in (
            "",
            "ctrl+c; rm -rf /",
            "$(whoami)",
            "a b",
            "ctrl+`id`",
            "Return\nEscape",
            "a" * 65,
            "ctrl+c|cat",
        ):
            with self.subTest(invalid=bad_combo):
                with self.assertRaises(UsageError):
                    self.mgr.key("box_val", bad_combo, caller_agent="agent_a")

    def test_type_text_rejects_nul_bytes(self) -> None:
        self.mgr.start("box_val", width=640, height=480, caller_agent="agent_a")
        with self.assertRaises(UsageError):
            self.mgr.type_text("box_val", "hello\x00world", caller_agent="agent_a")

    def test_box_dir_for_confined_within_boxes_root(self) -> None:
        with self.assertRaises(PolicyDeniedError):
            self.mgr._box_dir_for({"box_id": "box_val", "meta": {"box_dir": "/etc"}})

        outside_dir = Path(self._tmp.name) / "outside_escape"
        outside_dir.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(PolicyDeniedError):
            self.mgr._box_dir_for({"box_id": "box_val", "meta": {"box_dir": str(outside_dir)}})

    def test_screenshot_validates_shots_dir_even_when_save_false(self) -> None:
        self.mgr.start("box_val", width=640, height=480, caller_agent="agent_a")
        box_info = self.box_mgr.inspect_box("box_val", caller_agent="agent_a")
        box_dir = self.mgr._box_dir_for(box_info)
        outside_dir = Path(self._tmp.name) / "outside_shots"
        outside_dir.mkdir(parents=True, exist_ok=True)
        shots_link = box_dir / "screenshots"
        if shots_link.exists():
            shots_link.rmdir()
        shots_link.symlink_to(outside_dir)

        with self.assertRaises(PolicyDeniedError):
            self.mgr.screenshot("box_val", save=False, caller_agent="agent_a")

    def test_xdotool_nonzero_exit_raises_internal_error(self) -> None:
        mgr_xvfb = VirtualDesktopManager(
            config=self.cfg,
            store=self.store,
            box_manager=self.box_mgr,
            taint_tracker=self.taint,
            prefer_mock=False,
        )

        def _fake_popen(_argv: list[str], **_kwargs: Any) -> mock.MagicMock:
            proc = mock.MagicMock()
            proc.pid = 43001
            proc.poll.return_value = None
            return proc

        def _failing_run(_argv: list[str], **_kwargs: Any) -> mock.MagicMock:
            cp = mock.MagicMock()
            cp.returncode = 1
            cp.stderr = b"Error: Can't open display"
            return cp

        with (
            mock.patch("aios.desktop.manager.shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            mock.patch("aios.desktop.manager.subprocess.Popen", side_effect=_fake_popen),
            mock.patch("aios.desktop.manager.subprocess.run", side_effect=_failing_run),
            mock.patch("aios.desktop.manager.time.sleep", return_value=None),
        ):
            mgr_xvfb.start("box_val", width=640, height=480, caller_agent="agent_a")
            with self.assertRaises(InternalError):
                mgr_xvfb.click("box_val", 10, 10, caller_agent="agent_a")
            with self.assertRaises(InternalError):
                mgr_xvfb.type_text("box_val", "hello", caller_agent="agent_a")
            with self.assertRaises(InternalError):
                mgr_xvfb.key("box_val", "Return", caller_agent="agent_a")
            with self.assertRaises(InternalError):
                mgr_xvfb.scroll("box_val", dy=2, caller_agent="agent_a")
            mgr_xvfb.stop("box_val", caller_agent="agent_a")


class TestDesktopTenantIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.cfg, self.store, self.box_mgr, self.taint, self.mgr = _make_test_env(self._tmp.name)
        self.box_mgr.create_box(
            box_id="box_tenant_a",
            agent_id="agent_a",
            backend="local",
            start=True,
            caller_agent="root",
        )

    def tearDown(self) -> None:
        self.mgr.shutdown_all()
        self.store.close()
        self._tmp.cleanup()

    def test_agent_b_cannot_control_agent_a_desktop(self) -> None:
        # Agent A starts their own desktop
        self.mgr.start("box_tenant_a", caller_agent="agent_a")

        # Agent B is denied on every operation
        with self.assertRaises(PolicyDeniedError):
            self.mgr.start("box_tenant_a", caller_agent="agent_b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.status("box_tenant_a", caller_agent="agent_b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.screenshot("box_tenant_a", caller_agent="agent_b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.click("box_tenant_a", 10, 10, caller_agent="agent_b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.type_text("box_tenant_a", "hi", caller_agent="agent_b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.key("box_tenant_a", "Return", caller_agent="agent_b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.scroll("box_tenant_a", dy=3, caller_agent="agent_b")
        with self.assertRaises(PolicyDeniedError):
            self.mgr.stop("box_tenant_a", caller_agent="agent_b")

        # Unknown box raises NotFoundError
        with self.assertRaises(NotFoundError):
            self.mgr.status("box_does_not_exist", caller_agent="agent_a")

        # Root can still inspect and stop Agent A's desktop
        st = self.mgr.status("box_tenant_a", caller_agent="root")
        self.assertEqual(st["status"], "running")
        self.assertTrue(self.mgr.stop("box_tenant_a", caller_agent="root")["stopped"])


class TestDesktopCommandsAndCLI(unittest.TestCase):
    def test_command_registration_and_capabilities(self) -> None:
        registry = CommandRegistry()
        register_desktop_commands(registry)

        expected_caps = {
            "desktop.start": ("desktop.write", False, False),
            "desktop.stop": ("desktop.write", False, False),
            "desktop.status": ("desktop.read", True, False),
            "desktop.screenshot": ("desktop.read", True, True),
            "desktop.click": ("desktop.write", False, False),
            "desktop.type": ("desktop.write", False, False),
            "desktop.key": ("desktop.write", False, False),
            "desktop.scroll": ("desktop.write", False, False),
        }
        for cmd_name, (cap, read_only, untrusted) in expected_caps.items():
            spec = registry.get(cmd_name)
            self.assertIsNotNone(spec, f"Missing command {cmd_name}")
            assert spec is not None
            self.assertEqual(spec.required_capability, cap)
            self.assertEqual(spec.read_only, read_only)
            self.assertEqual(spec.untrusted_output, untrusted)

    def test_kernel_dispatch_capability_enforcement_and_taint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AIOSConfig(home_dir=Path(tmp) / "aios_home")
            ctx = build_kernel(cfg)
            try:
                desktop_mgr = VirtualDesktopManager(
                    config=ctx.config,
                    store=ctx.store,
                    box_manager=ctx.boxes,
                    policy=ctx.policy,
                    bus=ctx.bus,
                    taint_tracker=ctx.security.taint,
                    prefer_mock=True,
                )
                desktop_mgr.register_commands(ctx.registry)
                dispatcher = CommandDispatcher(ctx)

                ctx.agents.register("reader_agent", "Reader Agent")
                ctx.policy.set_policy(
                    AgentPolicy(
                        agent_id="reader_agent",
                        capabilities=["desktop.read"],
                    )
                )
                ctx.boxes.create_box(
                    box_id="box_disp",
                    agent_id="reader_agent",
                    backend="local",
                    start=True,
                    caller_agent="root",
                )

                # reader_agent cannot call desktop.start (requires desktop.write)
                denied = dispatcher.dispatch(
                    "desktop.start",
                    {"box_id": "box_disp"},
                    agent_id="reader_agent",
                )
                self.assertFalse(denied.ok)

                # root starts desktop
                started = dispatcher.dispatch(
                    "desktop.start",
                    {"box_id": "box_disp", "width": 800, "height": 600},
                    agent_id="root",
                )
                self.assertTrue(started.ok)
                self.assertEqual(started.data["status"], "running")

                # reader_agent can call desktop.status & desktop.screenshot
                st = dispatcher.dispatch("desktop.status", {"box_id": "box_disp"}, agent_id="reader_agent")
                self.assertTrue(st.ok)
                self.assertEqual(st.data["width"], 800)

                shot = dispatcher.dispatch("desktop.screenshot", {"box_id": "box_disp"}, agent_id="reader_agent")
                self.assertTrue(shot.ok)
                self.assertTrue(shot.data["tainted"])
                self.assertTrue(ctx.security.taint.is_tainted("reader_agent", shot.meta["trace_id"]))
            finally:
                desktop_mgr.shutdown_all()
                ctx.close()

    def test_cli_group_registration_and_payload_field_alignment(self) -> None:
        expected_cmds = {"start", "stop", "status", "screenshot", "click", "type", "key", "scroll"}
        self.assertTrue(expected_cmds.issubset(set(desktop_group.commands.keys())))

        runner = CliRunner()
        calls: list[tuple[str, dict[str, Any]]] = []

        def _capture_invoke(_ctx: Any, command: str, payload: dict[str, Any]) -> None:
            calls.append((command, dict(payload)))

        with mock.patch("aios.cli.desktop_cmd.invoke_command", side_effect=_capture_invoke):
            invocations = [
                (["start", "box_1", "--width", "1024", "--height", "768"], "desktop.start", DesktopStartArgs),
                (["status", "box_1"], "desktop.status", DesktopBoxIdArgs),
                (["screenshot", "box_1", "--no-base64"], "desktop.screenshot", DesktopScreenshotArgs),
                (["click", "box_1", "120", "240", "--button", "right", "--double"], "desktop.click", DesktopClickArgs),
                (["type", "box_1", "hello"], "desktop.type", DesktopTypeArgs),
                (["key", "box_1", "ctrl+s"], "desktop.key", DesktopKeyArgs),
                (["scroll", "box_1", "--dx", "2", "--dy", "-5"], "desktop.scroll", DesktopScrollArgs),
                (["stop", "box_1"], "desktop.stop", DesktopBoxIdArgs),
            ]
            for cli_args, expected_cmd, model_cls in invocations:
                calls.clear()
                res = runner.invoke(desktop_group, cli_args)
                self.assertEqual(res.exit_code, 0, f"CLI {cli_args} failed: {res.output}")
                self.assertEqual(len(calls), 1)
                cmd_name, payload = calls[0]
                self.assertEqual(cmd_name, expected_cmd)
                # Validate payload strictly against the command's Pydantic args model
                parsed = model_cls.model_validate(payload)
                self.assertEqual(parsed.box_id, "box_1")


if __name__ == "__main__":
    unittest.main()
