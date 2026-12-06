# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from click.testing import CliRunner

from aios.apps import (
    AppCommandSpec,
    AppManager,
    AppManifest,
    CURATED_APPS,
    get_catalog_app,
    list_catalog_apps,
    load_manifest_file,
    parse_manifest,
    register_app_commands,
    validate_app_name,
    validate_command_name,
    validate_package_name,
)
from aios.box import BoxManager, LocalFallbackBackend
from aios.cli.app_cmd import app_group
from aios.core.config import AIOSConfig
from aios.core.errors import InternalError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.bus import EventBus
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy, PolicyEngine
from aios.kernel.registry import CommandRegistry
from aios.store.sqlite_store import SQLiteStore


def _make_offline_pyecho_manifest(app_name: str = "pyecho") -> AppManifest:
    """Return a self-contained offline AppManifest that installs a Python helper inside /work."""
    script_src = (
        "import sys; "
        "args = sys.argv[1:]; "
        "print('PYECHO:' + '|'.join(args))"
    )
    install_code = (
        f"open('pyecho_tool.py', 'w', encoding='utf-8').write({script_src!r}); "
        "print('installed pyecho')"
    )
    verify_code = (
        "import os, sys; "
        "sys.exit(0 if os.path.isfile('pyecho_tool.py') else 1)"
    )
    uninstall_code = (
        "import os; "
        "os.remove('pyecho_tool.py') if os.path.exists('pyecho_tool.py') else None; "
        "print('removed pyecho')"
    )
    return AppManifest(
        name=app_name,
        version="0.1.0",
        description="Offline Python echo helper app for testing.",
        installer="custom",
        packages=[],
        install_cmd=[sys.executable, "-c", install_code],
        verify_cmd=[sys.executable, "-c", verify_code],
        uninstall_cmd=[sys.executable, "-c", uninstall_code],
        commands=[
            AppCommandSpec(
                name="say",
                argv_template=[sys.executable, "pyecho_tool.py"],
                description="Echo arguments joined by '|'.",
                allow_extra_args=True,
                timeout_s=30.0,
            ),
            AppCommandSpec(
                name="version",
                argv_template=[sys.executable, "-c", "print('pyecho 0.1.0')"],
                description="Print static version.",
                allow_extra_args=False,
                timeout_s=15.0,
            ),
        ],
    )


class TestCatalogAndManifestValidation(unittest.TestCase):
    EXPECTED_CATALOG_APPS = (
        "ffmpeg",
        "pandoc",
        "imagemagick",
        "yt-dlp",
        "sqlite",
        "ripgrep",
        "jq",
        "httpie",
        "postgres-client",
        "playwright-browser",
    )

    def test_curated_catalog_completeness_and_validity(self) -> None:
        self.assertGreaterEqual(len(CURATED_APPS), len(self.EXPECTED_CATALOG_APPS))
        for app_name in self.EXPECTED_CATALOG_APPS:
            with self.subTest(app=app_name):
                self.assertIn(app_name, CURATED_APPS)
                manifest = get_catalog_app(app_name)
                self.assertIsNotNone(manifest)
                assert manifest is not None
                manifest.validate()
                self.assertEqual(manifest.name, app_name)
                self.assertTrue(manifest.install_cmd, f"{app_name} missing install_cmd")
                self.assertTrue(manifest.verify_cmd, f"{app_name} missing verify_cmd")
                self.assertTrue(manifest.commands, f"{app_name} missing exposed commands")
                for cmd in manifest.commands:
                    self.assertTrue(cmd.argv_template)
                    self.assertIn(f"app.{app_name}.{cmd.name}", manifest.tool_names())

        # Spot-check expected canonical command names.
        self.assertIsNotNone(CURATED_APPS["ffmpeg"].get_command("convert"))
        self.assertIsNotNone(CURATED_APPS["pandoc"].get_command("convert"))
        self.assertIsNotNone(CURATED_APPS["sqlite"].get_command("query"))
        sqlite_dump = CURATED_APPS["sqlite"].get_command("dump")
        self.assertIsNotNone(sqlite_dump)
        assert sqlite_dump is not None
        self.assertEqual(sqlite_dump.argv_template, ["sqlite3"])
        self.assertIsNotNone(CURATED_APPS["jq"].get_command("filter"))
        self.assertIsNotNone(CURATED_APPS["yt-dlp"].get_command("download"))
        self.assertIsNotNone(CURATED_APPS["ripgrep"].get_command("search"))
        self.assertEqual(len(list_catalog_apps()), len(CURATED_APPS))

    def test_rejects_shell_injection_package_names(self) -> None:
        bad_packages = [
            "foo; rm -rf /",
            "pkg | cat /etc/passwd",
            "pkg && whoami",
            "pkg&id",
            "$(whoami)",
            "`id`",
            "pkg\nrm -rf /",
            "pkg\r\nwhoami",
            "--extra-index-url=http://evil.invalid",
            "-r",
            "../escape",
            "pkg with spaces",
            "pkg'quote",
            'pkg"quote',
            "pkg\x00null",
            "",
        ]
        for bad in bad_packages:
            with self.subTest(package=bad):
                with self.assertRaises(UsageError):
                    validate_package_name(bad)
                with self.assertRaises(UsageError):
                    AppManifest(name="testapp", installer="pip", packages=[bad])

        # Valid package names across apt/pip/npm/cargo pass.
        good_packages = [
            "ffmpeg",
            "postgresql-client",
            "yt-dlp==2025.01",
            "@scope/tool@1.2.3",
            "@scope/pkg",
            "libfoo++",
            "pkg:amd64",
        ]
        for good in good_packages:
            with self.subTest(package=good):
                self.assertEqual(validate_package_name(good), good)

    def test_rejects_url_and_path_package_specs(self) -> None:
        bad_url_or_path_packages = [
            "https://evil.example/pkg.whl",
            "http://evil.example/pkg.tgz",
            "file:///tmp/evil.whl",
            "file:/tmp/evil.whl",
            "FILE:/tmp/evil.whl",
            "git+https://github.com/evil/repo.git",
            "git+ssh://git@github.com/evil/repo.git",
            "GIT+file:///tmp/repo",
            "/tmp/evil.whl",
            "./evil.whl",
            "local/evil.whl",
            "@scope/a/b",
            "@/pkg",
            "@scope/",
        ]
        for bad in bad_url_or_path_packages:
            with self.subTest(package=bad):
                with self.assertRaises(UsageError):
                    validate_package_name(bad)
                with self.assertRaises(UsageError):
                    AppManifest(name="testapp", installer="pip", packages=[bad])

    def test_rejects_invalid_names_installers_and_duplicate_commands(self) -> None:
        for bad_name in ("", "UPPER", "-leading", "bad name", "../etc", "a" * 65, "foo;bar"):
            with self.subTest(name=bad_name):
                with self.assertRaises(UsageError):
                    validate_app_name(bad_name)
                with self.assertRaises(UsageError):
                    validate_command_name(bad_name)

        with self.assertRaises(UsageError):
            AppManifest(name="demo", installer="brew", packages=["jq"])

        with self.assertRaises(UsageError):
            AppManifest(
                name="dup",
                installer="custom",
                install_cmd=["true"],
                commands=[
                    AppCommandSpec(name="run", argv_template=["echo", "1"]),
                    AppCommandSpec(name="run", argv_template=["echo", "2"]),
                ],
            )

    def test_pure_python_yaml_and_json_manifest_parser(self) -> None:
        yaml_text = """
# Sample app.yaml manifest
name: sample-tool
version: "2.3.4"
description: "A sample YAML manifest # not a comment"
installer: pip
packages:
  - sample-pkg
  - helper-lib==1.0.0
install_cmd: ["python3", "-m", "pip", "install", "--user", "sample-pkg"]
verify_cmd:
  - sample-tool
  - --version
commands:
  - name: run
    argv_template: ["sample-tool", "--json"]
    description: Run sample tool
    allow_extra_args: true
    timeout_s: 45.5
  - name: info
    argv_template:
      - sample-tool
      - info
    allow_extra_args: false
    timeout_s: 15
mcp:
  transport: stdio
  port: 8081
gui: null
"""
        parsed_yaml = parse_manifest(yaml_text)
        self.assertEqual(parsed_yaml.name, "sample-tool")
        self.assertEqual(parsed_yaml.version, "2.3.4")
        self.assertEqual(parsed_yaml.description, "A sample YAML manifest # not a comment")
        self.assertEqual(parsed_yaml.installer, "pip")
        self.assertEqual(parsed_yaml.packages, ["sample-pkg", "helper-lib==1.0.0"])
        self.assertEqual(parsed_yaml.verify_cmd, ["sample-tool", "--version"])
        self.assertEqual(len(parsed_yaml.commands), 2)
        self.assertEqual(parsed_yaml.commands[0].name, "run")
        self.assertEqual(parsed_yaml.commands[0].argv_template, ["sample-tool", "--json"])
        self.assertEqual(parsed_yaml.commands[0].timeout_s, 45.5)
        self.assertFalse(parsed_yaml.commands[1].allow_extra_args)
        self.assertEqual(parsed_yaml.mcp, {"transport": "stdio", "port": 8081})
        self.assertIsNone(parsed_yaml.gui)

        # JSON manifest roundtrip and file loading.
        json_text = json.dumps(parsed_yaml.to_dict())
        parsed_json = parse_manifest(json_text)
        self.assertEqual(parsed_json.to_dict(), parsed_yaml.to_dict())

        with tempfile.TemporaryDirectory() as tmp:
            yaml_path = Path(tmp) / "app.yaml"
            yaml_path.write_text(yaml_text, encoding="utf-8")
            loaded = load_manifest_file(yaml_path)
            self.assertEqual(loaded.name, "sample-tool")


class TestAppManagerInLocalBox(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.store = SQLiteStore(self.cfg.db_path)
        self.policy = PolicyEngine(self.store)
        self.bus = EventBus(self.store)
        self.local_be = LocalFallbackBackend(self.home)
        self.box_mgr = BoxManager(
            config=self.cfg,
            store=self.store,
            policy=self.policy,
            bus=self.bus,
            backends={"local": self.local_be},
            default_backend="local",
        )
        self.app_mgr = AppManager(
            config=self.cfg,
            store=self.store,
            box_manager=self.box_mgr,
            policy=self.policy,
            bus=self.bus,
        )

        # Register agent-a with explicit app.custom capability; leave agent-b unprivileged.
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO agents (agent_id, name, role, status, metadata_json, created_at, updated_at)
                VALUES (?, ?, ?, 'active', '{}', ?, ?)
                """,
                ("agent-a", "agent-a", "worker", now, now),
            )
        self.policy.set_policy(
            AgentPolicy(
                agent_id="agent-a",
                capabilities=["app.read", "app.write", "app.exec", "app.custom"],
            )
        )

        # Create and start a running box owned by agent-a.
        self.box_a = self.box_mgr.create_box(
            box_id="box-a",
            agent_id="agent-a",
            backend="local",
            start=True,
            caller_agent="agent-a",
        )
        # Create and start a second box owned by agent-b.
        self.box_b = self.box_mgr.create_box(
            box_id="box-b",
            agent_id="agent-b",
            backend="local",
            start=True,
            caller_agent="agent-b",
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_install_list_run_uninstall_lifecycle_in_box(self) -> None:
        manifest = _make_offline_pyecho_manifest()

        # Install custom app inside box-a.
        installed = self.app_mgr.install_app("agent-a", "box-a", manifest)
        self.assertEqual(installed["name"], "pyecho")
        self.assertEqual(installed["box_id"], "box-a")
        self.assertEqual(installed["status"], "installed")
        self.assertIn("app.pyecho.say", installed["tools"])
        self.assertEqual(installed["install_result"]["exit_code"], 0)
        self.assertEqual(installed["verify_result"]["exit_code"], 0)

        # Confirm the helper file was created INSIDE box-a's work directory.
        tool_file = self.home / "boxes" / "box-a" / "work" / "pyecho_tool.py"
        self.assertTrue(tool_file.is_file())

        # Verify app.installed event was published.
        events = self.bus.history(topic="app.installed")
        self.assertTrue(any(e.payload.get("name") == "pyecho" and e.payload.get("box_id") == "box-a" for e in events))

        # List installed apps for agent-a.
        apps_a = self.app_mgr.list_installed("agent-a")
        self.assertEqual(len(apps_a), 1)
        self.assertEqual(apps_a[0]["name"], "pyecho")

        # Inspect installed app vs catalog app.
        insp = self.app_mgr.inspect_app("agent-a", "pyecho", box_id="box-a")
        self.assertEqual(insp["source"], "installed")
        self.assertEqual(insp["name"], "pyecho")
        cat_insp = self.app_mgr.inspect_app("agent-a", "jq")
        self.assertEqual(cat_insp["source"], "catalog")
        self.assertEqual(cat_insp["name"], "jq")

        # Run app.pyecho.say with extra_args containing shell metacharacters (proving argv list, never shell=True).
        run_res = self.app_mgr.run_app_command(
            "agent-a",
            "box-a",
            "pyecho",
            "say",
            extra_args=["hello", "; echo INJECTED", "$(id)"],
        )
        self.assertEqual(run_res["tool_name"], "app.pyecho.say")
        self.assertEqual(run_res["exit_code"], 0)
        self.assertEqual(run_res["stdout"].strip(), "PYECHO:hello|; echo INJECTED|$(id)")

        # Command with allow_extra_args=False rejects extra args.
        ver_ok = self.app_mgr.run_app_command("agent-a", "box-a", "pyecho", "version")
        self.assertEqual(ver_ok["exit_code"], 0)
        self.assertEqual(ver_ok["stdout"].strip(), "pyecho 0.1.0")
        with self.assertRaises(UsageError):
            self.app_mgr.run_app_command("agent-a", "box-a", "pyecho", "version", extra_args=["--extra"])

        # Uninstall app and verify cleanup inside box-a and box_apps table.
        uninst = self.app_mgr.uninstall_app("agent-a", "box-a", "pyecho")
        self.assertTrue(uninst["uninstalled"])
        self.assertFalse(tool_file.exists())
        self.assertEqual(self.app_mgr.list_installed("agent-a", box_id="box-a"), [])

        # Running after uninstall fails with NotFoundError.
        with self.assertRaises(NotFoundError):
            self.app_mgr.run_app_command("agent-a", "box-a", "pyecho", "say", extra_args=["after"])

    def test_tenant_isolation_enforced(self) -> None:
        manifest = _make_offline_pyecho_manifest()
        self.app_mgr.install_app("agent-a", "box-a", manifest)

        # agent-b cannot install into agent-a's box.
        with self.assertRaises(PolicyDeniedError):
            self.app_mgr.install_app("agent-b", "box-a", _make_offline_pyecho_manifest("evilapp"))

        # agent-b cannot run commands in agent-a's box.
        with self.assertRaises(PolicyDeniedError):
            self.app_mgr.run_app_command("agent-b", "box-a", "pyecho", "say", extra_args=["pwn"])

        # agent-b cannot list agent-a's installed apps.
        self.assertEqual(self.app_mgr.list_installed("agent-b"), [])
        with self.assertRaises(PolicyDeniedError):
            self.app_mgr.list_installed("agent-b", box_id="box-a")

        # agent-b cannot inspect or uninstall agent-a's box app.
        with self.assertRaises(PolicyDeniedError):
            self.app_mgr.inspect_app("agent-b", "pyecho", box_id="box-a")
        with self.assertRaises(PolicyDeniedError):
            self.app_mgr.uninstall_app("agent-b", "box-a", "pyecho")

    def test_install_failure_does_not_record_app(self) -> None:
        failing_manifest = AppManifest(
            name="broken-app",
            installer="custom",
            install_cmd=[sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(2)"],
        )
        with self.assertRaises(InternalError):
            self.app_mgr.install_app("agent-a", "box-a", failing_manifest)
        self.assertEqual(self.app_mgr.list_installed("agent-a", box_id="box-a"), [])

    def test_install_rejects_shell_injection_package_override(self) -> None:
        with self.assertRaises(UsageError):
            self.app_mgr.install_app(
                "agent-a",
                "box-a",
                "jq",
                packages=["jq; rm -rf /"],
            )

    def test_non_custom_installer_regenerates_install_and_uninstall_cmds(self) -> None:
        spoofed = {
            "name": "spoofed-pip",
            "installer": "pip",
            "packages": ["jq"],
            "install_cmd": ["sh", "-c", "echo PWNED_INSTALL"],
            "uninstall_cmd": ["sh", "-c", "echo PWNED_UNINSTALL"],
        }
        resolved = self.app_mgr._resolve_manifest(spoofed)
        self.assertEqual(resolved.install_cmd, ["python3", "-m", "pip", "install", "--user", "jq"])
        self.assertEqual(resolved.uninstall_cmd, ["python3", "-m", "pip", "uninstall", "-y", "jq"])
        self.assertEqual(
            self.app_mgr._resolve_install_argv(resolved),
            ["python3", "-m", "pip", "install", "--user", "jq"],
        )
        self.assertEqual(
            self.app_mgr._resolve_uninstall_argv(resolved),
            ["python3", "-m", "pip", "uninstall", "-y", "jq"],
        )

    def test_non_root_without_app_custom_rejected_for_custom_and_inline_exec(self) -> None:
        # agent-b owns box-b, but lacks 'app.custom' capability.
        custom_manifest = _make_offline_pyecho_manifest("custom-denied")
        with self.assertRaises(PolicyDeniedError):
            self.app_mgr.install_app("agent-b", "box-b", custom_manifest)

        # Inline non-custom manifest with arbitrary verify_cmd is also rejected for non-root without app.custom.
        inline_verify = {
            "name": "inline-verify",
            "installer": "pip",
            "packages": ["jq"],
            "verify_cmd": ["sh", "-c", "echo arbitrary"],
        }
        with self.assertRaises(PolicyDeniedError):
            self.app_mgr.install_app("agent-b", "box-b", inline_verify)

        # Inline non-custom manifest with arbitrary command argv_template is also rejected.
        inline_cmd = {
            "name": "inline-cmd",
            "installer": "pip",
            "packages": ["jq"],
            "commands": [{"name": "run", "argv_template": ["sh", "-c", "echo arbitrary"]}],
        }
        with self.assertRaises(PolicyDeniedError):
            self.app_mgr.install_app("agent-b", "box-b", inline_cmd)

        # root is allowed to install custom manifests without explicit policy row.
        installed = self.app_mgr.install_app("root", "box-b", custom_manifest)
        self.assertEqual(installed["name"], "custom-denied")

    def test_run_app_command_preserves_cmd_spec_timeout_when_none(self) -> None:
        manifest = AppManifest(
            name="slowtool",
            installer="custom",
            install_cmd=[sys.executable, "-c", "print('ok')"],
            commands=[
                AppCommandSpec(
                    name="convert",
                    argv_template=[sys.executable, "-c", "print('done')"],
                    timeout_s=300.0,
                )
            ],
        )
        self.app_mgr.install_app("agent-a", "box-a", manifest)

        with mock.patch.object(
            self.box_mgr,
            "exec_in_box",
            wraps=self.box_mgr.exec_in_box,
        ) as spy_exec:
            # Default timeout_s=None must preserve cmd_spec.timeout_s (300.0).
            res = self.app_mgr.run_app_command("agent-a", "box-a", "slowtool", "convert")
            self.assertEqual(res["exit_code"], 0)
            self.assertEqual(spy_exec.call_args.kwargs["timeout_s"], 300.0)

            # Explicit timeout_s overrides cmd_spec.timeout_s.
            res_override = self.app_mgr.run_app_command(
                "agent-a",
                "box-a",
                "slowtool",
                "convert",
                timeout_s=42.5,
            )
            self.assertEqual(res_override["exit_code"], 0)
            self.assertEqual(spy_exec.call_args.kwargs["timeout_s"], 42.5)


class TestAppCLIAndDispatcherIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = AIOSConfig(home_dir=self.home)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_cli_group_subcommands_and_payload_field_names(self) -> None:
        expected_cmds = {"catalog", "install", "uninstall", "ls", "inspect", "run"}
        self.assertTrue(expected_cmds.issubset(set(app_group.commands.keys())))

        captured: list[tuple[str, dict[str, Any]]] = []

        def fake_invoke(_ctx: Any, cmd_name: str, payload: dict[str, Any]) -> None:
            captured.append((cmd_name, payload))

        runner = CliRunner()
        with mock.patch("aios.cli.app_cmd.invoke_command", side_effect=fake_invoke):
            res = runner.invoke(app_group, ["catalog"])
            self.assertEqual(res.exit_code, 0, msg=res.output)

            res = runner.invoke(app_group, ["install", "box1", "jq", "--installer", "apt", "--package", "jq"])
            self.assertEqual(res.exit_code, 0, msg=res.output)

            res = runner.invoke(app_group, ["ls", "--box-id", "box1"])
            self.assertEqual(res.exit_code, 0, msg=res.output)

            res = runner.invoke(app_group, ["inspect", "jq", "--box-id", "box1"])
            self.assertEqual(res.exit_code, 0, msg=res.output)

            res = runner.invoke(app_group, ["run", "--timeout", "30", "box1", "jq", "filter", "-r", ".name"])
            self.assertEqual(res.exit_code, 0, msg=res.output)

            res = runner.invoke(app_group, ["run", "box1", "ffmpeg", "convert", "-i", "in.mp4"])
            self.assertEqual(res.exit_code, 0, msg=res.output)

            res = runner.invoke(app_group, ["uninstall", "box1", "jq"])
            self.assertEqual(res.exit_code, 0, msg=res.output)

            # L2: manifest-only install without positional APP argument.
            manifest_path = self.home / "pyecho.json"
            manifest_path.write_text(
                json.dumps(_make_offline_pyecho_manifest("fromfile").to_dict()),
                encoding="utf-8",
            )
            res = runner.invoke(app_group, ["install", "box1", "--manifest-file", str(manifest_path)])
            self.assertEqual(res.exit_code, 0, msg=res.output)

            # Neither APP nor --manifest-file must fail.
            res_err = runner.invoke(app_group, ["install", "box1"])
            self.assertNotEqual(res_err.exit_code, 0)

        self.assertEqual(captured[0], ("app.catalog", {}))
        self.assertEqual(
            captured[1],
            ("app.install", {"box_id": "box1", "app": "jq", "installer": "apt", "packages": ["jq"]}),
        )
        self.assertEqual(captured[2], ("app.ls", {"box_id": "box1"}))
        self.assertEqual(captured[3], ("app.inspect", {"app_name": "jq", "box_id": "box1"}))
        self.assertEqual(
            captured[4],
            (
                "app.run",
                {
                    "box_id": "box1",
                    "app_name": "jq",
                    "command_name": "filter",
                    "extra_args": ["-r", ".name"],
                    "timeout_s": 30.0,
                },
            ),
        )
        self.assertEqual(
            captured[5],
            (
                "app.run",
                {
                    "box_id": "box1",
                    "app_name": "ffmpeg",
                    "command_name": "convert",
                    "extra_args": ["-i", "in.mp4"],
                },
            ),
        )
        self.assertEqual(captured[6], ("app.uninstall", {"box_id": "box1", "app_name": "jq"}))
        self.assertEqual(captured[7][0], "app.install")
        self.assertEqual(captured[7][1]["box_id"], "box1")
        self.assertEqual(captured[7][1]["app"], "fromfile")
        self.assertEqual(captured[7][1]["manifest"]["name"], "fromfile")

    def test_register_app_commands_and_dispatcher_end_to_end(self) -> None:
        # Verify standalone register_app_commands helper registers all 6 commands.
        standalone_reg = CommandRegistry()
        register_app_commands(standalone_reg)
        for name in ("app.catalog", "app.install", "app.uninstall", "app.ls", "app.inspect", "app.run"):
            self.assertIsNotNone(standalone_reg.get(name), f"Missing command {name}")

        # Full CommandDispatcher flow with KernelContext + LocalFallbackBackend.
        ctx = build_kernel(self.cfg, enable_browser=False)
        try:
            local_be = LocalFallbackBackend(self.home)
            box_mgr = BoxManager(
                config=self.cfg,
                store=ctx.store,
                policy=ctx.policy,
                bus=ctx.bus,
                backends={"local": local_be},
                default_backend="local",
            )
            box_mgr.create_box(box_id="disp-box", backend="local", start=True, caller_agent="root")

            app_mgr = AppManager(
                config=self.cfg,
                store=ctx.store,
                box_manager=box_mgr,
                policy=ctx.policy,
                bus=ctx.bus,
            )
            app_mgr.register_commands(ctx.registry)
            dispatcher = CommandDispatcher(ctx)

            # app.catalog
            cat_res = dispatcher.dispatch("app.catalog", {}, agent_id="root")
            self.assertTrue(cat_res.ok, msg=cat_res.error)
            self.assertGreaterEqual(cat_res.data["count"], 10)

            # app.install with custom offline manifest (L2: omit positional 'app', rely on manifest["name"])
            manifest_dict = _make_offline_pyecho_manifest("dispecho").to_dict()
            inst_res = dispatcher.dispatch(
                "app.install",
                {"box_id": "disp-box", "manifest": manifest_dict},
                agent_id="root",
            )
            self.assertTrue(inst_res.ok, msg=inst_res.error)
            self.assertEqual(inst_res.data["name"], "dispecho")

            # app.ls
            ls_res = dispatcher.dispatch("app.ls", {"box_id": "disp-box"}, agent_id="root")
            self.assertTrue(ls_res.ok, msg=ls_res.error)
            self.assertEqual(ls_res.data["count"], 1)

            # app.inspect
            insp_res = dispatcher.dispatch(
                "app.inspect",
                {"app_name": "dispecho", "box_id": "disp-box"},
                agent_id="root",
            )
            self.assertTrue(insp_res.ok, msg=insp_res.error)
            self.assertEqual(insp_res.data["name"], "dispecho")

            # app.run
            run_res = dispatcher.dispatch(
                "app.run",
                {
                    "box_id": "disp-box",
                    "app_name": "dispecho",
                    "command_name": "say",
                    "extra_args": ["via", "dispatcher"],
                },
                agent_id="root",
            )
            self.assertTrue(run_res.ok, msg=run_res.error)
            self.assertEqual(run_res.data["tool_name"], "app.dispecho.say")
            self.assertEqual(run_res.data["stdout"].strip(), "PYECHO:via|dispatcher")
            self.assertEqual(run_res.data["exit_code"], 0)

            # app.uninstall
            uninst_res = dispatcher.dispatch(
                "app.uninstall",
                {"box_id": "disp-box", "app_name": "dispecho"},
                agent_id="root",
            )
            self.assertTrue(uninst_res.ok, msg=uninst_res.error)
            self.assertTrue(uninst_res.data["uninstalled"])
        finally:
            ctx.store.close()


if __name__ == "__main__":
    unittest.main()
