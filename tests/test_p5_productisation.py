# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import io
import json
import os
import sqlite3
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from click.testing import CliRunner

import aios
from aios.apps import (
    AppCommandSpec,
    AppManager,
    AppManifest,
    REQUIRE_SIGNED_ENV_VAR,
    SIGNATURE_ALGORITHM,
    add_trusted_key,
    generate_signing_keypair,
    load_trusted_keys,
    sign_manifest,
)
from aios.box import BoxManager, LocalFallbackBackend
from aios.cli.backup_cmd import backup_group
from aios.cli.common import CLIState
from aios.cli.main import cli as main_cli
from aios.core.backup import (
    BACKUP_FORMAT_VERSION,
    CURRENT_SCHEMA_VERSION,
    MANIFEST_FILENAME,
    check_migration_status,
    create_backup,
    restore_backup,
    verify_backup,
)
from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.bus import EventBus
from aios.kernel.policy import AgentPolicy, PolicyEngine
from aios.store.sqlite_store import SQLiteStore

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import release_package  # noqa: E402


def _make_offline_app_manifest_dict(app_name: str = "sigtool") -> dict[str, Any]:
    install_code = "open('sigtool.py', 'w', encoding='utf-8').write('print(\"OK\")'); print('installed')"
    verify_code = "import os, sys; sys.exit(0 if os.path.isfile('sigtool.py') else 1)"
    manifest = AppManifest(
        name=app_name,
        version="1.0.0",
        description="Offline signed test app.",
        installer="custom",
        packages=[],
        install_cmd=[sys.executable, "-c", install_code],
        verify_cmd=[sys.executable, "-c", verify_code],
        commands=[
            AppCommandSpec(
                name="ping",
                argv_template=[sys.executable, "sigtool.py"],
                description="Print OK",
            )
        ],
    )
    return manifest.to_dict()


class TestSignedAppInstall(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home_dir = Path(self._tmp.name) / "aios_home"
        self.config = AIOSConfig(home_dir=self.home_dir)
        self.config.ensure_dirs()
        self.store = SQLiteStore(self.config.db_path)
        self.policy = PolicyEngine(self.store)
        self.bus = EventBus(self.store)
        self.backend = LocalFallbackBackend(self.home_dir)
        self.box_mgr = BoxManager(
            config=self.config,
            store=self.store,
            policy=self.policy,
            bus=self.bus,
            backends={"local": self.backend},
            default_backend="local",
        )
        self.app_mgr = AppManager(
            config=self.config,
            store=self.store,
            box_manager=self.box_mgr,
            policy=self.policy,
            bus=self.bus,
        )
        box = self.box_mgr.create_box(
            agent_id="root",
            name="p5-sig-box",
            network_mode="offline",
        )
        self.box_id = box["box_id"]
        self.box_mgr.start_box(self.box_id, caller_agent="root")

    def tearDown(self) -> None:
        try:
            self.box_mgr.remove_box(self.box_id, caller_agent="root", force=True)
        except Exception:
            pass
        self.store.close()
        self._tmp.cleanup()

    def test_signed_manifest_install_succeeds_and_records_verification(self) -> None:
        priv_pem, pub_pem, key_id = generate_signing_keypair()
        pinned_id = self.app_mgr.add_trusted_key(pub_pem)
        self.assertEqual(pinned_id, key_id)

        signed_manifest = sign_manifest(_make_offline_app_manifest_dict("sigok"), priv_pem)
        installed = self.app_mgr.install_app(
            "root",
            self.box_id,
            signed_manifest,
            require_signed=True,
        )
        sig_meta = installed["signature_verification"]
        self.assertTrue(sig_meta["signed"])
        self.assertTrue(sig_meta["verified"])
        self.assertEqual(sig_meta["key_id"], key_id)
        self.assertEqual(sig_meta["algorithm"], SIGNATURE_ALGORITHM)
        self.assertEqual(sig_meta["reason"], "ok")
        self.assertTrue(sig_meta["require_signed"])

        inspected = self.app_mgr.inspect_app("root", "sigok", box_id=self.box_id)
        self.assertTrue(inspected["signature_verification"]["verified"])
        self.assertEqual(inspected["signature_verification"]["key_id"], key_id)

    def test_unsigned_manifest_allowed_by_default_and_rejected_when_required(self) -> None:
        unsigned = _make_offline_app_manifest_dict("unsigok")
        res = self.app_mgr.install_app("root", self.box_id, unsigned)
        self.assertFalse(res["signature_verification"]["signed"])
        self.assertFalse(res["signature_verification"]["verified"])

        # Explicit require_signed=True must reject unsigned manifest
        with self.assertRaises(PolicyDeniedError):
            self.app_mgr.install_app(
                "root",
                self.box_id,
                _make_offline_app_manifest_dict("unsigblock"),
                require_signed=True,
            )

        # AIOS_REQUIRE_SIGNED_APPS=1 must also reject unsigned manifest
        with mock.patch.dict(os.environ, {REQUIRE_SIGNED_ENV_VAR: "1"}):
            with self.assertRaises(PolicyDeniedError):
                self.app_mgr.install_app(
                    "root",
                    self.box_id,
                    _make_offline_app_manifest_dict("unsigenv"),
                )

    def test_tampered_signed_manifest_rejected_even_without_require_signed(self) -> None:
        priv_pem, pub_pem, _ = generate_signing_keypair()
        self.app_mgr.add_trusted_key(pub_pem)

        tampered = sign_manifest(_make_offline_app_manifest_dict("tamperedapp"), priv_pem)
        tampered["description"] = "Tampered after signing!"

        with self.assertRaises(PolicyDeniedError) as ctx:
            self.app_mgr.install_app("root", self.box_id, tampered, require_signed=False)
        self.assertIn("verification failed", str(ctx.exception).lower())

    def test_untrusted_key_signed_manifest_rejected(self) -> None:
        priv_untrusted, _, _ = generate_signing_keypair()
        _, pub_trusted, _ = generate_signing_keypair()
        self.app_mgr.add_trusted_key(pub_trusted)

        signed_untrusted = sign_manifest(
            _make_offline_app_manifest_dict("untrustedapp"), priv_untrusted
        )
        with self.assertRaises(PolicyDeniedError) as ctx:
            self.app_mgr.install_app("root", self.box_id, signed_untrusted)
        self.assertIn("not trusted", str(ctx.exception).lower())

    def test_cli_app_install_signed_manifest_file(self) -> None:
        priv_pem, pub_pem, key_id = generate_signing_keypair()
        manifest_file = Path(self._tmp.name) / "signed_app.json"
        pub_file = Path(self._tmp.name) / "pub.pem"

        signed = sign_manifest(_make_offline_app_manifest_dict("clisig"), priv_pem)
        manifest_file.write_text(json.dumps(signed), encoding="utf-8")
        pub_file.write_text(pub_pem, encoding="utf-8")

        runner = CliRunner()
        res = runner.invoke(
            main_cli,
            [
                "--home",
                str(self.home_dir),
                "--standalone",
                "--json",
                "app",
                "install",
                self.box_id,
                "--manifest-file",
                str(manifest_file),
                "--trusted-key",
                str(pub_file),
                "--require-signed",
            ],
        )
        self.assertEqual(res.exit_code, 0, res.output)
        payload = json.loads(res.output)
        self.assertTrue(payload["ok"])
        sig_ver = payload["data"]["signature_verification"]
        self.assertTrue(sig_ver["verified"])
        self.assertEqual(sig_ver["key_id"], key_id)

    def test_non_root_trusted_keys_bypass_rejected(self) -> None:
        priv_pem, pub_pem, key_id = generate_signing_keypair()
        signed = sign_manifest(_make_offline_app_manifest_dict("workerbypass"), priv_pem)

        # Grant worker agent capabilities and own box
        worker_box = self.box_mgr.create_box(
            agent_id="worker",
            name="worker-sig-box",
            network_mode="offline",
        )
        worker_box_id = worker_box["box_id"]
        self.box_mgr.start_box(worker_box_id, caller_agent="worker")
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO agents (agent_id, name, role, status, metadata_json, created_at, updated_at)
                VALUES (?, ?, ?, 'active', '{}', ?, ?)
                """,
                ("worker", "worker", "worker", now, now),
            )
        self.policy.set_policy(
            AgentPolicy(
                agent_id="worker",
                capabilities=["app.read", "app.write", "app.exec", "app.custom"],
            )
        )
        try:
            # Non-root caller supplying ad-hoc trusted_keys must be rejected
            with self.assertRaises(PolicyDeniedError) as ctx:
                self.app_mgr.install_app(
                    "worker",
                    worker_box_id,
                    signed,
                    require_signed=True,
                    trusted_keys=[pub_pem],
                )
            self.assertIn("trusted_keys", str(ctx.exception))

            # Also rejected when AIOS_REQUIRE_SIGNED_APPS=1 is set
            with mock.patch.dict(os.environ, {REQUIRE_SIGNED_ENV_VAR: "1"}):
                with self.assertRaises(PolicyDeniedError):
                    self.app_mgr.install_app(
                        "worker",
                        worker_box_id,
                        signed,
                        trusted_keys=[pub_pem],
                    )

            # CLI --agent worker --trusted-key must also be rejected
            manifest_file = Path(self._tmp.name) / "worker_signed.json"
            pub_file = Path(self._tmp.name) / "worker_pub.pem"
            manifest_file.write_text(json.dumps(signed), encoding="utf-8")
            pub_file.write_text(pub_pem, encoding="utf-8")
            runner = CliRunner()
            res = runner.invoke(
                main_cli,
                [
                    "--home",
                    str(self.home_dir),
                    "--agent",
                    "worker",
                    "--standalone",
                    "--json",
                    "app",
                    "install",
                    worker_box_id,
                    "--manifest-file",
                    str(manifest_file),
                    "--trusted-key",
                    str(pub_file),
                ],
            )
            self.assertNotEqual(res.exit_code, 0)
            self.assertIn("ERR_POLICY_DENIED", res.output)

            # Once pinned out-of-band by root, non-root install without ad-hoc trusted_keys succeeds
            self.app_mgr.add_trusted_key(pub_pem)
            with mock.patch.dict(os.environ, {REQUIRE_SIGNED_ENV_VAR: "1"}):
                installed = self.app_mgr.install_app("worker", worker_box_id, signed)
            self.assertTrue(installed["signature_verification"]["verified"])
            self.assertEqual(installed["signature_verification"]["key_id"], key_id)
        finally:
            self.box_mgr.remove_box(worker_box_id, caller_agent="root", force=True)

    def test_symlinked_trusted_app_keys_dir_rejected(self) -> None:
        _, attacker_pub, attacker_kid = generate_signing_keypair()
        ext_dir = Path(self._tmp.name) / "attacker_keys"
        ext_dir.mkdir(parents=True, exist_ok=True)
        (ext_dir / "evil.pem").write_text(attacker_pub, encoding="utf-8")

        keys_dir = self.home_dir / "keys"
        keys_dir.mkdir(parents=True, exist_ok=True)
        symlink_dir = keys_dir / "trusted_app_keys"
        os.symlink(ext_dir, symlink_dir)

        loaded = load_trusted_keys(self.home_dir)
        self.assertNotIn(attacker_kid, loaded)


class TestBackupRestoreAndMigration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.src_home = self.tmp_root / "src_home"
        self.cfg = AIOSConfig(home_dir=self.src_home)
        self.cfg.ensure_dirs()

        # Populate SQLite state
        self.store = SQLiteStore(self.cfg.db_path)
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO memory_kv (namespace, key, value_json, agent_id, created_at, updated_at)
                VALUES ('default', 'greeting', '"hello-p5"', 'root', ?, ?)
                """,
                (now, now),
            )
        self.store.close()

        # Populate Brain Markdown notes
        brain_shared = self.src_home / "brain" / "shared"
        brain_shared.mkdir(parents=True, exist_ok=True)
        (brain_shared / "roadmap.md").write_text(
            "---\ntitle: Roadmap\n---\n# AIOS v5\nBackup roundtrip note.\n",
            encoding="utf-8",
        )
        # Populate sensitive vault file & trusted key
        self.cfg.vault_path.write_text('{"version": 1, "keys": []}\n', encoding="utf-8")
        _, pub_pem, _ = generate_signing_keypair()
        add_trusted_key(self.src_home, pub_pem)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_backup_verify_and_restore_roundtrip(self) -> None:
        archive = self.tmp_root / "aios_backup.tar.gz"
        created = create_backup(self.cfg, archive)
        self.assertEqual(created["format_version"], BACKUP_FORMAT_VERSION)
        self.assertIn("aios.db", created["files"])
        self.assertIn("brain/shared/roadmap.md", created["files"])
        self.assertIn("vault.json", created["files"])
        self.assertIn("keys/trusted_app_keys.json", created["files"])

        verified = verify_backup(archive)
        self.assertTrue(verified["valid"], verified.get("errors"))
        self.assertEqual(verified["errors"], [])

        fresh_home = self.tmp_root / "fresh_home"
        restored = restore_backup(archive, fresh_home)
        self.assertTrue(restored["restored"])
        self.assertTrue(restored["migration"]["integrity_ok"])
        self.assertTrue(restored["migration"]["data_preserved"])

        # Verify Brain note restored
        restored_note = (fresh_home / "brain" / "shared" / "roadmap.md").read_text(encoding="utf-8")
        self.assertIn("Backup roundtrip note.", restored_note)

        # Verify SQLite state restored
        rstore = SQLiteStore(fresh_home / "aios.db")
        try:
            row = rstore.fetchone(
                "SELECT value_json FROM memory_kv WHERE namespace = 'default' AND key = 'greeting'"
            )
            self.assertIsNotNone(row)
            assert row is not None
            self.assertEqual(row["value_json"], '"hello-p5"')
        finally:
            rstore.close()

        # Verify sensitive file permissions
        vault_mode = (fresh_home / "vault.json").stat().st_mode & 0o777
        self.assertEqual(vault_mode, 0o600)

        # Restoring into non-empty target without force must raise ConflictError
        with self.assertRaises(ConflictError):
            restore_backup(archive, fresh_home, force=False)

    def test_backup_tamper_detection(self) -> None:
        archive = self.tmp_root / "orig.tar.gz"
        create_backup(self.cfg, archive)

        # Repack archive with tampered brain note but original manifest
        tampered = self.tmp_root / "tampered.tar.gz"
        with tarfile.open(str(archive), "r:gz") as src_tf, tarfile.open(str(tampered), "w:gz") as dst_tf:
            for member in src_tf.getmembers():
                f = src_tf.extractfile(member)
                data = f.read() if f is not None else b""
                if member.name == "brain/shared/roadmap.md":
                    data = b"TAMPERED CONTENT"
                    member.size = len(data)
                dst_tf.addfile(member, io.BytesIO(data))

        v = verify_backup(tampered)
        self.assertFalse(v["valid"])
        self.assertTrue(any("SHA-256 mismatch" in e for e in v["errors"]))

        with self.assertRaises(UsageError):
            restore_backup(tampered, self.tmp_root / "should_not_restore")

    def test_backup_rejects_path_traversal_symlink_and_absolute_paths(self) -> None:
        def _write_malicious_tar(path: Path, build_fn: Any) -> None:
            with tarfile.open(str(path), "w:gz") as tf:
                build_fn(tf)
                manifest = json.dumps({
                    "format_version": BACKUP_FORMAT_VERSION,
                    "schema_version": CURRENT_SCHEMA_VERSION,
                    "files": {},
                }).encode("utf-8")
                mi = tarfile.TarInfo(name=MANIFEST_FILENAME)
                mi.size = len(manifest)
                tf.addfile(mi, io.BytesIO(manifest))

        # 1. Path traversal
        trav = self.tmp_root / "trav.tar.gz"
        def _add_trav(tf: tarfile.TarFile) -> None:
            ti = tarfile.TarInfo(name="../escape.txt")
            ti.size = 4
            tf.addfile(ti, io.BytesIO(b"evil"))
        _write_malicious_tar(trav, _add_trav)
        self.assertFalse(verify_backup(trav)["valid"])
        with self.assertRaises(UsageError):
            restore_backup(trav, self.tmp_root / "t_trav")

        # 2. Symlink
        sym = self.tmp_root / "sym.tar.gz"
        def _add_sym(tf: tarfile.TarFile) -> None:
            ti = tarfile.TarInfo(name="brain/link.md")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        _write_malicious_tar(sym, _add_sym)
        self.assertFalse(verify_backup(sym)["valid"])
        with self.assertRaises(UsageError):
            restore_backup(sym, self.tmp_root / "t_sym")

        # 3. Absolute path
        abs_tar = self.tmp_root / "abs.tar.gz"
        def _add_abs(tf: tarfile.TarFile) -> None:
            ti = tarfile.TarInfo(name="/tmp/absolute_evil.txt")
            ti.size = 4
            tf.addfile(ti, io.BytesIO(b"evil"))
        _write_malicious_tar(abs_tar, _add_abs)
        self.assertFalse(verify_backup(abs_tar)["valid"])
        with self.assertRaises(UsageError):
            restore_backup(abs_tar, self.tmp_root / "t_abs")

    def test_migration_check_from_simulated_legacy_db(self) -> None:
        legacy_db = self.tmp_root / "legacy_v3.db"
        conn = sqlite3.connect(str(legacy_db))
        try:
            conn.executescript(
                """
                CREATE TABLE agents (
                    agent_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_heartbeat TEXT
                );
                CREATE TABLE audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    command TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    exit_code INTEGER NOT NULL,
                    duration_ms REAL NOT NULL,
                    error_code TEXT,
                    created_at TEXT NOT NULL
                );
                INSERT INTO agents (agent_id, name, role, created_at, updated_at)
                VALUES ('legacy-agent', 'Legacy', 'worker', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
                INSERT INTO audit_log (trace_id, agent_id, command, args_json, ok, exit_code, duration_ms, created_at)
                VALUES ('tr_legacy', 'legacy-agent', 'system.status', '{}', 1, 0, 1.2, '2026-01-01T00:00:00Z');
                """
            )
            conn.commit()
        finally:
            conn.close()

        status = check_migration_status(legacy_db, apply=False)
        self.assertTrue(status["compatible"])
        self.assertTrue(status["needs_migration"])
        self.assertEqual(status["detected_version"], "3.0")
        self.assertIn("audit_log.prev_hash", status["missing_columns"])
        self.assertIn("audit_log.entry_hash", status["missing_columns"])
        self.assertIn("memory_kv", status["missing_tables"])

        migrated = check_migration_status(legacy_db, apply=True)
        self.assertTrue(migrated["applied"])
        self.assertTrue(migrated["integrity_ok"])
        self.assertTrue(migrated["data_preserved"])
        self.assertEqual(migrated["row_counts_after"]["agents"], 1)
        self.assertEqual(migrated["row_counts_after"]["audit_log"], 1)

        # Re-checking after migration reports up to date
        after = check_migration_status(legacy_db, apply=False)
        self.assertFalse(after["needs_migration"])
        self.assertEqual(after["detected_version"], CURRENT_SCHEMA_VERSION)

        # Incompatible future version rejected
        future_db = self.tmp_root / "future_v99.db"
        fconn = sqlite3.connect(str(future_db))
        try:
            fconn.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            fconn.execute("INSERT INTO schema_meta (key, value) VALUES ('schema_version', '99.0')")
            fconn.commit()
        finally:
            fconn.close()
        future_status = check_migration_status(future_db, apply=False)
        self.assertFalse(future_status["compatible"])
        with self.assertRaises(UsageError):
            check_migration_status(future_db, apply=True)

    def test_backup_cli_commands_and_guards(self) -> None:
        runner = CliRunner()
        archive = self.tmp_root / "cli_backup.tar.gz"
        target_home = self.tmp_root / "cli_restored"

        # Non-root agent denied
        res_nonroot = runner.invoke(
            main_cli,
            ["--home", str(self.src_home), "--agent", "worker", "--json", "backup", "create", str(archive)],
        )
        self.assertNotEqual(res_nonroot.exit_code, 0)
        self.assertIn("ERR_POLICY_DENIED", res_nonroot.output)

        # Interactive daemon shell denied
        res_shell = runner.invoke(
            backup_group,
            ["--home", str(self.src_home), "--json", "create", str(archive)],
            obj=CLIState(in_shell=True),
        )
        self.assertIn("ERR_POLICY_DENIED", res_shell.output)

        # Valid create -> verify -> restore via CLI
        res_create = runner.invoke(
            main_cli,
            ["--home", str(self.src_home), "--json", "backup", "create", str(archive)],
        )
        self.assertEqual(res_create.exit_code, 0, res_create.output)
        self.assertTrue(json.loads(res_create.output)["ok"])

        res_verify = runner.invoke(
            main_cli,
            ["--json", "backup", "verify", str(archive)],
        )
        self.assertEqual(res_verify.exit_code, 0, res_verify.output)
        self.assertTrue(json.loads(res_verify.output)["data"]["valid"])

        res_restore = runner.invoke(
            main_cli,
            ["--json", "backup", "restore", str(archive), "--target-home", str(target_home)],
        )
        self.assertEqual(res_restore.exit_code, 0, res_restore.output)
        self.assertTrue(json.loads(res_restore.output)["data"]["restored"])
        self.assertTrue((target_home / "brain" / "shared" / "roadmap.md").is_file())

    def test_atomic_restore_and_stale_wal_cleanup(self) -> None:
        archive = self.tmp_root / "wal_test.tar.gz"
        create_backup(self.cfg, archive)

        target_home = self.tmp_root / "existing_home"
        target_home.mkdir(parents=True, exist_ok=True)
        (target_home / "aios.db").write_bytes(b"old-db-bytes")
        (target_home / "aios.db-wal").write_bytes(b"corrupt-stale-wal-bytes")
        (target_home / "aios.db-shm").write_bytes(b"corrupt-stale-shm-bytes")
        (target_home / "stale_marker.txt").write_text("stale", encoding="utf-8")

        restored = restore_backup(archive, target_home, force=True)
        self.assertTrue(restored["restored"])
        self.assertFalse((target_home / "aios.db-wal").exists())
        self.assertFalse((target_home / "aios.db-shm").exists())
        self.assertFalse((target_home / "stale_marker.txt").exists())

        # Permissions hardened: aios.db 0o600, directories 0o700
        self.assertEqual((target_home / "aios.db").stat().st_mode & 0o777, 0o600)
        self.assertEqual(target_home.stat().st_mode & 0o777, 0o700)
        self.assertEqual((target_home / "brain" / "shared").stat().st_mode & 0o777, 0o700)

        # Failed migration in staging must NOT clobber existing target_home
        bad_db = self.tmp_root / "bad_v99.db"
        bconn = sqlite3.connect(str(bad_db))
        try:
            bconn.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            bconn.execute("INSERT INTO schema_meta (key, value) VALUES ('schema_version', '99.0')")
            bconn.commit()
        finally:
            bconn.close()
        bad_db_bytes = bad_db.read_bytes()
        bad_archive = self.tmp_root / "bad_schema_db.tar.gz"
        import hashlib
        with tarfile.open(str(bad_archive), "w:gz") as tf:
            ti = tarfile.TarInfo(name="aios.db")
            ti.size = len(bad_db_bytes)
            tf.addfile(ti, io.BytesIO(bad_db_bytes))
            manifest_bytes = json.dumps({
                "format_version": BACKUP_FORMAT_VERSION,
                "schema_version": CURRENT_SCHEMA_VERSION,
                "files": {
                    "aios.db": {
                        "sha256": hashlib.sha256(bad_db_bytes).hexdigest(),
                        "size": len(bad_db_bytes),
                    }
                },
            }).encode("utf-8")
            mi = tarfile.TarInfo(name=MANIFEST_FILENAME)
            mi.size = len(manifest_bytes)
            tf.addfile(mi, io.BytesIO(manifest_bytes))

        marker = target_home / "keep_me.txt"
        marker.write_text("intact", encoding="utf-8")
        with self.assertRaises(UsageError):
            restore_backup(bad_archive, target_home, force=True)
        self.assertTrue(marker.is_file())
        self.assertEqual(marker.read_text(encoding="utf-8"), "intact")

    def test_decompression_bomb_caps_rejected(self) -> None:
        archive = self.tmp_root / "cap_test.tar.gz"
        create_backup(self.cfg, archive)

        with mock.patch("aios.core.backup.MAX_TOTAL_UNCOMPRESSED_BYTES", 64):
            v = verify_backup(archive)
            self.assertFalse(v["valid"])
            self.assertTrue(any("total uncompressed size" in e for e in v["errors"]))
            with self.assertRaises(UsageError):
                restore_backup(archive, self.tmp_root / "bomb_target_total")
            self.assertFalse((self.tmp_root / "bomb_target_total").exists())

        with mock.patch("aios.core.backup.MAX_ARCHIVE_MEMBERS", 1):
            v_cnt = verify_backup(archive)
            self.assertFalse(v_cnt["valid"])
            self.assertTrue(any("maximum member count" in e for e in v_cnt["errors"]))

        with mock.patch("aios.core.backup.MAX_MEMBER_BYTES", 32):
            v_mem = verify_backup(archive)
            self.assertFalse(v_mem["valid"])
            self.assertTrue(any("maximum member size" in e for e in v_mem["errors"]))

    def test_no_vault_excludes_keys_directory(self) -> None:
        secret_key = self.src_home / "keys" / "private_signing.pem"
        secret_key.parent.mkdir(parents=True, exist_ok=True)
        secret_key.write_text("PRIVATE KEY MATERIAL", encoding="utf-8")

        archive = self.tmp_root / "no_vault.tar.gz"
        created = create_backup(self.cfg, archive, include_vault=False)
        self.assertNotIn("vault.json", created["files"])
        self.assertFalse(any(f == "keys" or f.startswith("keys/") for f in created["files"]))
        self.assertIn("aios.db", created["files"])

    def test_normalized_tar_member_collision_and_bool_size_rejected(self) -> None:
        import hashlib
        note_bytes = b"hello"
        note_sha = hashlib.sha256(note_bytes).hexdigest()

        # 1. ./ prefix on manifest or member rejected
        dot_tar = self.tmp_root / "dot_prefix.tar.gz"
        with tarfile.open(str(dot_tar), "w:gz") as tf:
            ti = tarfile.TarInfo(name="./brain/note.md")
            ti.size = len(note_bytes)
            tf.addfile(ti, io.BytesIO(note_bytes))
            manifest_bytes = json.dumps({
                "format_version": BACKUP_FORMAT_VERSION,
                "schema_version": CURRENT_SCHEMA_VERSION,
                "files": {"brain/note.md": {"sha256": note_sha, "size": len(note_bytes)}},
            }).encode("utf-8")
            mi = tarfile.TarInfo(name=MANIFEST_FILENAME)
            mi.size = len(manifest_bytes)
            tf.addfile(mi, io.BytesIO(manifest_bytes))
        self.assertFalse(verify_backup(dot_tar)["valid"])
        with self.assertRaises(UsageError):
            restore_backup(dot_tar, self.tmp_root / "t_dot")

        # 2. Duplicate slash rejected
        dup_slash_tar = self.tmp_root / "dup_slash.tar.gz"
        with tarfile.open(str(dup_slash_tar), "w:gz") as tf:
            ti = tarfile.TarInfo(name="brain//note.md")
            ti.size = len(note_bytes)
            tf.addfile(ti, io.BytesIO(note_bytes))
            manifest_bytes = json.dumps({
                "format_version": BACKUP_FORMAT_VERSION,
                "schema_version": CURRENT_SCHEMA_VERSION,
                "files": {"brain/note.md": {"sha256": note_sha, "size": len(note_bytes)}},
            }).encode("utf-8")
            mi = tarfile.TarInfo(name=MANIFEST_FILENAME)
            mi.size = len(manifest_bytes)
            tf.addfile(mi, io.BytesIO(manifest_bytes))
        self.assertFalse(verify_backup(dup_slash_tar)["valid"])

        # 3. Boolean size in manifest rejected
        bool_size_tar = self.tmp_root / "bool_size.tar.gz"
        one_byte = b"x"
        with tarfile.open(str(bool_size_tar), "w:gz") as tf:
            ti = tarfile.TarInfo(name="brain/one.md")
            ti.size = 1
            tf.addfile(ti, io.BytesIO(one_byte))
            manifest_bytes = json.dumps({
                "format_version": BACKUP_FORMAT_VERSION,
                "schema_version": CURRENT_SCHEMA_VERSION,
                "files": {
                    "brain/one.md": {
                        "sha256": hashlib.sha256(one_byte).hexdigest(),
                        "size": True,
                    }
                },
            }).encode("utf-8")
            mi = tarfile.TarInfo(name=MANIFEST_FILENAME)
            mi.size = len(manifest_bytes)
            tf.addfile(mi, io.BytesIO(manifest_bytes))
        v_bool = verify_backup(bool_size_tar)
        self.assertFalse(v_bool["valid"])
        self.assertTrue(any("expected integer" in e for e in v_bool["errors"]))

    def test_backup_cli_dry_run_and_all_subcommand_guards(self) -> None:
        runner = CliRunner()
        archive = self.tmp_root / "dry_run_backup.tar.gz"

        # --dry-run on create does not write file
        res_dry_create = runner.invoke(
            main_cli,
            ["--home", str(self.src_home), "--dry-run", "--json", "backup", "create", str(archive)],
        )
        self.assertEqual(res_dry_create.exit_code, 0, res_dry_create.output)
        self.assertTrue(json.loads(res_dry_create.output)["data"]["dry_run"])
        self.assertFalse(archive.exists())

        # Create real archive for verify/restore dry-run and guard checks
        create_backup(self.cfg, archive)

        # --dry-run on restore does not write target_home
        dry_target = self.tmp_root / "dry_restore_target"
        res_dry_restore = runner.invoke(
            main_cli,
            ["--dry-run", "--json", "backup", "restore", str(archive), "--target-home", str(dry_target)],
        )
        self.assertEqual(res_dry_restore.exit_code, 0, res_dry_restore.output)
        self.assertTrue(json.loads(res_dry_restore.output)["data"]["dry_run"])
        self.assertFalse(dry_target.exists())

        # --dry-run on check-migration --apply does not mutate DB
        legacy_db = self.tmp_root / "dry_legacy.db"
        conn = sqlite3.connect(str(legacy_db))
        try:
            conn.execute("CREATE TABLE agents (agent_id TEXT PRIMARY KEY)")
            conn.commit()
        finally:
            conn.close()
        res_dry_mig = runner.invoke(
            main_cli,
            ["--dry-run", "--json", "backup", "check-migration", "--db", str(legacy_db), "--apply"],
        )
        self.assertEqual(res_dry_mig.exit_code, 0, res_dry_mig.output)
        mig_payload = json.loads(res_dry_mig.output)["data"]
        self.assertTrue(mig_payload["dry_run"])
        self.assertFalse(mig_payload["applied"])
        self.assertTrue(check_migration_status(legacy_db, apply=False)["needs_migration"])

        # Non-root and shell guards enforced on verify and check-migration, with exit_code in JSON
        for sub_argv in (
            ["verify", str(archive)],
            ["check-migration", "--db", str(legacy_db)],
        ):
            res_nr = runner.invoke(
                main_cli,
                ["--agent", "worker", "--json", "backup", *sub_argv],
            )
            self.assertNotEqual(res_nr.exit_code, 0)
            err_json = json.loads(res_nr.output)
            self.assertEqual(err_json["error"]["code"], "ERR_POLICY_DENIED")
            self.assertIn("exit_code", err_json)
            self.assertNotEqual(err_json["exit_code"], 0)

            res_sh = runner.invoke(
                backup_group,
                ["--json", *sub_argv],
                obj=CLIState(in_shell=True),
            )
            sh_json = json.loads(res_sh.output)
            self.assertEqual(sh_json["error"]["code"], "ERR_POLICY_DENIED")
            self.assertIn("exit_code", sh_json)
            self.assertNotEqual(sh_json["exit_code"], 0)


class TestReleasePackagingAndSigning(unittest.TestCase):
    def test_release_build_sign_verify_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "dist"
            artifacts = release_package.build_artifacts(REPO_ROOT, out_dir, prefer_tarball=True)
            self.assertEqual(len(artifacts), 1)
            self.assertTrue(artifacts[0].name.endswith(".tar.gz"))

            sums_path = out_dir / release_package.DEFAULT_SHA256SUMS_NAME
            checksums = release_package.generate_sha256sums(artifacts, sums_path)
            self.assertIn(artifacts[0].name, checksums)

            priv_pem, pub_pem, key_id = release_package.generate_release_keypair()
            envelope = release_package.sign_release(sums_path, priv_pem)
            self.assertEqual(envelope["key_id"], key_id)

            ok, reason, details = release_package.verify_release(out_dir, pub_pem)
            self.assertTrue(ok, reason)
            self.assertEqual(details["key_id"], key_id)
            self.assertIn(artifacts[0].name, details["verified_files"])

            # Wrong public key rejected
            _, other_pub, _ = release_package.generate_release_keypair()
            ok_wrong, reason_wrong, _ = release_package.verify_release(out_dir, other_pub)
            self.assertFalse(ok_wrong)
            self.assertIn("does not match", reason_wrong.lower())

            # Tampered artifact rejected
            with artifacts[0].open("ab") as fh:
                fh.write(b"\x00")
            ok_tamper, reason_tamper, _ = release_package.verify_release(out_dir, pub_pem)
            self.assertFalse(ok_tamper)
            self.assertIn("sha-256 mismatch", reason_tamper.lower())

    def test_packaging_metadata_and_dockerfile_hygiene(self) -> None:
        pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertIn("version", pyproject_data["project"].get("dynamic", []))
        self.assertEqual(
            pyproject_data["tool"]["setuptools"]["dynamic"]["version"]["attr"],
            "aios.__version__",
        )
        self.assertEqual(pyproject_data["project"]["scripts"]["aios"], "aios.cli.main:main")
        self.assertEqual(aios.__version__, "5.0.0")

        dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertIn("HEALTHCHECK", dockerfile)
        self.assertTrue((REPO_ROOT / "docs" / "UPGRADE_AND_PACKAGING.md").is_file())

    def test_release_key_out_inside_out_dir_rejected_and_outside_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            out_dir = tmp_root / "dist"

            # Missing --key-out with --generate-key must fail
            rc_missing = release_package.main(
                ["build", "--out", str(out_dir), "--generate-key", "--tarball-only"]
            )
            self.assertNotEqual(rc_missing, 0)

            # --key-out inside --out must be refused
            bad_key_path = out_dir / "release_signing.key.pem"
            rc_inside = release_package.main(
                [
                    "build",
                    "--out",
                    str(out_dir),
                    "--generate-key",
                    "--key-out",
                    str(bad_key_path),
                    "--tarball-only",
                ]
            )
            self.assertNotEqual(rc_inside, 0)
            self.assertFalse(bad_key_path.exists())

            # --key-out outside --out succeeds with 0o600 permissions
            safe_key_path = tmp_root / "secrets" / "release_signing.key.pem"
            rc_ok = release_package.main(
                [
                    "build",
                    "--out",
                    str(out_dir),
                    "--generate-key",
                    "--key-out",
                    str(safe_key_path),
                    "--tarball-only",
                ]
            )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(safe_key_path.is_file())
            self.assertEqual(safe_key_path.stat().st_mode & 0o777, 0o600)
            self.assertFalse((out_dir / "release_signing.key.pem").exists())

            pub_pem = (out_dir / "release_signing.pub.pem").read_text(encoding="utf-8")
            ok, reason, _ = release_package.verify_release(out_dir, pub_pem)
            self.assertTrue(ok, reason)

    def test_source_tarball_excludes_secrets_and_is_reproducible(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            fake_repo = tmp_root / "repo"
            (fake_repo / "aios").mkdir(parents=True, exist_ok=True)
            (fake_repo / "aios" / "__init__.py").write_text('__version__ = "4.0.0"\n', encoding="utf-8")
            (fake_repo / "aios" / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (fake_repo / "aios" / "priv.key").write_text("KEY\n", encoding="utf-8")
            (fake_repo / "aios" / "cert.pem").write_text("PEM\n", encoding="utf-8")
            (fake_repo / "aios" / "local.db").write_text("DB\n", encoding="utf-8")

            out1 = tmp_root / "out1"
            out2 = tmp_root / "out2"
            tb1 = release_package.build_source_tarball(fake_repo, out1, version="4.0.0")
            tb2 = release_package.build_source_tarball(fake_repo, out2, version="4.0.0")

            with tarfile.open(str(tb1), "r:gz") as tf:
                names = tf.getnames()
            self.assertIn("aios-4.0.0/aios/__init__.py", names)
            for forbidden in (".env", "priv.key", "cert.pem", "local.db"):
                self.assertFalse(any(n.endswith(forbidden) for n in names), f"Found forbidden {forbidden} in {names}")

            # Reproducible gzip mtime=0 -> identical bytes
            self.assertEqual(tb1.read_bytes(), tb2.read_bytes())


if __name__ == "__main__":
    unittest.main()
