# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Online SQLite + Brain vault backup, verification, safe restore, and schema migration checks."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Optional, Sequence, Union

import aios
from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, UsageError
from aios.core.models import utc_now_iso
from aios.store.sqlite_store import SQLiteStore, _load_schema_sql

BACKUP_FORMAT_VERSION: str = "aios.backup.v1"
MANIFEST_FILENAME: str = "backup_manifest.json"
CURRENT_SCHEMA_VERSION: str = "4.0"
MIN_SUPPORTED_SCHEMA_MAJOR: int = 3
MAX_SUPPORTED_SCHEMA_MAJOR: int = 5

CHUNK_SIZE: int = 65536  # 64 KiB
MAX_ARCHIVE_MEMBERS: int = 50_000
MAX_MEMBER_BYTES: int = 256 * 1024 * 1024  # 256 MiB
MAX_TOTAL_UNCOMPRESSED_BYTES: int = 1024 * 1024 * 1024  # 1 GiB
MAX_MANIFEST_BYTES: int = 16 * 1024 * 1024  # 16 MiB

_SENSITIVE_FILENAMES: frozenset[str] = frozenset(
    {
        "aios.db",
        "daemon.json",
        "vault.json",
        "provider_master.key",
        "provider_master.salt",
        "trusted_app_keys.json",
    }
)
_SENSITIVE_SUFFIXES: tuple[str, ...] = (".key", ".pem")
_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)


def _resolve_config(config: Union[AIOSConfig, Path, str]) -> AIOSConfig:
    if isinstance(config, AIOSConfig):
        return config
    return AIOSConfig(home_dir=Path(config))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest, _ = _sha256_and_size_file(path)
    return digest


def _sha256_and_size_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def _sha256_stream(fh: BinaryIO) -> str:
    h = hashlib.sha256()
    while True:
        chunk = fh.read(CHUNK_SIZE)
        if not chunk:
            break
        h.update(chunk)
    return h.hexdigest()


def _is_sensitive_entry(norm_name: str, dest: Path) -> bool:
    return (
        dest.name in _SENSITIVE_FILENAMES
        or dest.name.endswith(_SENSITIVE_SUFFIXES)
        or norm_name == "keys"
        or norm_name.startswith("keys/")
    )


def _mkdir_0700(path: Path, root: Path) -> None:
    """Create ``path`` (which must be under ``root``) and enforce ``0o700`` on every directory."""
    rel = path.relative_to(root)
    cur = root
    if not cur.exists():
        cur.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(cur, 0o700)
    for part in rel.parts:
        cur = cur / part
        cur.mkdir(exist_ok=True, mode=0o700)
        os.chmod(cur, 0o700)


def _checkpoint_and_clean_wal(db_path: Path) -> None:
    """Flush WAL changes into ``db_path`` and remove transient ``-wal``/``-shm`` sidecar files."""
    if not db_path.is_file():
        return
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("PRAGMA journal_mode=DELETE")
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{db_path}{suffix}")
        try:
            if sidecar.exists() or sidecar.is_symlink():
                sidecar.unlink()
        except OSError:
            pass


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
        os.chmod(path, mode)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _snapshot_sqlite_db(src_db_path: Path, dst_db_path: Path) -> None:
    """Create a crash-consistent online snapshot using ``sqlite3.Connection.backup``."""
    src_conn = sqlite3.connect(str(src_db_path), timeout=10.0)
    try:
        dst_conn = sqlite3.connect(str(dst_db_path))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()


def _parse_schema_major(version_str: str) -> Optional[int]:
    cleaned = str(version_str or "").strip().lstrip("vV")
    if not cleaned:
        return None
    head = cleaned.split(".", 1)[0]
    if head.isdigit():
        return int(head)
    return None


def _is_schema_version_compatible(version_str: str) -> bool:
    major = _parse_schema_major(version_str)
    if major is None:
        return False
    return MIN_SUPPORTED_SCHEMA_MAJOR <= major <= MAX_SUPPORTED_SCHEMA_MAJOR


def _expected_core_tables() -> set[str]:
    sql = _load_schema_sql()
    return set(_CREATE_TABLE_RE.findall(sql))


def _detect_db_schema_version(conn: sqlite3.Connection) -> str:
    tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    if "schema_meta" in tables:
        row = conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()
        if row is not None and str(row[0]).strip():
            return str(row[0]).strip()

    # Heuristic inference for legacy v3/v4 databases without explicit schema_version row.
    if {"boxes", "box_apps"} & tables or "brain_nodes" in tables:
        return "4.0"
    if "audit_log" in tables:
        cols = {
            r[1] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()
        }
        if "prev_hash" in cols and "entry_hash" in cols:
            return "4.0"
        return "3.0"
    if tables:
        return "3.0"
    return CURRENT_SCHEMA_VERSION


def _table_row_counts(conn: sqlite3.Connection, tables: Sequence[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for tbl in sorted(tables):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tbl):
            continue
        try:
            row = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()
            counts[tbl] = int(row[0]) if row is not None else 0
        except sqlite3.Error:
            continue
    return counts


def check_migration_status(
    db_path: Union[Path, str],
    *,
    apply: bool = False,
) -> dict[str, Any]:
    """Inspect a SQLite DB for v3/v4 -> v4/v5 schema compatibility and optionally migrate in place.

    Preserves all existing rows and verifies ``PRAGMA integrity_check`` after applying migrations.
    """
    resolved = Path(db_path).expanduser().resolve()
    if not resolved.is_file():
        raise UsageError(
            f"SQLite database not found: '{resolved}'",
            details={"db_path": str(resolved)},
        )

    expected_tables = _expected_core_tables()

    conn = sqlite3.connect(str(resolved), timeout=10.0)
    try:
        integrity_before = conn.execute("PRAGMA integrity_check").fetchone()
        if integrity_before is None or str(integrity_before[0]).lower() != "ok":
            raise UsageError(
                f"SQLite integrity_check failed before migration: {integrity_before}",
                details={"db_path": str(resolved)},
            )
        existing_tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        detected_version = _detect_db_schema_version(conn)
        missing_tables = sorted(expected_tables - existing_tables)

        missing_columns: list[str] = []
        if "audit_log" in existing_tables:
            audit_cols = {
                r[1] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()
            }
            for col in ("prev_hash", "entry_hash"):
                if col not in audit_cols:
                    missing_columns.append(f"audit_log.{col}")

        counts_before = _table_row_counts(conn, sorted(existing_tables))
    finally:
        conn.close()

    compatible = _is_schema_version_compatible(detected_version)
    needs_migration = bool(
        missing_tables
        or missing_columns
        or detected_version != CURRENT_SCHEMA_VERSION
    )

    result: dict[str, Any] = {
        "db_path": str(resolved),
        "detected_version": detected_version,
        "target_version": CURRENT_SCHEMA_VERSION,
        "compatible": compatible,
        "needs_migration": needs_migration,
        "missing_tables": missing_tables,
        "missing_columns": missing_columns,
        "applied": False,
        "integrity_ok": True,
        "data_preserved": True,
        "row_counts_before": counts_before,
    }

    if not compatible:
        if apply:
            raise UsageError(
                f"Incompatible database schema version '{detected_version}' "
                f"(supported major versions: {MIN_SUPPORTED_SCHEMA_MAJOR}-{MAX_SUPPORTED_SCHEMA_MAJOR}).",
                details={
                    "detected_version": detected_version,
                    "target_version": CURRENT_SCHEMA_VERSION,
                },
            )
        return result

    if apply:
        store = SQLiteStore(resolved)
        try:
            with store.transaction(immediate=True) as wconn:
                wconn.execute(
                    """
                    INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (CURRENT_SCHEMA_VERSION,),
                )
                wconn.execute(
                    """
                    INSERT INTO schema_meta (key, value) VALUES ('migrated_at', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (utc_now_iso(),),
                )
        finally:
            store.close()

        conn_after = sqlite3.connect(str(resolved), timeout=10.0)
        try:
            integrity_after = conn_after.execute("PRAGMA integrity_check").fetchone()
            integrity_ok = (
                integrity_after is not None and str(integrity_after[0]).lower() == "ok"
            )
            tables_after = {
                row[0]
                for row in conn_after.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            counts_after = _table_row_counts(conn_after, sorted(tables_after))
        finally:
            conn_after.close()

        data_preserved = all(
            counts_after.get(tbl, 0) >= count
            for tbl, count in counts_before.items()
        )
        result["applied"] = True
        result["needs_migration"] = False
        result["integrity_ok"] = integrity_ok
        result["data_preserved"] = data_preserved
        result["row_counts_after"] = counts_after
        result["detected_version_after"] = CURRENT_SCHEMA_VERSION
        if not integrity_ok or not data_preserved:
            raise UsageError(
                "Post-migration verification failed (integrity check or row preservation failed).",
                details=result,
            )

    return result


def _validate_archive_member_name(name: str, *, is_dir: bool = False) -> tuple[str, Path]:
    if not name or name.startswith("/") or name.startswith("\\"):
        raise UsageError(
            f"Unsafe absolute path in backup archive: '{name}'",
            details={"member": name},
        )
    if "\x00" in name:
        raise UsageError(
            f"NUL byte in backup archive entry name: '{name!r}'",
            details={"member": name},
        )
    # Reject Windows-style backslashes to prevent hidden traversal.
    if "\\" in name:
        raise UsageError(
            f"Backslash path separator not permitted in backup archive: '{name}'",
            details={"member": name},
        )
    candidate = name[:-1] if (is_dir and name.endswith("/") and len(name) > 1) else name
    if candidate.startswith("./") or candidate == "." or "//" in candidate or candidate.endswith("/"):
        raise UsageError(
            f"Non-canonical path not permitted in backup archive: '{name}'",
            details={"member": name},
        )
    raw_parts = candidate.split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        raise UsageError(
            f"Path traversal or non-canonical segment detected in backup archive: '{name}'",
            details={"member": name},
        )
    normalized = "/".join(raw_parts)
    rel_path = Path(*raw_parts)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        raise UsageError(
            f"Path traversal detected in backup archive: '{name}'",
            details={"member": name},
        )
    return normalized, rel_path


def _validate_tar_member(
    member: tarfile.TarInfo,
    target_dir: Optional[Path] = None,
) -> tuple[str, Path]:
    name = member.name
    if member.issym() or member.islnk():
        raise UsageError(
            f"Symlink or hardlink not permitted in backup archive: '{name}'",
            details={"member": name},
        )
    if not (member.isfile() or member.isdir()):
        raise UsageError(
            f"Unsupported archive entry type for '{name}'",
            details={"member": name},
        )
    norm_name, rel_path = _validate_archive_member_name(name, is_dir=member.isdir())
    if target_dir is not None:
        dest = (target_dir / rel_path).resolve()
        try:
            dest.relative_to(target_dir)
        except ValueError as exc:
            raise UsageError(
                f"Archive entry escapes target directory: '{name}'",
                details={"member": name},
            ) from exc
        return norm_name, dest
    return norm_name, rel_path


def _collect_directory_files(
    dir_path: Path,
    arc_prefix: str,
    entries: list[tuple[str, Path]],
) -> None:
    if not dir_path.is_dir() or dir_path.is_symlink():
        return
    for root, dirs, files in os.walk(dir_path, followlinks=False):
        dirs.sort()
        files.sort()
        # Do not descend into symlinks.
        dirs[:] = [d for d in dirs if not (Path(root) / d).is_symlink()]
        root_path = Path(root)
        for fname in files:
            fpath = root_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(dir_path).as_posix()
            entries.append((f"{arc_prefix}/{rel}", fpath))


def create_backup(
    config: Union[AIOSConfig, Path, str],
    output_path: Union[Path, str],
    *,
    include_brain: bool = True,
    include_vault: bool = True,
    extra_dirs: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Create a consistent SQLite + Brain vault ``.tar.gz`` backup with a SHA-256 manifest.

    Uses ``sqlite3.Connection.backup`` for an online, crash-consistent database snapshot,
    bundles the Brain Markdown vault (``<home_dir>/brain``), wallet/key metadata (when
    ``include_vault=True``), and embeds ``backup_manifest.json`` with per-file SHA-256
    digests and schema version. Streams directly to a temporary file on disk.
    """
    cfg = _resolve_config(config)
    home_dir = cfg.home_dir.expanduser().resolve()
    out_path = Path(output_path).expanduser().resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    manifest_files: dict[str, dict[str, Any]] = {}
    schema_version = CURRENT_SCHEMA_VERSION
    manifest_created_at = utc_now_iso()

    tmp_fd, tmp_archive_name = tempfile.mkstemp(
        prefix=f".{out_path.name}.",
        suffix=".tmp",
        dir=str(out_path.parent),
    )
    tmp_archive_path = Path(tmp_archive_name)
    try:
        os.chmod(tmp_archive_path, 0o600)
        with tempfile.TemporaryDirectory(prefix="aios_backup_") as tmpdir:
            tmp_path = Path(tmpdir)
            staged: list[tuple[str, Path]] = []

            # 1. Online SQLite backup
            db_path = cfg.db_path.expanduser().resolve()
            if db_path.is_file() and not db_path.is_symlink():
                snap_db = tmp_path / "aios.db"
                _snapshot_sqlite_db(db_path, snap_db)
                conn = sqlite3.connect(str(snap_db))
                try:
                    schema_version = _detect_db_schema_version(conn)
                finally:
                    conn.close()
                staged.append(("aios.db", snap_db))

            # 2. Wallet vault & key files (excluded when include_vault=False)
            if include_vault:
                vault_path = cfg.vault_path.expanduser().resolve()
                if vault_path.is_file() and not vault_path.is_symlink():
                    staged.append(("vault.json", vault_path))
                for key_name in ("provider_master.key", "provider_master.salt"):
                    key_path = home_dir / key_name
                    if key_path.is_file() and not key_path.is_symlink():
                        staged.append((key_name, key_path))

            # 3. Brain vault directory
            if include_brain:
                _collect_directory_files(home_dir / "brain", "brain", staged)

            # 4. Supporting directories (keys only when include_vault=True, plus harnesses, skills, extra_dirs)
            dir_names = ["harnesses", "skills"]
            if include_vault:
                dir_names.insert(0, "keys")
            if extra_dirs:
                for d in extra_dirs:
                    clean_d = d.strip().strip("/")
                    if (
                        clean_d
                        and ".." not in clean_d
                        and "/" not in clean_d
                        and clean_d not in dir_names
                        and (include_vault or clean_d != "keys")
                    ):
                        dir_names.append(clean_d)
            for dname in dir_names:
                _collect_directory_files(home_dir / dname, dname, staged)

            # Build tar.gz directly to disk with deterministic ordering and streaming SHA-256 manifest
            staged.sort(key=lambda item: item[0])
            with os.fdopen(tmp_fd, "wb") as archive_fh:
                tmp_fd = -1
                with tarfile.open(fileobj=archive_fh, mode="w:gz") as tf:
                    for arcname, fpath in staged:
                        digest, fsize = _sha256_and_size_file(fpath)
                        manifest_files[arcname] = {
                            "sha256": digest,
                            "size": fsize,
                        }
                        tf.add(str(fpath), arcname=arcname, recursive=False)

                    manifest = {
                        "format_version": BACKUP_FORMAT_VERSION,
                        "aios_version": getattr(aios, "__version__", "5.0.0"),
                        "schema_version": schema_version,
                        "created_at": manifest_created_at,
                        "source_home": str(home_dir),
                        "file_count": len(manifest_files),
                        "files": manifest_files,
                    }
                    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
                    info = tarfile.TarInfo(name=MANIFEST_FILENAME)
                    info.size = len(manifest_bytes)
                    info.mode = 0o644
                    tf.addfile(info, io.BytesIO(manifest_bytes))

                archive_fh.flush()
                os.fsync(archive_fh.fileno())

        archive_sha256, archive_size = _sha256_and_size_file(tmp_archive_path)
        os.chmod(tmp_archive_path, 0o600)
        os.replace(tmp_archive_path, out_path)
        os.chmod(out_path, 0o600)
    except BaseException:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        try:
            tmp_archive_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "output_path": str(out_path),
        "format_version": BACKUP_FORMAT_VERSION,
        "aios_version": getattr(aios, "__version__", "5.0.0"),
        "schema_version": schema_version,
        "archive_sha256": archive_sha256,
        "size_bytes": archive_size,
        "file_count": len(manifest_files),
        "files": sorted(manifest_files.keys()),
        "created_at": manifest_created_at,
    }


def _stream_verify_and_extract(
    backup_path: Path,
    *,
    extract_dir: Optional[Path] = None,
) -> tuple[dict[str, Any], list[str]]:
    """Open ``backup_path`` ONCE, stream-verify digests and caps, and optionally extract into ``extract_dir``."""
    errors: list[str] = []
    if not backup_path.is_file():
        return {"backup_path": str(backup_path), "valid": False}, [
            f"Backup archive not found: '{backup_path}'"
        ]

    manifest: Optional[dict[str, Any]] = None
    actual_files: dict[str, tuple[str, int]] = {}
    seen_names: set[str] = set()
    member_count = 0
    total_uncompressed = 0
    archive_sha256 = ""

    try:
        with backup_path.open("rb") as raw_fh:
            archive_sha256 = _sha256_stream(raw_fh)
            raw_fh.seek(0)

            with tarfile.open(fileobj=raw_fh, mode="r:gz") as tf:
                for member in tf:
                    member_count += 1
                    if member_count > MAX_ARCHIVE_MEMBERS:
                        errors.append(
                            f"Backup archive exceeds maximum member count ({MAX_ARCHIVE_MEMBERS})."
                        )
                        break

                    try:
                        norm_name, dest_path = _validate_tar_member(member, target_dir=extract_dir)
                    except UsageError as exc:
                        errors.append(str(exc))
                        continue

                    if norm_name in seen_names:
                        errors.append(f"Duplicate entry in backup archive: '{norm_name}'")
                        continue
                    seen_names.add(norm_name)

                    if member.isdir():
                        if extract_dir is not None:
                            _mkdir_0700(dest_path, extract_dir)
                        continue

                    if member.size < 0:
                        errors.append(f"Negative member size in backup archive: '{norm_name}'")
                        continue
                    if norm_name == MANIFEST_FILENAME and member.size > MAX_MANIFEST_BYTES:
                        errors.append(
                            f"Manifest '{norm_name}' exceeds maximum allowed size ({MAX_MANIFEST_BYTES} bytes)."
                        )
                        break
                    if member.size > MAX_MEMBER_BYTES:
                        errors.append(
                            f"Archive entry '{norm_name}' exceeds maximum member size ({MAX_MEMBER_BYTES} bytes)."
                        )
                        break

                    extracted = tf.extractfile(member)
                    if extracted is None:
                        errors.append(f"Unable to read archive entry: '{norm_name}'")
                        continue

                    h = hashlib.sha256()
                    member_bytes = 0
                    limit_exceeded = False

                    if norm_name == MANIFEST_FILENAME:
                        manifest_buf = bytearray()
                        while True:
                            chunk = extracted.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            member_bytes += len(chunk)
                            total_uncompressed += len(chunk)
                            if member_bytes > MAX_MANIFEST_BYTES:
                                errors.append(
                                    f"Manifest '{norm_name}' exceeds maximum allowed size ({MAX_MANIFEST_BYTES} bytes)."
                                )
                                limit_exceeded = True
                                break
                            if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                                errors.append(
                                    f"Backup archive exceeds maximum total uncompressed size ({MAX_TOTAL_UNCOMPRESSED_BYTES} bytes)."
                                )
                                limit_exceeded = True
                                break
                            manifest_buf.extend(chunk)
                        if limit_exceeded:
                            break
                        try:
                            parsed = json.loads(manifest_buf.decode("utf-8"))
                            if not isinstance(parsed, dict):
                                errors.append("backup_manifest.json must be a JSON object.")
                            else:
                                manifest = parsed
                        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                            errors.append(f"Invalid backup_manifest.json: {exc}")
                    else:
                        out_fh: Optional[BinaryIO] = None
                        file_mode = 0o600 if _is_sensitive_entry(norm_name, dest_path) else 0o644
                        try:
                            if extract_dir is not None:
                                _mkdir_0700(dest_path.parent, extract_dir)
                                fd = os.open(
                                    str(dest_path),
                                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                                    file_mode,
                                )
                                os.chmod(fd, file_mode)
                                out_fh = os.fdopen(fd, "wb")
                            while True:
                                chunk = extracted.read(CHUNK_SIZE)
                                if not chunk:
                                    break
                                member_bytes += len(chunk)
                                total_uncompressed += len(chunk)
                                if member_bytes > MAX_MEMBER_BYTES:
                                    errors.append(
                                        f"Archive entry '{norm_name}' exceeds maximum member size ({MAX_MEMBER_BYTES} bytes)."
                                    )
                                    limit_exceeded = True
                                    break
                                if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                                    errors.append(
                                        f"Backup archive exceeds maximum total uncompressed size ({MAX_TOTAL_UNCOMPRESSED_BYTES} bytes)."
                                    )
                                    limit_exceeded = True
                                    break
                                h.update(chunk)
                                if out_fh is not None:
                                    out_fh.write(chunk)
                            if out_fh is not None and not limit_exceeded:
                                out_fh.flush()
                                os.fsync(out_fh.fileno())
                        finally:
                            if out_fh is not None:
                                out_fh.close()
                        if limit_exceeded:
                            break
                        if extract_dir is not None:
                            os.chmod(dest_path, file_mode)
                        actual_files[norm_name] = (h.hexdigest(), member_bytes)
    except (tarfile.TarError, OSError, EOFError) as exc:
        errors.append(f"Failed to read tar.gz archive: {exc}")
        return {
            "backup_path": str(backup_path),
            "archive_sha256": archive_sha256,
            "valid": False,
        }, errors

    if manifest is None:
        if not errors:
            errors.append(f"Missing required '{MANIFEST_FILENAME}' in backup archive.")
        return {
            "backup_path": str(backup_path),
            "archive_sha256": archive_sha256,
            "valid": False,
        }, errors

    fmt = manifest.get("format_version")
    if fmt != BACKUP_FORMAT_VERSION:
        errors.append(
            f"Unsupported backup format_version '{fmt}' (expected '{BACKUP_FORMAT_VERSION}')."
        )

    schema_version = str(manifest.get("schema_version", ""))
    if not _is_schema_version_compatible(schema_version):
        errors.append(
            f"Incompatible backup schema_version '{schema_version}' "
            f"(supported major versions: {MIN_SUPPORTED_SCHEMA_MAJOR}-{MAX_SUPPORTED_SCHEMA_MAJOR})."
        )

    expected_files = manifest.get("files")
    if not isinstance(expected_files, dict):
        errors.append("backup_manifest.json 'files' must be a mapping.")
        expected_files = {}

    for fname, meta in expected_files.items():
        if not isinstance(meta, dict):
            errors.append(f"Invalid manifest entry for '{fname}'.")
            continue
        if fname not in actual_files:
            errors.append(f"Missing file listed in manifest: '{fname}'.")
            continue
        actual_sha, actual_size = actual_files[fname]
        expected_sha = meta.get("sha256")
        expected_size = meta.get("size")
        if not isinstance(expected_sha, str) or actual_sha != expected_sha:
            errors.append(
                f"SHA-256 mismatch for '{fname}' (expected {expected_sha}, got {actual_sha})."
            )
        if expected_size is not None:
            if not isinstance(expected_size, int) or isinstance(expected_size, bool):
                errors.append(
                    f"Invalid manifest size for '{fname}' (expected integer, got {type(expected_size).__name__})."
                )
            elif actual_size != expected_size:
                errors.append(
                    f"Size mismatch for '{fname}' (expected {expected_size}, got {actual_size})."
                )

    for fname in sorted(actual_files.keys()):
        if fname not in expected_files:
            errors.append(f"Unexpected unlisted file in backup archive: '{fname}'.")

    details = {
        "backup_path": str(backup_path),
        "archive_sha256": archive_sha256,
        "format_version": fmt,
        "aios_version": manifest.get("aios_version"),
        "schema_version": schema_version,
        "created_at": manifest.get("created_at"),
        "file_count": len(actual_files),
        "files": sorted(actual_files.keys()),
        "valid": len(errors) == 0,
    }
    return details, errors


def verify_backup(backup_path: Union[Path, str]) -> dict[str, Any]:
    """Verify a backup archive's safety, schema compatibility, and SHA-256 manifest integrity."""
    src_path = Path(backup_path).expanduser().resolve()
    details, errors = _stream_verify_and_extract(src_path, extract_dir=None)
    details["errors"] = errors
    return details


def _swap_staging_into_target(staging_dir: Path, target_dir: Path) -> None:
    """Atomically swap ``staging_dir`` into ``target_dir``, removing stale WAL/SHM on force overwrite."""
    if not target_dir.exists():
        os.replace(staging_dir, target_dir)
        os.chmod(target_dir, 0o700)
        return

    old_backup_dir = Path(
        tempfile.mkdtemp(prefix=f".{target_dir.name}.restore_old.", dir=str(target_dir.parent))
    )
    # Remove empty placeholder so os.rename can move target_dir directly to that sibling path.
    old_backup_dir.rmdir()
    try:
        os.rename(target_dir, old_backup_dir)
    except OSError:
        # Fallback if target_dir cannot be renamed (e.g. mountpoint): clear stale WAL/SHM and move entries.
        for suffix in ("-wal", "-shm"):
            sidecar = target_dir / f"aios.db{suffix}"
            try:
                if sidecar.exists() or sidecar.is_symlink():
                    sidecar.unlink()
            except OSError:
                pass
        os.chmod(target_dir, 0o700)
        for child in list(staging_dir.iterdir()):
            dest_child = target_dir / child.name
            if dest_child.exists() or dest_child.is_symlink():
                if dest_child.is_dir() and not dest_child.is_symlink():
                    shutil.rmtree(dest_child)
                else:
                    dest_child.unlink()
            os.replace(child, dest_child)
        shutil.rmtree(staging_dir, ignore_errors=True)
        return

    try:
        os.replace(staging_dir, target_dir)
        os.chmod(target_dir, 0o700)
    except BaseException:
        # Roll back previous target_dir if swap failed.
        if not target_dir.exists() and old_backup_dir.exists():
            try:
                os.rename(old_backup_dir, target_dir)
            except OSError:
                pass
        raise
    else:
        shutil.rmtree(old_backup_dir, ignore_errors=True)


def restore_backup(
    backup_path: Union[Path, str],
    target_home_dir: Union[Path, str],
    *,
    force: bool = False,
    run_migrations: bool = True,
) -> dict[str, Any]:
    """Verify and atomically restore a backup archive into ``target_home_dir``.

    Opens ``backup_path`` once, stream-verifies SHA-256 digests and size/count caps while
    extracting into a sibling ``0o700`` staging directory, runs schema migration checks on
    the staged database before swapping into ``target_home_dir``, and removes stale
    ``aios.db-wal``/``aios.db-shm`` files on forced overwrites.
    """
    src_path = Path(backup_path).expanduser().resolve()
    target_dir = Path(target_home_dir).expanduser().resolve()

    if not src_path.is_file():
        raise UsageError(
            f"Backup archive not found: '{src_path}'",
            details={"backup_path": str(src_path)},
        )

    if target_dir.exists():
        if not target_dir.is_dir():
            raise ConflictError(
                f"Target path '{target_dir}' exists and is not a directory.",
                details={"target_home_dir": str(target_dir)},
            )
        if any(target_dir.iterdir()) and not force:
            raise ConflictError(
                f"Target home directory '{target_dir}' is not empty; pass force=True to overwrite.",
                details={"target_home_dir": str(target_dir)},
            )

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(
        tempfile.mkdtemp(prefix=f".{target_dir.name}.restore_stage.", dir=str(target_dir.parent))
    )
    os.chmod(staging_dir, 0o700)

    try:
        # Single-open stream verification + extraction into sibling 0o700 staging directory.
        details, errors = _stream_verify_and_extract(src_path, extract_dir=staging_dir)
        if errors:
            raise UsageError(
                f"Backup archive verification failed: {errors[0]}",
                details={"backup_path": str(src_path), "errors": errors},
            )

        # Validate & migrate staged SQLite DB BEFORE swapping into target_dir.
        migration_info: Optional[dict[str, Any]] = None
        staged_db = staging_dir / "aios.db"
        if staged_db.is_file():
            if run_migrations:
                migration_info = check_migration_status(staged_db, apply=True)
                _checkpoint_and_clean_wal(staged_db)
            os.chmod(staged_db, 0o600)

        # Atomically swap staging_dir into target_dir (also cleans stale WAL/SHM when force=True).
        _swap_staging_into_target(staging_dir, target_dir)

        if migration_info is not None:
            migration_info["db_path"] = str(target_dir / "aios.db")
    except BaseException:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    restored_files = list(details.get("files", []))
    return {
        "restored": True,
        "backup_path": str(src_path),
        "target_home_dir": str(target_dir),
        "format_version": details.get("format_version"),
        "schema_version": details.get("schema_version"),
        "archive_sha256": details.get("archive_sha256"),
        "files": sorted(restored_files),
        "file_count": len(restored_files),
        "migration": migration_info,
        "restored_at": utc_now_iso(),
    }
