from __future__ import annotations

import hashlib
import io
import os
import secrets
import sqlite3
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, UsageError
from aios.core.models import utc_now_iso

BACKUP_MAGIC = b"AIOSBK01"
_SALT_BYTES = 16
_NONCE_BYTES = 12
_GCM_TAG_BYTES = 16
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32

_SENSITIVE_FILENAMES: frozenset[str] = frozenset(
    {
        "vault.json",
        "provider_master.key",
        "provider_master.salt",
    }
)
_SENSITIVE_SUFFIXES: tuple[str, ...] = (".key", ".pem")


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    maxmem = max(32 * 1024 * 1024, 128 * _SCRYPT_N * _SCRYPT_R * 2 + 1024 * 1024)
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
        maxmem=maxmem,
    )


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


def _resolve_config(config: Union[AIOSConfig, Path, str]) -> AIOSConfig:
    if isinstance(config, AIOSConfig):
        return config
    return AIOSConfig(home_dir=Path(config))


def _snapshot_sqlite_db(src_db_path: Path, dst_db_path: Path) -> None:
    """Create a crash-consistent snapshot of a SQLite database using the native .backup() API."""
    src_conn = sqlite3.connect(str(src_db_path), timeout=10.0)
    try:
        dst_conn = sqlite3.connect(str(dst_db_path))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()


def _add_directory_to_tar(
    tf: tarfile.TarFile,
    dir_path: Path,
    arc_prefix: str,
    included_files: list[str],
) -> None:
    if not dir_path.is_dir():
        return
    for root, dirs, files in os.walk(dir_path, followlinks=False):
        dirs.sort()
        files.sort()
        root_path = Path(root)
        for fname in files:
            fpath = root_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(dir_path).as_posix()
            arcname = f"{arc_prefix}/{rel}"
            tf.add(str(fpath), arcname=arcname, recursive=False)
            included_files.append(arcname)


def create_encrypted_backup(
    config: Union[AIOSConfig, Path, str],
    output_path: Union[Path, str],
    passphrase: str,
) -> dict[str, Any]:
    """Create an AES-256-GCM + scrypt encrypted backup archive of AIOS state.

    Includes:
    - Crash-consistent snapshot of ``aios.db`` via SQLite ``.backup()``
    - ``vault.json`` (if present)
    - ``provider_master.key`` and ``provider_master.salt`` (if present)
    - ``harnesses/`` configs (if present)
    - ``skills/`` directory (if present)

    File format: ``AIOSBK01`` (8B) || salt (16B) || nonce (12B) || AES-256-GCM(tar.gz)
    """
    if not isinstance(passphrase, str) or not passphrase:
        raise UsageError("Backup passphrase must be a non-empty string.")

    cfg = _resolve_config(config)
    home_dir = cfg.home_dir.expanduser().resolve()
    out_path = Path(output_path).expanduser().resolve()

    included_files: list[str] = []
    tar_buffer = io.BytesIO()

    with tempfile.TemporaryDirectory(prefix="aios_backup_") as tmpdir:
        tmp_path = Path(tmpdir)
        with tarfile.open(fileobj=tar_buffer, mode="w:gz") as tf:
            # 1. Crash-consistent SQLite DB snapshot
            db_path = cfg.db_path.expanduser().resolve()
            if db_path.is_file():
                snap_db = tmp_path / "aios.db"
                _snapshot_sqlite_db(db_path, snap_db)
                tf.add(str(snap_db), arcname="aios.db", recursive=False)
                included_files.append("aios.db")

            # 2. Wallet vault
            vault_path = cfg.vault_path.expanduser().resolve()
            if vault_path.is_file() and not vault_path.is_symlink():
                tf.add(str(vault_path), arcname="vault.json", recursive=False)
                included_files.append("vault.json")

            # 3. Provider master key & optional salt
            for key_name in ("provider_master.key", "provider_master.salt"):
                key_path = home_dir / key_name
                if key_path.is_file() and not key_path.is_symlink():
                    tf.add(str(key_path), arcname=key_name, recursive=False)
                    included_files.append(key_name)

            # 4. Harnesses configs and skills
            _add_directory_to_tar(tf, home_dir / "harnesses", "harnesses", included_files)
            _add_directory_to_tar(tf, home_dir / "skills", "skills", included_files)

    tar_gz_bytes = tar_buffer.getvalue()
    salt = secrets.token_bytes(_SALT_BYTES)
    nonce = secrets.token_bytes(_NONCE_BYTES)
    key = _derive_key(passphrase, salt)
    aad = BACKUP_MAGIC + salt
    ciphertext = AESGCM(key).encrypt(nonce, tar_gz_bytes, aad)

    blob = BACKUP_MAGIC + salt + nonce + ciphertext
    _atomic_write_bytes(out_path, blob, mode=0o600)

    digest = hashlib.sha256(blob).hexdigest()
    return {
        "output_path": str(out_path),
        "format": BACKUP_MAGIC.decode("ascii"),
        "sha256": digest,
        "size": len(blob),
        "size_bytes": len(blob),
        "plaintext_size_bytes": len(tar_gz_bytes),
        "files": sorted(included_files),
        "file_count": len(included_files),
        "created_at": utc_now_iso(),
    }


def _validate_tar_member(member: tarfile.TarInfo, target_dir: Path) -> Path:
    name = member.name
    if not name or name.startswith("/") or name.startswith("\\"):
        raise UsageError(
            f"Unsafe absolute path in backup archive: '{name}'",
            details={"member": name},
        )
    rel_path = Path(name)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        raise UsageError(
            f"Path traversal detected in backup archive: '{name}'",
            details={"member": name},
        )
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

    dest = (target_dir / rel_path).resolve()
    try:
        dest.relative_to(target_dir)
    except ValueError as exc:
        raise UsageError(
            f"Archive entry escapes target directory: '{name}'",
            details={"member": name},
        ) from exc
    return dest


def restore_encrypted_backup(
    backup_path: Union[Path, str],
    target_home_dir: Union[Path, str],
    passphrase: str,
    force: bool = False,
) -> dict[str, Any]:
    """Decrypt and safely restore an AIOS encrypted backup into ``target_home_dir``.

    Verifies the ``AIOSBK01`` magic header and AES-256-GCM authentication tag,
    refuses to overwrite a non-empty target directory unless ``force=True``,
    enforces path-traversal & symlink protection during extraction, and restores
    ``0o600`` permissions on key and vault files.
    """
    if not isinstance(passphrase, str) or not passphrase:
        raise UsageError("Backup passphrase must be a non-empty string.")

    src_path = Path(backup_path).expanduser().resolve()
    if not src_path.is_file():
        raise UsageError(
            f"Backup file not found: '{src_path}'",
            details={"backup_path": str(src_path)},
        )

    blob = src_path.read_bytes()
    min_len = len(BACKUP_MAGIC) + _SALT_BYTES + _NONCE_BYTES + _GCM_TAG_BYTES
    if len(blob) < min_len:
        raise UsageError("Backup archive is truncated or corrupted.")

    magic = blob[: len(BACKUP_MAGIC)]
    if magic != BACKUP_MAGIC:
        raise UsageError(
            "Invalid backup archive magic header.",
            details={"expected": BACKUP_MAGIC.decode("ascii")},
        )

    offset = len(BACKUP_MAGIC)
    salt = blob[offset : offset + _SALT_BYTES]
    offset += _SALT_BYTES
    nonce = blob[offset : offset + _NONCE_BYTES]
    offset += _NONCE_BYTES
    ciphertext = blob[offset:]

    key = _derive_key(passphrase, salt)
    aad = BACKUP_MAGIC + salt
    # Raises cryptography.exceptions.InvalidTag on wrong passphrase or tampered ciphertext.
    tar_gz_bytes = AESGCM(key).decrypt(nonce, ciphertext, aad)

    target_dir = Path(target_home_dir).expanduser().resolve()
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
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, 0o700)

    restored_files: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(tar_gz_bytes), mode="r:gz") as tf:
        members = tf.getmembers()
        # Validate all members before writing anything to disk.
        validated: list[tuple[tarfile.TarInfo, Path]] = [
            (m, _validate_tar_member(m, target_dir)) for m in members
        ]

        for member, dest in validated:
            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            data = extracted.read()
            is_sensitive = (
                dest.name in _SENSITIVE_FILENAMES
                or dest.name.endswith(_SENSITIVE_SUFFIXES)
            )
            mode = 0o600 if is_sensitive else 0o644
            _atomic_write_bytes(dest, data, mode=mode)
            restored_files.append(member.name)

    return {
        "restored": True,
        "backup_path": str(src_path),
        "target_home_dir": str(target_dir),
        "files": sorted(restored_files),
        "file_count": len(restored_files),
        "restored_at": utc_now_iso(),
    }
