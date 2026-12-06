#!/usr/bin/env python3
# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Build AIOS release artifacts, generate SHA256SUMS, and sign/verify with Ed25519."""

from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import aios  # noqa: E402

SIGNATURE_ALGORITHM = "Ed25519"
DEFAULT_SHA256SUMS_NAME = "SHA256SUMS"
DEFAULT_SIG_NAME = "SHA256SUMS.sig.json"

_EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        ".github",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".aios",
        "node_modules",
    }
)
_EXCLUDED_FILENAMES = frozenset({".env"})
_EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".egg-info", ".key", ".pem", ".db", ".db-wal", ".db-shm")


def compute_key_id(public_pem: str | bytes) -> str:
    raw = public_pem.encode("utf-8") if isinstance(public_pem, str) else public_pem
    pub = serialization.load_pem_public_key(raw)
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError(f"Expected Ed25519PublicKey, got {type(pub).__name__}.")
    raw_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return f"ed25519:{hashlib.sha256(raw_bytes).hexdigest()[:16]}"


def generate_release_keypair() -> tuple[str, str, str]:
    """Generate an Ed25519 release signing keypair ``(private_pem, public_pem, key_id)``."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv_pem, pub_pem, compute_key_id(pub_pem)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _should_exclude(rel_path: Path) -> bool:
    for part in rel_path.parts:
        if part in _EXCLUDED_DIR_NAMES or part.endswith(".egg-info"):
            return True
    name = rel_path.name
    if name in _EXCLUDED_FILENAMES or name.startswith(".env."):
        return True
    if name.endswith(_EXCLUDED_SUFFIXES):
        return True
    return False


def _is_within_dir(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
        return True
    except ValueError:
        return False


def _write_private_key_atomic(path: Path, private_pem: str) -> None:
    """Create ``path`` atomically with ``0o600`` permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    fh = None
    try:
        os.chmod(fd, 0o600)
        fh = os.fdopen(fd, "w", encoding="utf-8")
        fh.write(private_pem)
        fh.flush()
        os.fsync(fh.fileno())
    finally:
        if fh is not None:
            fh.close()
        else:
            os.close(fd)


def build_source_tarball(repo_root: Path, out_dir: Path, version: Optional[str] = None) -> Path:
    """Build a deterministic source tarball ``aios-<version>.tar.gz`` without external build tools."""
    resolved_root = repo_root.expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    ver = version or getattr(aios, "__version__", "4.0.0")
    prefix = f"aios-{ver}"
    tarball_path = out_dir / f"{prefix}.tar.gz"

    files_to_pack: list[tuple[str, Path]] = []
    include_roots = [
        resolved_root / "aios",
        resolved_root / "pyproject.toml",
        resolved_root / "README.md",
        resolved_root / "LICENSE",
        resolved_root / "Dockerfile",
        resolved_root / "docs",
    ]
    for root_item in include_roots:
        if not root_item.exists() or root_item.is_symlink():
            continue
        if root_item.is_file():
            rel = root_item.relative_to(resolved_root)
            if not _should_exclude(rel):
                files_to_pack.append((f"{prefix}/{rel.as_posix()}", root_item))
        elif root_item.is_dir():
            for walk_root, dirs, filenames in os.walk(root_item, followlinks=False):
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in _EXCLUDED_DIR_NAMES
                    and not d.endswith(".egg-info")
                    and not (Path(walk_root) / d).is_symlink()
                )
                for fname in sorted(filenames):
                    fpath = Path(walk_root) / fname
                    if fpath.is_symlink() or not fpath.is_file():
                        continue
                    rel = fpath.relative_to(resolved_root)
                    if _should_exclude(rel):
                        continue
                    files_to_pack.append((f"{prefix}/{rel.as_posix()}", fpath))

    files_to_pack.sort(key=lambda item: item[0])

    def _normalize_tarinfo(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = 0
        info.gid = 0
        info.uname = "root"
        info.gname = "root"
        info.mtime = 0
        return info

    with tarball_path.open("wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
            with tarfile.open(fileobj=gz_fh, mode="w:") as tf:
                for arcname, fpath in files_to_pack:
                    tf.add(str(fpath), arcname=arcname, recursive=False, filter=_normalize_tarinfo)

    return tarball_path


def build_artifacts(
    repo_root: Path,
    out_dir: Path,
    *,
    prefer_tarball: bool = False,
) -> list[Path]:
    """Build wheel/sdist via ``python -m build`` if available, else build a clean source tarball.

    Builds into an isolated staging directory so only freshly built artifacts are moved
    into ``out_dir`` and returned for checksumming/signing.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    has_build = (
        not prefer_tarball
        and importlib.util.find_spec("build") is not None
        and importlib.util.find_spec("setuptools") is not None
    )
    if has_build:
        with tempfile.TemporaryDirectory(prefix="aios_release_build_") as stage_dir:
            stage_path = Path(stage_dir)
            proc = subprocess.run(
                [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(stage_path), str(repo_root)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                fresh = sorted(
                    p for p in stage_path.iterdir()
                    if p.is_file() and (p.name.endswith(".whl") or p.name.endswith(".tar.gz"))
                )
                if fresh:
                    moved: list[Path] = []
                    for src_artifact in fresh:
                        dest_artifact = out_dir / src_artifact.name
                        shutil.move(str(src_artifact), str(dest_artifact))
                        moved.append(dest_artifact)
                    return moved

    return [build_source_tarball(repo_root, out_dir)]


def generate_sha256sums(artifacts: list[Path], out_path: Path) -> dict[str, str]:
    """Generate a standard ``SHA256SUMS`` manifest for the given artifact paths."""
    checksums: dict[str, str] = {}
    lines: list[str] = []
    for artifact in sorted(artifacts, key=lambda p: p.name):
        digest = _sha256_file(artifact)
        checksums[artifact.name] = digest
        lines.append(f"{digest}  {artifact.name}\n")
    out_path.write_text("".join(lines), encoding="utf-8")
    return checksums


def sign_release(
    sha256sums_path: Path,
    private_pem: str | bytes,
    sig_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Sign ``SHA256SUMS`` with an Ed25519 private key and write a detached JSON signature."""
    raw_priv = private_pem.encode("utf-8") if isinstance(private_pem, str) else private_pem
    priv = serialization.load_pem_private_key(raw_priv, password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError(f"Expected Ed25519PrivateKey, got {type(priv).__name__}.")

    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = compute_key_id(pub_pem)

    target_bytes = sha256sums_path.read_bytes()
    sig_bytes = priv.sign(target_bytes)
    envelope = {
        "alg": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "target": sha256sums_path.name,
        "target_sha256": hashlib.sha256(target_bytes).hexdigest(),
        "sig_b64": base64.b64encode(sig_bytes).decode("ascii"),
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "aios_version": getattr(aios, "__version__", "4.0.0"),
    }
    out_sig = sig_path if sig_path is not None else sha256sums_path.with_name(DEFAULT_SIG_NAME)
    out_sig.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return envelope


def verify_release(
    release_dir: Path,
    public_pem: str | bytes,
    *,
    sha256sums_name: str = DEFAULT_SHA256SUMS_NAME,
    sig_name: str = DEFAULT_SIG_NAME,
) -> tuple[bool, str, dict[str, Any]]:
    """Verify Ed25519 signature over ``SHA256SUMS`` and validate all artifact checksums offline."""
    resolved_dir = release_dir.expanduser().resolve()
    sums_path = resolved_dir / sha256sums_name
    sig_path = resolved_dir / sig_name

    if not sums_path.is_file():
        return False, f"Missing checksum manifest: '{sums_path}'", {}
    if not sig_path.is_file():
        return False, f"Missing signature file: '{sig_path}'", {}

    try:
        raw_pub = public_pem.encode("utf-8") if isinstance(public_pem, str) else public_pem
        pub = serialization.load_pem_public_key(raw_pub)
        if not isinstance(pub, Ed25519PublicKey):
            return False, f"Expected Ed25519PublicKey, got {type(pub).__name__}.", {}
        expected_kid = compute_key_id(raw_pub)
    except Exception as exc:
        return False, f"Invalid Ed25519 public key PEM: {exc}", {}

    try:
        envelope = json.loads(sig_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"Invalid signature JSON: {exc}", {}

    if not isinstance(envelope, dict):
        return False, "Signature file must contain a JSON object.", {}
    if envelope.get("alg") != SIGNATURE_ALGORITHM:
        return False, f"Unsupported signature algorithm: {envelope.get('alg')}", envelope
    if envelope.get("key_id") != expected_kid:
        return False, f"Signing key_id '{envelope.get('key_id')}' does not match trusted key '{expected_kid}'.", envelope

    sig_b64 = envelope.get("sig_b64")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        return False, "Missing sig_b64 in signature envelope.", envelope
    try:
        sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
    except (binascii.Error, ValueError):
        return False, "Invalid base64 encoding in sig_b64.", envelope
    if len(sig_bytes) != 64:
        return False, f"Invalid Ed25519 signature length ({len(sig_bytes)} bytes).", envelope

    sums_bytes = sums_path.read_bytes()
    try:
        pub.verify(sig_bytes, sums_bytes)
    except InvalidSignature:
        return False, "Ed25519 signature verification failed (SHA256SUMS may be tampered).", envelope

    verified_files: dict[str, str] = {}
    for lineno, raw_line in enumerate(sums_bytes.decode("utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            return False, f"Malformed SHA256SUMS line {lineno}: '{raw_line}'", envelope
        expected_digest, filename = parts[0].lower(), parts[1].strip()
        if "/" in filename or "\\" in filename or ".." in Path(filename).parts:
            return False, f"Unsafe filename in SHA256SUMS: '{filename}'", envelope
        artifact_path = (resolved_dir / filename).resolve()
        try:
            artifact_path.relative_to(resolved_dir)
        except ValueError:
            return False, f"Artifact escapes release directory: '{filename}'", envelope
        if not artifact_path.is_file():
            return False, f"Missing release artifact: '{filename}'", envelope
        actual_digest = _sha256_file(artifact_path)
        if actual_digest != expected_digest:
            return (
                False,
                f"SHA-256 mismatch for '{filename}' (expected {expected_digest}, got {actual_digest}).",
                envelope,
            )
        verified_files[filename] = actual_digest

    if not verified_files:
        return False, "SHA256SUMS contains no artifact entries.", envelope

    return True, "ok", {
        "key_id": expected_kid,
        "verified_files": verified_files,
        "aios_version": envelope.get("aios_version"),
        "signed_at": envelope.get("signed_at"),
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build, checksum, sign, and verify AIOS release artifacts."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Build release artifacts, SHA256SUMS, and Ed25519 signature.")
    p_build.add_argument("--out", default=str(REPO_ROOT / "dist"), help="Output directory for release artifacts.")
    p_build.add_argument("--key", default=None, help="Path to Ed25519 private key PEM for signing.")
    p_build.add_argument(
        "--generate-key",
        action="store_true",
        help="Generate an Ed25519 signing keypair (requires --key-out outside --out).",
    )
    p_build.add_argument(
        "--key-out",
        default=None,
        help="Output path for the generated Ed25519 private key PEM (must be outside --out).",
    )
    p_build.add_argument("--tarball-only", action="store_true", help="Always build a deterministic source tarball.")

    p_verify = sub.add_parser("verify", help="Verify release signature and SHA256SUMS offline.")
    p_verify.add_argument("--dir", required=True, help="Release directory containing artifacts, SHA256SUMS, and signature.")
    p_verify.add_argument("--pub", required=True, help="Path to trusted Ed25519 public key PEM.")

    args = parser.parse_args(argv)
    if args.cmd == "build":
        out_dir = Path(args.out).expanduser().resolve()

        priv_pem: Optional[str] = None
        if args.key:
            priv_pem = Path(args.key).expanduser().read_text(encoding="utf-8")
        elif args.generate_key:
            if not args.key_out:
                print(
                    "Error: --generate-key requires explicit --key-out pointing to a path outside --out.",
                    file=sys.stderr,
                )
                return 2
            key_out_path = Path(args.key_out).expanduser().resolve()
            if _is_within_dir(key_out_path, out_dir):
                print(
                    f"Error: Refusing to write private signing key '{key_out_path}' inside release output directory '{out_dir}'.",
                    file=sys.stderr,
                )
                return 2
            priv_pem, pub_pem, kid = generate_release_keypair()
            _write_private_key_atomic(key_out_path, priv_pem)
            out_dir.mkdir(parents=True, exist_ok=True)
            pub_path = out_dir / "release_signing.pub.pem"
            pub_path.write_text(pub_pem, encoding="utf-8")
            print(f"Generated signing keypair ({kid}): private={key_out_path}, public={pub_path}", file=sys.stderr)

        artifacts = build_artifacts(REPO_ROOT, out_dir, prefer_tarball=args.tarball_only)
        sums_path = out_dir / DEFAULT_SHA256SUMS_NAME
        checksums = generate_sha256sums(artifacts, sums_path)

        sig_envelope = None
        if priv_pem is not None:
            sig_envelope = sign_release(sums_path, priv_pem)

        print(json.dumps({
            "artifacts": [a.name for a in artifacts],
            "sha256sums": checksums,
            "signed": sig_envelope is not None,
            "key_id": sig_envelope.get("key_id") if sig_envelope else None,
        }, indent=2, sort_keys=True))
        return 0

    if args.cmd == "verify":
        pub_pem = Path(args.pub).expanduser().read_text(encoding="utf-8")
        ok, reason, details = verify_release(Path(args.dir), pub_pem)
        print(json.dumps({"valid": ok, "reason": reason, "details": details}, indent=2, sort_keys=True))
        return 0 if ok else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
