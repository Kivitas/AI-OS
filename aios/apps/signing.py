# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import os
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aios.core.errors import UsageError

SIGNATURE_ALGORITHM: str = "Ed25519"
REQUIRE_SIGNED_ENV_VAR: str = "AIOS_REQUIRE_SIGNED_APPS"
TRUSTED_KEYS_ENV_VAR: str = "AIOS_APP_TRUSTED_KEYS"
TRUSTED_KEYS_DIRNAME: str = "keys"
TRUSTED_KEYS_FILENAME: str = "trusted_app_keys.json"


def _to_pem_bytes(pem: str | bytes) -> bytes:
    if isinstance(pem, bytes):
        return pem
    if isinstance(pem, str):
        return pem.encode("utf-8")
    raise UsageError(f"PEM key must be str or bytes (got {type(pem).__name__}).")


def _load_ed25519_private_key(private_pem: str | bytes) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(_to_pem_bytes(private_pem), password=None)
    except Exception as exc:
        raise UsageError(f"Invalid Ed25519 private key PEM: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise UsageError(f"Expected an Ed25519 private key (got {type(key).__name__}).")
    return key


def _load_ed25519_public_key(public_pem: str | bytes) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(_to_pem_bytes(public_pem))
    except Exception as exc:
        raise UsageError(f"Invalid Ed25519 public key PEM: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise UsageError(f"Expected an Ed25519 public key (got {type(key).__name__}).")
    return key


def compute_key_id(public_pem: str | bytes) -> str:
    """Compute a deterministic key identifier from an Ed25519 public key PEM."""
    pub_key = _load_ed25519_public_key(public_pem)
    raw_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    digest = hashlib.sha256(raw_bytes).hexdigest()[:16]
    return f"ed25519:{digest}"


def generate_signing_keypair() -> tuple[str, str, str]:
    """Generate a new Ed25519 manifest signing keypair.

    Returns:
        A tuple ``(private_pem, public_pem, key_id)``.
    """
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    key_id = compute_key_id(public_pem)
    return private_pem, public_pem, key_id


def canonical_manifest_bytes(manifest_dict: dict[str, Any]) -> bytes:
    """Serialize ``manifest_dict`` into deterministic canonical JSON bytes, excluding ``signature``."""
    if not isinstance(manifest_dict, dict):
        raise UsageError(f"Manifest must be a dict (got {type(manifest_dict).__name__}).")
    payload = {k: v for k, v in manifest_dict.items() if k != "signature"}
    try:
        serialized = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise UsageError(f"Manifest cannot be serialized to canonical JSON: {exc}") from exc
    return serialized.encode("utf-8")


def sign_manifest(manifest_dict: dict[str, Any], private_pem: str | bytes) -> dict[str, Any]:
    """Return a copy of ``manifest_dict`` with an Ed25519 ``signature`` block attached."""
    if not isinstance(manifest_dict, dict):
        raise UsageError(f"Manifest must be a dict (got {type(manifest_dict).__name__}).")

    private_key = _load_ed25519_private_key(private_pem)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = compute_key_id(public_pem)

    canonical = canonical_manifest_bytes(manifest_dict)
    sig_bytes = private_key.sign(canonical)
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    signed = copy.deepcopy(manifest_dict)
    signed["signature"] = {
        "alg": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "sig_b64": sig_b64,
    }
    return signed


def verify_manifest_signature(
    manifest_dict: dict[str, Any],
    trusted_public_pems: Iterable[str | bytes] | Mapping[str, str | bytes],
) -> tuple[bool, str, Optional[str]]:
    """Verify an app manifest's Ed25519 signature against trusted public keys.

    Args:
        manifest_dict: Manifest dictionary containing a ``signature`` block.
        trusted_public_pems: Iterable of trusted Ed25519 public key PEMs, or a
            mapping of ``{key_id: public_pem}``.

    Returns:
        ``(valid, reason, key_id)`` where ``valid`` is True iff the signature is
        cryptographically valid and produced by a key in ``trusted_public_pems``.
    """
    if not isinstance(manifest_dict, dict):
        return False, "Manifest must be a dictionary.", None

    sig_block = manifest_dict.get("signature")
    if not isinstance(sig_block, dict):
        return False, "Manifest is missing a valid 'signature' object.", None

    alg = sig_block.get("alg")
    key_id = sig_block.get("key_id")
    sig_b64 = sig_block.get("sig_b64")

    if not isinstance(key_id, str) or not key_id.strip():
        return False, "Manifest signature is missing a valid 'key_id'.", None
    key_id = key_id.strip()

    if alg != SIGNATURE_ALGORITHM:
        return False, f"Unsupported signature algorithm '{alg}' (expected '{SIGNATURE_ALGORITHM}').", key_id

    if not isinstance(sig_b64, str) or not sig_b64.strip():
        return False, "Manifest signature is missing a valid 'sig_b64'.", key_id

    try:
        sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
    except (binascii.Error, ValueError):
        return False, "Manifest signature 'sig_b64' is not valid base64.", key_id

    if len(sig_bytes) != 64:
        return False, f"Invalid Ed25519 signature length ({len(sig_bytes)} bytes; expected 64).", key_id

    if isinstance(trusted_public_pems, (str, bytes, bytearray)):
        raise TypeError(
            "trusted_public_pems must be an iterable or mapping of PEM keys, not a bare str or bytes."
        )

    trusted_keys: dict[str, Ed25519PublicKey] = {}
    if isinstance(trusted_public_pems, Mapping):
        for expected_kid, pem in trusted_public_pems.items():
            if not isinstance(expected_kid, str):
                continue
            try:
                pub_key = _load_ed25519_public_key(pem)
                pub_kid = compute_key_id(pem)
            except UsageError:
                continue
            if expected_kid != pub_kid:
                continue
            trusted_keys[pub_kid] = pub_key
    else:
        for pem in trusted_public_pems:
            try:
                pub_key = _load_ed25519_public_key(pem)
                pub_kid = compute_key_id(pem)
            except UsageError:
                continue
            trusted_keys[pub_kid] = pub_key

    if not trusted_keys:
        return False, "No valid trusted Ed25519 public keys provided.", key_id

    pub_key = trusted_keys.get(key_id)
    if pub_key is None:
        return False, f"Signing key '{key_id}' is not trusted.", key_id

    try:
        canonical = canonical_manifest_bytes(manifest_dict)
    except UsageError as exc:
        return False, f"Failed to canonicalize manifest: {exc}", key_id

    try:
        pub_key.verify(sig_bytes, canonical)
    except InvalidSignature:
        return False, "Ed25519 signature verification failed (manifest may be tampered).", key_id

    return True, "ok", key_id


def require_signed_apps_env() -> bool:
    """Return True if ``AIOS_REQUIRE_SIGNED_APPS`` is enabled in the environment."""
    raw = os.environ.get(REQUIRE_SIGNED_ENV_VAR, "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def trusted_keys_path(home_dir: Path | str) -> Path:
    """Return the path to the trusted app signing keyring JSON file."""
    return Path(home_dir).expanduser().resolve() / TRUSTED_KEYS_DIRNAME / TRUSTED_KEYS_FILENAME


def _normalize_public_pem(public_pem: str | bytes) -> tuple[str, str]:
    """Validate an Ed25519 public key PEM and return ``(key_id, canonical_pem_str)``."""
    pub_key = _load_ed25519_public_key(public_pem)
    canonical_pem = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return compute_key_id(canonical_pem), canonical_pem


def _merge_trusted_entries(
    target: dict[str, str],
    entries: Iterable[str | bytes] | Mapping[str, str | bytes],
) -> None:
    if isinstance(entries, (str, bytes, bytearray)):
        raise TypeError(
            "trusted keys must be an iterable or mapping of PEM keys, not a bare str or bytes."
        )
    if isinstance(entries, Mapping):
        for expected_kid, pem in entries.items():
            if not isinstance(expected_kid, str):
                continue
            try:
                kid, canonical_pem = _normalize_public_pem(pem)
            except UsageError:
                continue
            if expected_kid != kid:
                continue
            target[kid] = canonical_pem
    else:
        for pem in entries:
            try:
                kid, canonical_pem = _normalize_public_pem(pem)
            except UsageError:
                continue
            target[kid] = canonical_pem


def _load_keys_from_file(path: Path, target: dict[str, str]) -> None:
    if not path.is_file() or path.is_symlink():
        return
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError:
        return
    stripped = raw_text.strip()
    if not stripped:
        return
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return
        if isinstance(parsed, (dict, list)):
            _merge_trusted_entries(target, parsed)
    else:
        try:
            kid, canonical_pem = _normalize_public_pem(stripped)
            target[kid] = canonical_pem
        except UsageError:
            return


def load_trusted_keys(
    home_dir: Path | str,
    extra_keys: Optional[Iterable[str | bytes] | Mapping[str, str | bytes]] = None,
) -> dict[str, str]:
    """Load pinned Ed25519 trusted app signing public keys as ``{key_id: public_pem}``.

    Sources merged in order:
    1. ``<home_dir>/keys/trusted_app_keys.json``
    2. ``<home_dir>/keys/trusted_app_keys/*.pem``
    3. Paths listed in ``AIOS_APP_TRUSTED_KEYS`` (separated by ``os.pathsep``)
    4. Optional ``extra_keys`` iterable or ``{key_id: pem}`` mapping
    """
    keys: dict[str, str] = {}
    resolved_home = Path(home_dir).expanduser().resolve()

    keys_dir = resolved_home / TRUSTED_KEYS_DIRNAME
    if not keys_dir.is_symlink():
        json_file = trusted_keys_path(resolved_home)
        _load_keys_from_file(json_file, keys)

        pem_dir = keys_dir / "trusted_app_keys"
        if pem_dir.is_dir() and not pem_dir.is_symlink():
            for pem_file in sorted(pem_dir.glob("*.pem")):
                _load_keys_from_file(pem_file, keys)

    env_paths = os.environ.get(TRUSTED_KEYS_ENV_VAR, "").strip()
    if env_paths:
        for raw_p in env_paths.split(os.pathsep):
            raw_p = raw_p.strip()
            if not raw_p:
                continue
            raw_path = Path(raw_p).expanduser()
            if raw_path.is_symlink():
                continue
            p = raw_path.resolve()
            if p.is_dir() and not p.is_symlink():
                for pem_file in sorted(p.glob("*.pem")):
                    _load_keys_from_file(pem_file, keys)
            else:
                _load_keys_from_file(p, keys)

    if extra_keys is not None:
        _merge_trusted_entries(keys, extra_keys)

    return keys


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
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
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def add_trusted_key(
    home_dir: Path | str,
    public_pem: str | bytes,
    expected_key_id: Optional[str] = None,
) -> str:
    """Pin an Ed25519 public key into ``<home_dir>/keys/trusted_app_keys.json``."""
    kid, canonical_pem = _normalize_public_pem(public_pem)
    if expected_key_id is not None and expected_key_id.strip() != kid:
        raise UsageError(
            f"Pinned key_id mismatch: expected '{expected_key_id}', computed '{kid}'.",
            details={"expected_key_id": expected_key_id, "computed_key_id": kid},
        )
    path = trusted_keys_path(home_dir)
    existing: dict[str, str] = {}
    _load_keys_from_file(path, existing)
    existing[kid] = canonical_pem
    _atomic_write_json(path, existing)
    return kid


def remove_trusted_key(home_dir: Path | str, key_id: str) -> bool:
    """Remove a pinned key_id from ``<home_dir>/keys/trusted_app_keys.json``."""
    path = trusted_keys_path(home_dir)
    if not path.is_file():
        return False
    existing: dict[str, str] = {}
    _load_keys_from_file(path, existing)
    if key_id not in existing:
        return False
    del existing[key_id]
    _atomic_write_json(path, existing)
    return True

