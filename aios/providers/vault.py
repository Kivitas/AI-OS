from __future__ import annotations

import base64
import hashlib
import os
import secrets
import tempfile
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aios.core.errors import ProviderError, UsageError

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_MASTER_KEY_BYTES = 32
_NONCE_BYTES = 12


def make_key_hint(secret: str) -> str:
    """Return a safe display hint showing only the last 4 chars (or '***' if len < 8)."""
    if not secret or len(secret) < 8:
        return "***"
    return f"...{secret[-4:]}"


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


class ProviderSecretVault:
    """AES-256-GCM encryption vault for LLM provider API keys.

    Master key resolution:
    - If ``AIOS_PROVIDER_PASSPHRASE`` env var is set and non-empty, derives a 32-byte key
      via scrypt using a persisted 16-byte salt at ``home_dir / "provider_master.salt"``.
    - Otherwise, loads or auto-creates a 32-byte random master key at
      ``home_dir / "provider_master.key"`` with ``0o600`` permissions.
    """

    def __init__(self, home_dir: Path | str) -> None:
        self.home_dir = Path(home_dir).expanduser().resolve()
        self.master_key_path = self.home_dir / "provider_master.key"
        self.salt_path = self.home_dir / "provider_master.salt"

    def _get_or_create_salt(self) -> bytes:
        if self.salt_path.is_file():
            salt = self.salt_path.read_bytes()
            if len(salt) >= 16:
                return salt[:16]
        salt = secrets.token_bytes(16)
        _atomic_write_bytes(self.salt_path, salt, mode=0o600)
        return salt

    def _load_master_key(self) -> bytes:
        passphrase = os.environ.get("AIOS_PROVIDER_PASSPHRASE", "")
        if passphrase:
            salt = self._get_or_create_salt()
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

        if self.master_key_path.is_file():
            raw = self.master_key_path.read_bytes()
            if len(raw) != _MASTER_KEY_BYTES:
                raise ProviderError(
                    f"Corrupted provider master key at '{self.master_key_path}' "
                    f"(expected {_MASTER_KEY_BYTES} bytes, got {len(raw)}).",
                    retryable=False,
                    details={"master_key_path": str(self.master_key_path)},
                )
            return raw

        key = secrets.token_bytes(_MASTER_KEY_BYTES)
        _atomic_write_bytes(self.master_key_path, key, mode=0o600)
        return key

    def encrypt(self, secret: str, aad: str = "") -> tuple[str, str, str]:
        """Encrypt a secret string using AES-256-GCM.

        Returns ``(ciphertext_b64, nonce_b64, key_hint)``.
        """
        if not isinstance(secret, str) or not secret:
            raise UsageError("Provider secret must be a non-empty string.")

        key = self._load_master_key()
        nonce = secrets.token_bytes(_NONCE_BYTES)
        aad_bytes: Optional[bytes] = aad.encode("utf-8") if aad else None
        ciphertext = AESGCM(key).encrypt(nonce, secret.encode("utf-8"), aad_bytes)

        ciphertext_b64 = base64.b64encode(ciphertext).decode("ascii")
        nonce_b64 = base64.b64encode(nonce).decode("ascii")
        hint = make_key_hint(secret)
        return ciphertext_b64, nonce_b64, hint

    def decrypt(self, ciphertext_b64: str, nonce_b64: str, aad: str = "") -> str:
        """Decrypt a base64-encoded AES-256-GCM ciphertext back to plaintext."""
        try:
            ciphertext = base64.b64decode(ciphertext_b64.encode("ascii"), validate=True)
            nonce = base64.b64decode(nonce_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ProviderError(
                "Malformed encrypted provider credential.",
                retryable=False,
            ) from exc

        key = self._load_master_key()
        aad_bytes: Optional[bytes] = aad.encode("utf-8") if aad else None
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad_bytes)
            return plaintext.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError, ValueError) as exc:
            raise ProviderError(
                "Failed to decrypt provider credential (invalid key, passphrase, or AAD).",
                retryable=False,
            ) from exc
