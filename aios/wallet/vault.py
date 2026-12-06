from __future__ import annotations

import hashlib
import json
import os
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aios.core.errors import ConflictError, LockedError, NotFoundError, UsageError
from aios.core.models import utc_now_iso
from aios.wallet import eth, hd, sol
from aios.wallet.models import AccountInfo

_VAULT_AAD = b"aios-vault-v1"
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


def _zeroize_bytearray(buf: Optional[bytearray]) -> None:
    if buf is None:
        return
    for idx in range(len(buf)):
        buf[idx] = 0


class EncryptedVault:
    """AES-256-GCM + scrypt encrypted keystore persisted atomically to disk."""

    def __init__(
        self,
        vault_path: Path | str,
        auto_lock_seconds: Optional[float] = None,
    ) -> None:
        self.vault_path = Path(vault_path).expanduser()
        self.auto_lock_seconds = auto_lock_seconds
        self._key: Optional[bytearray] = None
        self._salt: Optional[bytearray] = None
        self._records: Optional[dict[str, dict[str, Any]]] = None
        self._hd_mnemonic: Optional[str] = None
        self._hd_passphrase: str = ""
        self._kdf_params: dict[str, int] = {
            "n": _SCRYPT_N,
            "r": _SCRYPT_R,
            "p": _SCRYPT_P,
            "dklen": _SCRYPT_DKLEN,
        }
        self._unlocked_at: Optional[float] = None

    def exists(self) -> bool:
        return self.vault_path.is_file()

    def _is_expired(self) -> bool:
        if self.auto_lock_seconds is None or self._unlocked_at is None:
            return False
        return (time.monotonic() - self._unlocked_at) >= self.auto_lock_seconds

    def is_unlocked(self) -> bool:
        if self._key is None or self._records is None:
            return False
        if self._is_expired():
            self.lock()
            return False
        return True

    def _derive_key(
        self,
        passphrase: str,
        salt: bytes,
        *,
        n: int = _SCRYPT_N,
        r: int = _SCRYPT_R,
        p: int = _SCRYPT_P,
        dklen: int = _SCRYPT_DKLEN,
    ) -> bytearray:
        # maxmem scaled safely for stronger scrypt parameters (128 * n * r * 2 + overhead)
        maxmem = max(32 * 1024 * 1024, 128 * n * r * 2 + 1024 * 1024)
        derived = hashlib.scrypt(
            passphrase.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=dklen,
            maxmem=maxmem,
        )
        return bytearray(derived)

    def _require_unlocked(self) -> dict[str, dict[str, Any]]:
        if not self.exists():
            raise LockedError(
                "Wallet vault is not initialized.",
                details={"vault_path": str(self.vault_path)},
            )
        if self._is_expired():
            self.lock()
            raise LockedError(
                "Wallet vault auto-locked after inactivity timeout.",
                details={"vault_path": str(self.vault_path)},
            )
        if self._records is None or self._key is None:
            raise LockedError(
                "Wallet vault is locked.",
                details={"vault_path": str(self.vault_path)},
            )
        return self._records

    def _save(self) -> None:
        if self._key is None or self._salt is None or self._records is None:
            raise LockedError("Cannot save a locked vault.")

        payload_obj: dict[str, Any] = {
            "version": 2 if self._hd_mnemonic is not None else 1,
            "accounts": list(self._records.values()),
        }
        if self._hd_mnemonic is not None:
            payload_obj["hd_mnemonic"] = self._hd_mnemonic
            payload_obj["hd_passphrase"] = self._hd_passphrase

        payload = json.dumps(
            payload_obj,
            separators=(",", ":"),
        ).encode("utf-8")

        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(bytes(self._key)).encrypt(nonce, payload, _VAULT_AAD)

        envelope = {
            "version": 1,
            "kdf": "scrypt",
            "kdf_params": dict(self._kdf_params),
            "salt": bytes(self._salt).hex(),
            "cipher": "AES-256-GCM",
            "aad": _VAULT_AAD.decode("ascii"),
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
        }

        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.vault_path.name}.",
            suffix=".tmp",
            dir=str(self.vault_path.parent),
        )
        try:
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, self.vault_path)
            os.chmod(self.vault_path, 0o600)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def init(self, passphrase: str, force: bool = False) -> None:
        """Initialize a new encrypted vault with the given passphrase."""
        if not isinstance(passphrase, str) or not passphrase:
            raise UsageError("Vault passphrase must be a non-empty string.")
        if self.exists() and not force:
            raise ConflictError(
                f"Vault already exists at '{self.vault_path}'. Use force=True to overwrite.",
                details={"vault_path": str(self.vault_path)},
            )

        self.lock()
        salt = bytearray(secrets.token_bytes(16))
        self._kdf_params = {
            "n": _SCRYPT_N,
            "r": _SCRYPT_R,
            "p": _SCRYPT_P,
            "dklen": _SCRYPT_DKLEN,
        }
        key = self._derive_key(passphrase, bytes(salt), **self._kdf_params)
        self._salt = salt
        self._key = key
        self._records = {}
        self._hd_mnemonic = None
        self._hd_passphrase = ""
        self._unlocked_at = time.monotonic()
        self._save()

    def unlock(self, passphrase: str) -> None:
        """Decrypt and load the vault into memory."""
        if not self.exists():
            raise LockedError(
                "Wallet vault is not initialized.",
                details={"vault_path": str(self.vault_path)},
            )
        if not isinstance(passphrase, str) or not passphrase:
            raise LockedError("Invalid vault passphrase.")

        try:
            envelope = json.loads(self.vault_path.read_text(encoding="utf-8"))
            salt = bytes.fromhex(envelope["salt"])
            nonce = bytes.fromhex(envelope["nonce"])
            ciphertext = bytes.fromhex(envelope["ciphertext"])
            raw_kdf = envelope.get("kdf_params")
            if not isinstance(raw_kdf, dict):
                raw_kdf = envelope.get("kdf") if isinstance(envelope.get("kdf"), dict) else {}
            kdf_n = int(raw_kdf.get("n", _SCRYPT_N))
            kdf_r = int(raw_kdf.get("r", _SCRYPT_R))
            kdf_p = int(raw_kdf.get("p", _SCRYPT_P))
            kdf_dklen = int(raw_kdf.get("dklen", _SCRYPT_DKLEN))
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise LockedError(
                "Corrupted or unreadable wallet vault.",
                details={"vault_path": str(self.vault_path)},
            ) from exc

        key = self._derive_key(
            passphrase,
            salt,
            n=kdf_n,
            r=kdf_r,
            p=kdf_p,
            dklen=kdf_dklen,
        )
        try:
            plaintext = AESGCM(bytes(key)).decrypt(nonce, ciphertext, _VAULT_AAD)
            data = json.loads(plaintext.decode("utf-8"))
        except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
            _zeroize_bytearray(key)
            raise LockedError("Invalid vault passphrase.") from exc

        records: dict[str, dict[str, Any]] = {}
        for item in data.get("accounts", []):
            records[item["name"]] = item

        self.lock()
        self._kdf_params = {"n": kdf_n, "r": kdf_r, "p": kdf_p, "dklen": kdf_dklen}
        self._salt = bytearray(salt)
        self._key = key
        self._records = records
        raw_mnemonic = data.get("hd_mnemonic")
        self._hd_mnemonic = str(raw_mnemonic) if isinstance(raw_mnemonic, str) and raw_mnemonic else None
        raw_hd_pass = data.get("hd_passphrase")
        self._hd_passphrase = str(raw_hd_pass) if isinstance(raw_hd_pass, str) else ""
        self._unlocked_at = time.monotonic()

    def lock(self) -> None:
        """Scrub and clear decrypted keys from memory."""
        _zeroize_bytearray(self._key)
        _zeroize_bytearray(self._salt)
        if self._records is not None:
            for rec in self._records.values():
                if isinstance(rec, dict) and "private_key_hex" in rec:
                    rec["private_key_hex"] = ""
            self._records.clear()
        self._key = None
        self._salt = None
        self._records = None
        self._hd_mnemonic = None
        self._hd_passphrase = ""
        self._unlocked_at = None

    @staticmethod
    def _to_account_info(record: dict[str, Any]) -> AccountInfo:
        return AccountInfo(
            name=record["name"],
            chain_type=record["chain_type"],
            address=record["address"],
            public_key=record["public_key"],
            owner_agent=record.get("owner_agent", "root"),
            derivation_path=record.get("derivation_path"),
            derivation_index=record.get("derivation_index"),
            created_at=record["created_at"],
        )

    def _find_record(self, name_or_address: str) -> dict[str, Any]:
        records = self._require_unlocked()
        if name_or_address in records:
            return records[name_or_address]

        target_lower = name_or_address.lower()
        for rec in records.values():
            if rec["chain_type"] == "eth" and rec["address"].lower() == target_lower:
                return rec
            if rec["address"] == name_or_address:
                return rec

        raise NotFoundError(
            f"Wallet account '{name_or_address}' not found.",
            details={"account": name_or_address},
        )

    def create_account(
        self,
        name: str,
        chain_type: str,
        owner_agent: str = "root",
    ) -> AccountInfo:
        """Create and persist a new ETH or SOL account inside the unlocked vault."""
        records = self._require_unlocked()
        if not name or not name.strip():
            raise UsageError("Account name must be non-empty.")
        if chain_type not in ("eth", "sol"):
            raise UsageError(
                f"Unsupported chain_type '{chain_type}'. Expected 'eth' or 'sol'.",
                details={"chain_type": chain_type},
            )
        if name in records:
            raise ConflictError(
                f"Account '{name}' already exists.",
                details={"name": name},
            )

        if chain_type == "eth":
            priv = eth.generate_private_key()
            pub_key = "0x" + eth.private_key_to_public_key(priv).hex()
            address = eth.private_key_to_address(priv)
            priv_hex = priv.hex()
        else:
            seed, pub, address = sol.generate_keypair()
            pub_key = sol.b58encode(pub)
            priv_hex = seed.hex()

        record = {
            "name": name,
            "chain_type": chain_type,
            "address": address,
            "public_key": pub_key,
            "owner_agent": owner_agent,
            "created_at": utc_now_iso(),
            "private_key_hex": priv_hex,
        }
        records[name] = record
        try:
            self._save()
        except BaseException:
            records.pop(name, None)
            raise
        return self._to_account_info(record)

    def import_account(
        self,
        name: str,
        chain_type: str,
        private_key_hex: str,
        owner_agent: str = "root",
    ) -> AccountInfo:
        """Import an existing private key hex into the encrypted vault."""
        records = self._require_unlocked()
        if not name or not name.strip():
            raise UsageError("Account name must be non-empty.")
        if chain_type not in ("eth", "sol"):
            raise UsageError(
                f"Unsupported chain_type '{chain_type}'. Expected 'eth' or 'sol'.",
                details={"chain_type": chain_type},
            )
        if name in records:
            raise ConflictError(
                f"Account '{name}' already exists.",
                details={"name": name},
            )

        cleaned = (
            private_key_hex[2:]
            if private_key_hex.startswith(("0x", "0X"))
            else private_key_hex
        ).strip()
        try:
            raw_key = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise UsageError("Invalid hex private key.") from exc

        if chain_type == "eth":
            try:
                pub_bytes = eth.private_key_to_public_key(raw_key)
                address = eth.private_key_to_address(raw_key)
            except ValueError as exc:
                raise UsageError(str(exc)) from exc
            pub_key = "0x" + pub_bytes.hex()
            priv_bytes = raw_key
        else:
            if len(raw_key) == 64:
                seed = raw_key[:32]
                derived_pub = sol.seed_to_public_key(seed)
                if derived_pub != raw_key[32:]:
                    raise UsageError(
                        "64-byte Solana keypair suffix does not match derived public key."
                    )
                priv_bytes = seed
            elif len(raw_key) == 32:
                priv_bytes = raw_key
            else:
                raise UsageError(
                    f"Solana private key must be 32-byte seed (or 64-byte keypair), got {len(raw_key)} bytes."
                )
            pub_bytes = sol.seed_to_public_key(priv_bytes)
            pub_key = sol.b58encode(pub_bytes)
            address = pub_key

        for existing in records.values():
            if existing["chain_type"] == chain_type and (
                (chain_type == "eth" and existing["address"].lower() == address.lower())
                or existing["address"] == address
            ):
                raise ConflictError(
                    f"Address '{address}' is already imported as '{existing['name']}'.",
                    details={"address": address, "existing_name": existing["name"]},
                )

        record = {
            "name": name,
            "chain_type": chain_type,
            "address": address,
            "public_key": pub_key,
            "owner_agent": owner_agent,
            "created_at": utc_now_iso(),
            "private_key_hex": priv_bytes.hex(),
        }
        records[name] = record
        try:
            self._save()
        except BaseException:
            records.pop(name, None)
            raise
        return self._to_account_info(record)

    def list_accounts(self, owner_agent: Optional[str] = None) -> list[AccountInfo]:
        """List all accounts (optionally filtered by owner_agent)."""
        records = self._require_unlocked()
        result: list[AccountInfo] = []
        for rec in records.values():
            if owner_agent is not None and rec.get("owner_agent", "root") != owner_agent:
                continue
            result.append(self._to_account_info(rec))
        return result

    def get_account(self, name_or_address: str) -> AccountInfo:
        """Look up an account by name or address."""
        return self._to_account_info(self._find_record(name_or_address))

    def get_private_key(self, name_or_address: str) -> tuple[AccountInfo, bytes]:
        """Return (AccountInfo, raw_private_key_bytes) for signing operations."""
        rec = self._find_record(name_or_address)
        return self._to_account_info(rec), bytes.fromhex(rec["private_key_hex"])

    def has_hd_mnemonic(self) -> bool:
        """Return True if the unlocked vault has an HD master mnemonic configured."""
        self._require_unlocked()
        return bool(self._hd_mnemonic)

    def init_hd_mnemonic(
        self,
        strength: int = 128,
        *,
        passphrase: str = "",
        force: bool = False,
    ) -> str:
        """Generate and persist a new BIP-39 HD mnemonic inside the encrypted vault."""
        self._require_unlocked()
        if self._hd_mnemonic and not force:
            raise ConflictError("HD master mnemonic is already configured in the vault.")
        try:
            mnemonic = hd.generate_mnemonic(strength=strength)
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
        return self.import_mnemonic(
            mnemonic,
            passphrase=passphrase,
            strict_wordlist=True,
            force=force,
        )

    def import_mnemonic(
        self,
        mnemonic: str,
        *,
        passphrase: str = "",
        strict_wordlist: bool = False,
        force: bool = False,
    ) -> str:
        """Validate and persist an existing BIP-39 HD mnemonic inside the encrypted vault."""
        self._require_unlocked()
        if self._hd_mnemonic and not force:
            raise ConflictError(
                "HD master mnemonic is already configured in the vault. Use force=True to replace."
            )
        try:
            words = hd.validate_mnemonic(mnemonic, strict_wordlist=strict_wordlist)
        except (TypeError, ValueError) as exc:
            raise UsageError(f"Invalid BIP-39 mnemonic: {exc}") from exc
        norm_mnemonic = " ".join(words)
        old_mnemonic = self._hd_mnemonic
        old_pass = self._hd_passphrase
        self._hd_mnemonic = norm_mnemonic
        self._hd_passphrase = passphrase or ""
        try:
            self._save()
        except BaseException:
            self._hd_mnemonic = old_mnemonic
            self._hd_passphrase = old_pass
            raise
        return norm_mnemonic

    def derive_account(
        self,
        name: str,
        chain_type: str,
        index: int = 0,
        path: Optional[str] = None,
        owner_agent: str = "root",
    ) -> AccountInfo:
        """Derive and persist an ETH (BIP-44) or SOL (SLIP-0010) account from the vault's HD mnemonic."""
        records = self._require_unlocked()
        if not self._hd_mnemonic:
            raise NotFoundError(
                "No HD master mnemonic configured in vault. Run wallet.hd.import first."
            )
        if not name or not name.strip():
            raise UsageError("Account name must be non-empty.")
        if chain_type not in ("eth", "sol"):
            raise UsageError(
                f"Unsupported chain_type '{chain_type}'. Expected 'eth' or 'sol'.",
                details={"chain_type": chain_type},
            )
        if index < 0:
            raise UsageError("Derivation index must be non-negative.")
        if name in records:
            raise ConflictError(f"Account '{name}' already exists.", details={"name": name})

        try:
            if chain_type == "eth":
                eff_path = path or f"m/44'/60'/0'/0/{index}"
                priv, address = hd.derive_eth_private_key(
                    self._hd_mnemonic,
                    index=index,
                    passphrase=self._hd_passphrase,
                    path=eff_path,
                )
                pub_key = "0x" + eth.private_key_to_public_key(priv).hex()
                priv_hex = priv.hex()
            else:
                eff_path = path or f"m/44'/501'/{index}'/0'"
                sol_seed, address = hd.derive_sol_seed(
                    self._hd_mnemonic,
                    index=index,
                    passphrase=self._hd_passphrase,
                    path=eff_path,
                )
                pub_key = address
                priv_hex = sol_seed.hex()
        except ValueError as exc:
            raise UsageError(f"HD derivation failed: {exc}") from exc

        for existing in records.values():
            if existing["chain_type"] == chain_type and (
                (chain_type == "eth" and existing["address"].lower() == address.lower())
                or existing["address"] == address
            ):
                raise ConflictError(
                    f"Derived address '{address}' already exists as '{existing['name']}'.",
                    details={"address": address, "existing_name": existing["name"], "path": eff_path},
                )

        record = {
            "name": name,
            "chain_type": chain_type,
            "address": address,
            "public_key": pub_key,
            "owner_agent": owner_agent,
            "derivation_path": eff_path,
            "derivation_index": index if path is None else None,
            "created_at": utc_now_iso(),
            "private_key_hex": priv_hex,
        }
        records[name] = record
        try:
            self._save()
        except BaseException:
            records.pop(name, None)
            raise
        return self._to_account_info(record)
