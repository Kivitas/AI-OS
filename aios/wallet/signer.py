from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import Any, Optional

from aios.core.errors import NotFoundError, UsageError
from aios.core.models import utc_now_iso
from aios.wallet import eth, sol
from aios.wallet.models import AccountInfo
from aios.wallet.vault import EncryptedVault


class SignerBackend(ABC):
    """Pluggable signing backend interface for local vaults, KMS, or MPC signers."""

    @abstractmethod
    def has_account(self, name_or_address: str) -> bool:
        """Return True if this signer can resolve the given account."""

    @abstractmethod
    def get_account(self, name_or_address: str) -> AccountInfo:
        """Resolve public account metadata by name or address."""

    @abstractmethod
    def list_accounts(self, owner_agent: Optional[str] = None) -> list[AccountInfo]:
        """List accounts managed by this signer backend."""

    @abstractmethod
    def sign_hash(self, account: str, msg_hash: bytes) -> tuple[int, int, int]:
        """Sign a 32-byte EVM digest and return (r, s, recid)."""

    @abstractmethod
    def sign_message(self, account: str, message: bytes | str) -> dict[str, Any]:
        """Sign an arbitrary message (EIP-191 for ETH, Ed25519 for SOL)."""

    @abstractmethod
    def sign_typed_data(self, account: str, typed_data: dict[str, Any]) -> dict[str, Any]:
        """Sign EIP-712 structured typed data with an ETH account."""

    @abstractmethod
    def sign_eth_tx(
        self,
        account: str,
        tx_dict: dict[str, Any],
        tx_type: str = "eip1559",
    ) -> dict[str, Any]:
        """Sign an EVM legacy or EIP-1559 transaction dictionary."""

    @abstractmethod
    def sign_sol_bytes(self, account: str, payload: bytes) -> bytes:
        """Sign raw Solana message bytes with Ed25519 and return the 64-byte signature."""


class VaultSignerBackend(SignerBackend):
    """Local EncryptedVault-backed signer."""

    def __init__(self, vault: EncryptedVault) -> None:
        self.vault = vault

    def has_account(self, name_or_address: str) -> bool:
        if not self.vault.is_unlocked():
            return False
        try:
            self.vault.get_account(name_or_address)
            return True
        except NotFoundError:
            return False

    def get_account(self, name_or_address: str) -> AccountInfo:
        return self.vault.get_account(name_or_address)

    def list_accounts(self, owner_agent: Optional[str] = None) -> list[AccountInfo]:
        return self.vault.list_accounts(owner_agent=owner_agent)

    def sign_hash(self, account: str, msg_hash: bytes) -> tuple[int, int, int]:
        acct, priv = self.vault.get_private_key(account)
        if acct.chain_type != "eth":
            raise UsageError(f"ETH digest signing requires an 'eth' account, got '{acct.chain_type}'.")
        return eth.sign_hash(priv, msg_hash)

    def sign_message(self, account: str, message: bytes | str) -> dict[str, Any]:
        acct, priv = self.vault.get_private_key(account)
        if acct.chain_type == "eth":
            return eth.personal_sign(priv, message)
        return sol.sign_message(priv, message)

    def sign_typed_data(self, account: str, typed_data: dict[str, Any]) -> dict[str, Any]:
        acct, priv = self.vault.get_private_key(account)
        if acct.chain_type != "eth":
            raise UsageError(
                f"EIP-712 typed data signing requires an ETH account, got '{acct.chain_type}'."
            )
        return eth.sign_typed_data(priv, typed_data)

    def sign_eth_tx(
        self,
        account: str,
        tx_dict: dict[str, Any],
        tx_type: str = "eip1559",
    ) -> dict[str, Any]:
        acct, priv = self.vault.get_private_key(account)
        if acct.chain_type != "eth":
            raise UsageError(f"EVM transaction signing requires an 'eth' account, got '{acct.chain_type}'.")
        norm = tx_type.strip().lower()
        if norm == "eip1559":
            return eth.sign_eip1559_tx(priv, tx_dict)
        if norm == "legacy":
            return eth.sign_legacy_tx(priv, tx_dict)
        raise UsageError(f"Unsupported tx_type '{tx_type}'. Expected 'eip1559' or 'legacy'.")

    def sign_sol_bytes(self, account: str, payload: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        acct, seed = self.vault.get_private_key(account)
        if acct.chain_type != "sol":
            raise UsageError(f"Solana signing requires a 'sol' account, got '{acct.chain_type}'.")
        return Ed25519PrivateKey.from_private_bytes(seed).sign(bytes(payload))


class EnvKeySignerBackend(SignerBackend):
    """External environment-variable or injected-key signer backend (KMS/ephemeral CI keys)."""

    def __init__(
        self,
        keys: Optional[dict[str, dict[str, str]]] = None,
        *,
        env_prefix: str = "AIOS_SIGNER_KEY_",
        load_env: bool = True,
    ) -> None:
        self._accounts: dict[str, tuple[AccountInfo, bytes]] = {}
        if load_env:
            for env_name, env_val in os.environ.items():
                if not env_name.startswith(env_prefix) or not env_val.strip():
                    continue
                suffix = env_name[len(env_prefix) :].lower()
                if suffix.startswith("eth_"):
                    acct_name = suffix[4:]
                    self.register_key(acct_name, "eth", env_val.strip())
                elif suffix.startswith("sol_"):
                    acct_name = suffix[4:]
                    self.register_key(acct_name, "sol", env_val.strip())
        if keys:
            for name, spec in keys.items():
                self.register_key(
                    name=name,
                    chain_type=spec["chain_type"],
                    private_key_hex=spec["private_key_hex"],
                    owner_agent=spec.get("owner_agent", "root"),
                )

    def register_key(
        self,
        name: str,
        chain_type: str,
        private_key_hex: str,
        owner_agent: str = "root",
    ) -> AccountInfo:
        cleaned = (
            private_key_hex[2:]
            if private_key_hex.startswith(("0x", "0X"))
            else private_key_hex
        ).strip()
        raw = bytes.fromhex(cleaned)
        if chain_type == "eth":
            pub = "0x" + eth.private_key_to_public_key(raw).hex()
            addr = eth.private_key_to_address(raw)
            priv = raw
        elif chain_type == "sol":
            priv = raw[:32] if len(raw) == 64 else raw
            pub_bytes = sol.seed_to_public_key(priv)
            pub = sol.b58encode(pub_bytes)
            addr = pub
        else:
            raise UsageError(f"Unsupported chain_type '{chain_type}'.")

        info = AccountInfo(
            name=name,
            chain_type=chain_type,
            address=addr,
            public_key=pub,
            owner_agent=owner_agent,
            created_at=utc_now_iso(),
        )
        self._accounts[name] = (info, priv)
        return info

    def _resolve(self, name_or_address: str) -> tuple[AccountInfo, bytes]:
        if name_or_address in self._accounts:
            return self._accounts[name_or_address]
        target_lower = name_or_address.lower()
        for info, priv in self._accounts.values():
            if info.chain_type == "eth" and info.address.lower() == target_lower:
                return info, priv
            if info.address == name_or_address:
                return info, priv
        raise NotFoundError(
            f"Signer account '{name_or_address}' not found.",
            details={"account": name_or_address},
        )

    def has_account(self, name_or_address: str) -> bool:
        try:
            self._resolve(name_or_address)
            return True
        except NotFoundError:
            return False

    def get_account(self, name_or_address: str) -> AccountInfo:
        return self._resolve(name_or_address)[0]

    def list_accounts(self, owner_agent: Optional[str] = None) -> list[AccountInfo]:
        out: list[AccountInfo] = []
        for info, _ in self._accounts.values():
            if owner_agent is not None and info.owner_agent != owner_agent:
                continue
            out.append(info)
        return out

    def sign_hash(self, account: str, msg_hash: bytes) -> tuple[int, int, int]:
        info, priv = self._resolve(account)
        if info.chain_type != "eth":
            raise UsageError(f"ETH digest signing requires an 'eth' account, got '{info.chain_type}'.")
        return eth.sign_hash(priv, msg_hash)

    def sign_message(self, account: str, message: bytes | str) -> dict[str, Any]:
        info, priv = self._resolve(account)
        if info.chain_type == "eth":
            return eth.personal_sign(priv, message)
        return sol.sign_message(priv, message)

    def sign_typed_data(self, account: str, typed_data: dict[str, Any]) -> dict[str, Any]:
        info, priv = self._resolve(account)
        if info.chain_type != "eth":
            raise UsageError(
                f"EIP-712 typed data signing requires an ETH account, got '{info.chain_type}'."
            )
        return eth.sign_typed_data(priv, typed_data)

    def sign_eth_tx(
        self,
        account: str,
        tx_dict: dict[str, Any],
        tx_type: str = "eip1559",
    ) -> dict[str, Any]:
        info, priv = self._resolve(account)
        if info.chain_type != "eth":
            raise UsageError(f"EVM transaction signing requires an 'eth' account, got '{info.chain_type}'.")
        norm = tx_type.strip().lower()
        if norm == "eip1559":
            return eth.sign_eip1559_tx(priv, tx_dict)
        if norm == "legacy":
            return eth.sign_legacy_tx(priv, tx_dict)
        raise UsageError(f"Unsupported tx_type '{tx_type}'. Expected 'eip1559' or 'legacy'.")

    def sign_sol_bytes(self, account: str, payload: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        info, seed = self._resolve(account)
        if info.chain_type != "sol":
            raise UsageError(f"Solana signing requires a 'sol' account, got '{info.chain_type}'.")
        return Ed25519PrivateKey.from_private_bytes(seed).sign(bytes(payload))
