from __future__ import annotations

import json
import math
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Optional

from aios.core.config import AIOSConfig
from aios.core.errors import (
    ApprovalRequiredError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import new_id, utc_now_iso
from aios.kernel.bus import EventBus
from aios.kernel.network_guard import validate_url_and_resolve
from aios.kernel.policy import PolicyEngine
from aios.store.sqlite_store import SQLiteStore
from aios.wallet import abi, eth, sol, sol_tx
from aios.wallet.models import (
    AccountInfo,
    ApprovalRecord,
    EscrowRecord,
    SignedTxResult,
    SignResult,
    TxRecord,
    WalletBalance,
)
from aios.wallet.rpc import ChainRPCClient
from aios.wallet.signer import SignerBackend, VaultSignerBackend
from aios.wallet.sim_chain import (
    SimChainEngine,
    chain_decimals,
    chain_symbol,
    format_sol_transfer_message,
    from_base_units,
    is_evm_chain,
    is_sol_chain,
    normalize_chain_address,
    to_base_units,
)
from aios.wallet.vault import EncryptedVault
from aios.wallet.x402 import negotiate_x402_payment, x402_fetch

_GWEI = 10**9
_GWEI_DECIMAL = Decimal("1000000000")


def _gwei_to_wei(value: float | int | str | Decimal) -> int:
    try:
        dec = Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise UsageError(f"Invalid Gwei value: {value!r}") from exc
    if not dec.is_finite() or dec < Decimal("0"):
        raise UsageError(f"Gwei value must be non-negative and finite, got {value!r}")
    return int(dec * _GWEI_DECIMAL)


def _parse_calldata_bytes(data_hex: str) -> bytes:
    cleaned = (data_hex or "").strip()
    if not cleaned or cleaned in ("0x", "0X"):
        return b""
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if len(cleaned) % 2 == 1:
        cleaned = "0" + cleaned
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise UsageError(f"Invalid hex calldata: {data_hex!r}") from exc


class WalletService:
    """High-level AIOS wallet orchestrator combining EncryptedVault, SimChainEngine, ChainRPCClient, PolicyEngine, and EventBus."""

    def __init__(
        self,
        vault_path: Path | str | None = None,
        store: Optional[SQLiteStore] = None,
        policy: Optional[PolicyEngine] = None,
        bus: Optional[EventBus] = None,
        *,
        config: Optional[AIOSConfig] = None,
    ) -> None:
        if vault_path is None and config is not None:
            vault_path = config.vault_path
        if vault_path is None:
            raise UsageError("vault_path or config is required to initialize WalletService.")
        if store is None:
            raise UsageError("SQLiteStore is required to initialize WalletService.")
        if policy is None:
            policy = PolicyEngine(store)

        self.vault_path = Path(vault_path).expanduser()
        self.store = store
        self.policy = policy
        self.bus = bus
        self.vault = EncryptedVault(self.vault_path)
        self.signer: SignerBackend = VaultSignerBackend(self.vault)
        self.sim = SimChainEngine(store)
        self.rpc = ChainRPCClient()

    def set_signer(self, signer: SignerBackend) -> None:
        """Attach an external/custom SignerBackend (e.g., KMS, MPC, or EnvKeySignerBackend)."""
        self.signer = signer

    def _publish_event(
        self, topic: str, payload: dict[str, Any], agent_id: str = "root"
    ) -> None:
        if self.bus is None:
            return
        try:
            self.bus.publish(topic=topic, payload=payload, agent_id=agent_id)
        except Exception:
            pass

    def status(self) -> dict[str, Any]:
        exists = self.vault.exists()
        unlocked = self.vault.is_unlocked()
        accounts_count = len(self.vault.list_accounts()) if unlocked else None
        pending_row = self.store.fetchone(
            "SELECT COUNT(*) AS cnt FROM approvals WHERE status = 'pending'"
        )
        pending_approvals = int(pending_row["cnt"]) if pending_row is not None else 0
        return {
            "vault_path": str(self.vault_path),
            "initialized": exists,
            "unlocked": unlocked,
            "accounts_count": accounts_count,
            "pending_approvals": pending_approvals,
        }

    def is_unlocked(self) -> bool:
        return self.vault.is_unlocked()

    def init_vault(self, passphrase: str, force: bool = False) -> dict[str, Any]:
        self.vault.init(passphrase, force=force)
        self._publish_event(
            "wallet.vault.initialized",
            {"vault_path": str(self.vault_path), "force": force},
            agent_id="root",
        )
        return self.status()

    def unlock(self, passphrase: str) -> dict[str, Any]:
        self.vault.unlock(passphrase)
        self._publish_event(
            "wallet.vault.unlocked",
            {"vault_path": str(self.vault_path)},
            agent_id="root",
        )
        return self.status()

    def lock(self) -> dict[str, Any]:
        self.vault.lock()
        self._publish_event(
            "wallet.vault.locked",
            {"vault_path": str(self.vault_path)},
            agent_id="root",
        )
        return self.status()

    def create_account(
        self,
        name: str,
        chain_type: str,
        owner_agent: str = "root",
    ) -> AccountInfo:
        account = self.vault.create_account(
            name=name, chain_type=chain_type, owner_agent=owner_agent
        )
        self._publish_event(
            "wallet.account.created",
            {
                "name": account.name,
                "chain_type": account.chain_type,
                "address": account.address,
                "owner_agent": account.owner_agent,
            },
            agent_id=owner_agent,
        )
        return account

    def import_account(
        self,
        name: str,
        chain_type: str,
        private_key_hex: str,
        owner_agent: str = "root",
    ) -> AccountInfo:
        account = self.vault.import_account(
            name=name,
            chain_type=chain_type,
            private_key_hex=private_key_hex,
            owner_agent=owner_agent,
        )
        self._publish_event(
            "wallet.account.imported",
            {
                "name": account.name,
                "chain_type": account.chain_type,
                "address": account.address,
                "owner_agent": account.owner_agent,
            },
            agent_id=owner_agent,
        )
        return account

    def list_accounts(self, owner_agent: Optional[str] = None) -> list[AccountInfo]:
        return self.signer.list_accounts(owner_agent=owner_agent)

    def get_account(self, name_or_addr: str) -> AccountInfo:
        return self.signer.get_account(name_or_addr)

    def import_mnemonic(
        self,
        mnemonic: Optional[str] = None,
        *,
        passphrase: str = "",
        strength: int = 128,
        strict_wordlist: bool = False,
        force: bool = False,
    ) -> dict[str, Any]:
        if mnemonic is None or not mnemonic.strip():
            imported = self.vault.init_hd_mnemonic(
                strength=strength,
                passphrase=passphrase,
                force=force,
            )
            generated = True
        else:
            imported = self.vault.import_mnemonic(
                mnemonic,
                passphrase=passphrase,
                strict_wordlist=strict_wordlist,
                force=force,
            )
            generated = False
        self._publish_event(
            "wallet.hd.imported",
            {"generated": generated, "word_count": len(imported.split())},
            agent_id="root",
        )
        return {
            "configured": True,
            "generated": generated,
            "word_count": len(imported.split()),
        }

    def derive_account(
        self,
        name: str,
        chain_type: str = "eth",
        index: int = 0,
        path: Optional[str] = None,
        owner_agent: str = "root",
    ) -> AccountInfo:
        account = self.vault.derive_account(
            name=name,
            chain_type=chain_type,
            index=index,
            path=path,
            owner_agent=owner_agent,
        )
        self._publish_event(
            "wallet.hd.derived",
            {
                "name": account.name,
                "chain_type": account.chain_type,
                "address": account.address,
                "derivation_path": account.derivation_path,
                "derivation_index": account.derivation_index,
                "owner_agent": account.owner_agent,
            },
            agent_id=owner_agent,
        )
        return account

    def _resolve_address_for_chain(self, account: str, chain: str) -> str:
        """Resolve a vault account name/address or raw chain address."""
        if self.vault.is_unlocked():
            try:
                acct = self.vault.get_account(account)
                self._validate_account_chain_compat(acct, chain)
                return acct.address
            except NotFoundError:
                pass
        return normalize_chain_address(chain, account)

    @staticmethod
    def _validate_account_chain_compat(account: AccountInfo, chain: str) -> None:
        if is_evm_chain(chain) and account.chain_type != "eth":
            raise UsageError(
                f"Account '{account.name}' is '{account.chain_type}', incompatible with EVM chain '{chain}'.",
                details={"account": account.name, "chain_type": account.chain_type, "chain": chain},
            )
        if is_sol_chain(chain) and account.chain_type != "sol":
            raise UsageError(
                f"Account '{account.name}' is '{account.chain_type}', incompatible with Solana chain '{chain}'.",
                details={"account": account.name, "chain_type": account.chain_type, "chain": chain},
            )

    def _check_account_access(self, account: AccountInfo, agent_id: str) -> None:
        if agent_id != "root" and account.owner_agent not in (agent_id, "root"):
            raise PolicyDeniedError(
                f"Agent '{agent_id}' is not authorized to use account '{account.name}' owned by '{account.owner_agent}'.",
                details={
                    "agent_id": agent_id,
                    "account": account.name,
                    "owner_agent": account.owner_agent,
                },
            )

    def _validate_rpc_url(self, rpc_url: str, agent_id: str) -> None:
        if agent_id != "root":
            validate_url_and_resolve(self.policy, agent_id, rpc_url)

    def balance(
        self,
        account: str,
        chain: str = "sim-eth",
        rpc_url: Optional[str] = None,
        agent_id: str = "root",
    ) -> WalletBalance:
        norm_chain = chain.strip().lower()
        address = self._resolve_address_for_chain(account, norm_chain)
        decimals = chain_decimals(norm_chain)
        symbol = chain_symbol(norm_chain)

        if rpc_url:
            self._validate_rpc_url(rpc_url, agent_id)
            if is_evm_chain(norm_chain):
                bal_int = self.rpc.eth_get_balance(rpc_url, address)
                nonce = self.rpc.eth_get_nonce(rpc_url, address)
            elif is_sol_chain(norm_chain):
                bal_int = self.rpc.sol_get_balance(rpc_url, address)
                nonce = 0
            else:
                raise UsageError(f"Unsupported chain '{chain}'.")
            balance_base = str(bal_int)
            balance_human = from_base_units(norm_chain, bal_int)
        else:
            balance_base, balance_human = self.sim.get_balance(norm_chain, address)
            nonce = self.sim.get_nonce(norm_chain, address)

        return WalletBalance(
            chain=norm_chain,
            address=address,
            balance_base=balance_base,
            balance_human=balance_human,
            symbol=symbol,
            decimals=decimals,
            nonce=nonce,
        )

    def _check_account_ownership_if_managed(
        self,
        account_or_addr: str,
        agent_id: str,
        *,
        allow_unmanaged: bool = True,
    ) -> Optional[AccountInfo]:
        """Enforce account ownership when the signer/vault has the managed account."""
        if isinstance(self.signer, VaultSignerBackend) and not self.vault.is_unlocked():
            return None
        try:
            acct = self.signer.get_account(account_or_addr)
        except NotFoundError:
            if allow_unmanaged:
                return None
            raise
        self._check_account_access(acct, agent_id)
        return acct

    def _inspect_evm_calldata_policy(
        self,
        calldata_bytes: bytes,
        agent_id: str,
    ) -> Optional[dict[str, Any]]:
        if not calldata_bytes:
            return None
        decoded = abi.decode_erc20_call(calldata_bytes)
        if decoded and decoded.get("function") == "approve" and decoded.get("unlimited"):
            if agent_id != "root":
                raise PolicyDeniedError(
                    f"Agent '{agent_id}' is blocked from signing or sending unlimited ERC-20 approve (amount >= 2^255).",
                    details={
                        "agent_id": agent_id,
                        "function": "approve",
                        "spender": decoded.get("spender"),
                        "amount": str(decoded.get("amount")),
                    },
                )
        return decoded

    def faucet(
        self,
        account: str,
        amount: str,
        chain: str = "sim-eth",
        agent_id: str = "root",
    ) -> dict[str, Any]:
        norm_chain = chain.strip().lower()
        self._check_account_ownership_if_managed(account, agent_id, allow_unmanaged=True)
        address = self._resolve_address_for_chain(account, norm_chain)
        result = self.sim.faucet(
            chain=norm_chain, address=address, amount_human=amount, agent_id=agent_id
        )
        self._publish_event(
            "wallet.faucet.credited",
            {
                "chain": norm_chain,
                "address": result["address"],
                "amount": amount,
                "balance_human": result["balance_human"],
                "tx_hash": result["tx"]["tx_hash"],
            },
            agent_id=agent_id,
        )
        return result

    def sign_message(
        self,
        account: str,
        message: str,
        agent_id: str = "root",
    ) -> SignResult:
        acct = self.signer.get_account(account)
        self._check_account_access(acct, agent_id)
        res = self.signer.sign_message(account, message)
        sign_result = SignResult(**res)
        self._publish_event(
            "wallet.message.signed",
            {
                "account": acct.name,
                "signer": sign_result.signer,
                "scheme": sign_result.scheme,
            },
            agent_id=agent_id,
        )
        return sign_result

    def sign_typed_data(
        self,
        account: str,
        typed_data: dict[str, Any],
        agent_id: str = "root",
    ) -> SignResult:
        acct = self.signer.get_account(account)
        self._check_account_access(acct, agent_id)
        if acct.chain_type != "eth":
            raise UsageError(
                f"EIP-712 typed data signing requires an ETH account, got '{acct.chain_type}'.",
                details={"account": acct.name, "chain_type": acct.chain_type},
            )
        try:
            res = self.signer.sign_typed_data(account, typed_data)
        except (KeyError, TypeError, ValueError) as exc:
            raise UsageError(
                f"Invalid EIP-712 typed data: {exc}",
                details={"account": acct.name},
            ) from exc
        sign_result = SignResult(**res)
        self._publish_event(
            "wallet.typed_data.signed",
            {
                "account": acct.name,
                "signer": sign_result.signer,
                "scheme": sign_result.scheme,
                "message_hash": sign_result.message_hash,
            },
            agent_id=agent_id,
        )
        return sign_result

    def sign_transaction(
        self,
        account: str,
        to_addr: str,
        amount: str,
        chain: str = "sim-eth",
        nonce: Optional[int] = None,
        chain_id: int = 1337,
        max_fee_gwei: float | int | str = 2,
        max_priority_fee_gwei: float | int | str = 1,
        gas_limit: Optional[int] = None,
        data_hex: str = "",
        tx_type: str = "eip1559",
        agent_id: str = "root",
    ) -> SignedTxResult:
        norm_chain = chain.strip().lower()
        acct = self.signer.get_account(account)
        self._check_account_access(acct, agent_id)
        self._validate_account_chain_compat(acct, norm_chain)

        if not is_evm_chain(norm_chain):
            raise UsageError(
                f"sign_transaction currently supports EVM chains, got '{chain}'.",
                details={"chain": chain},
            )

        norm_to = normalize_chain_address(norm_chain, to_addr)
        value_wei = to_base_units(norm_chain, amount)
        eff_nonce = nonce if nonce is not None else (
            self.sim.get_nonce(norm_chain, acct.address) if norm_chain == "sim-eth" else 0
        )

        calldata_bytes = _parse_calldata_bytes(data_hex)
        self._inspect_evm_calldata_policy(calldata_bytes, agent_id)

        eff_gas_limit = (
            gas_limit
            if gas_limit is not None
            else abi.compute_intrinsic_gas(calldata_bytes)
        )

        max_fee_wei = _gwei_to_wei(max_fee_gwei)
        max_prio_wei = _gwei_to_wei(max_priority_fee_gwei)

        tx_dict: dict[str, Any] = {
            "chainId": chain_id,
            "nonce": eff_nonce,
            "to": norm_to,
            "value": value_wei,
            "gasLimit": eff_gas_limit,
            "data": ("0x" + calldata_bytes.hex()) if calldata_bytes else "0x",
        }
        norm_tx_type = tx_type.strip().lower()
        if norm_tx_type == "eip1559":
            tx_dict["maxFeePerGas"] = max_fee_wei
            tx_dict["maxPriorityFeePerGas"] = max_prio_wei
        elif norm_tx_type == "legacy":
            tx_dict["gasPrice"] = max_fee_wei
        else:
            raise UsageError(
                f"Unsupported tx_type '{tx_type}'. Expected 'eip1559' or 'legacy'.",
                details={"tx_type": tx_type},
            )

        signed = self.signer.sign_eth_tx(account, tx_dict, tx_type=norm_tx_type)
        return SignedTxResult.model_validate(signed)

    def sign_sol_transaction(
        self,
        account: str,
        to_addr: str,
        amount: str,
        recent_blockhash: str,
        chain: str = "sim-sol",
        version: str = "v0",
        agent_id: str = "root",
    ) -> dict[str, Any]:
        norm_chain = chain.strip().lower()
        acct, seed = self.vault.get_private_key(account)
        self._check_account_access(acct, agent_id)
        self._validate_account_chain_compat(acct, norm_chain)

        norm_to = normalize_chain_address(norm_chain, to_addr)
        lamports = to_base_units(norm_chain, amount)
        if lamports < 0:
            raise UsageError("Amount must be non-negative.")

        try:
            signed = sol_tx.sign_sol_transaction(
                seed=seed,
                to_address=norm_to,
                lamports=lamports,
                recent_blockhash_b58=recent_blockhash,
                version=version,
            )
        except ValueError as exc:
            raise UsageError(str(exc)) from exc

        self._publish_event(
            "wallet.sol_tx.signed",
            {
                "account": acct.name,
                "from": signed["from"],
                "to": norm_to,
                "lamports": lamports,
                "version": signed["version"],
                "signature_b58": signed["signature_b58"],
            },
            agent_id=agent_id,
        )
        return signed

    def _estimate_evm_gas(
        self,
        *,
        from_addr: str,
        to_addr: str,
        value_wei: int,
        calldata_bytes: bytes,
        rpc_url: Optional[str] = None,
    ) -> int:
        intrinsic = abi.compute_intrinsic_gas(calldata_bytes)
        if not calldata_bytes:
            return intrinsic
        if rpc_url:
            try:
                est = self.rpc.eth_estimate_gas(
                    rpc_url,
                    {
                        "from": from_addr,
                        "to": to_addr,
                        "value": hex(value_wei),
                        "data": "0x" + calldata_bytes.hex(),
                    },
                )
                return max(intrinsic, math.ceil(est * 1.2))
            except Exception:
                return intrinsic
        return intrinsic

    def _execute_signed_transfer(
        self,
        *,
        acct: AccountInfo,
        priv: bytes,
        to_addr: str,
        amount: str,
        chain: str,
        memo: str = "",
        data_hex: str = "",
        rpc_url: Optional[str] = None,
        agent_id: str = "root",
    ) -> TxRecord:
        norm_chain = chain.strip().lower()
        norm_to = normalize_chain_address(norm_chain, to_addr)
        amount_base = to_base_units(norm_chain, amount)

        calldata_bytes = (
            _parse_calldata_bytes(data_hex)
            if data_hex
            else (memo.encode("utf-8") if memo else b"")
        )
        if is_evm_chain(norm_chain):
            self._inspect_evm_calldata_policy(calldata_bytes, agent_id)

        if rpc_url:
            self._validate_rpc_url(rpc_url, agent_id)
            if is_evm_chain(norm_chain):
                live_nonce = self.rpc.eth_get_nonce(rpc_url, acct.address)
                live_chain_id = self.rpc.eth_chain_id(rpc_url)
                gas_price = self.rpc.eth_gas_price(rpc_url)
                max_prio = min(gas_price, _GWEI)
                gas_limit = self._estimate_evm_gas(
                    from_addr=acct.address,
                    to_addr=norm_to,
                    value_wei=amount_base,
                    calldata_bytes=calldata_bytes,
                    rpc_url=rpc_url,
                )
                signed = eth.sign_eip1559_tx(
                    priv,
                    {
                        "chainId": live_chain_id,
                        "nonce": live_nonce,
                        "maxPriorityFeePerGas": max_prio,
                        "maxFeePerGas": max(gas_price, max_prio),
                        "gasLimit": gas_limit,
                        "to": norm_to,
                        "value": amount_base,
                        "data": ("0x" + calldata_bytes.hex()) if calldata_bytes else "0x",
                    },
                )
                tx_hash = self.rpc.eth_send_raw_transaction(rpc_url, signed["raw_tx"])
                now = utc_now_iso()
                with self.store.transaction(immediate=True) as conn:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO sim_transactions (
                            tx_hash, chain, from_addr, to_addr, amount_base, nonce,
                            raw_tx, signature, status, memo, agent_id, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            tx_hash,
                            norm_chain,
                            acct.address,
                            norm_to,
                            str(amount_base),
                            live_nonce,
                            signed["raw_tx"],
                            signed["raw_tx"],
                            "submitted",
                            memo or None,
                            agent_id,
                            now,
                        ),
                    )
                return TxRecord(
                    tx_hash=tx_hash,
                    chain=norm_chain,
                    from_addr=acct.address,
                    to_addr=norm_to,
                    amount_base=str(amount_base),
                    amount_human=from_base_units(norm_chain, amount_base),
                    nonce=live_nonce,
                    raw_tx=signed["raw_tx"],
                    signature=signed["raw_tx"],
                    status="submitted",
                    memo=memo or None,
                    agent_id=agent_id,
                    created_at=now,
                )

            if is_sol_chain(norm_chain):
                recent_blockhash = self.rpc.sol_get_latest_blockhash(rpc_url)
                signed_sol_tx = sol_tx.sign_sol_transaction(
                    seed=priv,
                    to_address=norm_to,
                    lamports=amount_base,
                    recent_blockhash_b58=recent_blockhash,
                    version="v0",
                )
                tx_sig = self.rpc.sol_send_transaction(
                    rpc_url, signed_sol_tx["raw_tx_base64"]
                )
                now = utc_now_iso()
                with self.store.transaction(immediate=True) as conn:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO sim_transactions (
                            tx_hash, chain, from_addr, to_addr, amount_base, nonce,
                            raw_tx, signature, status, memo, agent_id, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            tx_sig,
                            norm_chain,
                            acct.address,
                            norm_to,
                            str(amount_base),
                            0,
                            signed_sol_tx["raw_tx_base64"],
                            signed_sol_tx["signature_b58"],
                            "submitted",
                            memo or None,
                            agent_id,
                            now,
                        ),
                    )
                return TxRecord(
                    tx_hash=tx_sig,
                    chain=norm_chain,
                    from_addr=acct.address,
                    to_addr=norm_to,
                    amount_base=str(amount_base),
                    amount_human=from_base_units(norm_chain, amount_base),
                    nonce=0,
                    raw_tx=signed_sol_tx["raw_tx_base64"],
                    signature=signed_sol_tx["signature_b58"],
                    status="submitted",
                    memo=memo or None,
                    agent_id=agent_id,
                    created_at=now,
                )

            raise UsageError(
                f"Unsupported chain '{chain}' for live RPC send.",
                details={"chain": chain},
            )

        if norm_chain == "sim-eth":
            sim_nonce = self.sim.get_nonce(norm_chain, acct.address)
            gas_limit = abi.compute_intrinsic_gas(calldata_bytes)
            signed = eth.sign_eip1559_tx(
                priv,
                {
                    "chainId": 1337,
                    "nonce": sim_nonce,
                    "maxPriorityFeePerGas": _GWEI,
                    "maxFeePerGas": 2 * _GWEI,
                    "gasLimit": gas_limit,
                    "to": norm_to,
                    "value": amount_base,
                    "data": ("0x" + calldata_bytes.hex()) if calldata_bytes else "0x",
                },
            )
            return self.sim.submit_transfer(
                chain=norm_chain,
                from_addr=acct.address,
                to_addr=norm_to,
                amount_human=amount,
                agent_id=agent_id,
                raw_tx=signed["raw_tx"],
                signature=signed["raw_tx"],
                memo=memo,
            )

        if norm_chain == "sim-sol":
            sim_nonce = self.sim.get_nonce(norm_chain, acct.address)
            msg = format_sol_transfer_message(
                norm_chain, acct.address, norm_to, amount_base, sim_nonce, memo
            )
            signed_sol = sol.sign_message(priv, msg)
            return self.sim.submit_transfer(
                chain=norm_chain,
                from_addr=acct.address,
                to_addr=norm_to,
                amount_human=amount,
                agent_id=agent_id,
                raw_tx=None,
                signature=signed_sol["signature_base58"],
                memo=memo,
            )

        raise UsageError(
            f"Chain '{chain}' requires an rpc_url for live execution.",
            details={"chain": chain},
        )

    def send(
        self,
        account: str,
        to_addr: str,
        amount: str,
        chain: str = "sim-eth",
        memo: str = "",
        data_hex: str = "",
        rpc_url: Optional[str] = None,
        agent_id: str = "root",
    ) -> TxRecord:
        norm_chain = chain.strip().lower()
        acct, priv = self.vault.get_private_key(account)
        self._check_account_access(acct, agent_id)
        self._validate_account_chain_compat(acct, norm_chain)

        norm_to = normalize_chain_address(norm_chain, to_addr)
        amount_base = to_base_units(norm_chain, amount)
        if amount_base <= 0 and not data_hex:
            raise UsageError(
                "Send amount must be greater than zero.",
                details={"chain": norm_chain, "amount": amount},
            )

        calldata_bytes = _parse_calldata_bytes(data_hex) if data_hex else b""
        if is_evm_chain(norm_chain) and calldata_bytes:
            self._inspect_evm_calldata_policy(calldata_bytes, agent_id)

        rolling_24h = self.sim.rolling_24h_spend_human(agent_id, norm_chain)
        decision = self.policy.evaluate_wallet_spend(
            agent_id=agent_id,
            chain=norm_chain,
            to_addr=norm_to,
            amount_human=amount,
            rolling_24h_human=rolling_24h,
        )

        if decision == "require_approval":
            approval_id = new_id("apr")
            now = utc_now_iso()
            payload_obj = {
                "account": acct.name,
                "from_addr": acct.address,
                "to_addr": norm_to,
                "amount": str(amount),
                "amount_base": str(amount_base),
                "chain": norm_chain,
                "memo": memo,
                "data_hex": data_hex,
                "rpc_url": rpc_url,
                "agent_id": agent_id,
            }
            payload_json = json.dumps(payload_obj)
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO approvals (
                        approval_id, agent_id, action, chain, from_addr, to_addr,
                        amount_base, payload_json, status, reason, decided_by, decided_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        approval_id,
                        agent_id,
                        "wallet.send",
                        norm_chain,
                        acct.address,
                        norm_to,
                        str(amount_base),
                        payload_json,
                        "pending",
                        None,
                        None,
                        None,
                        now,
                    ),
                )

            self._publish_event(
                "wallet.approval.requested",
                {
                    "approval_id": approval_id,
                    "agent_id": agent_id,
                    "chain": norm_chain,
                    "from_addr": acct.address,
                    "to_addr": norm_to,
                    "amount": str(amount),
                    "amount_base": str(amount_base),
                    "memo": memo,
                },
                agent_id=agent_id,
            )
            raise ApprovalRequiredError(
                f"Transfer of {amount} {chain_symbol(norm_chain)} to {norm_to} requires approval (approval_id={approval_id}).",
                data={"approval_id": approval_id, "status": "pending_approval"},
                details={
                    "approval_id": approval_id,
                    "agent_id": agent_id,
                    "chain": norm_chain,
                    "from_addr": acct.address,
                    "to_addr": norm_to,
                    "amount": str(amount),
                },
            )

        tx_record = self._execute_signed_transfer(
            acct=acct,
            priv=priv,
            to_addr=norm_to,
            amount=amount,
            chain=norm_chain,
            memo=memo,
            data_hex=data_hex,
            rpc_url=rpc_url,
            agent_id=agent_id,
        )
        self._publish_event(
            "wallet.tx.settled",
            tx_record.model_dump(mode="json"),
            agent_id=agent_id,
        )
        return tx_record

    @staticmethod
    def _row_to_approval(row: Any) -> ApprovalRecord:
        try:
            amount_human = from_base_units(row["chain"], row["amount_base"])
        except Exception:
            amount_human = str(row["amount_base"])
        return ApprovalRecord(
            approval_id=row["approval_id"],
            agent_id=row["agent_id"],
            action=row["action"],
            chain=row["chain"],
            from_addr=row["from_addr"],
            to_addr=row["to_addr"],
            amount_base=row["amount_base"],
            amount_human=amount_human,
            payload_json=row["payload_json"],
            status=row["status"],
            reason=row["reason"],
            decided_by=row["decided_by"],
            decided_at=row["decided_at"],
            created_at=row["created_at"],
        )

    def list_approvals(self, status: Optional[str] = None) -> list[ApprovalRecord]:
        if status is not None:
            rows = self.store.fetchall(
                """
                SELECT approval_id, agent_id, action, chain, from_addr, to_addr,
                       amount_base, payload_json, status, reason, decided_by, decided_at, created_at
                FROM approvals
                WHERE status = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (status,),
            )
        else:
            rows = self.store.fetchall(
                """
                SELECT approval_id, agent_id, action, chain, from_addr, to_addr,
                       amount_base, payload_json, status, reason, decided_by, decided_at, created_at
                FROM approvals
                ORDER BY created_at DESC, rowid DESC
                """
            )
        return [self._row_to_approval(row) for row in rows]

    def approve_request(
        self,
        approval_id: str,
        approver_agent_id: str = "root",
    ) -> dict[str, Any]:
        now_claim = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT approval_id, agent_id, action, chain, from_addr, to_addr,
                       amount_base, payload_json, status, reason, decided_by, decided_at, created_at
                FROM approvals
                WHERE approval_id = ?
                """,
                (approval_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(
                    f"Approval request '{approval_id}' not found.",
                    details={"approval_id": approval_id},
                )
            if approver_agent_id != "root" and approver_agent_id == row["agent_id"]:
                raise PolicyDeniedError(
                    "Requester cannot self-approve transaction",
                    details={
                        "approval_id": approval_id,
                        "agent_id": approver_agent_id,
                    },
                )
            if row["status"] != "pending":
                raise ConflictError(
                    f"Approval already processed or in progress (status='{row['status']}').",
                    details={"approval_id": approval_id, "status": row["status"]},
                )
            claimed = conn.execute(
                """
                UPDATE approvals
                SET status = 'executing', decided_by = ?, decided_at = ?
                WHERE approval_id = ? AND status = 'pending'
                """,
                (approver_agent_id, now_claim, approval_id),
            )
            if claimed.rowcount != 1:
                raise ConflictError(
                    "Approval already processed or in progress",
                    details={"approval_id": approval_id},
                )

        payload = json.loads(row["payload_json"] or "{}")
        account_ref = payload.get("account") or row["from_addr"]
        amount_human = payload.get("amount") or from_base_units(
            row["chain"], row["amount_base"]
        )
        memo = payload.get("memo", "")
        data_hex = payload.get("data_hex", "")
        rpc_url = payload.get("rpc_url")
        origin_agent_id = row["agent_id"]

        try:
            acct, priv = self.vault.get_private_key(account_ref)
            tx_record = self._execute_signed_transfer(
                acct=acct,
                priv=priv,
                to_addr=row["to_addr"],
                amount=amount_human,
                chain=row["chain"],
                memo=memo,
                data_hex=data_hex,
                rpc_url=rpc_url,
                agent_id=origin_agent_id,
            )
        except Exception as exc:
            failed_at = utc_now_iso()
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'failed', reason = ?, decided_by = ?, decided_at = ?
                    WHERE approval_id = ? AND status = 'executing'
                    """,
                    (str(exc), approver_agent_id, failed_at, approval_id),
                )
            raise

        now_done = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                UPDATE approvals
                SET status = 'approved', decided_by = ?, decided_at = ?
                WHERE approval_id = ? AND status = 'executing'
                """,
                (approver_agent_id, now_done, approval_id),
            )
            updated_row = conn.execute(
                """
                SELECT approval_id, agent_id, action, chain, from_addr, to_addr,
                       amount_base, payload_json, status, reason, decided_by, decided_at, created_at
                FROM approvals
                WHERE approval_id = ?
                """,
                (approval_id,),
            ).fetchone()

        approval_rec = self._row_to_approval(updated_row)
        self._publish_event(
            "wallet.approval.approved",
            {
                "approval_id": approval_id,
                "decided_by": approver_agent_id,
                "tx_hash": tx_record.tx_hash,
            },
            agent_id=approver_agent_id,
        )
        self._publish_event(
            "wallet.tx.settled",
            tx_record.model_dump(mode="json"),
            agent_id=origin_agent_id,
        )
        return {
            "approval": approval_rec.model_dump(mode="json"),
            "tx": tx_record.model_dump(mode="json"),
        }

    def reject_request(
        self,
        approval_id: str,
        reason: str = "",
        approver_agent_id: str = "root",
    ) -> ApprovalRecord:
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT status FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(
                    f"Approval request '{approval_id}' not found.",
                    details={"approval_id": approval_id},
                )
            if row["status"] != "pending":
                raise ConflictError(
                    f"Approval request '{approval_id}' is already '{row['status']}'.",
                    details={"approval_id": approval_id, "status": row["status"]},
                )
            conn.execute(
                """
                UPDATE approvals
                SET status = 'rejected', reason = ?, decided_by = ?, decided_at = ?
                WHERE approval_id = ?
                """,
                (reason or None, approver_agent_id, now, approval_id),
            )
            updated_row = conn.execute(
                """
                SELECT approval_id, agent_id, action, chain, from_addr, to_addr,
                       amount_base, payload_json, status, reason, decided_by, decided_at, created_at
                FROM approvals
                WHERE approval_id = ?
                """,
                (approval_id,),
            ).fetchone()

        approval_rec = self._row_to_approval(updated_row)
        self._publish_event(
            "wallet.approval.rejected",
            {
                "approval_id": approval_id,
                "decided_by": approver_agent_id,
                "reason": reason,
            },
            agent_id=approver_agent_id,
        )
        return approval_rec

    def create_escrow(
        self,
        depositor: str,
        beneficiary: str,
        arbiter: str,
        amount: str,
        chain: str = "sim-eth",
        condition: str = "",
        agent_id: str = "root",
    ) -> EscrowRecord:
        norm_chain = chain.strip().lower()
        if self.vault.is_unlocked():
            try:
                depositor_acct = self.vault.get_account(depositor)
            except NotFoundError:
                depositor_acct = None
            if depositor_acct is not None:
                self._check_account_access(depositor_acct, agent_id)
                self._validate_account_chain_compat(depositor_acct, norm_chain)
                dep_addr = depositor_acct.address
            else:
                if agent_id != "root":
                    raise PolicyDeniedError(
                        f"Agent '{agent_id}' cannot create escrow from unmanaged depositor '{depositor}'.",
                        details={"agent_id": agent_id, "depositor": depositor},
                    )
                dep_addr = self._resolve_address_for_chain(depositor, norm_chain)
        else:
            if agent_id != "root":
                raise PolicyDeniedError(
                    f"Agent '{agent_id}' requires an unlocked owned account to create escrow.",
                    details={"agent_id": agent_id, "depositor": depositor},
                )
            dep_addr = self._resolve_address_for_chain(depositor, norm_chain)

        ben_addr = self._resolve_address_for_chain(beneficiary, norm_chain)
        arb_addr = self._resolve_address_for_chain(arbiter, norm_chain)
        rec = self.sim.create_escrow(
            chain=norm_chain,
            depositor=dep_addr,
            beneficiary=ben_addr,
            arbiter=arb_addr,
            amount_human=amount,
            condition=condition,
        )
        self._publish_event(
            "wallet.escrow.created",
            rec.model_dump(mode="json"),
            agent_id=agent_id,
        )
        return rec

    def release_escrow(
        self,
        escrow_id: str,
        caller: str,
        agent_id: str = "root",
    ) -> EscrowRecord:
        row = self.store.fetchone(
            "SELECT chain FROM sim_escrows WHERE escrow_id = ?",
            (escrow_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Escrow '{escrow_id}' not found.",
                details={"escrow_id": escrow_id},
            )
        caller_addr = self._resolve_address_for_chain(caller, row["chain"])
        if agent_id != "root":
            self._check_account_ownership_if_managed(caller, agent_id, allow_unmanaged=True)
            self._check_account_ownership_if_managed(caller_addr, agent_id, allow_unmanaged=True)
        rec = self.sim.release_escrow(escrow_id=escrow_id, caller_addr=caller_addr)
        self._publish_event(
            "wallet.escrow.released",
            rec.model_dump(mode="json"),
            agent_id=agent_id,
        )
        return rec

    def refund_escrow(
        self,
        escrow_id: str,
        caller: str,
        agent_id: str = "root",
    ) -> EscrowRecord:
        row = self.store.fetchone(
            "SELECT chain FROM sim_escrows WHERE escrow_id = ?",
            (escrow_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Escrow '{escrow_id}' not found.",
                details={"escrow_id": escrow_id},
            )
        caller_addr = self._resolve_address_for_chain(caller, row["chain"])
        if agent_id != "root":
            self._check_account_ownership_if_managed(caller, agent_id, allow_unmanaged=True)
            self._check_account_ownership_if_managed(caller_addr, agent_id, allow_unmanaged=True)
        rec = self.sim.refund_escrow(escrow_id=escrow_id, caller_addr=caller_addr)
        self._publish_event(
            "wallet.escrow.refunded",
            rec.model_dump(mode="json"),
            agent_id=agent_id,
        )
        return rec

    def list_escrows(self, status: Optional[str] = None) -> list[EscrowRecord]:
        return self.sim.list_escrows(status=status)

    def history(
        self,
        chain: Optional[str] = None,
        account: Optional[str] = None,
        limit: int = 50,
    ) -> list[TxRecord]:
        address: Optional[str] = None
        if account is not None:
            if chain is not None:
                address = self._resolve_address_for_chain(account, chain)
            elif self.vault.is_unlocked():
                try:
                    address = self.vault.get_account(account).address
                except NotFoundError:
                    address = account
            else:
                address = account
        return self.sim.list_transactions(chain=chain, address=address, limit=limit)

    def x402_sign(
        self,
        account: str,
        challenge: dict[str, Any],
        agent_id: str = "root",
        settle_sim: bool = True,
    ) -> dict[str, Any]:
        return negotiate_x402_payment(
            wallet_service=self,
            account=account,
            challenge=challenge,
            agent_id=agent_id,
            settle_sim=settle_sim,
        )

    def x402_fetch(
        self,
        url: str,
        account: str,
        agent_id: str = "root",
        timeout: float = 10.0,
        max_bytes: int = 65536,
        headers: Optional[dict[str, str]] = None,
        allow_private: Optional[bool] = None,
        settle_sim: bool = True,
    ) -> dict[str, Any]:
        return x402_fetch(
            wallet_service=self,
            url=url,
            account=account,
            agent_id=agent_id,
            timeout=timeout,
            max_bytes=max_bytes,
            headers=headers,
            allow_private=allow_private,
            settle_sim=settle_sim,
        )
