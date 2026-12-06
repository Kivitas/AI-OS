from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Optional

from aios.core.errors import (
    ChainRPCError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import new_id, utc_now_iso
from aios.store.sqlite_store import SQLiteStore
from aios.wallet import eth, sol
from aios.wallet.models import EscrowRecord, TxRecord

SIM_CHAINS: frozenset[str] = frozenset({"sim-eth", "sim-sol"})

_CHAIN_METADATA: dict[str, tuple[int, str]] = {
    "sim-eth": (18, "SIM-ETH"),
    "eth": (18, "ETH"),
    "ethereum": (18, "ETH"),
    "sepolia": (18, "ETH"),
    "holesky": (18, "ETH"),
    "base": (18, "ETH"),
    "arbitrum": (18, "ETH"),
    "optimism": (18, "ETH"),
    "polygon": (18, "MATIC"),
    "sim-sol": (9, "SIM-SOL"),
    "sol": (9, "SOL"),
    "solana": (9, "SOL"),
    "solana-devnet": (9, "SOL"),
    "devnet": (9, "SOL"),
}


def is_evm_chain(chain: str) -> bool:
    normalized = chain.strip().lower()
    return normalized in {
        "sim-eth",
        "eth",
        "ethereum",
        "sepolia",
        "holesky",
        "base",
        "arbitrum",
        "optimism",
        "polygon",
    }


def is_sol_chain(chain: str) -> bool:
    normalized = chain.strip().lower()
    return normalized in {"sim-sol", "sol", "solana", "solana-devnet", "devnet"}


def chain_decimals(chain: str) -> int:
    normalized = chain.strip().lower()
    meta = _CHAIN_METADATA.get(normalized)
    if meta is None:
        raise UsageError(
            f"Unsupported chain '{chain}'.",
            details={"chain": chain},
        )
    return meta[0]


def chain_symbol(chain: str) -> str:
    normalized = chain.strip().lower()
    meta = _CHAIN_METADATA.get(normalized)
    if meta is None:
        raise UsageError(
            f"Unsupported chain '{chain}'.",
            details={"chain": chain},
        )
    return meta[1]


def to_base_units(chain: str, amount_human: str) -> int:
    """Convert a human-readable Decimal string amount into integer base units (wei/lamports)."""
    decimals = chain_decimals(chain)
    raw_str = str(amount_human).strip()
    if not raw_str:
        raise UsageError("Amount must be a non-empty decimal string.")
    try:
        dec = Decimal(raw_str)
    except (InvalidOperation, ValueError) as exc:
        raise UsageError(
            f"Invalid decimal amount '{amount_human}'.",
            details={"chain": chain, "amount": str(amount_human)},
        ) from exc

    if not dec.is_finite() or dec < Decimal("0"):
        raise UsageError(
            f"Amount must be a non-negative finite number, got '{amount_human}'.",
            details={"chain": chain, "amount": str(amount_human)},
        )

    scaled = dec * (Decimal(10) ** decimals)
    integral = scaled.to_integral_value()
    if scaled != integral:
        raise UsageError(
            f"Amount '{amount_human}' exceeds maximum {decimals} decimals for '{chain}'.",
            details={"chain": chain, "amount": str(amount_human), "decimals": decimals},
        )
    return int(integral)


def from_base_units(chain: str, amount_base: int | str) -> str:
    """Convert integer/string base units (wei/lamports) into a normalized human Decimal string."""
    decimals = chain_decimals(chain)
    if isinstance(amount_base, bool):
        raise UsageError("Base unit amount cannot be a boolean.")
    try:
        base_int = int(str(amount_base).strip())
    except ValueError as exc:
        raise UsageError(
            f"Invalid base unit amount '{amount_base}'.",
            details={"chain": chain, "amount_base": str(amount_base)},
        ) from exc

    if base_int < 0:
        raise UsageError(
            f"Base unit amount must be non-negative, got '{amount_base}'.",
            details={"chain": chain, "amount_base": str(amount_base)},
        )

    scaled = Decimal(base_int) / (Decimal(10) ** decimals)
    formatted = format(scaled, "f")
    if "." in formatted:
        formatted = formatted.rstrip("0").rstrip(".")
    return formatted or "0"


def normalize_chain_address(chain: str, address: str) -> str:
    """Validate and canonicalize an address for the given chain."""
    addr = address.strip()
    if not addr:
        raise UsageError("Address must be non-empty.")

    if is_evm_chain(chain):
        try:
            return eth.to_checksum_address(addr)
        except (ValueError, TypeError) as exc:
            raise UsageError(
                f"Invalid Ethereum address '{address}': {exc}",
                details={"chain": chain, "address": address},
            ) from exc

    if is_sol_chain(chain):
        try:
            raw = sol.b58decode(addr)
        except (ValueError, TypeError) as exc:
            raise UsageError(
                f"Invalid Solana address '{address}': {exc}",
                details={"chain": chain, "address": address},
            ) from exc
        if len(raw) != 32:
            raise UsageError(
                f"Solana address '{address}' must decode to 32 bytes, got {len(raw)}.",
                details={"chain": chain, "address": address},
            )
        return addr

    raise UsageError(f"Unsupported chain '{chain}'.", details={"chain": chain})


def format_sol_transfer_message(
    chain: str,
    from_addr: str,
    to_addr: str,
    amount_base: int,
    nonce: int,
    memo: str = "",
) -> str:
    """Build canonical Ed25519 signing payload for a simulated Solana transfer."""
    return f"aios:{chain}:transfer:{from_addr}:{to_addr}:{amount_base}:{nonce}:{memo}"


def _require_sim_chain(chain: str) -> str:
    normalized = chain.strip().lower()
    if normalized not in SIM_CHAINS:
        raise UsageError(
            f"Unsupported simulated chain '{chain}'. Expected 'sim-eth' or 'sim-sol'.",
            details={"chain": chain},
        )
    return normalized


def _generate_tx_hash(chain: str, seed_material: bytes) -> str:
    if chain == "sim-eth":
        digest = hashlib.sha256(seed_material + secrets.token_bytes(16)).digest()
        return "0x" + digest.hex()
    raw = hashlib.sha512(seed_material + secrets.token_bytes(16)).digest()
    return sol.b58encode(raw)


class SimChainEngine:
    """SQLite-backed simulated EVM and Solana ledger with atomic balances, nonces, and escrows."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def get_balance(self, chain: str, address: str) -> tuple[str, str]:
        sim_chain = _require_sim_chain(chain)
        norm_addr = normalize_chain_address(sim_chain, address)
        row = self.store.fetchone(
            "SELECT balance_base FROM sim_balances WHERE chain = ? AND address = ?",
            (sim_chain, norm_addr),
        )
        balance_base = row["balance_base"] if row is not None else "0"
        return balance_base, from_base_units(sim_chain, balance_base)

    def get_nonce(self, chain: str, address: str) -> int:
        sim_chain = _require_sim_chain(chain)
        norm_addr = normalize_chain_address(sim_chain, address)
        row = self.store.fetchone(
            "SELECT nonce FROM sim_nonces WHERE chain = ? AND address = ?",
            (sim_chain, norm_addr),
        )
        return int(row["nonce"]) if row is not None else 0

    def faucet(
        self,
        chain: str,
        address: str,
        amount_human: str,
        agent_id: str = "root",
    ) -> dict[str, object]:
        sim_chain = _require_sim_chain(chain)
        norm_addr = normalize_chain_address(sim_chain, address)
        amount_base = to_base_units(sim_chain, amount_human)
        if amount_base <= 0:
            raise UsageError(
                "Faucet amount must be greater than zero.",
                details={"chain": sim_chain, "amount": str(amount_human)},
            )

        now = utc_now_iso()
        tx_hash = _generate_tx_hash(
            sim_chain,
            f"faucet:{sim_chain}:{norm_addr}:{amount_base}:{now}".encode("utf-8"),
        )

        with self.store.transaction(immediate=True) as conn:
            bal_row = conn.execute(
                "SELECT balance_base FROM sim_balances WHERE chain = ? AND address = ?",
                (sim_chain, norm_addr),
            ).fetchone()
            current_base = int(bal_row["balance_base"]) if bal_row is not None else 0
            new_balance_base = current_base + amount_base

            conn.execute(
                """
                INSERT INTO sim_balances (chain, address, balance_base, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chain, address) DO UPDATE SET
                    balance_base = excluded.balance_base,
                    updated_at = excluded.updated_at
                """,
                (sim_chain, norm_addr, str(new_balance_base), now),
            )
            conn.execute(
                """
                INSERT INTO sim_transactions (
                    tx_hash, chain, from_addr, to_addr, amount_base, nonce,
                    raw_tx, signature, status, memo, agent_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tx_hash,
                    sim_chain,
                    "FAUCET",
                    norm_addr,
                    str(amount_base),
                    0,
                    None,
                    None,
                    "confirmed",
                    "faucet",
                    agent_id,
                    now,
                ),
            )

        tx_record = TxRecord(
            tx_hash=tx_hash,
            chain=sim_chain,
            from_addr="FAUCET",
            to_addr=norm_addr,
            amount_base=str(amount_base),
            amount_human=from_base_units(sim_chain, amount_base),
            nonce=0,
            raw_tx=None,
            signature=None,
            status="confirmed",
            memo="faucet",
            agent_id=agent_id,
            created_at=now,
        )
        return {
            "chain": sim_chain,
            "address": norm_addr,
            "balance_base": str(new_balance_base),
            "balance_human": from_base_units(sim_chain, new_balance_base),
            "tx": tx_record.model_dump(mode="json"),
        }

    def submit_transfer(
        self,
        chain: str,
        from_addr: str,
        to_addr: str,
        amount_human: str,
        agent_id: str,
        raw_tx: Optional[str] = None,
        signature: Optional[str] = None,
        memo: str = "",
    ) -> TxRecord:
        sim_chain = _require_sim_chain(chain)
        norm_from = normalize_chain_address(sim_chain, from_addr)
        norm_to = normalize_chain_address(sim_chain, to_addr)
        amount_base = to_base_units(sim_chain, amount_human)
        if amount_base <= 0:
            raise UsageError(
                "Transfer amount must be greater than zero.",
                details={"chain": sim_chain, "amount": str(amount_human)},
            )

        recovered_eth: Optional[dict[str, object]] = None
        if sim_chain == "sim-eth" and raw_tx is not None:
            try:
                recovered_eth = eth.recover_eip1559_tx(raw_tx)
            except Exception as exc:
                raise ChainRPCError(
                    f"Invalid EIP-1559 transaction: {exc}",
                    details={"chain": sim_chain, "from_addr": norm_from},
                    retryable=False,
                ) from exc
            recovered_from = str(recovered_eth.get("from", ""))
            if recovered_from.lower() != norm_from.lower():
                raise ChainRPCError(
                    f"Recovered transaction signer '{recovered_from}' does not match sender '{norm_from}'.",
                    details={
                        "chain": sim_chain,
                        "expected_from": norm_from,
                        "recovered_from": recovered_from,
                    },
                    retryable=False,
                )

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            bal_row = conn.execute(
                "SELECT balance_base FROM sim_balances WHERE chain = ? AND address = ?",
                (sim_chain, norm_from),
            ).fetchone()
            sender_balance = int(bal_row["balance_base"]) if bal_row is not None else 0
            if sender_balance < amount_base:
                raise ChainRPCError(
                    "Insufficient balance",
                    details={
                        "chain": sim_chain,
                        "address": norm_from,
                        "balance_base": str(sender_balance),
                        "required_base": str(amount_base),
                    },
                    retryable=False,
                )

            nonce_row = conn.execute(
                "SELECT nonce FROM sim_nonces WHERE chain = ? AND address = ?",
                (sim_chain, norm_from),
            ).fetchone()
            current_nonce = int(nonce_row["nonce"]) if nonce_row is not None else 0

            if sim_chain == "sim-sol" and signature is not None:
                expected_msg = format_sol_transfer_message(
                    sim_chain, norm_from, norm_to, amount_base, current_nonce, memo
                )
                if not sol.verify_message(norm_from, expected_msg, signature):
                    raise ChainRPCError(
                        "Invalid Ed25519 transfer signature.",
                        details={"chain": sim_chain, "from_addr": norm_from},
                        retryable=False,
                    )

            new_sender_balance = sender_balance - amount_base
            conn.execute(
                """
                INSERT INTO sim_balances (chain, address, balance_base, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chain, address) DO UPDATE SET
                    balance_base = excluded.balance_base,
                    updated_at = excluded.updated_at
                """,
                (sim_chain, norm_from, str(new_sender_balance), now),
            )

            recv_row = conn.execute(
                "SELECT balance_base FROM sim_balances WHERE chain = ? AND address = ?",
                (sim_chain, norm_to),
            ).fetchone()
            receiver_balance = int(recv_row["balance_base"]) if recv_row is not None else 0
            new_receiver_balance = receiver_balance + amount_base
            conn.execute(
                """
                INSERT INTO sim_balances (chain, address, balance_base, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chain, address) DO UPDATE SET
                    balance_base = excluded.balance_base,
                    updated_at = excluded.updated_at
                """,
                (sim_chain, norm_to, str(new_receiver_balance), now),
            )

            conn.execute(
                """
                INSERT INTO sim_nonces (chain, address, nonce)
                VALUES (?, ?, ?)
                ON CONFLICT(chain, address) DO UPDATE SET
                    nonce = excluded.nonce
                """,
                (sim_chain, norm_from, current_nonce + 1),
            )

            if recovered_eth is not None and recovered_eth.get("tx_hash"):
                tx_hash = str(recovered_eth["tx_hash"])
            else:
                tx_hash = _generate_tx_hash(
                    sim_chain,
                    f"tx:{sim_chain}:{norm_from}:{norm_to}:{amount_base}:{current_nonce}:{now}".encode(
                        "utf-8"
                    ),
                )

            eff_signature = signature or raw_tx
            conn.execute(
                """
                INSERT INTO sim_transactions (
                    tx_hash, chain, from_addr, to_addr, amount_base, nonce,
                    raw_tx, signature, status, memo, agent_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tx_hash,
                    sim_chain,
                    norm_from,
                    norm_to,
                    str(amount_base),
                    current_nonce,
                    raw_tx,
                    eff_signature,
                    "confirmed",
                    memo or None,
                    agent_id,
                    now,
                ),
            )

        return TxRecord(
            tx_hash=tx_hash,
            chain=sim_chain,
            from_addr=norm_from,
            to_addr=norm_to,
            amount_base=str(amount_base),
            amount_human=from_base_units(sim_chain, amount_base),
            nonce=current_nonce,
            raw_tx=raw_tx,
            signature=eff_signature,
            status="confirmed",
            memo=memo or None,
            agent_id=agent_id,
            created_at=now,
        )

    def list_transactions(
        self,
        chain: Optional[str] = None,
        address: Optional[str] = None,
        limit: int = 50,
    ) -> list[TxRecord]:
        safe_limit = max(1, min(int(limit), 1000))
        conditions: list[str] = []
        params: list[object] = []

        norm_chain: Optional[str] = None
        if chain is not None:
            norm_chain = _require_sim_chain(chain)
            conditions.append("chain = ?")
            params.append(norm_chain)

        if address is not None:
            addr_clean = address.strip()
            if norm_chain is not None:
                addr_clean = normalize_chain_address(norm_chain, addr_clean)
            elif addr_clean.startswith(("0x", "0X")) and len(addr_clean) == 42:
                addr_clean = eth.to_checksum_address(addr_clean)
            conditions.append("(from_addr = ? OR to_addr = ?)")
            params.extend([addr_clean, addr_clean])

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        sql = f"""
            SELECT tx_hash, chain, from_addr, to_addr, amount_base, nonce,
                   raw_tx, signature, status, memo, agent_id, created_at
            FROM sim_transactions
            {where_clause}
            ORDER BY created_at DESC, rowid DESC
            LIMIT ?
        """
        params.append(safe_limit)
        rows = self.store.fetchall(sql, params)
        return [
            TxRecord(
                tx_hash=row["tx_hash"],
                chain=row["chain"],
                from_addr=row["from_addr"],
                to_addr=row["to_addr"],
                amount_base=row["amount_base"],
                amount_human=from_base_units(row["chain"], row["amount_base"]),
                nonce=int(row["nonce"]),
                raw_tx=row["raw_tx"],
                signature=row["signature"],
                status=row["status"],
                memo=row["memo"],
                agent_id=row["agent_id"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def rolling_24h_spend_human(self, agent_id: str, chain: str) -> str:
        chain_decimals(chain)
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        rows = self.store.fetchall(
            """
            SELECT amount_base, created_at
            FROM sim_transactions
            WHERE agent_id = ? AND chain = ? AND from_addr != 'FAUCET' AND status != 'failed'
            """,
            (agent_id, chain),
        )
        total_base = 0
        for row in rows:
            try:
                created_dt = datetime.fromisoformat(str(row["created_at"]))
                if created_dt.tzinfo is None:
                    created_dt = created_dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if created_dt >= cutoff:
                total_base += int(row["amount_base"])
        return from_base_units(chain, total_base)

    def create_escrow(
        self,
        chain: str,
        depositor: str,
        beneficiary: str,
        arbiter: str,
        amount_human: str,
        condition: str = "",
    ) -> EscrowRecord:
        sim_chain = _require_sim_chain(chain)
        norm_dep = normalize_chain_address(sim_chain, depositor)
        norm_ben = normalize_chain_address(sim_chain, beneficiary)
        norm_arb = normalize_chain_address(sim_chain, arbiter)
        amount_base = to_base_units(sim_chain, amount_human)
        if amount_base <= 0:
            raise UsageError(
                "Escrow amount must be greater than zero.",
                details={"chain": sim_chain, "amount": str(amount_human)},
            )

        escrow_id = new_id("esc")
        now = utc_now_iso()

        with self.store.transaction(immediate=True) as conn:
            bal_row = conn.execute(
                "SELECT balance_base FROM sim_balances WHERE chain = ? AND address = ?",
                (sim_chain, norm_dep),
            ).fetchone()
            dep_balance = int(bal_row["balance_base"]) if bal_row is not None else 0
            if dep_balance < amount_base:
                raise ChainRPCError(
                    "Insufficient balance for escrow",
                    details={
                        "chain": sim_chain,
                        "depositor": norm_dep,
                        "balance_base": str(dep_balance),
                        "required_base": str(amount_base),
                    },
                    retryable=False,
                )

            conn.execute(
                """
                INSERT INTO sim_balances (chain, address, balance_base, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chain, address) DO UPDATE SET
                    balance_base = excluded.balance_base,
                    updated_at = excluded.updated_at
                """,
                (sim_chain, norm_dep, str(dep_balance - amount_base), now),
            )
            conn.execute(
                """
                INSERT INTO sim_escrows (
                    escrow_id, chain, depositor, beneficiary, arbiter,
                    amount_base, status, condition, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    escrow_id,
                    sim_chain,
                    norm_dep,
                    norm_ben,
                    norm_arb,
                    str(amount_base),
                    "funded",
                    condition or None,
                    now,
                    now,
                ),
            )

        return EscrowRecord(
            escrow_id=escrow_id,
            chain=sim_chain,
            depositor=norm_dep,
            beneficiary=norm_ben,
            arbiter=norm_arb,
            amount_base=str(amount_base),
            amount_human=from_base_units(sim_chain, amount_base),
            status="funded",
            condition=condition or None,
            created_at=now,
            updated_at=now,
        )

    def release_escrow(self, escrow_id: str, caller_addr: str) -> EscrowRecord:
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT escrow_id, chain, depositor, beneficiary, arbiter,
                       amount_base, status, condition, created_at, updated_at
                FROM sim_escrows
                WHERE escrow_id = ?
                """,
                (escrow_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(
                    f"Escrow '{escrow_id}' not found.",
                    details={"escrow_id": escrow_id},
                )
            if row["status"] != "funded":
                raise ConflictError(
                    f"Escrow '{escrow_id}' is '{row['status']}' and cannot be released.",
                    details={"escrow_id": escrow_id, "status": row["status"]},
                )

            sim_chain = row["chain"]
            norm_caller = normalize_chain_address(sim_chain, caller_addr)
            allowed = {row["arbiter"], row["depositor"]}
            if sim_chain == "sim-eth":
                is_authorized = norm_caller.lower() in {a.lower() for a in allowed}
            else:
                is_authorized = norm_caller in allowed
            if not is_authorized:
                raise PolicyDeniedError(
                    f"Caller '{norm_caller}' is not authorized to release escrow '{escrow_id}'.",
                    details={"escrow_id": escrow_id, "caller": norm_caller},
                )

            amount_base = int(row["amount_base"])
            beneficiary = row["beneficiary"]
            ben_row = conn.execute(
                "SELECT balance_base FROM sim_balances WHERE chain = ? AND address = ?",
                (sim_chain, beneficiary),
            ).fetchone()
            ben_balance = int(ben_row["balance_base"]) if ben_row is not None else 0
            conn.execute(
                """
                INSERT INTO sim_balances (chain, address, balance_base, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chain, address) DO UPDATE SET
                    balance_base = excluded.balance_base,
                    updated_at = excluded.updated_at
                """,
                (sim_chain, beneficiary, str(ben_balance + amount_base), now),
            )
            conn.execute(
                "UPDATE sim_escrows SET status = 'released', updated_at = ? WHERE escrow_id = ?",
                (now, escrow_id),
            )

        return EscrowRecord(
            escrow_id=row["escrow_id"],
            chain=row["chain"],
            depositor=row["depositor"],
            beneficiary=row["beneficiary"],
            arbiter=row["arbiter"],
            amount_base=row["amount_base"],
            amount_human=from_base_units(row["chain"], row["amount_base"]),
            status="released",
            condition=row["condition"],
            created_at=row["created_at"],
            updated_at=now,
        )

    def refund_escrow(self, escrow_id: str, caller_addr: str) -> EscrowRecord:
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT escrow_id, chain, depositor, beneficiary, arbiter,
                       amount_base, status, condition, created_at, updated_at
                FROM sim_escrows
                WHERE escrow_id = ?
                """,
                (escrow_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(
                    f"Escrow '{escrow_id}' not found.",
                    details={"escrow_id": escrow_id},
                )
            if row["status"] != "funded":
                raise ConflictError(
                    f"Escrow '{escrow_id}' is '{row['status']}' and cannot be refunded.",
                    details={"escrow_id": escrow_id, "status": row["status"]},
                )

            sim_chain = row["chain"]
            norm_caller = normalize_chain_address(sim_chain, caller_addr)
            allowed = {row["arbiter"], row["beneficiary"]}
            if sim_chain == "sim-eth":
                is_authorized = norm_caller.lower() in {a.lower() for a in allowed}
            else:
                is_authorized = norm_caller in allowed
            if not is_authorized:
                raise PolicyDeniedError(
                    f"Caller '{norm_caller}' is not authorized to refund escrow '{escrow_id}'.",
                    details={"escrow_id": escrow_id, "caller": norm_caller},
                )

            amount_base = int(row["amount_base"])
            depositor = row["depositor"]
            dep_row = conn.execute(
                "SELECT balance_base FROM sim_balances WHERE chain = ? AND address = ?",
                (sim_chain, depositor),
            ).fetchone()
            dep_balance = int(dep_row["balance_base"]) if dep_row is not None else 0
            conn.execute(
                """
                INSERT INTO sim_balances (chain, address, balance_base, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chain, address) DO UPDATE SET
                    balance_base = excluded.balance_base,
                    updated_at = excluded.updated_at
                """,
                (sim_chain, depositor, str(dep_balance + amount_base), now),
            )
            conn.execute(
                "UPDATE sim_escrows SET status = 'refunded', updated_at = ? WHERE escrow_id = ?",
                (now, escrow_id),
            )

        return EscrowRecord(
            escrow_id=row["escrow_id"],
            chain=row["chain"],
            depositor=row["depositor"],
            beneficiary=row["beneficiary"],
            arbiter=row["arbiter"],
            amount_base=row["amount_base"],
            amount_human=from_base_units(row["chain"], row["amount_base"]),
            status="refunded",
            condition=row["condition"],
            created_at=row["created_at"],
            updated_at=now,
        )

    def list_escrows(self, status: Optional[str] = None) -> list[EscrowRecord]:
        if status is not None:
            rows = self.store.fetchall(
                """
                SELECT escrow_id, chain, depositor, beneficiary, arbiter,
                       amount_base, status, condition, created_at, updated_at
                FROM sim_escrows
                WHERE status = ?
                ORDER BY created_at DESC, rowid DESC
                """,
                (status,),
            )
        else:
            rows = self.store.fetchall(
                """
                SELECT escrow_id, chain, depositor, beneficiary, arbiter,
                       amount_base, status, condition, created_at, updated_at
                FROM sim_escrows
                ORDER BY created_at DESC, rowid DESC
                """
            )
        return [
            EscrowRecord(
                escrow_id=row["escrow_id"],
                chain=row["chain"],
                depositor=row["depositor"],
                beneficiary=row["beneficiary"],
                arbiter=row["arbiter"],
                amount_base=row["amount_base"],
                amount_human=from_base_units(row["chain"], row["amount_base"]),
                status=row["status"],
                condition=row["condition"],
                created_at=row["created_at"],
                updated_at=row["updated_at"],
            )
            for row in rows
        ]
