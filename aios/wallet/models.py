from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from aios.core.models import utc_now_iso


class AccountInfo(BaseModel):
    """Public metadata for a wallet account stored in the encrypted vault."""

    name: str
    chain_type: Literal["eth", "sol"]
    address: str
    public_key: str
    owner_agent: str = "root"
    derivation_path: Optional[str] = None
    derivation_index: Optional[int] = None
    created_at: str = Field(default_factory=utc_now_iso)


class TxRecord(BaseModel):
    """Transaction record persisted by simulated or live chain adapters."""

    tx_hash: str
    chain: str
    from_addr: str
    to_addr: str
    amount_base: str
    amount_human: Optional[str] = None
    nonce: int = 0
    raw_tx: Optional[str] = None
    signature: Optional[str] = None
    status: str = "confirmed"
    memo: Optional[str] = None
    agent_id: str = "root"
    created_at: str = Field(default_factory=utc_now_iso)


class EscrowRecord(BaseModel):
    """On-chain / simulated escrow state record."""

    escrow_id: str
    chain: str
    depositor: str
    beneficiary: str
    arbiter: str
    amount_base: str
    amount_human: Optional[str] = None
    status: str = "funded"
    condition: Optional[str] = None
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class ApprovalRecord(BaseModel):
    """Policy-gated transaction approval queue item."""

    approval_id: str
    agent_id: str
    action: str
    chain: str
    from_addr: str
    to_addr: str
    amount_base: str
    amount_human: Optional[str] = None
    payload_json: str = "{}"
    status: str = "pending"
    reason: Optional[str] = None
    decided_by: Optional[str] = None
    decided_at: Optional[str] = None
    created_at: str = Field(default_factory=utc_now_iso)


class SignResult(BaseModel):
    """Result of a message or typed-data signing operation."""

    scheme: str
    signer: str
    signature: str
    message_hash: Optional[str] = None
    r: Optional[str] = None
    s: Optional[str] = None
    v: Optional[int] = None
    signature_base58: Optional[str] = None
    signature_hex: Optional[str] = None


class SignedTxResult(BaseModel):
    """Result of signing a blockchain transaction."""

    model_config = ConfigDict(populate_by_name=True)

    tx_type: str = "eip1559"
    raw_tx: str
    tx_hash: str
    from_addr: str = Field(alias="from")
    r: Optional[str] = None
    s: Optional[str] = None
    v: Optional[int] = None
    chain_id: Optional[int] = None
    nonce: Optional[int] = None


class WalletBalance(BaseModel):
    """Account balance snapshot on a specific chain."""

    chain: str
    address: str
    balance_base: str
    balance_human: str
    symbol: str
    decimals: int
    nonce: int = 0
    updated_at: str = Field(default_factory=utc_now_iso)
