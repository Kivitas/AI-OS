from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from aios.core.errors import InternalError, UsageError
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.wallet import abi

if TYPE_CHECKING:
    from aios.kernel.context import KernelContext
    from aios.wallet.service import WalletService


def _require_wallet(ctx: "KernelContext") -> "WalletService":
    wallet = getattr(ctx, "wallet", None)
    if wallet is None:
        raise InternalError(
            "Wallet subsystem is not initialized in kernel context.",
            details={"subsystem": "wallet"},
        )
    return wallet


class _EmptyArgs(BaseModel):
    pass


class WalletInitArgs(BaseModel):
    passphrase: str = Field(..., min_length=1, description="Master passphrase for the wallet vault.")
    force: bool = Field(default=False, description="Overwrite an existing vault file.")


class WalletUnlockArgs(BaseModel):
    passphrase: str = Field(..., min_length=1, description="Master passphrase to unlock the vault.")


class WalletAccountCreateArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(..., min_length=1, description="Unique account name.")
    chain_type: Literal["eth", "sol"] = Field(
        default="eth",
        alias="chain",
        description="Account key type ('eth' or 'sol').",
    )
    owner_agent: Optional[str] = Field(
        default=None,
        description="Owning agent ID (defaults to calling agent).",
    )


class WalletAccountImportArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(..., min_length=1, description="Unique account name.")
    chain_type: Literal["eth", "sol"] = Field(
        ...,
        alias="chain",
        description="Account key type ('eth' or 'sol').",
    )
    private_key_hex: str = Field(
        ...,
        alias="key",
        min_length=1,
        description="Hex-encoded private key (32-byte ETH key or 32/64-byte SOL seed/keypair).",
    )
    owner_agent: Optional[str] = Field(
        default=None,
        description="Owning agent ID (defaults to calling agent).",
    )


class WalletAccountListArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    owner_agent: Optional[str] = Field(
        default=None,
        alias="owner",
        description="Optional owner agent ID filter.",
    )


class WalletBalanceArgs(BaseModel):
    account: str = Field(..., min_length=1, description="Account name or address.")
    chain: str = Field(default="sim-eth", description="Chain identifier (e.g. sim-eth, sim-sol).")
    rpc_url: Optional[str] = Field(default=None, description="Optional live JSON-RPC URL.")


class WalletFaucetArgs(BaseModel):
    account: str = Field(..., min_length=1, description="Account name or address.")
    amount: str = Field(..., min_length=1, description="Human-readable token amount to mint.")
    chain: str = Field(default="sim-eth", description="Simulated chain ('sim-eth' or 'sim-sol').")


class WalletSignArgs(BaseModel):
    account: str = Field(..., min_length=1, description="Account name or address.")
    message: str = Field(..., description="UTF-8 message string to sign.")


class WalletSignTypedArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    account: str = Field(..., min_length=1, description="Account name or address.")
    typed_data: dict[str, Any] = Field(
        ...,
        alias="data",
        description="EIP-712 structured typed data JSON object.",
    )


class WalletSignTxArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    account: str = Field(..., min_length=1, description="Account name or address.")
    to_addr: str = Field(..., alias="to", min_length=1, description="Recipient address.")
    amount: str = Field(..., min_length=1, description="Human-readable transfer amount.")
    chain: str = Field(default="sim-eth", description="Chain identifier.")
    nonce: Optional[int] = Field(default=None, ge=0, description="Transaction nonce override.")
    chain_id: int = Field(default=1337, ge=1, description="EVM chain ID.")
    max_fee_gwei: float = Field(default=2.0, ge=0.0, description="Max fee per gas in Gwei.")
    max_priority_fee_gwei: float = Field(
        default=1.0, ge=0.0, description="Max priority fee per gas in Gwei."
    )
    gas_limit: Optional[int] = Field(default=None, ge=21000, description="Gas limit (auto-computed if omitted).")
    data_hex: str = Field(default="", alias="data", description="Optional hex calldata.")
    tx_type: Literal["eip1559", "legacy"] = Field(
        default="eip1559", description="EVM transaction envelope type."
    )


class WalletSendArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    account: str = Field(..., min_length=1, description="Sender account name or address.")
    to_addr: str = Field(..., alias="to", min_length=1, description="Recipient address.")
    amount: str = Field(..., min_length=1, description="Human-readable transfer amount.")
    chain: str = Field(default="sim-eth", description="Target chain identifier.")
    memo: str = Field(default="", description="Optional transfer memo or calldata text.")
    data_hex: str = Field(default="", alias="data", description="Optional hex calldata.")
    rpc_url: Optional[str] = Field(default=None, description="Optional live JSON-RPC URL.")


class WalletHdImportArgs(BaseModel):
    mnemonic: Optional[str] = Field(
        default=None,
        description="BIP-39 mnemonic phrase (generates a fresh mnemonic if omitted).",
    )
    passphrase: str = Field(default="", description="Optional BIP-39 passphrase.")
    strength: int = Field(default=128, description="Entropy bits when generating (128..256).")
    strict_wordlist: bool = Field(default=False, description="Validate against 2048-word BIP-39 list.")
    force: bool = Field(default=False, description="Overwrite existing vault HD mnemonic.")


class WalletHdDeriveArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(..., min_length=1, description="Unique derived account name.")
    chain_type: Literal["eth", "sol"] = Field(default="eth", alias="chain", description="Target key type ('eth' or 'sol').")
    index: int = Field(default=0, ge=0, description="Account index for default BIP-44/SLIP-0010 path.")
    path: Optional[str] = Field(default=None, description="Optional custom derivation path (e.g. m/44'/60'/0'/0/0).")
    owner_agent: Optional[str] = Field(default=None, description="Owning agent ID.")


class WalletSolSignTxArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    account: str = Field(..., min_length=1, description="Solana account name or address.")
    to_addr: str = Field(..., alias="to", min_length=1, description="Recipient Solana Base58 address.")
    amount: str = Field(..., min_length=1, description="Human-readable SOL transfer amount.")
    recent_blockhash: str = Field(..., min_length=32, description="Recent blockhash in Base58.")
    chain: str = Field(default="sim-sol", description="Solana chain identifier.")
    version: Literal["v0", "legacy"] = Field(default="v0", description="Solana wire message version ('v0' or 'legacy').")


class WalletAbiEncodeArgs(BaseModel):
    signature: Optional[str] = Field(default=None, description="Optional Solidity signature (e.g. transfer(address,uint256)).")
    types: list[str] = Field(default_factory=list, description="ABI parameter types.")
    values: list[Any] = Field(default_factory=list, description="ABI parameter values.")


class WalletAbiDecodeArgs(BaseModel):
    types: list[str] = Field(..., description="ABI parameter types.")
    data: str = Field(..., min_length=1, description="Hex-encoded ABI payload (with or without 0x prefix).")


class WalletErc20EncodeArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    operation: Literal["balanceOf", "transfer", "approve"] = Field(..., description="ERC-20 method name.")
    to: Optional[str] = Field(default=None, alias="spender", description="Recipient/spender/owner address.")
    owner: Optional[str] = Field(default=None, description="Owner address for balanceOf.")
    amount_raw: Optional[int] = Field(default=None, ge=0, description="Raw integer token amount.")


class WalletX402SignArgs(BaseModel):
    account: str = Field(..., min_length=1, description="Payer account name or address.")
    challenge: dict[str, Any] = Field(..., description="Parsed or raw x402 HTTP 402 challenge object.")
    settle_sim: bool = Field(default=True, description="Settle payment on simulated chain if network is sim-*.")


class WalletX402FetchArgs(BaseModel):
    url: str = Field(..., min_length=1, description="HTTP/HTTPS URL to fetch with automatic x402 negotiation.")
    account: str = Field(..., min_length=1, description="Payer account name or address.")
    timeout: float = Field(default=10.0, gt=0.0, description="Request timeout in seconds.")
    max_bytes: int = Field(default=65536, ge=0, description="Maximum response bytes.")
    headers: Optional[dict[str, str]] = Field(default=None, description="Optional HTTP request headers.")
    allow_private: Optional[bool] = Field(default=None, description="Optional private network override.")
    settle_sim: bool = Field(default=True, description="Settle payment on simulated chain if network is sim-*.")


class WalletHistoryArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    chain: Optional[str] = Field(default=None, description="Optional chain filter.")
    account: Optional[str] = Field(
        default=None,
        alias="address",
        description="Optional account name or address filter.",
    )
    limit: int = Field(default=50, ge=1, le=1000, description="Maximum transactions to return.")


class WalletApprovalListArgs(BaseModel):
    status: Optional[str] = Field(default=None, description="Filter by approval status.")


class WalletApprovalApproveArgs(BaseModel):
    approval_id: str = Field(..., min_length=1, description="Approval ID to approve and execute.")


class WalletApprovalRejectArgs(BaseModel):
    approval_id: str = Field(..., min_length=1, description="Approval ID to reject.")
    reason: str = Field(default="", description="Optional rejection reason.")


class WalletEscrowCreateArgs(BaseModel):
    chain: str = Field(default="sim-eth", description="Simulated chain ('sim-eth' or 'sim-sol').")
    depositor: str = Field(..., min_length=1, description="Depositor account name or address.")
    beneficiary: str = Field(..., min_length=1, description="Beneficiary account name or address.")
    arbiter: str = Field(..., min_length=1, description="Arbiter account name or address.")
    amount: str = Field(..., min_length=1, description="Human-readable escrow amount.")
    condition: str = Field(default="", description="Optional release condition description.")


class WalletEscrowActionArgs(BaseModel):
    escrow_id: str = Field(..., min_length=1, description="Escrow identifier.")
    caller: str = Field(..., min_length=1, description="Caller account name or address.")


class WalletEscrowListArgs(BaseModel):
    status: Optional[str] = Field(default=None, description="Filter by escrow status.")


def _handle_status(ctx: "KernelContext", args: _EmptyArgs) -> dict[str, Any]:
    return _require_wallet(ctx).status()


def _handle_init(ctx: "KernelContext", args: WalletInitArgs) -> dict[str, Any]:
    return _require_wallet(ctx).init_vault(passphrase=args.passphrase, force=args.force)


def _handle_unlock(ctx: "KernelContext", args: WalletUnlockArgs) -> dict[str, Any]:
    return _require_wallet(ctx).unlock(passphrase=args.passphrase)


def _handle_lock(ctx: "KernelContext", args: _EmptyArgs) -> dict[str, Any]:
    return _require_wallet(ctx).lock()


def _handle_account_create(ctx: "KernelContext", args: WalletAccountCreateArgs) -> dict[str, Any]:
    owner = args.owner_agent or getattr(ctx, "agent_id", "root")
    acct = _require_wallet(ctx).create_account(
        name=args.name,
        chain_type=args.chain_type,
        owner_agent=owner,
    )
    return acct.model_dump(mode="json")


def _handle_account_import(ctx: "KernelContext", args: WalletAccountImportArgs) -> dict[str, Any]:
    owner = args.owner_agent or getattr(ctx, "agent_id", "root")
    acct = _require_wallet(ctx).import_account(
        name=args.name,
        chain_type=args.chain_type,
        private_key_hex=args.private_key_hex,
        owner_agent=owner,
    )
    return acct.model_dump(mode="json")


def _handle_account_list(ctx: "KernelContext", args: WalletAccountListArgs) -> dict[str, Any]:
    accounts = _require_wallet(ctx).list_accounts(owner_agent=args.owner_agent)
    return {"accounts": [a.model_dump(mode="json") for a in accounts]}


def _handle_balance(ctx: "KernelContext", args: WalletBalanceArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    bal = _require_wallet(ctx).balance(
        account=args.account,
        chain=args.chain,
        rpc_url=args.rpc_url,
        agent_id=agent_id,
    )
    return bal.model_dump(mode="json")


def _handle_faucet(ctx: "KernelContext", args: WalletFaucetArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    return _require_wallet(ctx).faucet(
        account=args.account,
        amount=args.amount,
        chain=args.chain,
        agent_id=agent_id,
    )


def _handle_sign(ctx: "KernelContext", args: WalletSignArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    res = _require_wallet(ctx).sign_message(
        account=args.account,
        message=args.message,
        agent_id=agent_id,
    )
    return res.model_dump(mode="json")


def _handle_sign_typed(ctx: "KernelContext", args: WalletSignTypedArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    res = _require_wallet(ctx).sign_typed_data(
        account=args.account,
        typed_data=args.typed_data,
        agent_id=agent_id,
    )
    return res.model_dump(mode="json")


def _handle_sign_tx(ctx: "KernelContext", args: WalletSignTxArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    res = _require_wallet(ctx).sign_transaction(
        account=args.account,
        to_addr=args.to_addr,
        amount=args.amount,
        chain=args.chain,
        nonce=args.nonce,
        chain_id=args.chain_id,
        max_fee_gwei=args.max_fee_gwei,
        max_priority_fee_gwei=args.max_priority_fee_gwei,
        gas_limit=args.gas_limit,
        data_hex=args.data_hex,
        tx_type=args.tx_type,
        agent_id=agent_id,
    )
    return res.model_dump(mode="json", by_alias=True)


def _handle_send(ctx: "KernelContext", args: WalletSendArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    tx = _require_wallet(ctx).send(
        account=args.account,
        to_addr=args.to_addr,
        amount=args.amount,
        chain=args.chain,
        memo=args.memo,
        data_hex=args.data_hex,
        rpc_url=args.rpc_url,
        agent_id=agent_id,
    )
    return tx.model_dump(mode="json")


def _handle_hd_import(ctx: "KernelContext", args: WalletHdImportArgs) -> dict[str, Any]:
    return _require_wallet(ctx).import_mnemonic(
        mnemonic=args.mnemonic,
        passphrase=args.passphrase,
        strength=args.strength,
        strict_wordlist=args.strict_wordlist,
        force=args.force,
    )


def _handle_hd_derive(ctx: "KernelContext", args: WalletHdDeriveArgs) -> dict[str, Any]:
    owner = args.owner_agent or getattr(ctx, "agent_id", "root")
    acct = _require_wallet(ctx).derive_account(
        name=args.name,
        chain_type=args.chain_type,
        index=args.index,
        path=args.path,
        owner_agent=owner,
    )
    return acct.model_dump(mode="json")


def _handle_sol_sign_tx(ctx: "KernelContext", args: WalletSolSignTxArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    return _require_wallet(ctx).sign_sol_transaction(
        account=args.account,
        to_addr=args.to_addr,
        amount=args.amount,
        recent_blockhash=args.recent_blockhash,
        chain=args.chain,
        version=args.version,
        agent_id=agent_id,
    )


def _handle_abi_encode(ctx: "KernelContext", args: WalletAbiEncodeArgs) -> dict[str, Any]:
    try:
        if args.signature:
            encoded = abi.encode_call(args.signature, args.types, args.values)
            selector = "0x" + abi.function_selector(args.signature).hex()
        else:
            encoded = abi.abi_encode(args.types, args.values)
            selector = None
    except (ValueError, TypeError) as exc:
        raise UsageError(f"ABI encode failed: {exc}") from exc
    return {
        "encoded_hex": "0x" + encoded.hex(),
        "selector": selector,
        "byte_length": len(encoded),
    }


def _handle_abi_decode(ctx: "KernelContext", args: WalletAbiDecodeArgs) -> dict[str, Any]:
    try:
        decoded = abi.abi_decode(args.types, args.data)
    except (ValueError, TypeError) as exc:
        raise UsageError(f"ABI decode failed: {exc}") from exc
    serialized = [
        ("0x" + item.hex()) if isinstance(item, bytes) else item
        for item in decoded
    ]
    return {"values": serialized}


def _handle_erc20_encode(ctx: "KernelContext", args: WalletErc20EncodeArgs) -> dict[str, Any]:
    try:
        if args.operation == "balanceOf":
            target = args.owner or args.to
            if not target:
                raise UsageError("'owner' address is required for ERC-20 balanceOf.")
            calldata = abi.encode_erc20_balance_of(target)
        elif args.operation == "transfer":
            if not args.to or args.amount_raw is None:
                raise UsageError("'to' and 'amount_raw' are required for ERC-20 transfer.")
            calldata = abi.encode_erc20_transfer(args.to, args.amount_raw)
        else:
            if not args.to or args.amount_raw is None:
                raise UsageError("'to' (spender) and 'amount_raw' are required for ERC-20 approve.")
            calldata = abi.encode_erc20_approve(args.to, args.amount_raw)
    except (ValueError, TypeError) as exc:
        raise UsageError(f"ERC-20 encode failed: {exc}") from exc
    return {
        "operation": args.operation,
        "calldata_hex": "0x" + calldata.hex(),
        "intrinsic_gas": abi.compute_intrinsic_gas(calldata),
    }


def _handle_x402_sign(ctx: "KernelContext", args: WalletX402SignArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    return _require_wallet(ctx).x402_sign(
        account=args.account,
        challenge=args.challenge,
        agent_id=agent_id,
        settle_sim=args.settle_sim,
    )


def _handle_x402_fetch(ctx: "KernelContext", args: WalletX402FetchArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    return _require_wallet(ctx).x402_fetch(
        url=args.url,
        account=args.account,
        agent_id=agent_id,
        timeout=args.timeout,
        max_bytes=args.max_bytes,
        headers=args.headers,
        allow_private=args.allow_private,
        settle_sim=args.settle_sim,
    )


def _handle_history(ctx: "KernelContext", args: WalletHistoryArgs) -> dict[str, Any]:
    txs = _require_wallet(ctx).history(
        chain=args.chain,
        account=args.account,
        limit=args.limit,
    )
    return {"transactions": [t.model_dump(mode="json") for t in txs]}


def _handle_approval_list(ctx: "KernelContext", args: WalletApprovalListArgs) -> dict[str, Any]:
    approvals = _require_wallet(ctx).list_approvals(status=args.status)
    return {"approvals": [a.model_dump(mode="json") for a in approvals]}


def _handle_approval_approve(ctx: "KernelContext", args: WalletApprovalApproveArgs) -> dict[str, Any]:
    approver_id = getattr(ctx, "agent_id", "root")
    return _require_wallet(ctx).approve_request(
        approval_id=args.approval_id,
        approver_agent_id=approver_id,
    )


def _handle_approval_reject(ctx: "KernelContext", args: WalletApprovalRejectArgs) -> dict[str, Any]:
    approver_id = getattr(ctx, "agent_id", "root")
    rec = _require_wallet(ctx).reject_request(
        approval_id=args.approval_id,
        reason=args.reason,
        approver_agent_id=approver_id,
    )
    return rec.model_dump(mode="json")


def _handle_escrow_create(ctx: "KernelContext", args: WalletEscrowCreateArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    rec = _require_wallet(ctx).create_escrow(
        depositor=args.depositor,
        beneficiary=args.beneficiary,
        arbiter=args.arbiter,
        amount=args.amount,
        chain=args.chain,
        condition=args.condition,
        agent_id=agent_id,
    )
    return rec.model_dump(mode="json")


def _handle_escrow_release(ctx: "KernelContext", args: WalletEscrowActionArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    rec = _require_wallet(ctx).release_escrow(
        escrow_id=args.escrow_id,
        caller=args.caller,
        agent_id=agent_id,
    )
    return rec.model_dump(mode="json")


def _handle_escrow_refund(ctx: "KernelContext", args: WalletEscrowActionArgs) -> dict[str, Any]:
    agent_id = getattr(ctx, "agent_id", "root")
    rec = _require_wallet(ctx).refund_escrow(
        escrow_id=args.escrow_id,
        caller=args.caller,
        agent_id=agent_id,
    )
    return rec.model_dump(mode="json")


def _handle_escrow_list(ctx: "KernelContext", args: WalletEscrowListArgs) -> dict[str, Any]:
    escrows = _require_wallet(ctx).list_escrows(status=args.status)
    return {"escrows": [e.model_dump(mode="json") for e in escrows]}


def register_wallet_commands(registry: CommandRegistry) -> None:
    specs = [
        CommandSpec(
            name="wallet.status",
            description="Get wallet vault initialization, unlock status, and pending approval counts.",
            args_model=_EmptyArgs,
            required_capability="wallet.read",
            handler=_handle_status,
        ),
        CommandSpec(
            name="wallet.init",
            description="Initialize a new AES-256-GCM encrypted wallet vault.",
            args_model=WalletInitArgs,
            required_capability="wallet.admin",
            handler=_handle_init,
        ),
        CommandSpec(
            name="wallet.unlock",
            description="Unlock the encrypted wallet vault into memory.",
            args_model=WalletUnlockArgs,
            required_capability="wallet.admin",
            handler=_handle_unlock,
        ),
        CommandSpec(
            name="wallet.lock",
            description="Lock the wallet vault and clear decrypted keys from memory.",
            args_model=_EmptyArgs,
            required_capability="wallet.admin",
            handler=_handle_lock,
        ),
        CommandSpec(
            name="wallet.account.create",
            description="Create a new ETH or SOL account inside the encrypted vault.",
            args_model=WalletAccountCreateArgs,
            required_capability="wallet.admin",
            handler=_handle_account_create,
        ),
        CommandSpec(
            name="wallet.account.import",
            description="Import an existing ETH or SOL private key into the encrypted vault.",
            args_model=WalletAccountImportArgs,
            required_capability="wallet.admin",
            handler=_handle_account_import,
        ),
        CommandSpec(
            name="wallet.account.list",
            description="List wallet accounts in the unlocked vault.",
            args_model=WalletAccountListArgs,
            required_capability="wallet.read",
            handler=_handle_account_list,
        ),
        CommandSpec(
            name="wallet.balance",
            description="Query an account balance on a simulated or live RPC chain.",
            args_model=WalletBalanceArgs,
            required_capability="wallet.read",
            handler=_handle_balance,
        ),
        CommandSpec(
            name="wallet.faucet",
            description="Mint simulated test tokens to an account on sim-eth or sim-sol.",
            args_model=WalletFaucetArgs,
            required_capability="wallet.admin",
            handler=_handle_faucet,
        ),
        CommandSpec(
            name="wallet.sign",
            description="Sign a message using EIP-191 personal_sign (ETH) or Ed25519 (SOL).",
            args_model=WalletSignArgs,
            required_capability="wallet.sign",
            handler=_handle_sign,
        ),
        CommandSpec(
            name="wallet.sign.typed",
            description="Sign EIP-712 structured typed data with an ETH account.",
            args_model=WalletSignTypedArgs,
            required_capability="wallet.sign",
            handler=_handle_sign_typed,
        ),
        CommandSpec(
            name="wallet.sign.tx",
            description="Sign an EVM EIP-1559 or legacy transaction without broadcasting.",
            args_model=WalletSignTxArgs,
            required_capability="wallet.sign",
            handler=_handle_sign_tx,
        ),
        CommandSpec(
            name="wallet.send",
            description="Policy-checked transfer on simulated chains or live EVM JSON-RPC.",
            args_model=WalletSendArgs,
            required_capability="wallet.send",
            handler=_handle_send,
        ),
        CommandSpec(
            name="wallet.history",
            description="Query simulated transaction history.",
            args_model=WalletHistoryArgs,
            required_capability="wallet.read",
            handler=_handle_history,
        ),
        CommandSpec(
            name="wallet.approval.list",
            description="List policy-gated wallet approval requests.",
            args_model=WalletApprovalListArgs,
            required_capability="wallet.read",
            handler=_handle_approval_list,
        ),
        CommandSpec(
            name="wallet.approval.approve",
            description="Approve and execute a pending wallet transfer request.",
            args_model=WalletApprovalApproveArgs,
            required_capability="wallet.approve",
            handler=_handle_approval_approve,
        ),
        CommandSpec(
            name="wallet.approval.reject",
            description="Reject a pending wallet transfer request.",
            args_model=WalletApprovalRejectArgs,
            required_capability="wallet.approve",
            handler=_handle_approval_reject,
        ),
        CommandSpec(
            name="wallet.escrow.create",
            description="Create a funded simulated escrow agreement.",
            args_model=WalletEscrowCreateArgs,
            required_capability="wallet.send",
            handler=_handle_escrow_create,
        ),
        CommandSpec(
            name="wallet.escrow.release",
            description="Release funded escrow proceeds to the beneficiary.",
            args_model=WalletEscrowActionArgs,
            required_capability="wallet.send",
            handler=_handle_escrow_release,
        ),
        CommandSpec(
            name="wallet.escrow.refund",
            description="Refund funded escrow proceeds back to the depositor.",
            args_model=WalletEscrowActionArgs,
            required_capability="wallet.send",
            handler=_handle_escrow_refund,
        ),
        CommandSpec(
            name="wallet.escrow.list",
            description="List simulated escrow agreements.",
            args_model=WalletEscrowListArgs,
            required_capability="wallet.read",
            handler=_handle_escrow_list,
        ),
        CommandSpec(
            name="wallet.hd.import",
            description="Generate or import a BIP-39 HD master mnemonic into the encrypted vault.",
            args_model=WalletHdImportArgs,
            required_capability="wallet.admin",
            handler=_handle_hd_import,
        ),
        CommandSpec(
            name="wallet.hd.derive",
            description="Derive an ETH (BIP-44) or SOL (SLIP-0010) account from the vault's HD mnemonic.",
            args_model=WalletHdDeriveArgs,
            required_capability="wallet.admin",
            handler=_handle_hd_derive,
        ),
        CommandSpec(
            name="wallet.sol.sign_tx",
            description="Sign a Solana VersionedTransaction (v0 or legacy) offline.",
            args_model=WalletSolSignTxArgs,
            required_capability="wallet.sign",
            handler=_handle_sol_sign_tx,
        ),
        CommandSpec(
            name="wallet.abi.encode",
            description="Encode Solidity ABI call or tuple data.",
            args_model=WalletAbiEncodeArgs,
            required_capability="wallet.read",
            handler=_handle_abi_encode,
        ),
        CommandSpec(
            name="wallet.abi.decode",
            description="Decode Solidity ABI-encoded bytes.",
            args_model=WalletAbiDecodeArgs,
            required_capability="wallet.read",
            handler=_handle_abi_decode,
        ),
        CommandSpec(
            name="wallet.erc20.encode",
            description="Encode ERC-20 balanceOf, transfer, or approve calldata.",
            args_model=WalletErc20EncodeArgs,
            required_capability="wallet.read",
            handler=_handle_erc20_encode,
        ),
        CommandSpec(
            name="wallet.x402.sign",
            description="Policy-check and sign an HTTP 402 x402 payment challenge.",
            args_model=WalletX402SignArgs,
            required_capability="wallet.send",
            handler=_handle_x402_sign,
        ),
        CommandSpec(
            name="wallet.x402.fetch",
            description="Fetch an HTTP URL and automatically negotiate x402 402 Payment Required invoices within policy.",
            args_model=WalletX402FetchArgs,
            required_capability="wallet.send",
            handler=_handle_x402_fetch,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
