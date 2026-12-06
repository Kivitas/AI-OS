from __future__ import annotations

import json
import os
from typing import Any, Optional

import click

from aios.cli.common import (
    global_options,
    invoke_command,
    parse_json_arg,
    read_text_arg,
)


def _resolve_passphrase(passphrase: Optional[str], stdin: bool) -> str:
    pw = passphrase or os.environ.get("AIOS_WALLET_PASSPHRASE")
    if pw:
        return pw
    if stdin:
        read_pw = read_text_arg(None, use_stdin=True, required=True)
        assert read_pw is not None
        return read_pw.rstrip("\r\n")
    return click.prompt("Wallet passphrase", hide_input=True)


@click.group(name="wallet")
@global_options
def wallet() -> None:
    """Wallet management and crypto/escrow operations."""
    pass


@wallet.command("status")
@global_options
def wallet_status() -> None:
    """Get wallet vault and account status."""
    invoke_command(click.get_current_context(), "wallet.status", {})


@wallet.command("init")
@click.option("--passphrase", help="Vault master passphrase.")
@click.option("--stdin", is_flag=True, help="Read passphrase from stdin.")
@click.option("--force", is_flag=True, help="Force re-initialization.")
@global_options
def wallet_init(passphrase: Optional[str], stdin: bool, force: bool) -> None:
    """Initialize the wallet vault."""
    pw = _resolve_passphrase(passphrase, stdin)
    args: dict[str, Any] = {"passphrase": pw, "force": force}
    invoke_command(click.get_current_context(), "wallet.init", args, requires_daemon=True)


@wallet.command("unlock")
@click.option("--passphrase", help="Vault master passphrase.")
@click.option("--stdin", is_flag=True, help="Read passphrase from stdin.")
@global_options
def wallet_unlock(passphrase: Optional[str], stdin: bool) -> None:
    """Unlock the wallet vault."""
    pw = _resolve_passphrase(passphrase, stdin)
    invoke_command(click.get_current_context(), "wallet.unlock", {"passphrase": pw}, requires_daemon=True)


@wallet.command("lock")
@global_options
def wallet_lock() -> None:
    """Lock the wallet vault."""
    invoke_command(click.get_current_context(), "wallet.lock", {}, requires_daemon=True)


@wallet.command("create")
@click.argument("name")
@click.option("--chain", default="eth", type=click.Choice(["eth", "sol"]), help="Blockchain network type.")
@click.option("--owner", help="Owning agent ID.")
@global_options
def wallet_create(name: str, chain: str, owner: Optional[str]) -> None:
    """Create a new account in the wallet vault."""
    args: dict[str, Any] = {
        "name": name,
        "chain": chain,
    }
    if owner:
        args["owner_agent"] = owner
    invoke_command(click.get_current_context(), "wallet.account.create", args, requires_daemon=True)


@wallet.command("import-key")
@click.argument("name")
@click.option("--chain", required=True, type=click.Choice(["eth", "sol"]), help="Blockchain network type.")
@click.option("--key", help="Private key secret.")
@click.option("--stdin", is_flag=True, help="Read private key from stdin.")
@click.option("--owner", help="Owning agent ID.")
@global_options
def wallet_import_key(
    name: str,
    chain: str,
    key: Optional[str],
    stdin: bool,
    owner: Optional[str],
) -> None:
    """Import an existing private key account."""
    pk = read_text_arg(key, use_stdin=stdin, required=True)
    assert pk is not None
    args: dict[str, Any] = {
        "name": name,
        "chain": chain,
        "key": pk.strip(),
    }
    if owner:
        args["owner_agent"] = owner
    invoke_command(click.get_current_context(), "wallet.account.import", args, requires_daemon=True)


@wallet.command("accounts")
@click.option("--owner", help="Filter by owner agent ID.")
@global_options
def wallet_accounts(owner: Optional[str]) -> None:
    """List wallet accounts."""
    args: dict[str, Any] = {}
    if owner:
        args["owner"] = owner
    invoke_command(click.get_current_context(), "wallet.account.list", args, requires_daemon=True)


@wallet.command("balance")
@click.argument("account")
@click.option("--chain", default="sim-eth", help="Chain or network provider.")
@click.option("--rpc-url", help="Custom RPC URL.")
@global_options
def wallet_balance(account: str, chain: str, rpc_url: Optional[str]) -> None:
    """Get account balance."""
    args: dict[str, Any] = {
        "account": account,
        "chain": chain,
    }
    if rpc_url:
        args["rpc_url"] = rpc_url
    invoke_command(click.get_current_context(), "wallet.balance", args, requires_daemon=True)


@wallet.command("faucet")
@click.argument("account")
@click.argument("amount")
@click.option("--chain", default="sim-eth", help="Chain or network provider.")
@global_options
def wallet_faucet(account: str, amount: str, chain: str) -> None:
    """Request test tokens from faucet on simulation network."""
    args: dict[str, Any] = {
        "account": account,
        "amount": amount,
        "chain": chain,
    }
    invoke_command(click.get_current_context(), "wallet.faucet", args, requires_daemon=True)


@wallet.command("sign")
@click.argument("account")
@click.argument("message", required=False)
@click.option("--stdin", is_flag=True, help="Read message from stdin.")
@global_options
def wallet_sign(account: str, message: Optional[str], stdin: bool) -> None:
    """Sign an arbitrary message string."""
    msg = read_text_arg(message, use_stdin=stdin, required=True)
    args: dict[str, Any] = {
        "account": account,
        "message": msg,
    }
    invoke_command(click.get_current_context(), "wallet.sign", args, requires_daemon=True)


@wallet.command("sign-typed")
@click.argument("account")
@click.option("--data", help="Typed data JSON string.")
@click.option("--stdin", is_flag=True, help="Read typed data JSON from stdin.")
@global_options
def wallet_sign_typed(account: str, data: Optional[str], stdin: bool) -> None:
    """Sign EIP-712 typed structured data."""
    if not data and not stdin:
        raise click.UsageError("Missing typed data JSON (pass --data or --stdin).")
    typed_data = parse_json_arg(data, use_stdin=stdin)
    args: dict[str, Any] = {
        "account": account,
        "data": typed_data,
    }
    invoke_command(click.get_current_context(), "wallet.sign.typed", args, requires_daemon=True)


@wallet.command("sign-tx")
@click.argument("account")
@click.option("--to", required=True, help="Recipient address.")
@click.option("--amount", required=True, help="Transfer amount.")
@click.option("--chain", default="sim-eth", help="Chain identifier.")
@click.option("--nonce", type=int, help="Transaction nonce.")
@click.option("--chain-id", default=1337, type=int, help="Chain ID.")
@click.option("--max-fee-gwei", default=2.0, type=float, help="Max fee per gas in Gwei.")
@click.option("--max-priority-fee-gwei", default=1.0, type=float, help="Max priority fee per gas in Gwei.")
@click.option("--gas-limit", default=None, type=int, help="Gas limit (auto-computed if omitted).")
@click.option("--data", "data_hex", default="", help="Optional hex calldata.")
@click.option("--tx-type", default="eip1559", type=click.Choice(["eip1559", "legacy"]), help="Transaction type.")
@global_options
def wallet_sign_tx(
    account: str,
    to: str,
    amount: str,
    chain: str,
    nonce: Optional[int],
    chain_id: int,
    max_fee_gwei: float,
    max_priority_fee_gwei: float,
    gas_limit: Optional[int],
    data_hex: str,
    tx_type: str,
) -> None:
    """Sign a transaction without broadcasting."""
    args: dict[str, Any] = {
        "account": account,
        "to": to,
        "amount": amount,
        "chain": chain,
        "chain_id": chain_id,
        "max_fee_gwei": max_fee_gwei,
        "max_priority_fee_gwei": max_priority_fee_gwei,
        "data": data_hex,
        "tx_type": tx_type,
    }
    if gas_limit is not None:
        args["gas_limit"] = gas_limit
    if nonce is not None:
        args["nonce"] = nonce
    invoke_command(click.get_current_context(), "wallet.sign.tx", args, requires_daemon=True)


@wallet.command("send")
@click.argument("account")
@click.option("--to", required=True, help="Recipient address.")
@click.option("--amount", required=True, help="Transfer amount.")
@click.option("--chain", default="sim-eth", help="Chain identifier.")
@click.option("--memo", help="Transaction memo or data.")
@click.option("--data", "data_hex", default="", help="Optional hex calldata.")
@click.option("--rpc-url", help="Custom RPC URL.")
@global_options
def wallet_send(
    account: str,
    to: str,
    amount: str,
    chain: str,
    memo: Optional[str],
    data_hex: str,
    rpc_url: Optional[str],
) -> None:
    """Send a transaction or transfer on-chain."""
    args: dict[str, Any] = {
        "account": account,
        "to": to,
        "amount": amount,
        "chain": chain,
    }
    if memo is not None:
        args["memo"] = memo
    if data_hex:
        args["data"] = data_hex
    if rpc_url:
        args["rpc_url"] = rpc_url
    invoke_command(click.get_current_context(), "wallet.send", args, requires_daemon=True)


@wallet.command("history")
@click.option("--chain", help="Blockchain network.")
@click.option("--address", help="Account name or address.")
@click.option("--limit", default=50, type=int, help="Transaction count limit.")
@global_options
def wallet_history(chain: Optional[str], address: Optional[str], limit: int) -> None:
    """Get transaction history."""
    args: dict[str, Any] = {"limit": limit}
    if chain:
        args["chain"] = chain
    if address:
        args["address"] = address
    invoke_command(click.get_current_context(), "wallet.history", args, requires_daemon=True)


@wallet.command("approvals")
@click.option("--status", help="Filter by approval status.")
@global_options
def wallet_approvals(status: Optional[str]) -> None:
    """List pending or past transaction/action approvals."""
    args: dict[str, Any] = {}
    if status:
        args["status"] = status
    invoke_command(click.get_current_context(), "wallet.approval.list", args, requires_daemon=True)


@wallet.command("approve")
@click.argument("approval_id")
@global_options
def wallet_approve(approval_id: str) -> None:
    """Approve a pending transaction or action."""
    args: dict[str, Any] = {"approval_id": approval_id}
    invoke_command(click.get_current_context(), "wallet.approval.approve", args, requires_daemon=True)


@wallet.command("reject")
@click.argument("approval_id")
@click.option("--reason", help="Rejection reason.")
@global_options
def wallet_reject(approval_id: str, reason: Optional[str]) -> None:
    """Reject a pending transaction or action."""
    args: dict[str, Any] = {"approval_id": approval_id}
    if reason:
        args["reason"] = reason
    invoke_command(click.get_current_context(), "wallet.approval.reject", args, requires_daemon=True)


@wallet.command("escrow-create")
@click.option("--chain", default="sim-eth", help="Blockchain network.")
@click.option("--depositor", required=True, help="Depositor account.")
@click.option("--beneficiary", required=True, help="Beneficiary account.")
@click.option("--arbiter", required=True, help="Arbiter account.")
@click.option("--amount", required=True, help="Escrow amount.")
@click.option("--condition", help="Release condition.")
@global_options
def wallet_escrow_create(
    chain: str,
    depositor: str,
    beneficiary: str,
    arbiter: str,
    amount: str,
    condition: Optional[str],
) -> None:
    """Create a new escrow agreement."""
    args: dict[str, Any] = {
        "chain": chain,
        "depositor": depositor,
        "beneficiary": beneficiary,
        "arbiter": arbiter,
        "amount": amount,
    }
    if condition:
        args["condition"] = condition
    invoke_command(click.get_current_context(), "wallet.escrow.create", args, requires_daemon=True)


@wallet.command("escrow-release")
@click.argument("escrow_id")
@click.option("--caller", required=True, help="Caller account releasing escrow.")
@global_options
def wallet_escrow_release(escrow_id: str, caller: str) -> None:
    """Release funds from an escrow."""
    args: dict[str, Any] = {
        "escrow_id": escrow_id,
        "caller": caller,
    }
    invoke_command(click.get_current_context(), "wallet.escrow.release", args, requires_daemon=True)


@wallet.command("escrow-refund")
@click.argument("escrow_id")
@click.option("--caller", required=True, help="Caller account refunding escrow.")
@global_options
def wallet_escrow_refund(escrow_id: str, caller: str) -> None:
    """Refund funds from an escrow to the depositor."""
    args: dict[str, Any] = {
        "escrow_id": escrow_id,
        "caller": caller,
    }
    invoke_command(click.get_current_context(), "wallet.escrow.refund", args, requires_daemon=True)


@wallet.command("escrows")
@click.option("--status", help="Filter by escrow status.")
@global_options
def wallet_escrows(status: Optional[str]) -> None:
    """List escrow agreements."""
    args: dict[str, Any] = {}
    if status:
        args["status"] = status
    invoke_command(click.get_current_context(), "wallet.escrow.list", args, requires_daemon=True)


@wallet.command("hd-import")
@click.option("--mnemonic", default=None, help="BIP-39 mnemonic phrase (generates fresh mnemonic if omitted).")
@click.option("--stdin", is_flag=True, help="Read BIP-39 mnemonic phrase from stdin.")
@click.option("--passphrase", default="", help="Optional BIP-39 passphrase.")
@click.option("--strength", default=128, type=int, help="Entropy bits when generating (128..256).")
@click.option("--strict-wordlist", is_flag=True, help="Validate against 2048-word BIP-39 list.")
@click.option("--force", is_flag=True, help="Overwrite existing vault HD mnemonic.")
@global_options
def wallet_hd_import(
    mnemonic: Optional[str],
    stdin: bool,
    passphrase: str,
    strength: int,
    strict_wordlist: bool,
    force: bool,
) -> None:
    """Generate or import a BIP-39 HD master mnemonic into the encrypted vault."""
    eff_mnemonic = read_text_arg(mnemonic, use_stdin=stdin, required=False)
    if eff_mnemonic is not None:
        eff_mnemonic = eff_mnemonic.strip()
    args: dict[str, Any] = {
        "passphrase": passphrase,
        "strength": strength,
        "strict_wordlist": strict_wordlist,
        "force": force,
    }
    if eff_mnemonic:
        args["mnemonic"] = eff_mnemonic
    invoke_command(click.get_current_context(), "wallet.hd.import", args, requires_daemon=True)


@wallet.command("hd-derive")
@click.argument("name")
@click.option("--chain", default="eth", type=click.Choice(["eth", "sol"]), help="Target key type ('eth' or 'sol').")
@click.option("--index", default=0, type=int, help="Account index for default BIP-44/SLIP-0010 path.")
@click.option("--path", default=None, help="Optional custom derivation path.")
@click.option("--owner", default=None, help="Owning agent ID.")
@global_options
def wallet_hd_derive(
    name: str,
    chain: str,
    index: int,
    path: Optional[str],
    owner: Optional[str],
) -> None:
    """Derive an ETH (BIP-44) or SOL (SLIP-0010) account from the vault's HD mnemonic."""
    args: dict[str, Any] = {
        "name": name,
        "chain": chain,
        "index": index,
    }
    if path:
        args["path"] = path
    if owner:
        args["owner_agent"] = owner
    invoke_command(click.get_current_context(), "wallet.hd.derive", args, requires_daemon=True)


@wallet.command("sol-sign-tx")
@click.argument("account")
@click.option("--to", required=True, help="Recipient Solana Base58 address.")
@click.option("--amount", required=True, help="Human-readable SOL transfer amount.")
@click.option("--recent-blockhash", required=True, help="Recent blockhash in Base58.")
@click.option("--chain", default="sim-sol", help="Solana chain identifier.")
@click.option("--version", default="v0", type=click.Choice(["v0", "legacy"]), help="Solana wire message version.")
@global_options
def wallet_sol_sign_tx(
    account: str,
    to: str,
    amount: str,
    recent_blockhash: str,
    chain: str,
    version: str,
) -> None:
    """Sign a Solana VersionedTransaction (v0 or legacy) offline."""
    args: dict[str, Any] = {
        "account": account,
        "to": to,
        "amount": amount,
        "recent_blockhash": recent_blockhash,
        "chain": chain,
        "version": version,
    }
    invoke_command(click.get_current_context(), "wallet.sol.sign_tx", args, requires_daemon=True)


@wallet.command("abi-encode")
@click.argument("signature_or_types")
@click.option("--values", default="[]", help="ABI parameter values as JSON array (e.g. '[\"0x...\", 100]').")
@global_options
def wallet_abi_encode(signature_or_types: str, values: str) -> None:
    """Encode Solidity ABI call (e.g. 'transfer(address,uint256)') or comma-separated types."""
    try:
        parsed_values = json.loads(values)
    except json.JSONDecodeError as exc:
        raise click.UsageError(f"Invalid --values JSON: {exc}") from exc
    if not isinstance(parsed_values, list):
        raise click.UsageError("--values must be a JSON array.")

    raw = signature_or_types.strip()
    args: dict[str, Any] = {"values": parsed_values}
    if "(" in raw and raw.endswith(")"):
        args["signature"] = raw
        inner = raw[raw.index("(") + 1 : -1].strip()
        args["types"] = [t.strip() for t in inner.split(",") if t.strip()] if inner else []
    else:
        args["types"] = [t.strip() for t in raw.split(",") if t.strip()]
    invoke_command(click.get_current_context(), "wallet.abi.encode", args)


@wallet.command("abi-decode")
@click.argument("types")
@click.argument("data")
@global_options
def wallet_abi_decode(types: str, data: str) -> None:
    """Decode Solidity ABI-encoded hex bytes using comma-separated types."""
    type_list = [t.strip() for t in types.split(",") if t.strip()]
    invoke_command(
        click.get_current_context(),
        "wallet.abi.decode",
        {"types": type_list, "data": data},
    )


@wallet.command("erc20-encode")
@click.argument("operation", type=click.Choice(["balanceOf", "transfer", "approve"]))
@click.option("--to", default=None, help="Recipient or spender address.")
@click.option("--owner", default=None, help="Owner address for balanceOf.")
@click.option("--amount-raw", default=None, type=int, help="Raw integer token amount.")
@global_options
def wallet_erc20_encode(
    operation: str,
    to: Optional[str],
    owner: Optional[str],
    amount_raw: Optional[int],
) -> None:
    """Encode ERC-20 balanceOf, transfer, or approve calldata."""
    args: dict[str, Any] = {"operation": operation}
    if to is not None:
        args["to"] = to
    if owner is not None:
        args["owner"] = owner
    if amount_raw is not None:
        args["amount_raw"] = amount_raw
    invoke_command(click.get_current_context(), "wallet.erc20.encode", args)


@wallet.command("x402-sign")
@click.argument("account")
@click.option("--challenge", "challenge_json", default=None, help="x402 HTTP 402 challenge JSON string.")
@click.option("--stdin", is_flag=True, help="Read x402 challenge JSON from stdin.")
@click.option("--no-settle-sim", is_flag=True, help="Skip simulated chain settlement.")
@global_options
def wallet_x402_sign(
    account: str,
    challenge_json: Optional[str],
    stdin: bool,
    no_settle_sim: bool,
) -> None:
    """Policy-check and sign an HTTP 402 x402 payment challenge."""
    if not challenge_json and not stdin:
        raise click.UsageError("Missing challenge JSON (pass --challenge or --stdin).")
    challenge = parse_json_arg(challenge_json, use_stdin=stdin)
    args: dict[str, Any] = {
        "account": account,
        "challenge": challenge,
        "settle_sim": not no_settle_sim,
    }
    invoke_command(click.get_current_context(), "wallet.x402.sign", args, requires_daemon=True)


@wallet.command("x402-fetch")
@click.argument("url")
@click.option("--account", required=True, help="Payer account name or address.")
@click.option("--timeout", "--max-timeout", "timeout", default=10.0, type=float, help="Request timeout in seconds.")
@click.option("--max-bytes", default=65536, type=int, help="Maximum response bytes.")
@click.option("--headers", "headers_json", default=None, help="Optional HTTP request headers JSON object.")
@click.option("--allow-private/--no-allow-private", default=None, help="Optional private network override.")
@click.option("--no-settle-sim", is_flag=True, help="Skip simulated chain settlement.")
@global_options
def wallet_x402_fetch(
    url: str,
    account: str,
    timeout: float,
    max_bytes: int,
    headers_json: Optional[str],
    allow_private: Optional[bool],
    no_settle_sim: bool,
) -> None:
    """Fetch an HTTP URL and automatically negotiate x402 402 Payment Required invoices."""
    args: dict[str, Any] = {
        "url": url,
        "account": account,
        "timeout": timeout,
        "max_bytes": max_bytes,
        "settle_sim": not no_settle_sim,
    }
    if headers_json:
        args["headers"] = parse_json_arg(headers_json)
    if allow_private is not None:
        args["allow_private"] = allow_private
    invoke_command(click.get_current_context(), "wallet.x402.fetch", args, requires_daemon=True)

