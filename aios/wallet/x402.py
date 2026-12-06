from __future__ import annotations

import base64
import json
from typing import TYPE_CHECKING, Any, Optional

from aios.core.errors import PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.network_guard import safe_http_get
from aios.wallet.sim_chain import chain_decimals, is_evm_chain, normalize_chain_address, to_base_units

if TYPE_CHECKING:
    from aios.wallet.service import WalletService


def parse_x402_challenge(
    *,
    headers: Optional[dict[str, str]] = None,
    body: Optional[str] = None,
    challenge: Optional[dict[str, Any]] = None,
    resource_url: str = "",
) -> dict[str, Any]:
    """Parse an HTTP 402 PAYMENT-REQUIRED / JSON x402 payment challenge."""
    raw_obj: Optional[dict[str, Any]] = None

    if challenge is not None:
        raw_obj = dict(challenge)
    else:
        if headers:
            for key, val in headers.items():
                if key.lower() in ("payment-required", "x-payment-required", "www-authenticate"):
                    text = val.strip()
                    if text.startswith("{"):
                        raw_obj = json.loads(text)
                        break
                    try:
                        decoded_b64 = base64.b64decode(text, validate=True).decode("utf-8")
                        if decoded_b64.strip().startswith("{"):
                            raw_obj = json.loads(decoded_b64)
                            break
                    except Exception:
                        pass
        if raw_obj is None and body:
            stripped = body.strip()
            if stripped.startswith("{"):
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    if "accepts" in parsed and isinstance(parsed["accepts"], list) and parsed["accepts"]:
                        raw_obj = dict(parsed["accepts"][0])
                    else:
                        raw_obj = parsed

    if not isinstance(raw_obj, dict):
        raise UsageError("Unable to parse HTTP 402 x402 payment challenge payload.")

    if "accepts" in raw_obj and isinstance(raw_obj["accepts"], list) and raw_obj["accepts"]:
        raw_obj = dict(raw_obj["accepts"][0])

    scheme = str(raw_obj.get("scheme") or "exact").strip()
    network = str(raw_obj.get("network") or "sim-eth").strip().lower()
    pay_to = str(raw_obj.get("payTo") or raw_obj.get("pay_to") or "").strip()
    if not pay_to:
        raise UsageError("x402 payment challenge is missing 'payTo' recipient address.")

    raw_amount = raw_obj.get("maxAmountRequired", raw_obj.get("amount"))
    if raw_amount is None or str(raw_amount).strip() == "":
        raise UsageError("x402 payment challenge is missing 'maxAmountRequired'.")

    asset = str(raw_obj.get("asset") or "native").strip()
    resource = str(raw_obj.get("resource") or resource_url or "").strip()
    nonce = str(raw_obj.get("nonce") or raw_obj.get("paymentId") or utc_now_iso())

    return {
        "scheme": scheme,
        "network": network,
        "maxAmountRequired": str(raw_amount).strip(),
        "payTo": normalize_chain_address(network, pay_to),
        "asset": asset,
        "resource": resource,
        "nonce": nonce,
        "extra": raw_obj.get("extra") if isinstance(raw_obj.get("extra"), dict) else {},
    }


def _amount_human_from_challenge(challenge: dict[str, Any]) -> str:
    network = challenge["network"]
    raw_amt = str(challenge["maxAmountRequired"]).strip()
    # Validate decimal format via to_base_units
    to_base_units(network, raw_amt)
    return raw_amt


def negotiate_x402_payment(
    wallet_service: "WalletService",
    account: str,
    challenge: dict[str, Any],
    agent_id: str = "root",
    *,
    settle_sim: bool = True,
) -> dict[str, Any]:
    """Enforce WalletService spend policy on an x402 invoice and sign an authorization header."""
    parsed = parse_x402_challenge(challenge=challenge)
    network = parsed["network"]
    pay_to = parsed["payTo"]
    amount_human = _amount_human_from_challenge(parsed)
    amount_base = to_base_units(network, amount_human)
    if amount_base <= 0:
        raise UsageError("x402 payment amount must be greater than zero.")

    acct = wallet_service.get_account(account)
    wallet_service._check_account_access(acct, agent_id)
    wallet_service._validate_account_chain_compat(acct, network)

    # Full PolicyEngine evaluation (autonomous_tx_limit, hard_tx_limit, daily_limit, recipients)
    rolling_24h = wallet_service.sim.rolling_24h_spend_human(agent_id, network)
    decision = wallet_service.policy.evaluate_wallet_spend(
        agent_id=agent_id,
        chain=network,
        to_addr=pay_to,
        amount_human=amount_human,
        rolling_24h_human=rolling_24h,
    )

    if decision == "require_approval":
        # Reuse WalletService.send approval queuing & raise ApprovalRequiredError
        wallet_service.send(
            account=account,
            to_addr=pay_to,
            amount=amount_human,
            chain=network,
            memo=f"x402:{parsed['resource']}",
            agent_id=agent_id,
        )

    tx_hash: Optional[str] = None
    if settle_sim and network in ("sim-eth", "sim-sol"):
        tx_rec = wallet_service.send(
            account=account,
            to_addr=pay_to,
            amount=amount_human,
            chain=network,
            memo=f"x402:{parsed['resource']}",
            agent_id=agent_id,
        )
        tx_hash = tx_rec.tx_hash

    if is_evm_chain(network):
        chain_id_map = {
            "sim-eth": 1337,
            "eth": 1,
            "ethereum": 1,
            "sepolia": 11155111,
            "holesky": 17000,
            "base": 8453,
            "arbitrum": 42161,
            "optimism": 10,
            "polygon": 137,
        }
        typed_data = {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                ],
                "X402PaymentAuthorization": [
                    {"name": "scheme", "type": "string"},
                    {"name": "network", "type": "string"},
                    {"name": "from", "type": "address"},
                    {"name": "payTo", "type": "address"},
                    {"name": "amountBase", "type": "uint256"},
                    {"name": "asset", "type": "string"},
                    {"name": "resource", "type": "string"},
                    {"name": "nonce", "type": "string"},
                ],
            },
            "primaryType": "X402PaymentAuthorization",
            "domain": {
                "name": "AIOS-x402",
                "version": "1",
                "chainId": chain_id_map.get(network, 1337),
            },
            "message": {
                "scheme": parsed["scheme"],
                "network": network,
                "from": acct.address,
                "payTo": pay_to,
                "amountBase": amount_base,
                "asset": parsed["asset"],
                "resource": parsed["resource"],
                "nonce": parsed["nonce"],
            },
        }
        sign_res = wallet_service.sign_typed_data(account=account, typed_data=typed_data, agent_id=agent_id)
    else:
        auth_msg = (
            f"x402:{parsed['scheme']}:{network}:{acct.address}:{pay_to}:"
            f"{amount_base}:{parsed['asset']}:{parsed['resource']}:{parsed['nonce']}"
        )
        sign_res = wallet_service.sign_message(account=account, message=auth_msg, agent_id=agent_id)

    payload_obj = {
        "x402Version": 1,
        "scheme": parsed["scheme"],
        "network": network,
        "payload": {
            "from": acct.address,
            "payTo": pay_to,
            "amount": amount_human,
            "amountBase": str(amount_base),
            "decimals": chain_decimals(network),
            "asset": parsed["asset"],
            "resource": parsed["resource"],
            "nonce": parsed["nonce"],
            "signature": sign_res.signature,
            "sigScheme": sign_res.scheme,
            "txHash": tx_hash,
        },
    }
    encoded_header = base64.b64encode(
        json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")

    wallet_service._publish_event(
        "wallet.x402.signed",
        {
            "account": acct.name,
            "from": acct.address,
            "pay_to": pay_to,
            "network": network,
            "amount": amount_human,
            "resource": parsed["resource"],
            "tx_hash": tx_hash,
        },
        agent_id=agent_id,
    )

    return {
        "payment_signature": encoded_header,
        "headers": {
            "PAYMENT-SIGNATURE": encoded_header,
            "X-PAYMENT": encoded_header,
        },
        "payload": payload_obj,
        "tx_hash": tx_hash,
        "challenge": parsed,
    }


def x402_fetch(
    wallet_service: "WalletService",
    url: str,
    account: str,
    agent_id: str = "root",
    *,
    timeout: float = 10.0,
    max_bytes: int = 65536,
    headers: Optional[dict[str, str]] = None,
    allow_private: Optional[bool] = None,
    settle_sim: bool = True,
) -> dict[str, Any]:
    """Fetch a URL via safe_http_get, automatically paying HTTP 402 challenges if policy permits."""
    first_resp = safe_http_get(
        wallet_service.policy,
        agent_id=agent_id,
        url=url,
        timeout=timeout,
        max_bytes=max_bytes,
        headers=headers,
        allow_private=allow_private,
    )
    if first_resp.get("status") != 402:
        return {
            "paid": False,
            "response": first_resp,
            "payment": None,
        }

    challenge = parse_x402_challenge(
        headers=first_resp.get("headers"),
        body=first_resp.get("body"),
        resource_url=url,
    )
    payment = negotiate_x402_payment(
        wallet_service=wallet_service,
        account=account,
        challenge=challenge,
        agent_id=agent_id,
        settle_sim=settle_sim,
    )

    retry_headers = dict(headers or {})
    retry_headers.update(payment["headers"])
    second_resp = safe_http_get(
        wallet_service.policy,
        agent_id=agent_id,
        url=url,
        timeout=timeout,
        max_bytes=max_bytes,
        headers=retry_headers,
        allow_private=allow_private,
    )
    return {
        "paid": True,
        "response": second_resp,
        "payment": payment,
    }
