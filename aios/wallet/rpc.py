from __future__ import annotations

import itertools
import json
import urllib.error
import urllib.request
from typing import Any

from aios.core.errors import ChainRPCError, UsageError


class ChainRPCClient:
    """Pure-stdlib JSON-RPC 2.0 client for live EVM and Solana endpoints."""

    def __init__(self) -> None:
        self._id_counter = itertools.count(1)

    def call(
        self,
        rpc_url: str,
        method: str,
        params: list[Any],
        timeout: float = 10.0,
    ) -> Any:
        if not rpc_url or not isinstance(rpc_url, str):
            raise UsageError("rpc_url must be a non-empty URL string.")

        req_id = next(self._id_counter)
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params,
            }
        ).encode("utf-8")

        request = urllib.request.Request(
            rpc_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw_body = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            raise ChainRPCError(
                f"RPC HTTP {exc.code} for method '{method}': {exc.reason}",
                details={
                    "rpc_url": rpc_url,
                    "method": method,
                    "status": exc.code,
                    "body": err_body,
                },
            ) from exc
        except urllib.error.URLError as exc:
            raise ChainRPCError(
                f"RPC connection failed for method '{method}': {exc.reason}",
                details={"rpc_url": rpc_url, "method": method},
            ) from exc
        except (TimeoutError, OSError) as exc:
            raise ChainRPCError(
                f"RPC transport error for method '{method}': {exc}",
                details={"rpc_url": rpc_url, "method": method},
            ) from exc

        try:
            decoded = json.loads(raw_body)
        except ValueError as exc:
            raise ChainRPCError(
                f"Invalid JSON-RPC response for method '{method}'.",
                details={"rpc_url": rpc_url, "method": method, "body": raw_body[:500]},
            ) from exc

        if not isinstance(decoded, dict):
            raise ChainRPCError(
                f"Unexpected JSON-RPC response type for method '{method}'.",
                details={"rpc_url": rpc_url, "method": method},
            )

        if "error" in decoded and decoded["error"] is not None:
            err_obj = decoded["error"]
            if isinstance(err_obj, dict):
                err_msg = err_obj.get("message", str(err_obj))
                err_code = err_obj.get("code")
            else:
                err_msg = str(err_obj)
                err_code = None
            raise ChainRPCError(
                f"JSON-RPC error in '{method}': {err_msg}",
                details={
                    "rpc_url": rpc_url,
                    "method": method,
                    "rpc_error_code": err_code,
                    "rpc_error": err_obj,
                },
            )

        if "result" not in decoded:
            raise ChainRPCError(
                f"JSON-RPC response missing 'result' for method '{method}'.",
                details={"rpc_url": rpc_url, "method": method, "response": decoded},
            )

        return decoded["result"]

    @staticmethod
    def _parse_hex_int(value: Any, method: str) -> int:
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        if isinstance(value, str):
            try:
                if value.startswith(("0x", "0X")):
                    return int(value, 16)
                return int(value, 10)
            except ValueError as exc:
                raise ChainRPCError(
                    f"Invalid numeric hex result from '{method}': {value!r}",
                    details={"method": method, "value": value},
                ) from exc
        raise ChainRPCError(
            f"Unexpected result type from '{method}': {type(value).__name__}",
            details={"method": method, "value": value},
        )

    def eth_get_balance(self, rpc_url: str, address: str) -> int:
        res = self.call(rpc_url, "eth_getBalance", [address, "latest"])
        return self._parse_hex_int(res, "eth_getBalance")

    def eth_get_nonce(self, rpc_url: str, address: str) -> int:
        res = self.call(rpc_url, "eth_getTransactionCount", [address, "pending"])
        return self._parse_hex_int(res, "eth_getTransactionCount")

    def eth_gas_price(self, rpc_url: str) -> int:
        res = self.call(rpc_url, "eth_gasPrice", [])
        return self._parse_hex_int(res, "eth_gasPrice")

    def eth_chain_id(self, rpc_url: str) -> int:
        res = self.call(rpc_url, "eth_chainId", [])
        return self._parse_hex_int(res, "eth_chainId")

    def eth_estimate_gas(self, rpc_url: str, tx_obj: dict[str, Any]) -> int:
        res = self.call(rpc_url, "eth_estimateGas", [tx_obj])
        return self._parse_hex_int(res, "eth_estimateGas")

    def eth_send_raw_transaction(self, rpc_url: str, raw_tx_hex: str) -> str:
        tx_hex = raw_tx_hex if raw_tx_hex.startswith(("0x", "0X")) else f"0x{raw_tx_hex}"
        res = self.call(rpc_url, "eth_sendRawTransaction", [tx_hex])
        if not isinstance(res, str):
            raise ChainRPCError(
                "Unexpected result from 'eth_sendRawTransaction'",
                details={"rpc_url": rpc_url, "result": res},
            )
        return res

    def sol_get_balance(self, rpc_url: str, address: str) -> int:
        res = self.call(rpc_url, "getBalance", [address])
        if not isinstance(res, dict) or "value" not in res:
            raise ChainRPCError(
                "Unexpected response structure from Solana 'getBalance'",
                details={"rpc_url": rpc_url, "result": res},
            )
        return int(res["value"])

    def sol_get_latest_blockhash(self, rpc_url: str) -> str:
        res = self.call(rpc_url, "getLatestBlockhash", [{"commitment": "finalized"}])
        if not isinstance(res, dict):
            raise ChainRPCError(
                "Unexpected response structure from Solana 'getLatestBlockhash'",
                details={"rpc_url": rpc_url, "result": res},
            )
        value = res.get("value")
        if not isinstance(value, dict) or "blockhash" not in value:
            raise ChainRPCError(
                "Missing blockhash in Solana 'getLatestBlockhash' response",
                details={"rpc_url": rpc_url, "result": res},
            )
        return str(value["blockhash"])

    def sol_send_transaction(
        self,
        rpc_url: str,
        raw_tx_b64: str,
        *,
        encoding: str = "base64",
        skip_preflight: bool = False,
    ) -> str:
        res = self.call(
            rpc_url,
            "sendTransaction",
            [
                raw_tx_b64,
                {
                    "encoding": encoding,
                    "skipPreflight": skip_preflight,
                    "preflightCommitment": "confirmed",
                },
            ],
        )
        if not isinstance(res, str):
            raise ChainRPCError(
                "Unexpected result from Solana 'sendTransaction'",
                details={"rpc_url": rpc_url, "result": res},
            )
        return res
