from __future__ import annotations

import re
from typing import Any, Optional, Sequence

from aios.wallet import eth
from aios.wallet.keccak import keccak256

MAX_UINT256: int = (1 << 256) - 1
UNLIMITED_APPROVAL_THRESHOLD: int = 1 << 255

_ARRAY_TYPE_RE = re.compile(r"^(.+)\[(\d*)\]$")


def function_selector(sig: str) -> bytes:
    """Compute the 4-byte EVM ABI function selector: keccak256(sig.encode())[:4]."""
    if not isinstance(sig, str) or "(" not in sig or not sig.endswith(")"):
        raise ValueError(f"Invalid Solidity function signature: {sig!r}")
    return keccak256(sig.strip().encode("utf-8"))[:4]


def _normalize_type(t: str) -> str:
    s = t.strip()
    if s == "uint":
        return "uint256"
    if s == "int":
        return "int256"
    m = _ARRAY_TYPE_RE.match(s)
    if m:
        return f"{_normalize_type(m.group(1))}[{m.group(2)}]"
    return s


def _is_dynamic_type(t: str) -> bool:
    nt = _normalize_type(t)
    if nt in ("bytes", "string"):
        return True
    m = _ARRAY_TYPE_RE.match(nt)
    if m:
        elem_type, size_str = m.group(1), m.group(2)
        if size_str == "":
            return True
        return _is_dynamic_type(elem_type)
    return False


def _parse_bytes(val: Any) -> bytes:
    if isinstance(val, (bytes, bytearray, memoryview)):
        return bytes(val)
    if isinstance(val, str):
        s = val.strip()
        if s.startswith(("0x", "0X")):
            hex_part = s[2:]
            if len(hex_part) % 2 == 1:
                hex_part = "0" + hex_part
            return bytes.fromhex(hex_part)
        return bytes.fromhex(s)
    if isinstance(val, (list, tuple)):
        return bytes(val)
    raise TypeError(f"Expected bytes or hex string, got {type(val).__name__}")


def _parse_int(val: Any) -> int:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.startswith(("-0x", "-0X")):
            return -int(s[3:], 16)
        if s.startswith(("0x", "0X")):
            return int(s[2:], 16)
        return int(s, 10)
    raise TypeError(f"Expected int or numeric string, got {type(val).__name__}")


def _parse_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1"):
            return True
        if low in ("false", "0"):
            return False
    raise ValueError(f"Invalid bool value: {val!r}")


def _encode_single(typ: str, val: Any) -> bytes:
    nt = _normalize_type(typ)

    m = _ARRAY_TYPE_RE.match(nt)
    if m:
        elem_type, size_str = m.group(1), m.group(2)
        if not isinstance(val, (list, tuple)):
            raise TypeError(f"Expected list/tuple for array type {nt}")
        if size_str == "":
            length_word = len(val).to_bytes(32, "big")
            return length_word + _encode_tuple([elem_type] * len(val), val)
        fixed_len = int(size_str)
        if len(val) != fixed_len:
            raise ValueError(f"Expected {fixed_len} items for {nt}, got {len(val)}")
        return _encode_tuple([elem_type] * fixed_len, val)

    if nt == "address":
        if isinstance(val, int):
            raw = val.to_bytes(20, "big")
        else:
            raw = _parse_bytes(val)
        if len(raw) != 20:
            raise ValueError(f"ABI address must be 20 bytes, got {len(raw)}")
        return raw.rjust(32, b"\x00")

    if nt == "bool":
        return (1 if _parse_bool(val) else 0).to_bytes(32, "big")

    if nt == "string":
        raw = val.encode("utf-8") if isinstance(val, str) else bytes(val)
        pad = (32 - (len(raw) % 32)) % 32
        return len(raw).to_bytes(32, "big") + raw + (b"\x00" * pad)

    if nt == "bytes":
        raw = _parse_bytes(val)
        pad = (32 - (len(raw) % 32)) % 32
        return len(raw).to_bytes(32, "big") + raw + (b"\x00" * pad)

    if nt.startswith("bytes"):
        size_str = nt[5:]
        if not size_str.isdigit():
            raise ValueError(f"Unsupported ABI type: {typ}")
        size = int(size_str)
        if not (1 <= size <= 32):
            raise ValueError(f"Invalid fixed bytes size: {typ}")
        raw = _parse_bytes(val)
        if len(raw) > size:
            raise ValueError(f"Value exceeds {nt} length ({len(raw)} > {size})")
        return raw.ljust(32, b"\x00")

    if nt.startswith("uint"):
        bits_str = nt[4:]
        if not bits_str.isdigit():
            raise ValueError(f"Unsupported ABI type: {typ}")
        bits = int(bits_str)
        if bits < 8 or bits > 256 or bits % 8 != 0:
            raise ValueError(f"Invalid uint bit width: {typ}")
        ival = _parse_int(val)
        if ival < 0 or ival >= (1 << bits):
            raise ValueError(f"Value {ival} out of range for {nt}")
        return ival.to_bytes(32, "big")

    if nt.startswith("int"):
        bits_str = nt[3:]
        if not bits_str.isdigit():
            raise ValueError(f"Unsupported ABI type: {typ}")
        bits = int(bits_str)
        if bits < 8 or bits > 256 or bits % 8 != 0:
            raise ValueError(f"Invalid int bit width: {typ}")
        ival = _parse_int(val)
        min_v = -(1 << (bits - 1))
        max_v = (1 << (bits - 1)) - 1
        if ival < min_v or ival > max_v:
            raise ValueError(f"Value {ival} out of range for {nt}")
        return ival.to_bytes(32, "big", signed=True)

    raise ValueError(f"Unsupported ABI type: {typ}")


def _encode_tuple(types: Sequence[str], values: Sequence[Any]) -> bytes:
    if len(types) != len(values):
        raise ValueError(f"ABI types/values count mismatch: {len(types)} != {len(values)}")
    head_parts: list[bytes] = []
    tail_parts: list[bytes] = []
    head_size = 32 * len(types)
    tail_offset = 0

    encoded_items = [(_normalize_type(t), _encode_single(t, v)) for t, v in zip(types, values)]
    for nt, enc in encoded_items:
        if _is_dynamic_type(nt):
            head_parts.append((head_size + tail_offset).to_bytes(32, "big"))
            tail_parts.append(enc)
            tail_offset += len(enc)
        else:
            head_parts.append(enc)
    return b"".join(head_parts) + b"".join(tail_parts)


def abi_encode(types: Sequence[str], values: Sequence[Any]) -> bytes:
    """Encode a list of values according to Solidity ABI specification."""
    return _encode_tuple(types, values)


def _decode_single(typ: str, data: bytes, offset: int) -> Any:
    nt = _normalize_type(typ)
    m = _ARRAY_TYPE_RE.match(nt)
    if m:
        elem_type, size_str = m.group(1), m.group(2)
        if size_str == "":
            if offset + 32 > len(data):
                raise ValueError("Truncated dynamic array length")
            arr_len = int.from_bytes(data[offset : offset + 32], "big")
            return _decode_tuple([elem_type] * arr_len, data, offset + 32)
        fixed_len = int(size_str)
        return _decode_tuple([elem_type] * fixed_len, data, offset)

    if nt == "string":
        if offset + 32 > len(data):
            raise ValueError("Truncated string length")
        slen = int.from_bytes(data[offset : offset + 32], "big")
        start = offset + 32
        if start + slen > len(data):
            raise ValueError("Truncated string payload")
        return data[start : start + slen].decode("utf-8")

    if nt == "bytes":
        if offset + 32 > len(data):
            raise ValueError("Truncated bytes length")
        blen = int.from_bytes(data[offset : offset + 32], "big")
        start = offset + 32
        if start + blen > len(data):
            raise ValueError("Truncated bytes payload")
        return data[start : start + blen]

    if offset + 32 > len(data):
        raise ValueError(f"Truncated ABI word for {nt}")
    word = data[offset : offset + 32]

    if nt == "address":
        return eth.to_checksum_address(word[12:32])

    if nt == "bool":
        val = int.from_bytes(word, "big")
        if val not in (0, 1):
            raise ValueError(f"Invalid ABI bool word: {val}")
        return bool(val)

    if nt.startswith("bytes"):
        size_str = nt[5:]
        if not size_str.isdigit():
            raise ValueError(f"Unsupported ABI type: {typ}")
        size = int(size_str)
        if not (1 <= size <= 32):
            raise ValueError(f"Invalid fixed bytes size: {typ}")
        return word[:size]

    if nt.startswith("uint"):
        bits_str = nt[4:]
        if not bits_str.isdigit():
            raise ValueError(f"Unsupported ABI type: {typ}")
        bits = int(bits_str)
        val = int.from_bytes(word, "big")
        if val >= (1 << bits):
            raise ValueError(f"Decoded value {val} exceeds {nt}")
        return val

    if nt.startswith("int"):
        bits_str = nt[3:]
        if not bits_str.isdigit():
            raise ValueError(f"Unsupported ABI type: {typ}")
        bits = int(bits_str)
        val = int.from_bytes(word, "big", signed=True)
        min_v = -(1 << (bits - 1))
        max_v = (1 << (bits - 1)) - 1
        if val < min_v or val > max_v:
            raise ValueError(f"Decoded value {val} out of range for {nt}")
        return val

    raise ValueError(f"Unsupported ABI type: {typ}")


def _decode_tuple(types: Sequence[str], data: bytes, base_offset: int = 0) -> tuple[Any, ...]:
    out: list[Any] = []
    head_cursor = base_offset
    for typ in types:
        nt = _normalize_type(typ)
        if _is_dynamic_type(nt):
            if head_cursor + 32 > len(data):
                raise ValueError(f"Truncated ABI head offset for {nt}")
            rel_off = int.from_bytes(data[head_cursor : head_cursor + 32], "big")
            out.append(_decode_single(nt, data, base_offset + rel_off))
            head_cursor += 32
        else:
            m = _ARRAY_TYPE_RE.match(nt)
            if m and m.group(2) != "":
                fixed_len = int(m.group(2))
                elem_t = m.group(1)
                if _is_dynamic_type(elem_t):
                    if head_cursor + 32 > len(data):
                        raise ValueError(f"Truncated ABI head offset for {nt}")
                    rel_off = int.from_bytes(data[head_cursor : head_cursor + 32], "big")
                    out.append(_decode_single(nt, data, base_offset + rel_off))
                    head_cursor += 32
                else:
                    out.append(_decode_single(nt, data, head_cursor))
                    head_cursor += 32 * fixed_len
            else:
                out.append(_decode_single(nt, data, head_cursor))
                head_cursor += 32
    return tuple(out)


def abi_decode(types: Sequence[str], data: bytes) -> tuple[Any, ...]:
    """Decode ABI-encoded bytes into a tuple of Python values."""
    raw = _parse_bytes(data)
    return _decode_tuple(types, raw, 0)


def encode_call(sig: str, types: Sequence[str], values: Sequence[Any]) -> bytes:
    """Encode selector + ABI-encoded arguments for an EVM contract call."""
    return function_selector(sig) + abi_encode(types, values)


_SEL_BALANCE_OF = function_selector("balanceOf(address)")
_SEL_TRANSFER = function_selector("transfer(address,uint256)")
_SEL_APPROVE = function_selector("approve(address,uint256)")
_SEL_ALLOWANCE = function_selector("allowance(address,address)")


def encode_erc20_balance_of(owner: str) -> bytes:
    """Encode ERC-20 balanceOf(address)."""
    return _SEL_BALANCE_OF + abi_encode(["address"], [owner])


def encode_erc20_transfer(to: str, amount_raw: int) -> bytes:
    """Encode ERC-20 transfer(address,uint256)."""
    return _SEL_TRANSFER + abi_encode(["address", "uint256"], [to, amount_raw])


def encode_erc20_approve(spender: str, amount_raw: int) -> bytes:
    """Encode ERC-20 approve(address,uint256)."""
    return _SEL_APPROVE + abi_encode(["address", "uint256"], [spender, amount_raw])


def decode_erc20_call(calldata: bytes | str) -> Optional[dict[str, Any]]:
    """Inspect calldata and decode known ERC-20 calls (transfer, approve, balanceOf, allowance)."""
    raw = _parse_bytes(calldata) if not isinstance(calldata, (bytes, bytearray, memoryview)) else bytes(calldata)
    if len(raw) < 4:
        return None
    sel = raw[:4]
    args_bytes = raw[4:]

    if sel == _SEL_TRANSFER and len(args_bytes) >= 64:
        to_addr, amount = abi_decode(["address", "uint256"], args_bytes)
        return {
            "function": "transfer",
            "signature": "transfer(address,uint256)",
            "selector": "0x" + sel.hex(),
            "to": to_addr,
            "amount": amount,
        }
    if sel == _SEL_APPROVE and len(args_bytes) >= 64:
        spender, amount = abi_decode(["address", "uint256"], args_bytes)
        return {
            "function": "approve",
            "signature": "approve(address,uint256)",
            "selector": "0x" + sel.hex(),
            "spender": spender,
            "amount": amount,
            "unlimited": amount >= UNLIMITED_APPROVAL_THRESHOLD,
        }
    if sel == _SEL_BALANCE_OF and len(args_bytes) >= 32:
        (owner,) = abi_decode(["address"], args_bytes)
        return {
            "function": "balanceOf",
            "signature": "balanceOf(address)",
            "selector": "0x" + sel.hex(),
            "owner": owner,
        }
    if sel == _SEL_ALLOWANCE and len(args_bytes) >= 64:
        owner, spender = abi_decode(["address", "address"], args_bytes)
        return {
            "function": "allowance",
            "signature": "allowance(address,address)",
            "selector": "0x" + sel.hex(),
            "owner": owner,
            "spender": spender,
        }
    return None


def compute_intrinsic_gas(data: bytes) -> int:
    """Compute Ethereum intrinsic gas: 21000 + 16 * non_zero_bytes + 4 * zero_bytes."""
    if not data:
        return 21000
    zero_count = data.count(0)
    non_zero_count = len(data) - zero_count
    return 21000 + (16 * non_zero_count) + (4 * zero_count)
