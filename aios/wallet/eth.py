from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any, Union

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from aios.wallet.keccak import keccak256
from aios.wallet.rlp import rlp_decode, rlp_decode_uint, rlp_encode

# secp256k1 domain parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G_JACOBIAN: tuple[int, int, int] = (GX, GY, 1)
INFINITY_JACOBIAN: tuple[int, int, int] = (0, 1, 0)


def _mod_sqrt(rhs: int) -> int:
    """Compute modular square root modulo secp256k1 prime P (P % 4 == 3)."""
    y = pow(rhs % P, (P + 1) // 4, P)
    if (y * y) % P != (rhs % P):
        raise ValueError("Value has no modular square root on secp256k1")
    return y


def _jacobian_double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    """Double a point in Jacobian coordinates on y^2 = x^3 + 7 (a = 0)."""
    x1, y1, z1 = p
    if z1 == 0 or y1 == 0:
        return INFINITY_JACOBIAN

    ysq = (y1 * y1) % P
    s = (4 * x1 * ysq) % P
    m = (3 * x1 * x1) % P
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * ysq * ysq) % P
    nz = (2 * y1 * z1) % P
    return (nx, ny, nz)


def _jacobian_add(
    p1: tuple[int, int, int], p2: tuple[int, int, int]
) -> tuple[int, int, int]:
    """Add two points in Jacobian coordinates on secp256k1."""
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1

    z1z1 = (z1 * z1) % P
    z2z2 = (z2 * z2) % P
    u1 = (x1 * z2z2) % P
    u2 = (x2 * z1z1) % P
    s1 = (y1 * z2 * z2z2) % P
    s2 = (y2 * z1 * z1z1) % P

    if u1 == u2:
        if s1 != s2:
            return INFINITY_JACOBIAN
        return _jacobian_double(p1)

    h = (u2 - u1) % P
    i = (4 * h * h) % P
    j = (h * i) % P
    r = (2 * (s2 - s1)) % P
    v = (u1 * i) % P

    nx = (r * r - j - 2 * v) % P
    ny = (r * (v - nx) - 2 * s1 * j) % P
    nz = (((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h) % P
    return (nx, ny, nz)


def _jacobian_mul(k: int, p: tuple[int, int, int] = G_JACOBIAN) -> tuple[int, int, int]:
    """Scalar multiplication k * p using double-and-add in Jacobian coordinates (used by public ecrecover)."""
    if k == 0 or p[2] == 0:
        return INFINITY_JACOBIAN
    if k < 0:
        raise ValueError("Scalar must be non-negative")

    acc = INFINITY_JACOBIAN
    addend = p
    while k:
        if k & 1:
            acc = _jacobian_add(acc, addend)
        addend = _jacobian_double(addend)
        k >>= 1
    return acc


def _from_jacobian(p: tuple[int, int, int]) -> tuple[int, int]:
    """Convert Jacobian point to affine (x, y)."""
    x, y, z = p
    if z == 0:
        raise ValueError("Point at infinity has no affine coordinates")
    z_inv = pow(z, -1, P)
    z_inv2 = (z_inv * z_inv) % P
    z_inv3 = (z_inv2 * z_inv) % P
    return ((x * z_inv2) % P, (y * z_inv3) % P)


def _validate_private_key(priv: bytes | bytearray | memoryview) -> int:
    raw = bytes(priv)
    if len(raw) != 32:
        raise ValueError(f"Private key must be 32 bytes, got {len(raw)}")
    val = int.from_bytes(raw, "big")
    if not (1 <= val < N):
        raise ValueError("Private key integer out of secp256k1 range [1, N-1]")
    return val


def generate_private_key() -> bytes:
    """Generate a cryptographically random 32-byte secp256k1 private key (< N)."""
    while True:
        candidate = secrets.token_bytes(32)
        val = int.from_bytes(candidate, "big")
        if 1 <= val < N:
            return candidate


def private_key_to_public_key(priv: bytes) -> bytes:
    """Derive 64-byte uncompressed public key (X || Y, without 0x04 prefix) using C-backed OpenSSL."""
    scalar = _validate_private_key(priv)
    key = ec.derive_private_key(scalar, ec.SECP256K1())
    nums = key.public_key().public_numbers()
    return nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")


def to_checksum_address(addr: Union[str, bytes, bytearray]) -> str:
    """Convert a 20-byte address or hex address string to EIP-55 checksummed 0x... format."""
    if isinstance(addr, (bytes, bytearray, memoryview)):
        raw = bytes(addr)
        if len(raw) != 20:
            raise ValueError(f"Ethereum address bytes must be 20 bytes, got {len(raw)}")
        lower_hex = raw.hex()
    elif isinstance(addr, str):
        stripped = addr[2:] if addr.startswith(("0x", "0X")) else addr
        if len(stripped) != 40:
            raise ValueError(f"Ethereum address hex must be 40 chars, got {len(stripped)}")
        try:
            bytes.fromhex(stripped)
        except ValueError as exc:
            raise ValueError(f"Invalid hex in Ethereum address: {addr!r}") from exc
        lower_hex = stripped.lower()
    else:
        raise TypeError(f"Unsupported address type: {type(addr).__name__}")

    digest_hex = keccak256(lower_hex.encode("ascii")).hex()
    out_chars: list[str] = ["0", "x"]
    for ch, hash_nibble in zip(lower_hex, digest_hex):
        if ch in "abcdef" and int(hash_nibble, 16) >= 8:
            out_chars.append(ch.upper())
        else:
            out_chars.append(ch)
    return "".join(out_chars)


def private_key_to_address(priv: bytes) -> str:
    """Derive EIP-55 checksummed Ethereum address from a 32-byte private key."""
    pub = private_key_to_public_key(priv)
    return to_checksum_address(keccak256(pub)[-20:])


def sign_hash(priv: bytes, msg_hash: bytes) -> tuple[int, int, int]:
    """Sign a 32-byte digest with constant-time C-backed OpenSSL ECDSA and EIP-2 low-S.

    Returns (r, s, v_recid) with v_recid in (0, 1).
    """
    scalar = _validate_private_key(priv)
    if len(msg_hash) != 32:
        raise ValueError(f"msg_hash must be 32 bytes, got {len(msg_hash)}")

    key = ec.derive_private_key(scalar, ec.SECP256K1())
    nums = key.public_key().public_numbers()
    pub_bytes = nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")
    expected_addr = to_checksum_address(keccak256(pub_bytes)[-20:])

    der_sig = key.sign(msg_hash, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der_sig)
    if s > N // 2:
        s = N - s

    for recid in (0, 1):
        try:
            if ecrecover(msg_hash, r, s, recid) == expected_addr:
                return r, s, recid
        except ValueError:
            continue

    raise ValueError("Failed to determine ECDSA recovery id for signature")


def ecrecover(msg_hash: bytes, r: int, s: int, v_recid: int) -> str:
    """Recover EIP-55 checksummed signer address from (msg_hash, r, s, v_recid)."""
    if len(msg_hash) != 32:
        raise ValueError(f"msg_hash must be 32 bytes, got {len(msg_hash)}")
    if not (1 <= r < N):
        raise ValueError("Signature r out of range [1, N-1]")
    if not (1 <= s < N):
        raise ValueError("Signature s out of range [1, N-1]")

    if v_recid in (0, 1):
        recid = v_recid
    elif v_recid in (27, 28):
        recid = v_recid - 27
    else:
        raise ValueError(f"Invalid recovery id: {v_recid}")

    x = r
    rhs = (pow(x, 3, P) + 7) % P
    y = _mod_sqrt(rhs)
    if (y & 1) != recid:
        y = P - y

    r_point = (x, y, 1)
    z = int.from_bytes(msg_hash, "big") % N
    r_inv = pow(r, -1, N)
    u1 = (-z * r_inv) % N
    u2 = (s * r_inv) % N

    q_jac = _jacobian_add(_jacobian_mul(u1, G_JACOBIAN), _jacobian_mul(u2, r_point))
    qx, qy = _from_jacobian(q_jac)
    pub = qx.to_bytes(32, "big") + qy.to_bytes(32, "big")
    return to_checksum_address(keccak256(pub)[-20:])


def _eip191_hash(message: Union[bytes, str]) -> bytes:
    msg_bytes = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    prefix = f"\x19Ethereum Signed Message:\n{len(msg_bytes)}".encode("utf-8")
    return keccak256(prefix + msg_bytes)


def personal_sign(priv: bytes, message: Union[bytes, str]) -> dict[str, Any]:
    """Sign a message using EIP-191 personal_sign."""
    msg_hash = _eip191_hash(message)
    r, s, recid = sign_hash(priv, msg_hash)
    v = 27 + recid
    sig_bytes = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])
    return {
        "scheme": "eip191",
        "signature": "0x" + sig_bytes.hex(),
        "r": "0x" + r.to_bytes(32, "big").hex(),
        "s": "0x" + s.to_bytes(32, "big").hex(),
        "v": v,
        "message_hash": "0x" + msg_hash.hex(),
        "signer": private_key_to_address(priv),
    }


def verify_personal_sign(message: Union[bytes, str], signature_hex: str) -> str:
    """Verify an EIP-191 personal_sign signature and return the EIP-55 signer address."""
    cleaned = signature_hex[2:] if signature_hex.startswith(("0x", "0X")) else signature_hex
    sig_bytes = bytes.fromhex(cleaned)
    if len(sig_bytes) != 65:
        raise ValueError(f"Signature must be 65 bytes, got {len(sig_bytes)}")

    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:64], "big")
    v = sig_bytes[64]
    msg_hash = _eip191_hash(message)
    return ecrecover(msg_hash, r, s, v)


def _strip_array_suffix(field_type: str) -> str:
    idx = field_type.find("[")
    return field_type if idx == -1 else field_type[:idx]


def _encode_type(primary_type: str, types: dict[str, list[dict[str, str]]]) -> str:
    if primary_type not in types:
        raise ValueError(f"Unknown EIP-712 primaryType: {primary_type}")

    deps: set[str] = set()

    def _collect(tname: str) -> None:
        for field in types[tname]:
            base = _strip_array_suffix(field["type"])
            if base in types and base != primary_type and base not in deps:
                deps.add(base)
                _collect(base)

    _collect(primary_type)
    ordered = [primary_type] + sorted(deps)
    parts: list[str] = []
    for tname in ordered:
        params = ",".join(f"{f['type']} {f['name']}" for f in types[tname])
        parts.append(f"{tname}({params})")
    return "".join(parts)


def _type_hash(primary_type: str, types: dict[str, list[dict[str, str]]]) -> bytes:
    return keccak256(_encode_type(primary_type, types).encode("utf-8"))


def _parse_hex_or_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        if value.startswith(("0x", "0X")):
            hex_part = value[2:]
            if len(hex_part) % 2 == 1:
                hex_part = "0" + hex_part
            return bytes.fromhex(hex_part)
        return bytes.fromhex(value)
    if isinstance(value, list):
        return bytes(value)
    raise TypeError(f"Expected bytes or hex string, got {type(value).__name__}")


def _parse_int_value(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if s.startswith(("-0x", "-0X")):
            return -int(s[3:], 16)
        if s.startswith(("0x", "0X")):
            return int(s[2:], 16)
        return int(s, 10)
    raise TypeError(f"Expected int or numeric string, got {type(value).__name__}")


def _encode_value(
    field_type: str, value: Any, types: dict[str, list[dict[str, str]]]
) -> bytes:
    if field_type.endswith("]"):
        lbracket = field_type.rfind("[")
        elem_type = field_type[:lbracket]
        if not isinstance(value, (list, tuple)):
            raise TypeError(f"Expected sequence for array type {field_type}")
        encoded_items = b"".join(_encode_value(elem_type, item, types) for item in value)
        return keccak256(encoded_items)

    if field_type in types:
        if not isinstance(value, dict):
            raise TypeError(f"Expected dict for struct type {field_type}")
        return _hash_struct(field_type, value, types)

    if field_type == "string":
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        return keccak256(raw)

    if field_type == "bytes":
        return keccak256(_parse_hex_or_bytes(value))

    if field_type == "address":
        if isinstance(value, int):
            raw_addr = value.to_bytes(20, "big")
        else:
            raw_addr = _parse_hex_or_bytes(value)
        if len(raw_addr) != 20:
            raise ValueError(f"EIP-712 address must be 20 bytes, got {len(raw_addr)}")
        return raw_addr.rjust(32, b"\x00")

    if field_type == "bool":
        if isinstance(value, str):
            val_lower = value.strip().lower()
            if val_lower in ("true", "1"):
                bval = 1
            elif val_lower in ("false", "0"):
                bval = 0
            else:
                raise ValueError(f"Invalid bool value: {value!r}")
        else:
            bval = 1 if bool(value) else 0
        return bval.to_bytes(32, "big")

    if field_type.startswith("bytes"):
        size_str = field_type[5:]
        if not size_str.isdigit():
            raise ValueError(f"Unsupported EIP-712 type: {field_type}")
        size = int(size_str)
        if not (1 <= size <= 32):
            raise ValueError(f"Invalid fixed bytes size: {field_type}")
        raw = _parse_hex_or_bytes(value)
        if len(raw) > size:
            raise ValueError(f"Value exceeds {field_type} length ({len(raw)} > {size})")
        return raw.ljust(32, b"\x00")

    if field_type.startswith("uint"):
        bits_str = field_type[4:] or "256"
        if not bits_str.isdigit():
            raise ValueError(f"Unsupported EIP-712 type: {field_type}")
        bits = int(bits_str)
        if bits < 8 or bits > 256 or bits % 8 != 0:
            raise ValueError(f"Invalid uint bit width: {field_type}")
        ival = _parse_int_value(value)
        if ival < 0 or ival >= (1 << bits):
            raise ValueError(f"Value {ival} out of range for {field_type}")
        return ival.to_bytes(32, "big")

    if field_type.startswith("int"):
        bits_str = field_type[3:] or "256"
        if not bits_str.isdigit():
            raise ValueError(f"Unsupported EIP-712 type: {field_type}")
        bits = int(bits_str)
        if bits < 8 or bits > 256 or bits % 8 != 0:
            raise ValueError(f"Invalid int bit width: {field_type}")
        ival = _parse_int_value(value)
        min_v = -(1 << (bits - 1))
        max_v = (1 << (bits - 1)) - 1
        if ival < min_v or ival > max_v:
            raise ValueError(f"Value {ival} out of range for {field_type}")
        return ival.to_bytes(32, "big", signed=True)

    raise ValueError(f"Unsupported EIP-712 type: {field_type}")


def _hash_struct(
    primary_type: str, data: dict[str, Any], types: dict[str, list[dict[str, str]]]
) -> bytes:
    encoded = bytearray(_type_hash(primary_type, types))
    for field in types[primary_type]:
        fname = field["name"]
        if fname not in data:
            raise KeyError(f"Missing field {fname!r} for EIP-712 type {primary_type}")
        encoded.extend(_encode_value(field["type"], data[fname], types))
    return keccak256(bytes(encoded))


def _synthesize_domain_types(domain: dict[str, Any]) -> list[dict[str, str]]:
    canonical_order = [
        ("name", "string"),
        ("version", "string"),
        ("chainId", "uint256"),
        ("verifyingContract", "address"),
        ("salt", "bytes32"),
    ]
    return [
        {"name": key, "type": typ}
        for key, typ in canonical_order
        if key in domain and domain[key] is not None
    ]


def hash_typed_data(typed_data: dict[str, Any]) -> bytes:
    """Compute the 32-byte EIP-712 v4 signing digest."""
    if not isinstance(typed_data, dict):
        raise TypeError("typed_data must be a dict")

    types_raw = typed_data.get("types") or {}
    types: dict[str, list[dict[str, str]]] = {k: list(v) for k, v in types_raw.items()}
    domain = typed_data.get("domain") or {}
    if "EIP712Domain" not in types:
        types["EIP712Domain"] = _synthesize_domain_types(domain)

    domain_separator = _hash_struct("EIP712Domain", domain, types)
    primary_type = typed_data["primaryType"]
    if primary_type == "EIP712Domain":
        return keccak256(b"\x19\x01" + domain_separator)

    message = typed_data.get("message") or {}
    struct_hash = _hash_struct(primary_type, message, types)
    return keccak256(b"\x19\x01" + domain_separator + struct_hash)


def sign_typed_data(priv: bytes, typed_data: dict[str, Any]) -> dict[str, Any]:
    """Sign EIP-712 v4 structured typed data."""
    digest = hash_typed_data(typed_data)
    r, s, recid = sign_hash(priv, digest)
    v = 27 + recid
    sig_bytes = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])
    return {
        "scheme": "eip712",
        "signature": "0x" + sig_bytes.hex(),
        "r": "0x" + r.to_bytes(32, "big").hex(),
        "s": "0x" + s.to_bytes(32, "big").hex(),
        "v": v,
        "message_hash": "0x" + digest.hex(),
        "signer": private_key_to_address(priv),
    }


def _tx_int(tx: dict[str, Any], *keys: str, default: int = 0) -> int:
    for key in keys:
        if key in tx and tx[key] is not None:
            val = _parse_int_value(tx[key])
            if val < 0:
                raise ValueError(f"Transaction field {key} must be non-negative")
            return val
    return default


def _tx_opt_int(tx: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        if key in tx and tx[key] is not None:
            val = _parse_int_value(tx[key])
            if val < 0:
                raise ValueError(f"Transaction field {key} must be non-negative")
            return val
    return None


def _tx_to_bytes(tx: dict[str, Any]) -> bytes:
    to_val = tx.get("to")
    if to_val is None or to_val == "" or to_val == "0x":
        return b""
    raw = _parse_hex_or_bytes(to_val)
    if len(raw) != 20:
        raise ValueError(f"Transaction 'to' address must be 20 bytes, got {len(raw)}")
    return raw


def _tx_data_bytes(tx: dict[str, Any]) -> bytes:
    raw_val = tx.get("data", tx.get("input", b""))
    if raw_val is None or raw_val == "" or raw_val == "0x":
        return b""
    return _parse_hex_or_bytes(raw_val)


def _encode_access_list(tx: dict[str, Any]) -> list[list[Any]]:
    raw_list = tx.get("accessList", tx.get("access_list", [])) or []
    encoded: list[list[Any]] = []
    for entry in raw_list:
        if isinstance(entry, dict):
            addr = _parse_hex_or_bytes(entry["address"])
            keys_raw = entry.get("storageKeys", entry.get("storage_keys", [])) or []
        elif isinstance(entry, (list, tuple)) and len(entry) == 2:
            addr = _parse_hex_or_bytes(entry[0])
            keys_raw = entry[1]
        else:
            raise ValueError("Invalid accessList entry")

        if len(addr) != 20:
            raise ValueError(f"accessList address must be 20 bytes, got {len(addr)}")
        storage_keys: list[bytes] = []
        for sk in keys_raw:
            sk_bytes = _parse_hex_or_bytes(sk)
            if len(sk_bytes) != 32:
                raise ValueError(
                    f"accessList storageKey must be 32 bytes, got {len(sk_bytes)}"
                )
            storage_keys.append(sk_bytes)
        encoded.append([addr, storage_keys])
    return encoded


def sign_legacy_tx(priv: bytes, tx: dict[str, Any]) -> dict[str, Any]:
    """Sign an Ethereum legacy / EIP-155 transaction."""
    nonce = _tx_int(tx, "nonce", default=0)
    gas_price = _tx_int(tx, "gasPrice", "gas_price", default=0)
    gas_limit = _tx_int(tx, "gasLimit", "gas_limit", "gas", default=21000)
    to_bytes = _tx_to_bytes(tx)
    value = _tx_int(tx, "value", default=0)
    data_bytes = _tx_data_bytes(tx)
    chain_id = _tx_opt_int(tx, "chainId", "chain_id")

    if chain_id is not None:
        signing_payload = rlp_encode(
            [nonce, gas_price, gas_limit, to_bytes, value, data_bytes, chain_id, 0, 0]
        )
        r, s, recid = sign_hash(priv, keccak256(signing_payload))
        v = chain_id * 2 + 35 + recid
    else:
        signing_payload = rlp_encode(
            [nonce, gas_price, gas_limit, to_bytes, value, data_bytes]
        )
        r, s, recid = sign_hash(priv, keccak256(signing_payload))
        v = 27 + recid

    raw_tx_bytes = rlp_encode(
        [nonce, gas_price, gas_limit, to_bytes, value, data_bytes, v, r, s]
    )
    tx_hash = "0x" + keccak256(raw_tx_bytes).hex()
    return {
        "tx_type": "legacy",
        "raw_tx": "0x" + raw_tx_bytes.hex(),
        "tx_hash": tx_hash,
        "from": private_key_to_address(priv),
        "r": "0x" + r.to_bytes(32, "big").hex(),
        "s": "0x" + s.to_bytes(32, "big").hex(),
        "v": v,
        "chain_id": chain_id,
        "nonce": nonce,
    }


def sign_eip1559_tx(priv: bytes, tx: dict[str, Any]) -> dict[str, Any]:
    """Sign an Ethereum Type-2 (EIP-1559) transaction."""
    chain_id = _tx_int(tx, "chainId", "chain_id", default=1)
    nonce = _tx_int(tx, "nonce", default=0)
    max_prio = _tx_int(
        tx, "maxPriorityFeePerGas", "max_priority_fee_per_gas", default=0
    )
    max_fee = _tx_int(tx, "maxFeePerGas", "max_fee_per_gas", default=0)
    gas_limit = _tx_int(tx, "gasLimit", "gas_limit", "gas", default=21000)
    to_bytes = _tx_to_bytes(tx)
    value = _tx_int(tx, "value", default=0)
    data_bytes = _tx_data_bytes(tx)
    access_list = _encode_access_list(tx)

    unsigned_payload = b"\x02" + rlp_encode(
        [
            chain_id,
            nonce,
            max_prio,
            max_fee,
            gas_limit,
            to_bytes,
            value,
            data_bytes,
            access_list,
        ]
    )
    r, s, recid = sign_hash(priv, keccak256(unsigned_payload))

    raw_tx_bytes = b"\x02" + rlp_encode(
        [
            chain_id,
            nonce,
            max_prio,
            max_fee,
            gas_limit,
            to_bytes,
            value,
            data_bytes,
            access_list,
            recid,
            r,
            s,
        ]
    )
    tx_hash = "0x" + keccak256(raw_tx_bytes).hex()
    return {
        "tx_type": "eip1559",
        "raw_tx": "0x" + raw_tx_bytes.hex(),
        "tx_hash": tx_hash,
        "from": private_key_to_address(priv),
        "r": "0x" + r.to_bytes(32, "big").hex(),
        "s": "0x" + s.to_bytes(32, "big").hex(),
        "v": recid,
        "chain_id": chain_id,
        "nonce": nonce,
    }


def recover_eip1559_tx(raw_tx_hex: str) -> dict[str, Any]:
    """Decode and cryptographically verify/recover an EIP-1559 Type-2 raw transaction."""
    raw_bytes = _parse_hex_or_bytes(raw_tx_hex)
    if len(raw_bytes) < 2 or raw_bytes[0] != 0x02:
        raise ValueError("Not a Type-2 (0x02) EIP-1559 transaction")

    decoded = rlp_decode(raw_bytes[1:])
    if not isinstance(decoded, list) or len(decoded) != 12:
        raise ValueError(
            f"Expected 12 RLP items in EIP-1559 tx, got {len(decoded) if isinstance(decoded, list) else type(decoded).__name__}"
        )

    (
        chain_id_b,
        nonce_b,
        max_prio_b,
        max_fee_b,
        gas_limit_b,
        to_b,
        value_b,
        data_b,
        access_list_raw,
        y_parity_b,
        r_b,
        s_b,
    ) = decoded

    if not all(
        isinstance(x, bytes)
        for x in (
            chain_id_b,
            nonce_b,
            max_prio_b,
            max_fee_b,
            gas_limit_b,
            to_b,
            value_b,
            data_b,
            y_parity_b,
            r_b,
            s_b,
        )
    ):
        raise ValueError("Malformed RLP field type in EIP-1559 transaction")
    if not isinstance(access_list_raw, list):
        raise ValueError("Malformed accessList in EIP-1559 transaction")

    chain_id = rlp_decode_uint(chain_id_b)
    nonce = rlp_decode_uint(nonce_b)
    max_prio = rlp_decode_uint(max_prio_b)
    max_fee = rlp_decode_uint(max_fee_b)
    gas_limit = rlp_decode_uint(gas_limit_b)
    value = rlp_decode_uint(value_b)
    y_parity = rlp_decode_uint(y_parity_b)
    r = rlp_decode_uint(r_b)
    s = rlp_decode_uint(s_b)

    if y_parity not in (0, 1):
        raise ValueError(f"Invalid EIP-1559 y_parity: {y_parity}")
    if not (1 <= r < N):
        raise ValueError("Transaction signature r out of range")
    if not (1 <= s <= N // 2):
        raise ValueError("Transaction signature s out of EIP-2 low-S range")

    if len(to_b) == 20:
        to_addr = to_checksum_address(to_b)
    elif len(to_b) == 0:
        to_addr = ""
    else:
        raise ValueError(f"Invalid 'to' length in EIP-1559 transaction: {len(to_b)}")

    access_list: list[dict[str, Any]] = []
    for entry in access_list_raw:
        if not isinstance(entry, list) or len(entry) != 2:
            raise ValueError("Malformed accessList entry in EIP-1559 transaction")
        addr_b, keys_b = entry
        if not isinstance(addr_b, bytes) or len(addr_b) != 20 or not isinstance(keys_b, list):
            raise ValueError("Malformed accessList entry fields")
        formatted_keys: list[str] = []
        for kb in keys_b:
            if not isinstance(kb, bytes) or len(kb) != 32:
                raise ValueError("Malformed accessList storageKey")
            formatted_keys.append("0x" + kb.hex())
        access_list.append(
            {"address": to_checksum_address(addr_b), "storageKeys": formatted_keys}
        )

    unsigned_payload = b"\x02" + rlp_encode(decoded[:9])
    sighash = keccak256(unsigned_payload)
    sender = ecrecover(sighash, r, s, y_parity)

    return {
        "tx_type": "eip1559",
        "tx_hash": "0x" + keccak256(raw_bytes).hex(),
        "from": sender,
        "to": to_addr,
        "chain_id": chain_id,
        "nonce": nonce,
        "max_priority_fee_per_gas": max_prio,
        "max_fee_per_gas": max_fee,
        "gas_limit": gas_limit,
        "value": value,
        "data": "0x" + data_b.hex(),
        "access_list": access_list,
        "v": y_parity,
        "r": "0x" + r.to_bytes(32, "big").hex(),
        "s": "0x" + s.to_bytes(32, "big").hex(),
    }
