from __future__ import annotations

from typing import Any, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}


def b58encode(data: Union[bytes, bytearray, memoryview]) -> str:
    """Encode bytes using Bitcoin/Solana Base58 alphabet."""
    raw = bytes(data)
    if not raw:
        return ""

    leading_zeros = 0
    for b in raw:
        if b == 0:
            leading_zeros += 1
        else:
            break

    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])

    return ("1" * leading_zeros) + "".join(reversed(chars))


def b58decode(s: str) -> bytes:
    """Decode a Base58 string into bytes."""
    if not isinstance(s, str):
        raise TypeError(f"Base58 input must be str, got {type(s).__name__}")
    if not s:
        return b""

    leading_ones = 0
    for ch in s:
        if ch == "1":
            leading_ones += 1
        else:
            break

    num = 0
    for ch in s:
        digit = _B58_INDEX.get(ch)
        if digit is None:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + digit

    if num == 0:
        return b"\x00" * leading_ones

    decoded = num.to_bytes((num.bit_length() + 7) // 8, "big")
    return (b"\x00" * leading_ones) + decoded


def _validate_seed(seed: Union[bytes, bytearray, memoryview]) -> bytes:
    raw = bytes(seed)
    if len(raw) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(raw)}")
    return raw


def generate_keypair() -> tuple[bytes, bytes, str]:
    """Generate a Solana Ed25519 keypair.

    Returns (seed_32_bytes, pubkey_32_bytes, base58_address).
    """
    priv = Ed25519PrivateKey.generate()
    seed = priv.private_bytes_raw()
    pub = priv.public_key().public_bytes_raw()
    return seed, pub, b58encode(pub)


def seed_to_public_key(seed: bytes) -> bytes:
    """Derive 32-byte Ed25519 public key from a 32-byte seed."""
    priv = Ed25519PrivateKey.from_private_bytes(_validate_seed(seed))
    return priv.public_key().public_bytes_raw()


def seed_to_address(seed: bytes) -> str:
    """Derive Base58 Solana address from a 32-byte Ed25519 seed."""
    return b58encode(seed_to_public_key(seed))


def sign_message(seed: bytes, message: Union[bytes, str]) -> dict[str, Any]:
    """Sign an arbitrary message with Ed25519 and return Base58 + hex signatures."""
    priv = Ed25519PrivateKey.from_private_bytes(_validate_seed(seed))
    msg_bytes = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    pub = priv.public_key().public_bytes_raw()
    sig = priv.sign(msg_bytes)
    sig_b58 = b58encode(sig)
    sig_hex = "0x" + sig.hex()
    address = b58encode(pub)
    return {
        "scheme": "ed25519",
        "signer": address,
        "signature": sig_b58,
        "signature_base58": sig_b58,
        "signature_hex": sig_hex,
    }


def _decode_signature(signature: str) -> bytes:
    if signature.startswith(("0x", "0X")):
        return bytes.fromhex(signature[2:])
    try:
        decoded = b58decode(signature)
        if len(decoded) == 64:
            return decoded
    except ValueError:
        pass
    if len(signature) == 128:
        return bytes.fromhex(signature)
    raise ValueError("Invalid Ed25519 signature encoding")


def verify_message(address: str, message: Union[bytes, str], signature: str) -> bool:
    """Verify an Ed25519 signature against a Solana Base58 address."""
    try:
        pub_bytes = b58decode(address)
        if len(pub_bytes) != 32:
            return False
        sig_bytes = _decode_signature(signature)
        if len(sig_bytes) != 64:
            return False
        msg_bytes = (
            message.encode("utf-8") if isinstance(message, str) else bytes(message)
        )
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(sig_bytes, msg_bytes)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
