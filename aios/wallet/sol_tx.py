from __future__ import annotations

import base64
import struct
from dataclasses import dataclass
from typing import Any, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aios.wallet import sol

SYSTEM_PROGRAM_ID: bytes = b"\x00" * 32
SYSTEM_PROGRAM_ADDRESS: str = sol.b58encode(SYSTEM_PROGRAM_ID)


def encode_compact_u16(n: int) -> bytes:
    """Encode a non-negative integer (0..65535) using Solana compact-u16 wire format."""
    if isinstance(n, bool) or not isinstance(n, int):
        raise TypeError("compact-u16 value must be an int")
    if n < 0 or n > 0xFFFF:
        raise ValueError(f"compact-u16 value out of range [0, 65535]: {n}")
    out = bytearray()
    rem = n
    while True:
        elem = rem & 0x7F
        rem >>= 7
        if rem == 0:
            out.append(elem)
            break
        out.append(elem | 0x80)
    return bytes(out)


def decode_compact_u16(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode Solana compact-u16 from data[offset:], returning (value, next_offset)."""
    val = 0
    shift = 0
    pos = offset
    for byte_idx in range(3):
        if pos >= len(data):
            raise ValueError("Truncated compact-u16")
        b = data[pos]
        pos += 1
        if byte_idx == 2 and (b & 0xFC) != 0:
            raise ValueError("compact-u16 overflow (> 16 bits)")
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    raise ValueError("Malformed compact-u16")


@dataclass(frozen=True)
class SolAccountMeta:
    pubkey: bytes
    is_signer: bool
    is_writable: bool


@dataclass(frozen=True)
class SolInstruction:
    program_id: bytes
    accounts: tuple[SolAccountMeta, ...]
    data: bytes


def build_system_transfer_ix(
    from_pubkey: bytes,
    to_pubkey: bytes,
    lamports: int,
) -> SolInstruction:
    """Build a SystemProgram Transfer instruction (index=2 u32-LE + lamports u64-LE)."""
    if len(from_pubkey) != 32:
        raise ValueError(f"from_pubkey must be 32 bytes, got {len(from_pubkey)}")
    if len(to_pubkey) != 32:
        raise ValueError(f"to_pubkey must be 32 bytes, got {len(to_pubkey)}")
    if isinstance(lamports, bool) or not isinstance(lamports, int) or lamports < 0 or lamports >= (1 << 64):
        raise ValueError(f"lamports must be u64 [0, 2^64-1], got {lamports}")

    data = struct.pack("<IQ", 2, lamports)
    return SolInstruction(
        program_id=SYSTEM_PROGRAM_ID,
        accounts=(
            SolAccountMeta(pubkey=bytes(from_pubkey), is_signer=True, is_writable=True),
            SolAccountMeta(pubkey=bytes(to_pubkey), is_signer=False, is_writable=True),
        ),
        data=data,
    )


def _compile_account_keys(
    fee_payer: bytes,
    instructions: Sequence[SolInstruction],
) -> tuple[list[bytes], dict[bytes, int], int, int, int]:
    """Order account keys per Solana spec: signer+rw, signer+ro, non-signer+rw, non-signer+ro."""
    if len(fee_payer) != 32:
        raise ValueError(f"fee_payer must be 32 bytes, got {len(fee_payer)}")

    meta_map: dict[bytes, tuple[bool, bool]] = {fee_payer: (True, True)}
    order_hint: list[bytes] = [fee_payer]

    def _add(pk: bytes, is_signer: bool, is_writable: bool) -> None:
        if len(pk) != 32:
            raise ValueError(f"Pubkey must be 32 bytes, got {len(pk)}")
        if pk not in meta_map:
            meta_map[pk] = (is_signer, is_writable)
            order_hint.append(pk)
        else:
            prev_s, prev_w = meta_map[pk]
            meta_map[pk] = (prev_s or is_signer, prev_w or is_writable)

    for ix in instructions:
        for acct in ix.accounts:
            _add(acct.pubkey, acct.is_signer, acct.is_writable)
        _add(ix.program_id, False, False)

    signer_rw: list[bytes] = []
    signer_ro: list[bytes] = []
    nonsigner_rw: list[bytes] = []
    nonsigner_ro: list[bytes] = []

    for pk in order_hint:
        is_s, is_w = meta_map[pk]
        if is_s and is_w:
            signer_rw.append(pk)
        elif is_s and not is_w:
            signer_ro.append(pk)
        elif not is_s and is_w:
            nonsigner_rw.append(pk)
        else:
            nonsigner_ro.append(pk)

    ordered = signer_rw + signer_ro + nonsigner_rw + nonsigner_ro
    index_map = {pk: idx for idx, pk in enumerate(ordered)}
    num_required_signatures = len(signer_rw) + len(signer_ro)
    num_readonly_signed = len(signer_ro)
    num_readonly_unsigned = len(nonsigner_ro)
    return ordered, index_map, num_required_signatures, num_readonly_signed, num_readonly_unsigned


def _encode_message_body(
    fee_payer: bytes,
    recent_blockhash: bytes,
    instructions: Sequence[SolInstruction],
) -> bytes:
    if len(recent_blockhash) != 32:
        raise ValueError(f"recent_blockhash must decode to 32 bytes, got {len(recent_blockhash)}")

    (
        account_keys,
        index_map,
        num_req_sigs,
        num_ro_signed,
        num_ro_unsigned,
    ) = _compile_account_keys(fee_payer, instructions)

    buf = bytearray()
    buf.extend(bytes([num_req_sigs, num_ro_signed, num_ro_unsigned]))
    buf.extend(encode_compact_u16(len(account_keys)))
    for pk in account_keys:
        buf.extend(pk)
    buf.extend(recent_blockhash)
    buf.extend(encode_compact_u16(len(instructions)))
    for ix in instructions:
        buf.append(index_map[ix.program_id])
        buf.extend(encode_compact_u16(len(ix.accounts)))
        for acct in ix.accounts:
            buf.append(index_map[acct.pubkey])
        buf.extend(encode_compact_u16(len(ix.data)))
        buf.extend(ix.data)
    return bytes(buf)


def compile_legacy_message(
    fee_payer: bytes,
    recent_blockhash_b58: str,
    instructions: Sequence[SolInstruction],
) -> bytes:
    """Compile a Solana Legacy Message into wire bytes."""
    blockhash = sol.b58decode(recent_blockhash_b58)
    return _encode_message_body(fee_payer, blockhash, instructions)


def compile_v0_message(
    fee_payer: bytes,
    recent_blockhash_b58: str,
    instructions: Sequence[SolInstruction],
    address_lookup_tables: Sequence[dict[str, Any]] = (),
) -> bytes:
    """Compile a Solana Versioned Message v0 (0x80 version prefix + body + ALT section)."""
    blockhash = sol.b58decode(recent_blockhash_b58)
    body = _encode_message_body(fee_payer, blockhash, instructions)
    buf = bytearray(b"\x80")
    buf.extend(body)
    buf.extend(encode_compact_u16(len(address_lookup_tables)))
    for alt in address_lookup_tables:
        acct_key_raw = alt["account_key"]
        acct_key = (
            sol.b58decode(acct_key_raw)
            if isinstance(acct_key_raw, str)
            else bytes(acct_key_raw)
        )
        if len(acct_key) != 32:
            raise ValueError("ALT account_key must be 32 bytes")
        writable_idxs = [int(i) for i in alt.get("writable_indexes", [])]
        readonly_idxs = [int(i) for i in alt.get("readonly_indexes", [])]
        buf.extend(acct_key)
        buf.extend(encode_compact_u16(len(writable_idxs)))
        buf.extend(bytes(writable_idxs))
        buf.extend(encode_compact_u16(len(readonly_idxs)))
        buf.extend(bytes(readonly_idxs))
    return bytes(buf)


def _serialize_transaction(signatures: Sequence[bytes], message_bytes: bytes) -> bytes:
    buf = bytearray()
    buf.extend(encode_compact_u16(len(signatures)))
    for sig in signatures:
        if len(sig) != 64:
            raise ValueError(f"Ed25519 signature must be 64 bytes, got {len(sig)}")
        buf.extend(sig)
    buf.extend(message_bytes)
    return bytes(buf)


def sign_sol_transaction(
    seed: bytes,
    to_address: str,
    lamports: int,
    recent_blockhash_b58: str,
    version: str = "v0",
) -> dict[str, Any]:
    """Build, compile, and sign a Solana SystemProgram.transfer transaction (v0 or legacy)."""
    if len(seed) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
    priv = Ed25519PrivateKey.from_private_bytes(bytes(seed))
    from_pubkey = priv.public_key().public_bytes_raw()
    from_address = sol.b58encode(from_pubkey)

    to_pubkey = sol.b58decode(to_address)
    if len(to_pubkey) != 32:
        raise ValueError(f"Invalid Solana recipient address '{to_address}': expected 32 bytes")

    ix = build_system_transfer_ix(from_pubkey, to_pubkey, lamports)
    norm_version = version.strip().lower()
    if norm_version == "v0":
        msg_bytes = compile_v0_message(from_pubkey, recent_blockhash_b58, [ix], [])
    elif norm_version == "legacy":
        msg_bytes = compile_legacy_message(from_pubkey, recent_blockhash_b58, [ix])
    else:
        raise ValueError(f"Unsupported Solana transaction version '{version}'. Expected 'v0' or 'legacy'.")

    signature = priv.sign(msg_bytes)
    raw_tx_bytes = _serialize_transaction([signature], msg_bytes)
    raw_tx_b64 = base64.b64encode(raw_tx_bytes).decode("ascii")
    sig_b58 = sol.b58encode(signature)

    return {
        "tx_type": f"solana-{norm_version}",
        "version": norm_version,
        "raw_tx": raw_tx_b64,
        "raw_tx_base64": raw_tx_b64,
        "tx_hash": sig_b58,
        "signature_b58": sig_b58,
        "from": from_address,
        "to": to_address,
        "lamports": lamports,
        "recent_blockhash": recent_blockhash_b58,
    }


def verify_sol_transaction(raw_tx_base64: str) -> dict[str, Any]:
    """Decode a base64 Solana wire transaction (legacy or v0) and verify all Ed25519 signatures."""
    raw = base64.b64decode(raw_tx_base64, validate=True)
    sig_count, pos = decode_compact_u16(raw, 0)
    if sig_count < 1:
        raise ValueError("Transaction contains zero signatures")

    signatures: list[bytes] = []
    for _ in range(sig_count):
        if pos + 64 > len(raw):
            raise ValueError("Truncated transaction signatures")
        signatures.append(raw[pos : pos + 64])
        pos += 64

    msg_bytes = raw[pos:]
    if not msg_bytes:
        raise ValueError("Missing transaction message payload")

    msg_pos = 0
    first_byte = msg_bytes[0]
    if first_byte & 0x80:
        msg_version = f"v{first_byte & 0x7F}"
        if msg_version != "v0":
            raise ValueError(f"Unsupported Solana message version: {msg_version}")
        msg_pos = 1
    else:
        msg_version = "legacy"

    if msg_pos + 3 > len(msg_bytes):
        raise ValueError("Truncated Solana message header")
    num_req_sigs = msg_bytes[msg_pos]
    num_ro_signed = msg_bytes[msg_pos + 1]
    num_ro_unsigned = msg_bytes[msg_pos + 2]
    msg_pos += 3

    if num_req_sigs != sig_count:
        raise ValueError(
            f"Signature count mismatch: header requires {num_req_sigs}, found {sig_count}"
        )

    num_keys, msg_pos = decode_compact_u16(msg_bytes, msg_pos)
    if num_keys < num_req_sigs:
        raise ValueError("Fewer account keys than required signatures")

    account_keys: list[bytes] = []
    for _ in range(num_keys):
        if msg_pos + 32 > len(msg_bytes):
            raise ValueError("Truncated account keys in Solana message")
        account_keys.append(msg_bytes[msg_pos : msg_pos + 32])
        msg_pos += 32

    if msg_pos + 32 > len(msg_bytes):
        raise ValueError("Truncated recent_blockhash in Solana message")
    recent_blockhash = sol.b58encode(msg_bytes[msg_pos : msg_pos + 32])
    msg_pos += 32

    num_ix, msg_pos = decode_compact_u16(msg_bytes, msg_pos)
    instructions: list[dict[str, Any]] = []
    for _ in range(num_ix):
        if msg_pos >= len(msg_bytes):
            raise ValueError("Truncated instruction program_id_index")
        prog_idx = msg_bytes[msg_pos]
        msg_pos += 1
        if prog_idx >= num_keys:
            raise ValueError("Instruction program_id_index out of bounds")
        acct_cnt, msg_pos = decode_compact_u16(msg_bytes, msg_pos)
        if msg_pos + acct_cnt > len(msg_bytes):
            raise ValueError("Truncated instruction account indexes")
        acct_idxs = list(msg_bytes[msg_pos : msg_pos + acct_cnt])
        msg_pos += acct_cnt
        data_len, msg_pos = decode_compact_u16(msg_bytes, msg_pos)
        if msg_pos + data_len > len(msg_bytes):
            raise ValueError("Truncated instruction data")
        ix_data = msg_bytes[msg_pos : msg_pos + data_len]
        msg_pos += data_len

        parsed_transfer: dict[str, Any] | None = None
        if account_keys[prog_idx] == SYSTEM_PROGRAM_ID and len(ix_data) == 12 and len(acct_idxs) >= 2:
            ix_type, lamports = struct.unpack("<IQ", ix_data)
            if ix_type == 2:
                parsed_transfer = {
                    "type": "system_transfer",
                    "from": sol.b58encode(account_keys[acct_idxs[0]]),
                    "to": sol.b58encode(account_keys[acct_idxs[1]]),
                    "lamports": lamports,
                }

        instructions.append(
            {
                "program_id": sol.b58encode(account_keys[prog_idx]),
                "accounts": [sol.b58encode(account_keys[i]) for i in acct_idxs if i < num_keys],
                "data_hex": "0x" + ix_data.hex(),
                "parsed": parsed_transfer,
            }
        )

    if msg_version == "v0":
        alt_count, msg_pos = decode_compact_u16(msg_bytes, msg_pos)
        for _ in range(alt_count):
            if msg_pos + 32 > len(msg_bytes):
                raise ValueError("Truncated ALT account key")
            msg_pos += 32
            w_len, msg_pos = decode_compact_u16(msg_bytes, msg_pos)
            msg_pos += w_len
            r_len, msg_pos = decode_compact_u16(msg_bytes, msg_pos)
            msg_pos += r_len
            if msg_pos > len(msg_bytes):
                raise ValueError("Truncated ALT index list")

    if msg_pos != len(msg_bytes):
        raise ValueError("Trailing unread bytes in Solana transaction message")

    signers: list[str] = []
    for idx in range(num_req_sigs):
        pk_bytes = account_keys[idx]
        sig_bytes = signatures[idx]
        try:
            Ed25519PublicKey.from_public_bytes(pk_bytes).verify(sig_bytes, msg_bytes)
        except InvalidSignature as exc:
            raise ValueError(f"Invalid Ed25519 signature for signer index {idx}") from exc
        signers.append(sol.b58encode(pk_bytes))

    return {
        "valid": True,
        "version": msg_version,
        "signers": signers,
        "signature_b58": sol.b58encode(signatures[0]),
        "account_keys": [sol.b58encode(k) for k in account_keys],
        "num_required_signatures": num_req_sigs,
        "num_readonly_signed": num_ro_signed,
        "num_readonly_unsigned": num_ro_unsigned,
        "recent_blockhash": recent_blockhash,
        "instructions": instructions,
    }
