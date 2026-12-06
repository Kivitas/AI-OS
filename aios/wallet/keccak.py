from __future__ import annotations

from typing import Union

_MASK64 = (1 << 64) - 1

# 24 Keccak-f[1600] round constants
_RC: tuple[int, ...] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

# Rotation offsets indexed by lane x + 5 * y
_ROT: tuple[int, ...] = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)

# Pi permutation target index: B[pi_idx] = rotl(A[i], _ROT[i])
# (x, y) -> (y, (2*x + 3*y) % 5)
_PI: tuple[int, ...] = tuple(
    y + 5 * ((2 * x + 3 * y) % 5)
    for y in range(5)
    for x in range(5)
)


def _rotl64(x: int, n: int) -> int:
    if n == 0:
        return x
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    """In-place Keccak-f[1600] 24-round permutation over 25 64-bit lanes."""
    for rc in _RC:
        # Theta
        c0 = state[0] ^ state[5] ^ state[10] ^ state[15] ^ state[20]
        c1 = state[1] ^ state[6] ^ state[11] ^ state[16] ^ state[21]
        c2 = state[2] ^ state[7] ^ state[12] ^ state[17] ^ state[22]
        c3 = state[3] ^ state[8] ^ state[13] ^ state[18] ^ state[23]
        c4 = state[4] ^ state[9] ^ state[14] ^ state[19] ^ state[24]

        d0 = c4 ^ _rotl64(c1, 1)
        d1 = c0 ^ _rotl64(c2, 1)
        d2 = c1 ^ _rotl64(c3, 1)
        d3 = c2 ^ _rotl64(c4, 1)
        d4 = c3 ^ _rotl64(c0, 1)

        state[0] ^= d0
        state[5] ^= d0
        state[10] ^= d0
        state[15] ^= d0
        state[20] ^= d0
        state[1] ^= d1
        state[6] ^= d1
        state[11] ^= d1
        state[16] ^= d1
        state[21] ^= d1
        state[2] ^= d2
        state[7] ^= d2
        state[12] ^= d2
        state[17] ^= d2
        state[22] ^= d2
        state[3] ^= d3
        state[8] ^= d3
        state[13] ^= d3
        state[18] ^= d3
        state[23] ^= d3
        state[4] ^= d4
        state[9] ^= d4
        state[14] ^= d4
        state[19] ^= d4
        state[24] ^= d4

        # Rho + Pi
        b = [0] * 25
        for i in range(25):
            b[_PI[i]] = _rotl64(state[i], _ROT[i])

        # Chi
        for row in range(0, 25, 5):
            b0 = b[row]
            b1 = b[row + 1]
            b2 = b[row + 2]
            b3 = b[row + 3]
            b4 = b[row + 4]
            state[row] = b0 ^ ((~b1 & _MASK64) & b2)
            state[row + 1] = b1 ^ ((~b2 & _MASK64) & b3)
            state[row + 2] = b2 ^ ((~b3 & _MASK64) & b4)
            state[row + 3] = b3 ^ ((~b4 & _MASK64) & b0)
            state[row + 4] = b4 ^ ((~b0 & _MASK64) & b1)

        # Iota
        state[0] ^= rc


def keccak256(data: Union[bytes, bytearray, memoryview]) -> bytes:
    """Compute Ethereum Keccak-256 (domain separator 0x01, rate=136 bytes)."""
    raw = bytes(data)
    rate = 136  # 1088 bits = 17 lanes * 8 bytes

    # Pad with 0x01 ... 0x80 (multi-rate pad10*1)
    rem = len(raw) % rate
    pad_len = rate - rem
    if pad_len == 1:
        padded = raw + b"\x81"
    else:
        padded = raw + b"\x01" + (b"\x00" * (pad_len - 2)) + b"\x80"

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane_idx in range(17):
            start = lane_idx * 8
            state[lane_idx] ^= int.from_bytes(block[start : start + 8], "little")
        _keccak_f1600(state)

    # Squeeze 32 bytes (4 lanes)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


def keccak256_hex(
    data: Union[bytes, bytearray, memoryview],
    prefix: bool = False,
) -> str:
    """Compute Keccak-256 and return lowercase hex string."""
    digest_hex = keccak256(data).hex()
    return f"0x{digest_hex}" if prefix else digest_hex
