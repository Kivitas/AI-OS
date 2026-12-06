from __future__ import annotations

from typing import Any


def _encode_length(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([offset + length])
    len_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(len_bytes)]) + len_bytes


def rlp_encode(item: Any) -> bytes:
    """Encode an item using Recursive Length Prefix (RLP) serialization."""
    if isinstance(item, bool):
        raise TypeError("RLP does not support bool directly; pass int (0/1) or bytes")

    if isinstance(item, (bytes, bytearray, memoryview)):
        raw = bytes(item)
        if len(raw) == 1 and raw[0] < 0x80:
            return raw
        return _encode_length(len(raw), 0x80) + raw

    if isinstance(item, int):
        if item < 0:
            raise ValueError("RLP cannot encode negative integers")
        if item == 0:
            raw = b""
        else:
            raw = item.to_bytes((item.bit_length() + 7) // 8, "big")
        if len(raw) == 1 and raw[0] < 0x80:
            return raw
        return _encode_length(len(raw), 0x80) + raw

    if isinstance(item, str):
        raw = item.encode("utf-8")
        if len(raw) == 1 and raw[0] < 0x80:
            return raw
        return _encode_length(len(raw), 0x80) + raw

    if isinstance(item, (list, tuple)):
        payload = b"".join(rlp_encode(elem) for elem in item)
        return _encode_length(len(payload), 0xC0) + payload

    raise TypeError(f"Unsupported type for RLP encoding: {type(item).__name__}")


def _decode_item(buf: bytes, pos: int) -> tuple[Any, int]:
    if pos >= len(buf):
        raise ValueError("Unexpected end of RLP input")

    prefix = buf[pos]

    if prefix < 0x80:
        return buf[pos : pos + 1], pos + 1

    if prefix <= 0xB7:
        str_len = prefix - 0x80
        start = pos + 1
        end = start + str_len
        if end > len(buf):
            raise ValueError("Truncated RLP byte string")
        if str_len == 1 and buf[start] < 0x80:
            raise ValueError("Non-canonical single-byte RLP string encoding")
        return buf[start:end], end

    if prefix <= 0xBF:
        len_of_len = prefix - 0xB7
        len_start = pos + 1
        len_end = len_start + len_of_len
        if len_end > len(buf):
            raise ValueError("Truncated RLP long string length")
        if buf[len_start] == 0:
            raise ValueError("Non-canonical RLP string length with leading zero")
        str_len = int.from_bytes(buf[len_start:len_end], "big")
        if str_len < 56:
            raise ValueError("Non-canonical RLP long string prefix for short string")
        start = len_end
        end = start + str_len
        if end > len(buf):
            raise ValueError("Truncated RLP long string payload")
        return buf[start:end], end

    if prefix <= 0xF7:
        list_len = prefix - 0xC0
        start = pos + 1
        end = start + list_len
        if end > len(buf):
            raise ValueError("Truncated RLP list")
        items: list[Any] = []
        cursor = start
        while cursor < end:
            item, cursor = _decode_item(buf, cursor)
            items.append(item)
        if cursor != end:
            raise ValueError("RLP list length mismatch")
        return items, end

    len_of_len = prefix - 0xF7
    len_start = pos + 1
    len_end = len_start + len_of_len
    if len_end > len(buf):
        raise ValueError("Truncated RLP long list length")
    if buf[len_start] == 0:
        raise ValueError("Non-canonical RLP list length with leading zero")
    list_len = int.from_bytes(buf[len_start:len_end], "big")
    if list_len < 56:
        raise ValueError("Non-canonical RLP long list prefix for short list")
    start = len_end
    end = start + list_len
    if end > len(buf):
        raise ValueError("Truncated RLP long list payload")
    items = []
    cursor = start
    while cursor < end:
        item, cursor = _decode_item(buf, cursor)
        items.append(item)
    if cursor != end:
        raise ValueError("RLP long list length mismatch")
    return items, end


def rlp_decode(data: bytes | bytearray | memoryview) -> Any:
    """Decode canonical RLP bytes into bytes and nested lists."""
    buf = bytes(data)
    if not buf:
        raise ValueError("Empty RLP input")
    result, next_pos = _decode_item(buf, 0)
    if next_pos != len(buf):
        raise ValueError("Trailing bytes after top-level RLP item")
    return result


def rlp_decode_uint(raw: bytes) -> int:
    """Decode canonical RLP big-endian unsigned integer bytes."""
    if not raw:
        return 0
    if raw[0] == 0:
        raise ValueError("Non-canonical RLP integer with leading zero byte")
    return int.from_bytes(raw, "big")
