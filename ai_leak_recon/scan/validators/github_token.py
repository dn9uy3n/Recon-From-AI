from __future__ import annotations
import binascii
import struct

BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

def _base62_decode(s: str) -> int:
    n = 0
    for c in s:
        n = n * 62 + BASE62.index(c)
    return n

def _base62_encode(n: int, length: int = 6) -> str:
    chars = []
    for _ in range(length):
        chars.append(BASE62[n % 62])
        n //= 62
    return "".join(reversed(chars))


def validate_github_token(token: str) -> dict:
    """
    GitHub token format: prefix_payload_checksum
    prefix: ghp_, ghs_, gho_, ghu_, ghr_  (5 chars)
    payload: variable length base62
    checksum: last 6 chars are CRC32 of (prefix + payload) encoded as base62

    For tokens like: ghp_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
    Total after prefix: 36+ base62 chars
    Last 6 = checksum
    """
    import re
    m = re.fullmatch(r'(gh[pousr]_)([A-Za-z0-9]{30,})', token)
    if not m:
        return {"passed": False, "details": "format mismatch", "metadata": {}}

    prefix, rest = m.group(1), m.group(2)
    if len(rest) < 6:
        return {"passed": False, "details": "too short", "metadata": {}}

    payload = rest[:-6]
    checksum_str = rest[-6:]

    # CRC32 of prefix+payload bytes
    data = (prefix + payload).encode("ascii")
    expected_crc = binascii.crc32(data) & 0xFFFFFFFF

    # Decode checksum from base62
    try:
        actual_crc = _base62_decode(checksum_str)
    except (ValueError, IndexError):
        return {"passed": False, "details": "invalid checksum chars", "metadata": {}}

    passed = (expected_crc == actual_crc)
    return {
        "passed": passed,
        "details": f"CRC32 {'match' if passed else 'MISMATCH'}: expected {expected_crc:08x}, got {actual_crc:08x}",
        "metadata": {"prefix": prefix},
    }
