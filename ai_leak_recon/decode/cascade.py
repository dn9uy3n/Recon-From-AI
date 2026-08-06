from __future__ import annotations
import base64
import binascii
import gzip
import html
import json
import re
import urllib.parse
from typing import Iterator

MAX_DEPTH = 4
MAX_EXPAND = 20


def _try_base64(s: str) -> str | None:
    """Try base64 decode (standard and URL-safe)."""
    # Pad
    s = s.strip()
    for variant in [s, s + "=" * (-len(s) % 4)]:
        for alphabet in [base64.b64decode, base64.urlsafe_b64decode]:
            try:
                decoded = alphabet(variant)
                # Only return if result is printable-ish text
                text = decoded.decode("utf-8", errors="strict")
                if len(text) > 4 and not text.startswith("\x00"):
                    return text
            except Exception:
                pass
    return None


def _try_hex(s: str) -> str | None:
    """Try hex decode."""
    s = s.strip()
    if len(s) % 2 != 0 or not all(c in "0123456789abcdefABCDEF" for c in s):
        return None
    try:
        decoded = bytes.fromhex(s).decode("utf-8", errors="strict")
        if len(decoded) > 4:
            return decoded
    except Exception:
        pass
    return None


def _try_url_decode(s: str) -> str | None:
    """Try URL decode (up to 2 levels)."""
    d1 = urllib.parse.unquote(s)
    if d1 != s:
        d2 = urllib.parse.unquote(d1)
        return d2 if d2 != d1 else d1
    return None


def _try_json_unescape(s: str) -> str | None:
    """Try JSON string unescape — restores \\n in PEM, \\u sequences."""
    try:
        unescaped = json.loads(f'"{s}"')
        if unescaped != s:
            return unescaped
    except Exception:
        pass
    return None


def _try_html_unescape(s: str) -> str | None:
    unescaped = html.unescape(s)
    if unescaped != s:
        return unescaped
    return None


def _try_gzip(s: str) -> str | None:
    """Try base64-then-gzip decode."""
    decoded = _try_base64(s)
    if decoded is None:
        return None
    try:
        decompressed = gzip.decompress(decoded.encode("latin-1")).decode("utf-8", errors="replace")
        return decompressed
    except Exception:
        pass
    return None


def _try_data_uri(s: str) -> str | None:
    """Extract data from data: URI."""
    m = re.match(r'data:[^;]+;base64,([A-Za-z0-9+/=\s]+)', s)
    if m:
        return _try_base64(m.group(1))
    return None


DECODERS = [
    _try_json_unescape,
    _try_html_unescape,
    _try_url_decode,
    _try_base64,
    _try_hex,
    _try_gzip,
    _try_data_uri,
]


def cascade_decode(text: str) -> list[str]:
    """
    Return all unique decoded variants of text, up to MAX_DEPTH levels.
    Used to find secrets hidden in encoded blobs.
    """
    seen = {text}
    results = [text]
    frontier = [text]

    for depth in range(MAX_DEPTH):
        next_frontier = []
        for candidate in frontier:
            if len(results) >= MAX_EXPAND:
                break
            for decoder in DECODERS:
                try:
                    decoded = decoder(candidate)
                    if decoded and decoded not in seen and len(decoded) > 4:
                        seen.add(decoded)
                        results.append(decoded)
                        next_frontier.append(decoded)
                except Exception:
                    pass
        if not next_frontier:
            break
        frontier = next_frontier

    return results


def decode_json_escaped_pem(text: str) -> str:
    """
    Special case: PEM keys stored as JSON string with \\n escapes.
    {"private_key": "-----BEGIN RSA PRIVATE KEY-----\\nMIIE...\\n-----END..."}
    """
    # Find JSON-encoded PEM-like strings
    pattern = r'"(-----BEGIN[^"\\]+(?:\\n[^"\\]*)*-----END[^"]+)"'
    def restore(m: re.Match) -> str:
        return m.group(0).replace("\\n", "\n").replace("\\r", "")
    return re.sub(pattern, restore, text)


def preprocess_text(text: str) -> str:
    """Apply lightweight preprocessing before regex scan."""
    text = decode_json_escaped_pem(text)
    return text
