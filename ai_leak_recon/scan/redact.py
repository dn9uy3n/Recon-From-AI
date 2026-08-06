from __future__ import annotations
import hashlib
import re


def redact(value: str, keep_prefix: int = 4, keep_suffix: int = 4) -> str:
    """Keep prefix + suffix chars, redact middle."""
    if len(value) <= keep_prefix + keep_suffix + 3:
        # Too short to meaningfully show prefix+suffix
        return value[:keep_prefix] + "…[redacted]"
    return value[:keep_prefix] + "…" + value[-keep_suffix:]


def hash_secret(value: str) -> str:
    """Stable hash for deduplication — never store plaintext."""
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def extract_context(text: str, match_start: int, match_end: int, window: int = 60) -> str:
    """Extract ±window chars around match, with the match portion redacted."""
    start = max(0, match_start - window)
    end = min(len(text), match_end + window)
    ctx = text[start:match_start] + "[REDACTED]" + text[match_end:end]
    # Redact any other secret-looking strings in context
    ctx = re.sub(r'[A-Za-z0-9+/=_\-]{32,}', lambda m: redact(m.group(0)), ctx)
    return ctx
