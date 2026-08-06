from __future__ import annotations
import math
from collections import Counter

# Per-charset minimum entropy thresholds
ENTROPY_THRESHOLDS = {
    "hex":        3.0,
    "base64":     4.0,
    "base64url":  4.0,
    "base62":     4.2,
    "alnum":      3.8,
    "alnum_lower": 3.5,
    "printable":  3.2,
}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def entropy_ok(s: str, charset: str, min_entropy: float = 0.0) -> bool:
    """Check if string has sufficient entropy for its charset."""
    threshold = max(min_entropy, ENTROPY_THRESHOLDS.get(charset, 0.0))
    if threshold == 0.0:
        return True
    return shannon_entropy(s) >= threshold


def is_probably_uuid(s: str) -> bool:
    """UUIDs look random but are not secrets."""
    import re
    return bool(re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', s, re.I))


def is_probably_git_sha(s: str) -> bool:
    import re
    return bool(re.fullmatch(r'[0-9a-f]{40}', s, re.I))
