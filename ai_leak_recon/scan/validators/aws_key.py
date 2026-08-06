from __future__ import annotations
import base64
import struct

BASE32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _base32_decode_custom(s: str) -> int:
    """Decode base32 encoded number."""
    n = 0
    for c in s.upper():
        if c not in BASE32_ALPHA:
            raise ValueError(f"Invalid base32 char: {c}")
        n = n * 32 + BASE32_ALPHA.index(c)
    return n


def validate_aws_key(access_key: str) -> dict:
    """
    AWS Access Key ID format: AKIAXXXXXXXXXXXXXXXXXXXX (20 chars)
    Chars 5-12 (0-indexed 4-12, 8 chars) encode the AWS account ID.
    Type prefix: AKIA=long-term, ASIA=session, AGPA=group, AIDA=IAM, AROA=role

    Encoding: account_id is masked/encoded in a specific way.
    We extract it as an indicator — not a full validator but a useful signal.
    """
    import re
    m = re.fullmatch(r'(A(?:KIA|SIA|GPA|IDA|ROA))([0-9A-Z]{16})', access_key)
    if not m:
        return {"passed": False, "details": "format mismatch", "metadata": {}}

    prefix = m.group(1)
    payload = m.group(2)

    # Extract account hint from chars 4-12 (base32 subset)
    # Note: AWS doesn't fully document this, but the first 8 chars after prefix
    # encode account ID in masked form
    account_hint = None
    try:
        # Characters 0-7 of payload (chars 5-12 of full key) encode partial account ID
        encoded = payload[:8]
        # Trim padding char if present
        trimmed = encoded.rstrip("=").upper()
        n = _base32_decode_custom(trimmed)
        # Mask: the actual account-id is XOR'd with a constant
        # This is an approximation — exact algorithm is undocumented
        account_hint = n & 0xFFFFFFFF
    except Exception:
        pass

    key_type = {
        "AKIA": "long-term-iam",
        "ASIA": "sts-session",
        "AGPA": "group",
        "AIDA": "iam-user",
        "AROA": "iam-role",
    }.get(prefix, "unknown")

    return {
        "passed": True,  # format is valid
        "details": f"Valid {key_type} key format",
        "metadata": {
            "key_type": key_type,
            "account_hint": hex(account_hint) if account_hint else None,
        },
    }
