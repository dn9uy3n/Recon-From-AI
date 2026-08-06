from __future__ import annotations
import base64
import json
from datetime import datetime, timezone


def _decode_part(part: str) -> dict:
    padding = 4 - len(part) % 4
    if padding != 4:
        part += "=" * padding
    decoded = base64.urlsafe_b64decode(part)
    return json.loads(decoded)


def validate_jwt(token: str) -> dict:
    """Parse JWT header+payload, extract expiry and role."""
    parts = token.split(".")
    if len(parts) != 3:
        return {"passed": False, "details": "not 3 parts", "metadata": {}}
    try:
        header = _decode_part(parts[0])
        payload = _decode_part(parts[1])
    except Exception as e:
        return {"passed": False, "details": f"decode error: {e}", "metadata": {}}

    now = datetime.now(timezone.utc).timestamp()
    exp = payload.get("exp")
    iat = payload.get("iat")
    role = payload.get("role", payload.get("scope", ""))
    iss = payload.get("iss", "")

    is_expired = (exp is not None and exp < now)
    is_supabase_service_role = (role == "service_role")

    metadata = {
        "alg": header.get("alg", ""),
        "role": role,
        "iss": iss,
        "exp": exp,
        "expired": is_expired,
        "is_supabase_service_role": is_supabase_service_role,
    }

    details = []
    if is_expired:
        details.append(f"EXPIRED at {datetime.fromtimestamp(exp, tz=timezone.utc).isoformat()}")
    else:
        details.append("active" if exp else "no expiry")
    if is_supabase_service_role:
        details.append("⚠️ Supabase service_role — bypasses RLS")

    return {
        "passed": True,
        "details": "; ".join(details),
        "metadata": metadata,
    }
