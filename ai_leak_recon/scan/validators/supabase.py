from __future__ import annotations


def validate_supabase_jwt(token: str) -> dict:
    """Determine if JWT is Supabase service_role (critical) vs anon (info)."""
    from .jwt_token import validate_jwt
    result = validate_jwt(token)
    if not result["passed"]:
        return result
    role = result["metadata"].get("role", "")
    if role == "service_role":
        result["details"] = "CRITICAL: Supabase service_role key — full DB access, bypasses RLS"
        result["metadata"]["severity_override"] = "critical"
    elif role == "anon":
        result["metadata"]["severity_override"] = "info"
        result["details"] = "Supabase anon key (public by design)"
    return result
