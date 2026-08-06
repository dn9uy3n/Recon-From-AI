import re

def validate_stripe(key: str) -> dict:
    """Validate Stripe key format and type."""
    m = re.match(r'^(sk|rk|pk)_(live|test)_([0-9a-zA-Z]{24,})$', key)
    if not m:
        return {"passed": False, "details": "format mismatch", "metadata": {}}
    kind, env, _ = m.groups()
    severity = "critical" if (kind == "sk" and env == "live") else "medium"
    return {
        "passed": True,
        "details": f"Stripe {kind}_{env} key",
        "metadata": {"kind": kind, "env": env, "severity_hint": severity},
    }
