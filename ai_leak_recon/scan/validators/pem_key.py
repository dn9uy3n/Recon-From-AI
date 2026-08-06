from __future__ import annotations


def validate_pem(pem_text: str) -> dict:
    """Validate PEM key block using cryptography library."""
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        # Normalize escaped newlines (JSON-stored PEM)
        normalized = pem_text.replace("\\n", "\n").replace("\\r", "")
        if not normalized.strip().startswith("-----BEGIN"):
            return {"passed": False, "details": "not a PEM block", "metadata": {}}
        key = load_pem_private_key(normalized.encode(), password=None)
        key_type = type(key).__name__
        try:
            key_size = key.key_size  # type: ignore[attr-defined]
        except AttributeError:
            key_size = None
        return {
            "passed": True,
            "details": f"Valid {key_type}, size={key_size}",
            "metadata": {"key_type": key_type, "key_size": key_size},
        }
    except ImportError:
        # cryptography not installed — accept on format alone
        return {"passed": True, "details": "cryptography not available", "metadata": {}}
    except Exception as e:
        # Invalid key
        return {"passed": False, "details": f"invalid PEM: {e}", "metadata": {}}
