"""Test cascade decoder finds secrets through encoding layers."""
import base64
import json
from ai_leak_recon.decode.cascade import cascade_decode, decode_json_escaped_pem


def test_base64_single_layer():
    secret = "sk-proj-testkey123456789ABCDEFGH"
    encoded = base64.b64encode(secret.encode()).decode()
    results = cascade_decode(encoded)
    assert secret in results


def test_nested_base64():
    """Secret wrapped in 2 layers of base64."""
    secret = "sk-proj-nestedkey123456789ABCDEF"
    layer1 = base64.b64encode(secret.encode()).decode()
    layer2 = base64.b64encode(layer1.encode()).decode()
    results = cascade_decode(layer2)
    assert secret in results


def test_json_escaped_pem():
    """PEM key stored as JSON string with \\n escapes."""
    pem_text = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA2a2r\\n-----END RSA PRIVATE KEY-----"
    result = decode_json_escaped_pem(pem_text)
    assert "\\n" not in result
    assert "\n" in result


def test_url_encoded():
    import urllib.parse
    secret = "AKIA123456789EXAMPLEKEY"
    encoded = urllib.parse.quote(secret)
    results = cascade_decode(encoded)
    assert secret in results


def test_no_infinite_loop():
    """Decoder must terminate even on adversarial input."""
    # Circular encoding — should not loop forever
    text = base64.b64encode(base64.b64encode(b"normal text").decode().encode()).decode()
    results = cascade_decode(text)
    assert len(results) <= 20  # MAX_EXPAND cap
