"""Test redaction never leaks full secrets."""
import pytest
from ai_leak_recon.scan.redact import redact, hash_secret, extract_context


def test_redact_long_secret():
    secret = "sk-proj-abcdefghijklmnopqrstuvwxyz123456789ABCDEF"
    r = redact(secret)
    assert secret not in r
    assert "…" in r
    assert r.startswith("sk-p")


def test_redact_short_secret():
    secret = "abc123"
    r = redact(secret)
    # Short secret — still redacted
    assert "redacted" in r.lower() or "…" in r


def test_hash_is_stable():
    h1 = hash_secret("sk-proj-test")
    h2 = hash_secret("sk-proj-test")
    assert h1 == h2


def test_hash_different_secrets():
    h1 = hash_secret("key1")
    h2 = hash_secret("key2")
    assert h1 != h2


def test_context_redacts_secret():
    text = "before the sk-proj-SECRETKEYHERE123456 is the key after"
    ctx = extract_context(text, 11, 37)
    assert "SECRETKEYHERE123456" not in ctx


def test_context_window():
    text = "a" * 200 + "SECRET" + "b" * 200
    ctx = extract_context(text, 200, 206, window=60)
    assert len(ctx) < 200  # windowed, not full text
