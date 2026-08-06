"""Test entropy calculations."""
from ai_leak_recon.scan.entropy import shannon_entropy, entropy_ok, is_probably_uuid, is_probably_git_sha


def test_high_entropy_secret():
    # Real-looking API key
    key = "sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890ABCDEF"
    assert shannon_entropy(key) > 4.0


def test_low_entropy_placeholder():
    # All same chars — low entropy
    assert shannon_entropy("AAAAAAAAAAAAAAAA") < 1.0
    assert shannon_entropy("xxxxxxxxxxxxxxxxxxxx") < 1.0


def test_entropy_ok_base62():
    key = "sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ12345"
    assert entropy_ok(key, "base62", 4.0) is True


def test_entropy_fail_placeholder():
    assert entropy_ok("changeme123456789012", "base62", 4.0) is False


def test_uuid_detection():
    assert is_probably_uuid("550e8400-e29b-41d4-a716-446655440000") is True
    assert is_probably_uuid("sk-proj-notauuid") is False


def test_git_sha_detection():
    assert is_probably_git_sha("da39a3ee5e6b4b0d3255bfef95601890afd80709") is True
    assert is_probably_git_sha("AKIAIOSFODNN7EXAMPLE") is False
