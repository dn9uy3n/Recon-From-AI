"""Test SSRF guard blocks all private/metadata IPs."""
import pytest
from ai_leak_recon.core.ssrf import validate_url, SSRFError


@pytest.mark.parametrize("url,should_block", [
    # Must block
    ("http://169.254.169.254/latest/meta-data/", True),
    ("http://metadata.google.internal/", True),
    ("http://192.168.1.1/", True),
    ("http://10.0.0.1/", True),
    ("http://172.16.0.1/", True),
    ("http://127.0.0.1/", True),
    ("http://localhost/", True),
    ("http://[::1]/", True),
    # Must allow
    ("https://chatgpt.com/share/abc123", False),
    ("https://claude.ai/share/abc123", False),
    ("https://github.com/user/repo", False),
    ("https://archive.org/web/", False),
])
def test_ssrf_guard(url, should_block):
    if should_block:
        with pytest.raises(SSRFError):
            validate_url(url)
    else:
        # Should not raise (though DNS resolution may fail in test env)
        try:
            validate_url(url)
        except SSRFError:
            pytest.fail(f"SSRF guard incorrectly blocked: {url}")


def test_blocked_scheme():
    with pytest.raises(SSRFError):
        validate_url("ftp://example.com/file.txt")


def test_force_bypass():
    # --authorized --force should bypass SSRF guard
    url = "http://169.254.169.254/test"
    result = validate_url(url, force=True)
    assert result == url
