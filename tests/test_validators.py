"""Test individual validators."""
import pytest
from ai_leak_recon.scan.validators.luhn import validate_luhn
from ai_leak_recon.scan.validators.jwt_token import validate_jwt
from ai_leak_recon.scan.validators.stripe import validate_stripe
from ai_leak_recon.scan.validators.presigned import validate_presigned_url


class TestLuhn:
    def test_valid_visa(self):
        # Known valid Visa test number
        result = validate_luhn("4532015112830366")
        assert result["passed"] is True

    def test_invalid(self):
        result = validate_luhn("1234567890123456")
        assert result["passed"] is False


class TestJWT:
    def test_parses_valid_jwt(self):
        # Supabase-style anon JWT (from public Supabase template)
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InRlc3QiLCJyb2xlIjoiYW5vbiIsImlhdCI6MTY1MDAwMDAwMCwiZXhwIjoxOTY1NjAwMDAwfQ.fake_sig"
        result = validate_jwt(token)
        assert result["passed"] is True
        assert result["metadata"]["role"] == "anon"

    def test_service_role_flagged(self):
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.fake"
        result = validate_jwt(token)
        assert result["passed"] is True
        assert result["metadata"].get("is_supabase_service_role") is True

    def test_invalid_jwt_format(self):
        result = validate_jwt("not.a.jwt")
        # May fail decode but shouldn't crash
        assert "passed" in result


class TestStripe:
    def test_live_secret_key_is_critical(self):
        result = validate_stripe("sk_live_51HAbcDEFGHIJKLMNOPQRSTUV")
        assert result["passed"] is True
        assert result["metadata"]["severity_hint"] == "critical"

    def test_test_key_is_medium(self):
        result = validate_stripe("sk_test_abcdefghijklmnopqrstuvwx")
        assert result["passed"] is True
        assert result["metadata"]["severity_hint"] != "critical"

    def test_publishable_key(self):
        result = validate_stripe("pk_live_abcdefghijklmnopqrstuvwx")
        assert result["passed"] is True
        assert result["metadata"]["kind"] == "pk"


class TestPresignedURL:
    def test_expired_presigned(self):
        # Expired URL (2020 date, 3600s expiry)
        url = "https://mybucket.s3.us-east-1.amazonaws.com/file.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20200101T000000Z&X-Amz-Expires=3600&X-Amz-Signature=abc123"
        result = validate_presigned_url(url)
        assert result["passed"] is True
        assert result["metadata"].get("still_valid") is False

    def test_non_presigned_url(self):
        result = validate_presigned_url("https://example.com/normal")
        assert result["passed"] is True
