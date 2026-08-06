"""Test scanner finds secrets in fixture files and NOT in clean files."""
import pytest
from pathlib import Path
from ai_leak_recon.core.models import Document
from ai_leak_recon.scan.engine import scan_document, _load_rules

FIXTURES = Path(__file__).parent / "fixtures"


def make_doc(text: str, url: str = "https://example.com/test") -> Document:
    import hashlib
    return Document(
        url=url,
        text=text,
        sha256=hashlib.sha256(text.encode()).hexdigest(),
    )


@pytest.fixture(scope="module")
def rules():
    return _load_rules()


class TestCleanFile:
    def test_no_findings_in_clean_html(self, rules):
        text = (FIXTURES / "clean" / "clean_html.html").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        # Only PII (email) allowed, no secrets
        secret_findings = [f for f in findings if f.severity.value in ("critical", "high")]
        assert len(secret_findings) == 0, f"FP: {[f.label for f in secret_findings]}"


class TestOpenAIKey:
    def test_finds_openai_key(self, rules):
        text = (FIXTURES / "secrets" / "has_openai_key.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        labels = [f.label for f in findings]
        assert any("OpenAI" in l for l in labels), f"OpenAI key not found. Found: {labels}"

    def test_finding_is_redacted(self, rules):
        text = (FIXTURES / "secrets" / "has_openai_key.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        for f in findings:
            # Match redacted must not contain the full key
            assert "abcdefghijklmnopqrstuvwxyz123456789ABCDEF" not in f.match_redacted
            assert "…" in f.match_redacted or "redacted" in f.match_redacted.lower()


class TestGitHubToken:
    def test_finds_github_token(self, rules):
        text = (FIXTURES / "secrets" / "has_github_token.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        gh_findings = [f for f in findings if "GitHub" in f.label or f.rule_id.startswith("ci_001")]
        assert len(gh_findings) > 0, f"GitHub token not found. Found: {[f.label for f in findings]}"


class TestConnectionString:
    def test_finds_postgres_url(self, rules):
        text = (FIXTURES / "secrets" / "has_connection_string.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        conn_findings = [f for f in findings if "postgres" in f.label.lower() or f.severity.value == "critical"]
        assert len(conn_findings) > 0


class TestPEMKey:
    def test_finds_private_key(self, rules):
        text = (FIXTURES / "secrets" / "has_pem_key.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        pem_findings = [f for f in findings if "RSA" in f.label or "Private" in f.label or "private" in f.label.lower()]
        assert len(pem_findings) > 0


class TestSlackToken:
    def test_finds_slack_token(self, rules):
        text = (FIXTURES / "secrets" / "has_slack_token.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        slack_findings = [f for f in findings if "Slack" in f.label or "xoxb" in f.match_redacted]
        assert len(slack_findings) > 0


class TestSupabaseServiceRole:
    def test_finds_supabase_service_role(self, rules):
        text = (FIXTURES / "secrets" / "has_supabase_service_role.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        supa_findings = [f for f in findings if "supabase" in f.rule_id.lower() or "service" in f.label.lower()]
        assert len(supa_findings) > 0
        # service_role should be critical
        critical = [f for f in supa_findings if f.severity.value == "critical"]
        assert len(critical) > 0, "service_role JWT must be critical severity"


class TestEncodedSecret:
    def test_finds_base64_encoded_secret(self, rules):
        """Cascade decoder must find secret hidden in base64."""
        text = (FIXTURES / "secrets" / "has_encoded_secret.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        # Should find OpenAI key after decoding base64
        assert len(findings) > 0, "Decoder cascade failed to find base64-encoded OpenAI key"


class TestChatGPTExport:
    def test_finds_secret_in_json_export(self, rules):
        """ChatGPT conversations.json export — secret in message content."""
        text = (FIXTURES / "secrets" / "chatgpt_export.json").read_text()
        doc = make_doc(text, url="https://github.com/user/repo/blob/main/conversations.json")
        findings = list(scan_document(doc, rules))
        assert len(findings) > 0, "Secret in ChatGPT export JSON not found"


class TestRedactionSafety:
    """Critical: report must NEVER contain full secret in default mode."""

    def test_no_full_secret_in_findings(self, rules):
        text = (FIXTURES / "secrets" / "has_openai_key.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        full_key = "sk-proj-abcdefghijklmnopqrstuvwxyz123456789ABCDEF"
        for f in findings:
            assert full_key not in f.match_redacted, "CRITICAL: Full secret in match_redacted!"
            assert full_key not in f.context_redacted, "CRITICAL: Full secret in context!"

    def test_no_full_secret_in_connection_string(self, rules):
        text = (FIXTURES / "secrets" / "has_connection_string.txt").read_text()
        doc = make_doc(text)
        findings = list(scan_document(doc, rules))
        for f in findings:
            assert "supersecretpassword123" not in f.match_redacted
            assert "supersecretpassword123" not in f.context_redacted
