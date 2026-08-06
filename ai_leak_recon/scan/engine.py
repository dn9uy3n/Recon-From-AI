from __future__ import annotations
import hashlib
import logging
import re
import uuid
from pathlib import Path
from typing import Iterator
import yaml
from ..core.models import Document, Finding, Severity, Ownership
from .entropy import shannon_entropy, entropy_ok, is_probably_uuid, is_probably_git_sha
from .redact import redact, hash_secret, extract_context
from .validators import run_validator

log = logging.getLogger(__name__)

RULES_DIR = Path(__file__).parent.parent / "rules"

# Denylist patterns — known-false-positive strings
GLOBAL_DENYLIST = re.compile(
    r'(?:EXAMPLE|changeme|your[_\-]?api[_\-]?key|placeholder|dummy|'
    r'xxxx+|0000+|1111+|2222+|3333+|TODO|FIXME|<[^>]+>|\$\{[^}]+\}|'
    r'sk-xxxx|AKIA[A-Z0-9]{16}EXAMPLE|REPLACE|INSERT|CHANGE_ME|'
    r'\{\{[^}]+\}\}|'                              # {{TEMPLATE_VAR}} / Jinja/Mustache templates
    r'process\.env\.|os\.environ|getenv\(|'        # env var references, not values
    r'^(?:test|demo|fake|sample|mock)[_\-]|'       # test_/demo_/fake_ prefix at start of value
    r'(?:abcd|1234|dead|beef){2,})',               # low-entropy repeating hex patterns
    re.I,
)


def _load_rules() -> list[dict]:
    rules = []
    for yaml_file in sorted(RULES_DIR.glob("*.yaml")):
        try:
            data = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
            if data and "rules" in data:
                rules.extend(data["rules"])
        except Exception:
            pass
    return rules


_COMPILED: dict[str, re.Pattern] = {}


def _compile(rule: dict) -> re.Pattern | None:
    rid = rule.get("id", "")
    if rid not in _COMPILED:
        try:
            _COMPILED[rid] = re.compile(rule["regex"], re.MULTILINE | re.DOTALL)
        except re.error:
            return None
    return _COMPILED.get(rid)


def scan_document(doc: Document, rules: list[dict] | None = None) -> Iterator[Finding]:
    """Scan a Document, yield Findings."""
    if rules is None:
        rules = _load_rules()

    log.debug("Scan  %s  (%d chars)", doc.url, len(doc.text) if doc.text else 0)

    text = doc.text
    if not text:
        return

    # Preprocessing: restore escaped PEM newlines
    from ..decode.cascade import preprocess_text
    text = preprocess_text(text)

    # Also scan cascade-decoded variants
    from ..decode.cascade import cascade_decode
    texts_to_scan = [text] + cascade_decode(text)[:5]

    seen_hashes: set[str] = set()

    for rule in rules:
        if not rule.get("regex"):
            continue
        pattern = _compile(rule)
        if not pattern:
            continue

        for scan_text in texts_to_scan:
            for m in pattern.finditer(scan_text):
                # Prefer capture group 1 if present
                value = m.group(1) if m.lastindex and m.lastindex >= 1 else m.group(0)
                value = value.strip()
                if not value or len(value) < 6:
                    continue

                # Global denylist
                if GLOBAL_DENYLIST.search(value):
                    continue

                # Rule-specific denylist
                skip = False
                for deny_pattern in rule.get("denylist_patterns", []):
                    if re.search(deny_pattern, value, re.I):
                        skip = True
                        break
                if skip:
                    continue

                # UUID / git SHA filter
                if is_probably_uuid(value) or is_probably_git_sha(value):
                    continue

                # Entropy check (Tier 2)
                charset = rule.get("charset", "printable")
                min_entropy = float(rule.get("entropy_min", 0.0))
                if min_entropy > 0 and not entropy_ok(value, charset, min_entropy):
                    continue

                # Dedupe by hash within this document
                secret_hash = hash_secret(value)
                dedup_key = f"{rule['id']}:{secret_hash}"
                if dedup_key in seen_hashes:
                    continue
                seen_hashes.add(dedup_key)

                # Validator (Tier 3)
                validator_name = rule.get("validator")
                validator_result = {"passed": True, "details": "", "metadata": {}}
                checksum_ok = None
                if validator_name:
                    validator_result = run_validator(validator_name, value)
                    if validator_name in ("github_crc32", "aws_account", "stripe"):
                        checksum_ok = validator_result.get("passed", True)

                # Confidence score
                ctx_keywords = rule.get("context_keywords", [])
                ctx_boost = sum(1 for kw in ctx_keywords if kw.lower() in scan_text.lower())
                entropy_val = shannon_entropy(value)
                # Validator score: full credit if ran+passed, zero if ran+failed,
                # partial credit (0.15) when no validator exists — prevents unvalidated
                # rules from inflating confidence to near-maximum.
                if validator_name:
                    validator_score = 0.4 if validator_result.get("passed") else 0.0
                else:
                    validator_score = 0.15
                confidence = min(1.0, (
                    validator_score +
                    0.2 * min(1.0, entropy_val / 5.0) +
                    0.2 * min(1.0, ctx_boost / 3.0) +
                    0.2 * (0.0 if checksum_ok is False else 0.5 if checksum_ok is None else 1.0)
                ))

                # Line number
                line_no = scan_text.count("\n", 0, m.start()) + 1

                severity_str = rule.get("severity", "medium")
                # Override severity from validator metadata
                sev_override = validator_result.get("metadata", {}).get("severity_override")
                if sev_override:
                    severity_str = sev_override

                # public_by_design → demote to info
                if rule.get("public_by_design"):
                    severity_str = "info"

                try:
                    severity = Severity(severity_str)
                except ValueError:
                    severity = Severity.MEDIUM

                finding = Finding(
                    id=str(uuid.uuid4())[:16],
                    rule_id=rule["id"],
                    label=rule.get("label", rule["id"]),
                    severity=severity,
                    ownership=Ownership.UNKNOWN,
                    match_redacted=redact(value),
                    secret_hash=secret_hash,
                    context_redacted=extract_context(scan_text, m.start(), m.end()),
                    entropy=round(entropy_val, 3),
                    charset=charset,
                    validator_passed=bool(validator_result.get("passed", True)),
                    checksum_ok=checksum_ok,
                    confidence=round(confidence, 3),
                    line_no=line_no,
                    source_urls=[doc.url],
                )
                log.info(
                    "Found  [%s] %s  @ %s",
                    finding.severity.value.upper(), finding.label, doc.url,
                )
                yield finding
