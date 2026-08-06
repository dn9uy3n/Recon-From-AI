from __future__ import annotations
import json
from ..core.models import Report, Finding, Severity

SARIF_SEVERITY_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH:     "error",
    Severity.MEDIUM:   "warning",
    Severity.LOW:      "note",
    Severity.INFO:     "none",
}


def render_sarif(report: Report) -> str:
    rules = {}
    results = []

    for f in report.findings:
        rule_id = f.rule_id
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.label,
                "shortDescription": {"text": f.label},
                "fullDescription": {"text": f"{f.label} — {f.severity.value}"},
                "defaultConfiguration": {
                    "level": SARIF_SEVERITY_MAP.get(f.severity, "warning")
                },
                "properties": {"tags": ["security", "secret-detection"]},
            }

        # Construct a location (best effort — no file/line for web findings)
        locations = []
        for src_url in f.source_urls[:1]:
            locations.append({
                "physicalLocation": {
                    "artifactLocation": {"uri": src_url, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": f.line_no or 1},
                }
            })

        results.append({
            "ruleId": rule_id,
            "level": SARIF_SEVERITY_MAP.get(f.severity, "warning"),
            "message": {
                "text": f"{f.label}: `{f.match_redacted}` — confidence {f.confidence:.2f}"
            },
            "locations": locations or [{"physicalLocation": {"artifactLocation": {"uri": "unknown"}}}],
            "properties": {
                "severity": f.severity.value,
                "ownership": f.ownership.value,
                "exposure_days": f.exposure_days,
                "in_common_crawl": f.in_common_crawl,
            },
        })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ai-leak-recon",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/ai-leak-recon",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, default=str)
