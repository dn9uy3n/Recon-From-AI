from __future__ import annotations
from ..core.models import Finding, Severity, Ownership

SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 5.0,
    Severity.HIGH:     3.0,
    Severity.MEDIUM:   1.5,
    Severity.LOW:      0.5,
    Severity.INFO:     0.0,
}

def compute_priority(finding: Finding) -> float:
    """Higher = should be fixed first."""
    sev = SEVERITY_WEIGHTS.get(finding.severity, 1.0)
    conf = finding.confidence
    blast = 1.0
    if finding.in_common_crawl:
        blast = 3.0
    elif finding.archived_copies > 5:
        blast = 2.0
    elif finding.exposure_days and finding.exposure_days > 90:
        blast = 1.5
    ownership_mult = 2.0 if finding.ownership == Ownership.OWN else 1.0
    return round(sev * conf * blast * ownership_mult, 3)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=compute_priority, reverse=True)
