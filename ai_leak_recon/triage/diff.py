from __future__ import annotations
from ..core.models import Finding, FindingState
from ..core.state import StateDB


def compute_diff(
    current_findings: list[Finding],
    db: StateDB,
    run_id: str,
) -> dict:
    """Compare current run findings against previous runs."""
    current_hashes = {f.secret_hash for f in current_findings}

    new_findings = []
    existing_findings = []

    for f in current_findings:
        is_new = db.upsert_finding(f, run_id)
        if is_new:
            new_findings.append(f)
        else:
            existing_findings.append(f)

    prev_findings = db.get_findings_prev_run(run_id)
    resolved = [f for f in prev_findings if f.secret_hash not in current_hashes]

    return {
        "new": new_findings,
        "existing": existing_findings,
        "resolved": resolved,
        "total_active": len(current_findings),
    }
