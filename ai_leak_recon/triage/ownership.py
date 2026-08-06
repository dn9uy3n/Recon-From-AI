from __future__ import annotations
from pathlib import Path
from typing import Optional
import yaml
from ..core.models import Finding, Ownership


def load_own_assets(path: Path) -> dict:
    if not path.exists():
        return {}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def attribute_ownership(finding: Finding, own_assets: dict) -> Finding:
    """Set finding.ownership based on own_assets config."""
    # Check by key prefix (partial match)
    for prefix in own_assets.get("own_key_prefixes", []):
        if finding.match_redacted.startswith(prefix[:4]):  # prefix match on redacted
            finding.ownership = Ownership.OWN
            return finding

    # Check AWS account hint from validator metadata
    aws_ids = own_assets.get("aws_account_ids", [])
    if aws_ids and finding.rule_id.startswith("aws_"):
        # Would compare account_hint from validator — approximation
        finding.ownership = Ownership.UNKNOWN
        return finding

    # Default unknown
    finding.ownership = Ownership.UNKNOWN
    return finding
