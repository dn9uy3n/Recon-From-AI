from __future__ import annotations
from datetime import datetime, timezone
from typing import Optional
from ..core.models import Finding


def enrich_blast_radius(
    finding: Finding,
    wayback_first_seen: Optional[datetime] = None,
    in_common_crawl: bool = False,
    archived_copies: int = 0,
) -> Finding:
    """Enrich finding with blast radius metadata."""
    finding.in_common_crawl = in_common_crawl
    finding.archived_copies = archived_copies

    if wayback_first_seen:
        finding.first_seen_public = wayback_first_seen
        now = datetime.now(timezone.utc)
        if wayback_first_seen.tzinfo:
            delta = now - wayback_first_seen
        else:
            delta = now - wayback_first_seen.replace(tzinfo=timezone.utc)
        finding.exposure_days = delta.days

    return finding
