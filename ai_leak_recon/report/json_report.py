from __future__ import annotations
import json
from datetime import datetime
from ..core.models import Report


def render_json(report: Report) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=2, default=str)


def render_jsonl(findings_stream) -> str:
    """Stream findings as JSONL for SIEM ingestion."""
    lines = []
    for f in findings_stream:
        lines.append(json.dumps(f.model_dump(mode="json"), default=str))
    return "\n".join(lines)
