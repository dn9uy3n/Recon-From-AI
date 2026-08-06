from __future__ import annotations
from pathlib import Path
from ..core.models import Report


def write_report(report: Report, output_dir: Path, formats: list[str]) -> dict[str, Path]:
    """Write report in specified formats. Returns {format: path} mapping."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written = {}

    if "md" in formats:
        from .md import render_md
        p = output_dir / "report.md"
        p.write_text(render_md(report), encoding="utf-8")
        written["md"] = p

    if "json" in formats:
        from .json_report import render_json
        p = output_dir / "report.json"
        p.write_text(render_json(report), encoding="utf-8")
        written["json"] = p

    if "jsonl" in formats:
        from .json_report import render_jsonl
        p = output_dir / "findings.jsonl"
        p.write_text(render_jsonl(report.findings), encoding="utf-8")
        written["jsonl"] = p

    if "html" in formats:
        from .html import render_html
        p = output_dir / "report.html"
        p.write_text(render_html(report), encoding="utf-8")
        written["html"] = p

    if "sarif" in formats:
        from .sarif import render_sarif
        p = output_dir / "findings.sarif"
        p.write_text(render_sarif(report), encoding="utf-8")
        written["sarif"] = p

    return written
