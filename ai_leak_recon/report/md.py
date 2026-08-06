from __future__ import annotations
from datetime import datetime
from ..core.models import Report, Finding, Severity, Coverage


SEVERITY_EMOJI = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH:     "🟠",
    Severity.MEDIUM:   "🟡",
    Severity.LOW:      "🔵",
    Severity.INFO:     "⚪",
}


def render_md(report: Report) -> str:
    lines = []

    lines.append(f"# AI Leak Recon Report")
    lines.append(f"\n**Target:** `{report.target}`  ")
    lines.append(f"**Generated:** {report.generated_at.strftime('%Y-%m-%d %H:%M UTC')}  ")
    lines.append(f"**Run ID:** `{report.run_id}`\n")

    # Coverage banner (mandatory — no silent caps)
    if report.coverage and report.coverage.has_truncation():
        lines.append("---")
        lines.append("\n> ⚠️ **COVERAGE INCOMPLETE**")
        for ch in report.coverage.channels:
            if ch.truncated:
                lines.append(f"> • `{ch.id}`: {ch.status.value} — {ch.reason or ''}")
        lines.append(f"> Some results may be missing. Re-run with more API quota or additional channels.\n")
        lines.append("---\n")

    # Summary stats
    stats = report.stats
    by_sev = stats.findings_by_severity or {}
    lines.append("## Summary\n")
    lines.append(f"| Metric | Value |")
    lines.append(f"|---|---|")
    lines.append(f"| URLs scanned | {stats.documents} |")
    lines.append(f"| Findings | {stats.findings} |")
    lines.append(f"| 🔴 Critical | {by_sev.get('critical', 0)} |")
    lines.append(f"| 🟠 High | {by_sev.get('high', 0)} |")
    lines.append(f"| 🟡 Medium | {by_sev.get('medium', 0)} |")
    lines.append(f"| 🔵 Low | {by_sev.get('low', 0)} |")
    lines.append(f"| FP filtered | {stats.false_positives_filtered} |\n")

    if report.diff_summary:
        lines.append(f"**Diff vs previous run:** {report.diff_summary}\n")

    if not report.findings:
        lines.append("## Findings\n\n_No findings._\n")
        return "\n".join(lines)

    # Findings table
    lines.append("## Findings\n")
    lines.append("| # | Severity | Label | Source | Match | Confidence | Exposure |")
    lines.append("|---|---|---|---|---|---|---|")
    for i, f in enumerate(report.findings, 1):
        emoji = SEVERITY_EMOJI.get(f.severity, "")
        src = f.source_urls[0] if f.source_urls else ""
        exposure = f"{f.exposure_days}d" if f.exposure_days else "unknown"
        lines.append(
            f"| {i} | {emoji} {f.severity.value} | {f.label} | "
            f"[link]({src}) | `{f.match_redacted}` | {f.confidence:.2f} | {exposure} |"
        )

    # Detail sections per finding
    lines.append("\n## Finding Details\n")
    for i, f in enumerate(report.findings, 1):
        emoji = SEVERITY_EMOJI.get(f.severity, "")
        lines.append(f"### {i}. {emoji} {f.label}\n")
        lines.append(f"**Rule:** `{f.rule_id}` | **Severity:** {f.severity.value} | **Confidence:** {f.confidence:.2f}")
        lines.append(f"\n**Ownership:** {f.ownership.value}")
        if f.in_common_crawl:
            lines.append("\n> ⚠️ **In Common Crawl** — content has entered LLM training data. Key rotation is mandatory regardless of source removal.")
        if f.still_public_via_archive if hasattr(f, 'still_public_via_archive') else False:
            lines.append("\n> 📦 **Still accessible via web archive** — removing the original source is not sufficient.")
        if f.exposure_days:
            lines.append(f"\n**Exposure:** {f.exposure_days} days")
        lines.append(f"\n**Match:** `{f.match_redacted}`")
        lines.append(f"\n**Context:**\n```\n{f.context_redacted}\n```")
        if f.source_urls:
            lines.append("\n**Sources:**")
            for url in f.source_urls[:5]:
                lines.append(f"- {url}")

        # Remediation
        lines.append(f"\n**Remediation:**")
        lines.append(_remediation(f))
        lines.append("")

    return "\n".join(lines)


def _remediation(f: Finding) -> str:
    """Per-finding remediation guidance."""
    rule_id = f.rule_id
    steps = []

    # Generic steps always included
    steps.append("1. **Rotate / revoke immediately** — treat as compromised even if 'expired'.")

    if f.source_urls:
        steps.append("2. **Remove share link** — delete or disable the public share URL on the AI platform.")

    if f.in_common_crawl:
        steps.append("3. **Key is in LLM training data** — rotation is mandatory. Removal from source alone is insufficient.")
    elif f.archived_copies and f.archived_copies > 0:
        steps.append("3. **Request archive removal** — submit to [Google Search Console](https://search.google.com/search-console/remove-outdated-content), Bing Content Removal, and [Wayback Machine exclusion](https://help.archive.org/help/how-do-i-request-to-have-a-url-excluded-from-the-wayback-machine/).")

    steps.append("4. **Audit access logs** — review API logs for the compromised key during its exposure window.")

    # Provider-specific rotation links
    if rule_id.startswith("llm_001") or "openai" in rule_id:
        steps.append("5. **OpenAI:** [Revoke at platform.openai.com/api-keys](https://platform.openai.com/api-keys)")
    elif rule_id.startswith("llm_002") or "anthropic" in rule_id:
        steps.append("5. **Anthropic:** [Revoke at console.anthropic.com/settings/keys](https://console.anthropic.com/settings/keys)")
    elif rule_id.startswith("aws_"):
        steps.append("5. **AWS:** `aws iam update-access-key --access-key-id <KEY> --status Inactive`")
    elif rule_id.startswith("gcp_"):
        steps.append("5. **GCP:** Disable SA key in [IAM Console](https://console.cloud.google.com/iam-admin/serviceaccounts)")
    elif rule_id.startswith("ci_001") or "github" in rule_id:
        steps.append("5. **GitHub:** [Revoke at github.com/settings/tokens](https://github.com/settings/tokens)")
    elif rule_id.startswith("saas_007") or "stripe" in rule_id:
        steps.append("5. **Stripe:** [Roll key at dashboard.stripe.com/apikeys](https://dashboard.stripe.com/apikeys)")

    return "\n".join(steps)
