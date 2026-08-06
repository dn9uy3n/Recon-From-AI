from __future__ import annotations
import html as _html
import json
from ..core.models import Report, Severity

SEVERITY_COLOR = {
    "critical": "#ef4444",
    "high":     "#f97316",
    "medium":   "#eab308",
    "low":      "#3b82f6",
    "info":     "#6b7280",
}


def _he(s: object) -> str:
    return _html.escape(str(s))


def _escape_json_for_script(obj) -> str:
    """JSON safe for direct embedding in <script>...</script>.

    Replaces HTML-special chars with Unicode escapes so the browser HTML
    parser never sees </script> or <!-- inside the block.  JS decodes them
    transparently.
    """
    raw = json.dumps(obj, default=str)
    return (
        raw
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace(" ", "\\u2028")
        .replace(" ", "\\u2029")
    )


def render_html(report: Report) -> str:
    findings_json = _escape_json_for_script(
        [f.model_dump(mode="json") for f in report.findings]
    )
    stats = report.stats
    by_sev = stats.findings_by_severity or {}

    coverage_banner = ""
    if report.coverage and report.coverage.has_truncation():
        truncated = [c for c in report.coverage.channels if c.truncated]
        items = "".join(
            f"<li><code>{_he(c.id)}</code>: {_he(c.reason or c.status.value)}</li>"
            for c in truncated
        )
        coverage_banner = f"""
<div class="banner-warn">
  &#x26A0;&#xFE0F; <strong>Coverage Incomplete</strong> &mdash; {_he(len(truncated))} channel(s) truncated:
  <ul>{items}</ul>
</div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AI Leak Recon &mdash; {_he(report.target)}</title>
<style>
  :root {{ --bg:#0f172a; --fg:#e2e8f0; --card:#1e293b; --border:#334155;
           --critical:#ef4444; --high:#f97316; --medium:#eab308;
           --low:#3b82f6; --info:#6b7280; }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ background:var(--bg); color:var(--fg); font-family:system-ui,sans-serif;
          font-size:14px; padding:24px; }}
  h1 {{ font-size:1.5rem; margin-bottom:4px; }}
  h2 {{ font-size:1.1rem; margin:24px 0 12px; color:#94a3b8; text-transform:uppercase;
        letter-spacing:0.05em; }}
  .meta {{ color:#64748b; font-size:12px; margin-bottom:20px; }}
  .banner-warn {{ background:#7c2d12; border:1px solid #ea580c; border-radius:6px;
                  padding:12px 16px; margin-bottom:20px; line-height:1.6; }}
  .banner-warn ul {{ margin-top:6px; padding-left:20px; }}
  .stats {{ display:flex; gap:12px; flex-wrap:wrap; margin-bottom:24px; }}
  .stat-card {{ background:var(--card); border:1px solid var(--border); border-radius:8px;
                padding:12px 20px; min-width:100px; text-align:center; }}
  .stat-card .num {{ font-size:1.8rem; font-weight:700; }}
  .stat-card .label {{ font-size:11px; color:#64748b; text-transform:uppercase; margin-top:4px; }}
  .critical {{ color:var(--critical); }} .high {{ color:var(--high); }}
  .medium {{ color:var(--medium); }} .low {{ color:var(--low); }} .info {{ color:var(--info); }}
  table {{ width:100%; border-collapse:collapse; }}
  th, td {{ padding:8px 12px; text-align:left; border-bottom:1px solid var(--border); }}
  th {{ font-size:11px; text-transform:uppercase; color:#64748b; }}
  tr:hover {{ background:#1a2538; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px;
            font-weight:600; text-transform:uppercase; }}
  code {{ background:#1e293b; padding:1px 5px; border-radius:3px; font-size:12px; }}
  .details {{ display:none; background:#0f1826; padding:12px; border-radius:4px; }}
  .toggle-btn {{ cursor:pointer; color:#60a5fa; background:none; border:none;
                 font-size:12px; padding:0; }}
  @media (prefers-color-scheme: light) {{
    :root {{ --bg:#f8fafc; --fg:#0f172a; --card:#ffffff; --border:#e2e8f0; }}
    tr:hover {{ background:#f1f5f9; }}
    .stat-card {{ box-shadow:0 1px 3px rgba(0,0,0,.1); }}
  }}
  :root[data-theme="light"] {{ --bg:#f8fafc; --fg:#0f172a; --card:#ffffff; --border:#e2e8f0; }}
  :root[data-theme="dark"]  {{ --bg:#0f172a; --fg:#e2e8f0; --card:#1e293b; --border:#334155; }}
</style>
</head>
<body>
<h1>AI Leak Recon Report</h1>
<div class="meta">
  Target: <strong>{_he(report.target)}</strong> &nbsp;|&nbsp;
  Generated: {_he(report.generated_at.strftime('%Y-%m-%d %H:%M UTC'))} &nbsp;|&nbsp;
  Run: <code>{_he(report.run_id)}</code>
</div>
{coverage_banner}
<div class="stats">
  <div class="stat-card"><div class="num">{_he(stats.documents)}</div><div class="label">URLs Scanned</div></div>
  <div class="stat-card"><div class="num">{_he(stats.findings)}</div><div class="label">Findings</div></div>
  <div class="stat-card"><div class="num critical">{_he(by_sev.get("critical", 0))}</div><div class="label">Critical</div></div>
  <div class="stat-card"><div class="num high">{_he(by_sev.get("high", 0))}</div><div class="label">High</div></div>
  <div class="stat-card"><div class="num medium">{_he(by_sev.get("medium", 0))}</div><div class="label">Medium</div></div>
  <div class="stat-card"><div class="num low">{_he(by_sev.get("low", 0))}</div><div class="label">Low</div></div>
</div>
<h2>Findings</h2>
<table id="findings-table">
<thead>
  <tr>
    <th>#</th><th>Severity</th><th>Label</th><th>Source</th>
    <th>Match</th><th>Ownership</th><th>Confidence</th><th>Exposure</th><th></th>
  </tr>
</thead>
<tbody id="findings-body">
</tbody>
</table>
<script>
const FINDINGS = {findings_json};
const SEV_COLOR = {_escape_json_for_script(SEVERITY_COLOR)};

function escapeHtml(s) {{
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}}

function safeHref(url) {{
  try {{
    const p = new URL(url);
    if (!/^https?:$/i.test(p.protocol)) return '#';
    return url;
  }} catch (_) {{ return '#'; }}
}}

const tbody = document.getElementById('findings-body');
FINDINGS.forEach((f, i) => {{
  const color = SEV_COLOR[f.severity] || '#999';
  const src = (f.source_urls || [])[0] || '';
  const exposure = f.exposure_days ? f.exposure_days + 'd' : '?';
  const ccWarning = f.in_common_crawl ? ' ⚠️CC' : '';

  const tr = document.createElement('tr');

  const numTd   = document.createElement('td'); numTd.textContent = i + 1;
  const sevTd   = document.createElement('td');
  const badge   = document.createElement('span');
  badge.className = 'badge';
  badge.style.cssText = `background:${{color}}22;color:${{color}}`;
  badge.textContent = f.severity;
  sevTd.appendChild(badge);

  const labelTd = document.createElement('td'); labelTd.textContent = f.label || '';
  const srcTd   = document.createElement('td');
  const a       = document.createElement('a');
  a.href        = safeHref(src);
  a.target      = '_blank'; a.rel = 'noopener noreferrer';
  a.style.cssText = 'color:#60a5fa;font-size:11px';
  a.title       = src;
  a.textContent = src.slice(0, 40) + (src.length > 40 ? '...' : '');
  srcTd.appendChild(a);

  const matchTd = document.createElement('td');
  const code    = document.createElement('code'); code.textContent = f.match_redacted || '';
  matchTd.appendChild(code);

  const ownTd  = document.createElement('td'); ownTd.textContent = f.ownership || '';
  const confTd = document.createElement('td'); confTd.textContent = ((f.confidence||0)*100).toFixed(0) + '%';
  const expTd  = document.createElement('td'); expTd.textContent = exposure + ccWarning;

  const btnTd  = document.createElement('td');
  const btn    = document.createElement('button');
  btn.className = 'toggle-btn'; btn.textContent = '▼';
  btn.addEventListener('click', () => toggle(i));
  btnTd.appendChild(btn);

  [numTd, sevTd, labelTd, srcTd, matchTd, ownTd, confTd, expTd, btnTd].forEach(td => tr.appendChild(td));
  tbody.appendChild(tr);

  const detail = document.createElement('tr');
  const detailTd = document.createElement('td'); detailTd.colSpan = 9;
  const div = document.createElement('div'); div.id = 'detail-' + i; div.className = 'details';
  const pre = document.createElement('pre'); pre.textContent = JSON.stringify(f, null, 2);
  div.appendChild(pre); detailTd.appendChild(div); detail.appendChild(detailTd);
  tbody.appendChild(detail);
}});

function toggle(i) {{
  const d = document.getElementById('detail-' + i);
  d.style.display = d.style.display === 'block' ? 'none' : 'block';
}}
</script>
</body>
</html>"""
