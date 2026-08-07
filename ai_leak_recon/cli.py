from __future__ import annotations
import asyncio
import json
import logging
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
import typer
import yaml
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

_NOISY_LOGGERS = (
    "httpx", "httpx._client", "httpx._transports",
    "httpcore", "httpcore.http11", "httpcore.http2",
    "httpcore._sync", "httpcore._async", "httpcore.connection",
    "hpack", "h2", "urllib3", "asyncio",
)


def _setup_logging(verbose: bool) -> None:
    # Kill third-party HTTP noise: set level + disable propagation so records
    # never reach the root handler regardless of root level.
    for _name in _NOISY_LOGGERS:
        _l = logging.getLogger(_name)
        _l.setLevel(logging.ERROR)
        _l.propagate = False

    if not verbose:
        logging.basicConfig(level=logging.WARNING)
        return
    try:
        from rich.logging import RichHandler
        logging.basicConfig(
            level=logging.INFO,
            format="%(message)s",
            datefmt="%H:%M:%S",
            handlers=[RichHandler(console=console, show_path=False, markup=False)],
        )
    except ImportError:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s  %(message)s",
            datefmt="%H:%M:%S",
        )


app = typer.Typer(
    name="ai-leak-recon",
    help=(
        "Authorized recon tool for AI platform data leakage.\n\n"
        "Quick start:\n\n"
        "  ai-leak-recon example.com --authorized\n\n"
        "  ai-leak-recon 'Acme Corp' example.com acme.io --authorized\n\n"
        "  ai-leak-recon run --scope scope.yaml --authorized  (advanced)"
    ),
    add_completion=False,
)
console = Console()

_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]*\.[a-z]{2,}$", re.IGNORECASE)


def _parse_targets(targets: list[str]):
    """Convert bare strings → Seed. Domains detected by pattern; rest = org + keyword."""
    from ai_leak_recon.core.models import Seed
    domains, orgs, keywords = [], [], []
    for t in targets:
        t = t.strip()
        if not t:
            continue
        if _DOMAIN_RE.match(t):
            domains.append(t)
            keywords.append(t)
        else:
            orgs.append(t)
            keywords.append(t)
    return Seed(domains=domains, orgs=orgs, keywords=keywords, handles=[])


def _load_scope(scope_path: Path) -> dict:
    if not scope_path.exists():
        typer.echo(f"Error: scope file not found: {scope_path}", err=True)
        raise typer.Exit(1)
    return yaml.safe_load(scope_path.read_text(encoding="utf-8")) or {}


def _scope_to_seed(scope: dict):
    from ai_leak_recon.core.models import Seed
    targets = scope.get("targets", {})
    return Seed(
        domains=targets.get("domains", []),
        orgs=targets.get("orgs", []),
        keywords=targets.get("keywords", []),
        handles=targets.get("handles", []),
    )


def _resolve_seed(targets: list[str] | None, scope: Path | None):
    """Return (seed, scope_data). Exactly one of targets/scope must be set."""
    if targets and scope:
        console.print("[red]Error: pass either TARGET args or --scope, not both.[/red]")
        raise typer.Exit(1)
    if not targets and not scope:
        console.print("[red]Error: provide at least one TARGET (domain or org name) or --scope file.[/red]")
        console.print("  Example: ai-leak-recon example.com --authorized")
        raise typer.Exit(1)
    if targets:
        return _parse_targets(targets), {}
    scope_data = _load_scope(scope)
    return _scope_to_seed(scope_data), scope_data


# ── discover ──────────────────────────────────────────────────────────────────

@app.command("discover")
def discover_cmd(
    targets: Optional[list[str]] = typer.Argument(
        None,
        help="Domains or org names to scan. E.g.: example.com 'Acme Corp'",
        metavar="TARGET...",
    ),
    scope: Optional[Path] = typer.Option(None, "--scope", "-s", help="scope.yaml (alternative to TARGET args)"),
    out: Path = typer.Option(Path("hits.jsonl"), "--out", "-o"),
    channels: str = typer.Option("search,archive,urlintel,code,fileshare", "--channels"),
    generations: int = typer.Option(3, "--generations", "-g"),
    coverage_out: Path = typer.Option(Path("coverage.json"), "--coverage"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show queries, URLs and scan progress"),
):
    """Multi-channel discovery. Outputs hits.jsonl — no pages fetched."""
    _setup_logging(verbose)
    seed, scope_data = _resolve_seed(targets or [], scope)

    from ai_leak_recon.core.coverage import CoverageTracker
    from ai_leak_recon.discovery.runner import run_discovery

    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    coverage = CoverageTracker(run_id)
    enabled = [c.strip() for c in channels.split(",")]
    config = scope_data.get("channels", {})
    config["delay"] = scope_data.get("limits", {}).get("delay", 1.0)

    console.print(f"[bold]Discovery[/bold] run_id={run_id}")
    console.print(
        f"Seed: {len(seed.domains)} domain(s), {len(seed.orgs)} org(s), "
        f"{len(seed.keywords)} keyword(s)"
    )
    console.print(f"Channels: {enabled}")

    with Progress(
        SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console
    ) as progress:
        task = progress.add_task("Discovering...", total=None)
        hits = asyncio.run(
            run_discovery(seed, config, coverage, max_generations=generations, enabled_channels=enabled)
        )
        progress.update(task, description=f"Done — {len(hits)} hits")

    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as f:
        for hit in hits:
            f.write(json.dumps(hit.model_dump(mode="json"), default=str) + "\n")

    coverage.save(coverage_out)

    banner = coverage.banner()
    if banner:
        console.print(f"\n[yellow]{banner}[/yellow]")

    console.print(f"\n[green]✓[/green] {len(hits)} hits → {out}")
    console.print(f"[green]✓[/green] Coverage → {coverage_out}")
    _print_hits_table(hits[:20])


# ── scan ──────────────────────────────────────────────────────────────────────

@app.command("scan")
def scan_cmd(
    hits_in: Path = typer.Option(..., "--in", "-i", help="hits.jsonl from discover"),
    authorized: bool = typer.Option(False, "--authorized", help="Confirm authorized scope (required to fetch)"),
    out: Path = typer.Option(Path("report_output"), "--out", "-o"),
    fmt: str = typer.Option("md,html,json", "--format"),
    max_pages: int = typer.Option(0, "--max-pages", help="Max URLs to fetch (0 = all)"),
    max_bytes: int = typer.Option(2 * 1024 * 1024, "--max-bytes"),
    delay: float = typer.Option(1.0, "--delay"),
    concurrency: int = typer.Option(8, "--concurrency"),
    archive_fallback: bool = typer.Option(True, "--archive-fallback/--no-archive-fallback"),
    ocr: bool = typer.Option(False, "--ocr/--no-ocr"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show queries, URLs and scan progress"),
):
    """Fetch hits and scan for secrets. Requires --authorized to make requests."""
    _setup_logging(verbose)
    if not authorized:
        console.print("[yellow]⚠️  --authorized not set — links-only mode (no fetch).[/yellow]")

    if not hits_in.exists():
        console.print(f"[red]Error: {hits_in} not found[/red]", highlight=False)
        raise typer.Exit(1)

    from ai_leak_recon.core.models import Hit
    hits = []
    with hits_in.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                try:
                    hits.append(Hit(**json.loads(line)))
                except Exception:
                    pass
    hits = hits[:max_pages] if max_pages > 0 else hits
    console.print(f"[bold]Scan[/bold] — {len(hits)} URLs")

    if not authorized:
        console.print(f"Links-only: would fetch {len(hits)} URLs. Add --authorized to proceed.")
        return

    asyncio.run(_run_scan(
        hits=hits,
        out_dir=out,
        formats=[f.strip() for f in fmt.split(",")],
        max_bytes=max_bytes,
        delay=delay,
        concurrency=concurrency,
        archive_fallback=archive_fallback,
        ocr=ocr,
    ))


# ── run (all-in-one, primary command) ─────────────────────────────────────────

@app.command("run")
def run_cmd(
    targets: Optional[list[str]] = typer.Argument(
        None,
        help="Domains or org names. E.g.: example.com 'Acme Corp' api.example.com",
        metavar="TARGET...",
    ),
    scope: Optional[Path] = typer.Option(None, "--scope", "-s", help="scope.yaml (alternative to TARGET args)"),
    authorized: bool = typer.Option(False, "--authorized", help="Confirm authorized scope (required to fetch)"),
    out: Path = typer.Option(Path("report_output"), "--out", "-o"),
    fmt: str = typer.Option("md,html,json", "--format"),
    channels: str = typer.Option("search,archive,urlintel,code,fileshare", "--channels"),
    generations: int = typer.Option(3, "--generations"),
    max_pages: int = typer.Option(0, "--max-pages", help="Max URLs to fetch (0 = all)"),
    delay: float = typer.Option(1.0, "--delay"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show queries, URLs and scan progress"),
):
    """All-in-one: discover → scan → report.

    \b
    Examples:
      ai-leak-recon run example.com --authorized
      ai-leak-recon run 'Acme Corp' example.com acme.io --authorized
      ai-leak-recon run --scope scope.yaml --authorized
    """
    _setup_logging(verbose)
    seed, scope_data = _resolve_seed(targets or [], scope)

    if not authorized and "authorized_by" not in scope_data:
        console.print("[yellow]⚠️  No --authorized flag. Running discovery-only.[/yellow]")

    Path(out).mkdir(parents=True, exist_ok=True)
    hits_file = Path(out) / "hits.jsonl"
    coverage_file = Path(out) / "coverage.json"

    # ── Step 1: discover ──
    from ai_leak_recon.core.coverage import CoverageTracker
    from ai_leak_recon.discovery.runner import run_discovery

    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    coverage = CoverageTracker(run_id)
    enabled = [c.strip() for c in channels.split(",")]
    config = scope_data.get("channels", {})
    config["delay"] = scope_data.get("limits", {}).get("delay", delay)
    # max_pages: CLI flag takes precedence; 0 = unlimited; fall back to scope.yaml limits
    scope_max = scope_data.get("limits", {}).get("max_pages", 0)
    effective_max = max_pages if max_pages > 0 else scope_max  # 0 = unlimited

    console.print(f"[bold]ai-leak-recon[/bold]  run_id={run_id}")
    console.print(
        f"Target: {', '.join(seed.domains + seed.orgs) or '(from scope)'}"
    )

    with Progress(
        SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console
    ) as progress:
        task = progress.add_task("Discovering...", total=None)
        hits = asyncio.run(
            run_discovery(seed, config, coverage, max_generations=generations, enabled_channels=enabled)
        )
        progress.update(task, description=f"Discovery done — {len(hits)} hits")

    with hits_file.open("w", encoding="utf-8") as f:
        for hit in hits:
            f.write(json.dumps(hit.model_dump(mode="json"), default=str) + "\n")
    coverage.save(coverage_file)

    banner = coverage.banner()
    if banner:
        console.print(f"\n[yellow]{banner}[/yellow]")

    _print_hits_table(hits[:10])

    if not authorized and "authorized_by" not in scope_data:
        console.print(
            f"\n[green]✓[/green] {len(hits)} hits → {hits_file}\n"
            "Discovery complete. Add [bold]--authorized[/bold] to fetch and scan."
        )
        return

    # ── Step 2: scan ──
    scan_hits = hits[:effective_max] if effective_max > 0 else hits
    asyncio.run(_run_scan(
        hits=scan_hits,
        out_dir=out,
        formats=[f.strip() for f in fmt.split(",")],
        max_bytes=2 * 1024 * 1024,
        delay=delay,
        concurrency=8,
        archive_fallback=True,
        ocr=False,
        target=", ".join(seed.domains + seed.orgs) or "unknown",
        run_id=run_id,
    ))


# ── scan implementation ────────────────────────────────────────────────────────

async def _run_scan(
    hits, out_dir, formats, max_bytes, delay, concurrency,
    archive_fallback, ocr, target: str = "unknown", run_id: str | None = None,
):
    from ai_leak_recon.core.models import Report, RunStats, Finding
    from ai_leak_recon.core.ratelimit import RateLimiter
    from ai_leak_recon.fetch.fetcher import Fetcher
    from ai_leak_recon.fetch.archive_fallback import fetch_archive_snapshot
    from ai_leak_recon.scan.engine import scan_document, _load_rules
    from ai_leak_recon.triage.score import sort_findings
    from ai_leak_recon.report import write_report
    import httpx

    run_id = run_id or f"run_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    rules = _load_rules()
    rate = RateLimiter(per_host_rps=1.0, global_delay=delay)
    all_findings: list[Finding] = []
    docs_scanned = 0

    semaphore = asyncio.Semaphore(concurrency)

    async def process_hit(hit, fetcher, arch_client):
        nonlocal docs_scanned
        async with semaphore:
            doc = await fetcher.fetch(hit, authorized=True)
            if doc is None and archive_fallback:
                doc = await fetch_archive_snapshot(hit.url, hit, arch_client)
            if doc is None:
                return
            docs_scanned += 1
            for finding in scan_document(doc, rules):
                all_findings.append(finding)

    with Progress(
        SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console
    ) as progress:
        task = progress.add_task(f"Scanning 0/{len(hits)}...", total=len(hits))
        done = 0

        async with httpx.AsyncClient(follow_redirects=True, timeout=20) as arch_client:
            async with Fetcher(max_bytes=max_bytes, rate_limiter=rate) as fetcher:
                for i in range(0, len(hits), concurrency):
                    batch = hits[i:i + concurrency]
                    await asyncio.gather(
                        *[process_hit(h, fetcher, arch_client) for h in batch],
                        return_exceptions=True,
                    )
                    done += len(batch)
                    progress.update(task, completed=done, description=f"Scanning {done}/{len(hits)}...")

    sorted_findings = sort_findings(all_findings)
    by_sev: dict[str, int] = {}
    for f in sorted_findings:
        by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1

    stats = RunStats(
        hits=len(hits),
        documents=docs_scanned,
        findings=len(sorted_findings),
        findings_by_severity=by_sev,
        false_positives_filtered=0,
    )
    report = Report(
        run_id=run_id,
        target=target,
        generated_at=datetime.now(timezone.utc),
        stats=stats,
        findings=sorted_findings,
    )

    written = write_report(report, Path(out_dir), formats)
    console.print(f"\n[green]✓[/green] {docs_scanned} docs scanned, {len(sorted_findings)} findings")
    for fmt_name, path in written.items():
        console.print(f"[green]✓[/green] {fmt_name.upper()} → {path}")

    _print_findings_summary(sorted_findings[:5])


# ── helpers ───────────────────────────────────────────────────────────────────

def _print_hits_table(hits: list) -> None:
    if not hits:
        return
    table = Table(title="Top Hits (preview)", show_lines=False)
    table.add_column("Platform", style="cyan", max_width=15)
    table.add_column("Channel", style="yellow", max_width=12)
    table.add_column("URL", max_width=65)
    for h in hits:
        table.add_row(h.platform, h.channel, h.url[:65])
    console.print(table)


def _print_findings_summary(findings: list) -> None:
    if not findings:
        return
    table = Table(title="Top Findings", show_lines=False)
    table.add_column("Sev", style="red", max_width=8)
    table.add_column("Rule", max_width=30)
    table.add_column("Match", max_width=30)
    table.add_column("Source", max_width=50)
    for f in findings:
        src = (f.source_urls or ["?"])[0]
        table.add_row(f.severity.value, f.label, f.match_redacted, src[:50])
    console.print(table)


def main():
    app()


if __name__ == "__main__":
    main()
