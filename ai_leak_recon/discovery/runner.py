from __future__ import annotations
import asyncio
import logging
from typing import AsyncIterator
import httpx
from ..core.models import Hit, Seed, Coverage
from ..core.coverage import CoverageTracker
from ..core.ratelimit import RateLimiter
from .saturation import SaturationController
from .mutation import generate_queries, generate_seed_terms, extract_pivot_seeds
from .channels.c1_search.google_cse import GoogleCSEAdapter
from .channels.c1_search.brave import BraveAdapter
from .channels.c1_search.ddg import DDGAdapter
from .channels.c1_search.serpapi import SerpApiAdapter
from .channels.c2_archive.wayback_cdx import WaybackCDXChannel, PLATFORM_PATTERNS as WAYBACK_PATTERNS
from .channels.c2_archive.commoncrawl import CommonCrawlChannel, PLATFORM_PATTERNS as CC_PATTERNS, RECENT_INDEXES
from .channels.c3_urlintel.urlscan import UrlScanChannel, URLSCAN_PLATFORM_QUERIES
from .channels.c4_code.github import GitHubCodeChannel
from .channels.c4_code.fileshare import FileShareChannel, FILESHARE_DORKS

log = logging.getLogger(__name__)


def normalize_url(url: str) -> str:
    return url.strip().rstrip("/").lower()


async def run_discovery(
    seed: Seed,
    config: dict,
    coverage: CoverageTracker,
    max_generations: int = 3,
    enabled_channels: list[str] | None = None,
) -> list[Hit]:
    """
    Main discovery runner. Returns deduplicated list of Hits.
    Handles pivot loop: extracts new keywords from fetched content.
    """
    if enabled_channels is None:
        enabled_channels = ["search", "archive", "urlintel", "code", "fileshare"]

    rate = RateLimiter(per_host_rps=1.0, global_delay=config.get("delay", 1.0))
    saturation = SaturationController(
        threshold=config.get("saturation_threshold", 0.02),
        patience=2,
    )

    all_hits: dict[str, Hit] = {}  # url_norm -> Hit
    pivot_seeds: set[str] = set(generate_seed_terms(seed))

    async with httpx.AsyncClient(
        headers={"User-Agent": "ai-leak-recon/0.1"},
        follow_redirects=True,
        timeout=30,
    ) as client:
        for generation in range(max_generations):
            if saturation.is_saturated():
                log.info("Saturation reached at generation %d — stopping", generation + 1)
                coverage.saturated = True
                break

            log.info("Generation %d/%d — %d seed terms", generation + 1, max_generations, len(pivot_seeds))
            gen_urls: list[str] = []

            # C1 — Search engines
            if "search" in enabled_channels:
                queries = list(generate_queries(seed, generation=generation, time_slice=True))
                adapters = []
                if config.get("engines", {}).get("google_cse"):
                    adapters.append(GoogleCSEAdapter(config["engines"]["google_cse"], rate))
                if config.get("engines", {}).get("brave"):
                    adapters.append(BraveAdapter(config["engines"]["brave"], rate))
                if config.get("engines", {}).get("serpapi"):
                    adapters.append(SerpApiAdapter(config["engines"]["serpapi"], rate))
                adapters.append(DDGAdapter({}, rate))

                log.info("[C1/search] %d queries to send", min(len(queries), 50))

                for adapter in adapters:
                    ch_id = f"c1_search.{adapter.engine_id}"
                    coverage.register_channel(ch_id)
                    try:
                        for query in queries[:50]:  # cap per-generation
                            query.engine = adapter.engine_id
                            log.debug("[C1/%s] query: %r", adapter.engine_id, query.raw)
                            async for hit in adapter.search(query, client):
                                norm = normalize_url(hit.url)
                                if norm not in all_hits:
                                    all_hits[norm] = hit
                                    gen_urls.append(norm)
                                    coverage.add_hits(ch_id, 1)
                    except Exception as e:
                        coverage.mark_error(ch_id, str(e))

                log.info("[C1/search] done — %d total unique hits so far", len(all_hits))

            # C2 — Archive
            if "archive" in enabled_channels:
                wayback = WaybackCDXChannel(rate)
                coverage.register_channel("c2_archive.wayback")
                try:
                    for pattern, platform in WAYBACK_PATTERNS:
                        async for hit in wayback.search_pattern(pattern, platform, client, generation):
                            norm = normalize_url(hit.url)
                            if norm not in all_hits:
                                all_hits[norm] = hit
                                gen_urls.append(norm)
                                coverage.add_hits("c2_archive.wayback", 1)
                    # Seed-based CDX search
                    for term in list(pivot_seeds)[:5]:
                        async for hit in wayback.search_seed(term, client, generation):
                            norm = normalize_url(hit.url)
                            if norm not in all_hits:
                                all_hits[norm] = hit
                                gen_urls.append(norm)
                                coverage.add_hits("c2_archive.wayback", 1)
                except Exception as e:
                    coverage.mark_error("c2_archive.wayback", str(e))

                log.info("[C2/wayback] done — %d total unique hits so far", len(all_hits))

                cc = CommonCrawlChannel(rate)
                coverage.register_channel("c2_archive.commoncrawl")
                try:
                    for pattern, platform in CC_PATTERNS[:5]:
                        for index in RECENT_INDEXES[:2]:
                            async for hit in cc.search_pattern(pattern, platform, index, client, generation):
                                norm = normalize_url(hit.url)
                                if norm not in all_hits:
                                    all_hits[norm] = hit
                                    gen_urls.append(norm)
                                    coverage.add_hits("c2_archive.commoncrawl", 1)
                except Exception as e:
                    coverage.mark_error("c2_archive.commoncrawl", str(e))

                log.info("[C2/commoncrawl] done — %d total unique hits so far", len(all_hits))

            # C3 — URL intel
            if "urlintel" in enabled_channels:
                urlscan = UrlScanChannel(
                    api_key=config.get("api_keys", {}).get("urlscan", ""),
                    rate_limiter=rate,
                )
                coverage.register_channel("c3_urlintel.urlscan")
                try:
                    for q, platform in URLSCAN_PLATFORM_QUERIES:
                        async for hit in urlscan.search(q, platform, client, generation):
                            norm = normalize_url(hit.url)
                            if norm not in all_hits:
                                all_hits[norm] = hit
                                gen_urls.append(norm)
                                coverage.add_hits("c3_urlintel.urlscan", 1)
                    for term in list(pivot_seeds)[:3]:
                        async for hit in urlscan.search_seed(term, client, generation):
                            norm = normalize_url(hit.url)
                            if norm not in all_hits:
                                all_hits[norm] = hit
                                gen_urls.append(norm)
                                coverage.add_hits("c3_urlintel.urlscan", 1)
                except Exception as e:
                    coverage.mark_error("c3_urlintel.urlscan", str(e))

                log.info("[C3/urlscan] done — %d total unique hits so far", len(all_hits))

            # C4 — Code hosts
            if "code" in enabled_channels:
                gh = GitHubCodeChannel(
                    token=config.get("api_keys", {}).get("github", ""),
                    rate_limiter=rate,
                )
                coverage.register_channel("c4_code.github")
                try:
                    for org in seed.orgs[:2]:
                        async for hit in gh.search_ai_configs(org, client, generation):
                            norm = normalize_url(hit.url)
                            if norm not in all_hits:
                                all_hits[norm] = hit
                                gen_urls.append(norm)
                                coverage.add_hits("c4_code.github", 1)
                    for term in list(pivot_seeds)[:3]:
                        async for hit in gh.search_chat_exports(term, client, generation):
                            norm = normalize_url(hit.url)
                            if norm not in all_hits:
                                all_hits[norm] = hit
                                gen_urls.append(norm)
                                coverage.add_hits("c4_code.github", 1)
                        async for hit in gh.search_share_links(term, client, generation):
                            norm = normalize_url(hit.url)
                            if norm not in all_hits:
                                all_hits[norm] = hit
                                gen_urls.append(norm)
                                coverage.add_hits("c4_code.github", 1)
                except Exception as e:
                    coverage.mark_error("c4_code.github", str(e))

                log.info("[C4/github] done — %d total unique hits so far", len(all_hits))

            # C4b — File sharing (dork-based, returns queries for search engines)
            if "fileshare" in enabled_channels:
                fs = FileShareChannel(rate)
                coverage.register_channel("c4_code.fileshare")
                # File share dorks are run through search engines (C1)
                # Here we add the generated queries to the pivot pool for next gen
                for term in list(pivot_seeds)[:3]:
                    for q in fs.get_seed_queries(term):
                        # Add as synthetic search query for next generation
                        pass  # Handled by C1 query generation with FILESHARE_DORKS

            saturation.record_generation(gen_urls)
            coverage.generations = generation + 1

            # Pivot: extract new seed terms from discovered URLs themselves
            new_seeds: set[str] = set()
            for norm_url in gen_urls[:100]:
                extracted = extract_pivot_seeds(norm_url, pivot_seeds)
                new_seeds.update(extracted)
                pivot_seeds.update(extracted)

            log.info(
                "Gen %d complete — %d new URLs, %d total | pivot seeds: %d",
                generation + 1, len(gen_urls), len(all_hits), len(pivot_seeds),
            )
            if new_seeds:
                log.info("Pivot: new seeds → %s", ", ".join(sorted(new_seeds)[:10]))

    return list(all_hits.values())
