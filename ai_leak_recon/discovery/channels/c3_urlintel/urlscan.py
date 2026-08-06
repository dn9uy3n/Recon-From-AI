from __future__ import annotations
import os
from typing import AsyncIterator
import httpx
from ....core.models import Hit, Query
from ....core.ratelimit import RateLimiter

URLSCAN_BASE = "https://urlscan.io/api/v1"

# Queries targeting AI share links
URLSCAN_PLATFORM_QUERIES = [
    ('page.domain:"chatgpt.com" AND page.url:"/share/"', "chatgpt"),
    ('page.domain:"claude.ai" AND page.url:"/share/"', "claude_anthropic"),
    ('page.domain:"claude.ai" AND page.url:"/artifacts/"', "claude_artifact"),
    ('page.domain:"perplexity.ai" AND page.url:"/search/"', "perplexity"),
    ('page.domain:"gemini.google.com" AND page.url:"/share/"', "gemini"),
    ('page.domain:"notebooklm.google.com"', "notebooklm"),
    ('page.domain:"gamma.app" AND page.url:"/public/"', "gamma_app"),
    # Extended coverage
    ('page.domain:"copilot.microsoft.com" AND page.url:"/sl/"', "copilot_microsoft"),
    ('page.domain:"bolt.new"', "bolt_new"),
    ('page.domain:"v0.dev" AND page.url:"/r/"', "v0_dev"),
    ('page.domain:"lovable.dev" AND page.url:"/projects/"', "lovable_dev"),
    ('page.domain:"character.ai" AND page.url:"/c/"', "character_ai"),
    ('page.domain:"coze.com" AND page.url:"/s/"', "coze"),
    ('page.domain:"grok.com" AND page.url:"/share/"', "grok"),
    ('page.domain:"poe.com" AND page.url:"/s/"', "poe"),
    ('page.domain:"chat.deepseek.com" AND page.url:"/share/"', "deepseek"),
]


class UrlScanChannel:
    channel_id = "c3_urlintel.urlscan"

    def __init__(self, api_key: str | None = None, rate_limiter: RateLimiter | None = None):
        self.api_key = api_key or os.environ.get("URLSCAN_API_KEY", "")
        self.rate = rate_limiter or RateLimiter(per_host_rps=1.0)

    async def search(
        self, es_query: str, platform: str, client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["API-Key"] = self.api_key

        params = {"q": es_query, "size": 10000, "sort": "date:desc"}
        await self.rate.wait(URLSCAN_BASE)
        resp = await client.get(
            f"{URLSCAN_BASE}/search/",
            params=params,
            headers=headers,
            timeout=30,
        )
        if resp.status_code not in (200, 206):
            return
        data = resp.json()
        for result in data.get("results", []):
            page = result.get("page", {})
            url = page.get("url", "")
            if not url:
                url = result.get("result", "")
            if not url:
                continue
            yield Hit(
                url=url,
                url_norm=url,
                platform=platform,
                channel="c3_urlintel",
                engine="urlscan",
                title=page.get("title", ""),
                snippet=f"urlscan scan: {result.get('_id', '')}",
                generation=generation,
            )

    async def search_seed(
        self, seed_term: str, client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        """Full-text search urlscan for seed term in page content."""
        q = f'page.body:"{seed_term}"'
        async for hit in self.search(q, "unknown", client, generation):
            yield hit
