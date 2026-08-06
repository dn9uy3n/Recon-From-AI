from __future__ import annotations
from typing import AsyncIterator
import httpx
from ....core.models import Hit
from ....core.ratelimit import RateLimiter

CC_INDEX_BASE = "https://index.commoncrawl.org"

# Recent crawl indexes to check (update periodically)
RECENT_INDEXES = [
    "CC-MAIN-2025-18",
    "CC-MAIN-2025-13",
    "CC-MAIN-2025-08",
    "CC-MAIN-2024-51",
    "CC-MAIN-2024-46",
]

PLATFORM_PATTERNS = [
    ("chatgpt.com/share/*", "chatgpt"),
    ("chat.openai.com/share/*", "chatgpt"),
    ("claude.ai/share/*", "claude_anthropic"),
    ("perplexity.ai/search/*", "perplexity"),
    ("gemini.google.com/share/*", "gemini"),
    ("poe.com/s/*", "poe"),
    ("notebooklm.google.com/*", "notebooklm"),
    ("*.hf.space/*", "huggingface_spaces"),
    ("*.gradio.live/*", "huggingface_spaces"),
]


class CommonCrawlChannel:
    channel_id = "c2_archive.commoncrawl"

    def __init__(self, rate_limiter: RateLimiter | None = None):
        self.rate = rate_limiter or RateLimiter(per_host_rps=1.0)

    async def search_pattern(
        self,
        pattern: str,
        platform: str,
        index_id: str,
        client: httpx.AsyncClient,
        generation: int = 0,
    ) -> AsyncIterator[Hit]:
        url = f"{CC_INDEX_BASE}/{index_id}-index"
        params = {
            "url": pattern,
            "output": "json",
            "limit": 10000,
        }
        await self.rate.wait(url)
        resp = await client.get(url, params=params, timeout=60)
        if resp.status_code != 200:
            return
        for line in resp.text.splitlines():
            if not line.strip():
                continue
            import json
            try:
                rec = json.loads(line)
            except Exception:
                continue
            hit_url = rec.get("url", "")
            if not hit_url:
                continue
            # Mark in_common_crawl — these are in LLM training data
            yield Hit(
                url=hit_url,
                url_norm=hit_url,
                platform=platform,
                channel="c2_archive",
                engine=f"commoncrawl_{index_id}",
                title="",
                snippet=f"CommonCrawl {index_id} — likely in LLM training data",
                generation=generation,
            )
