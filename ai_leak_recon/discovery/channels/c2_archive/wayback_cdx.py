from __future__ import annotations
import asyncio
from typing import AsyncIterator
from datetime import datetime, timezone
import httpx
from ....core.models import Hit, Query
from ....core.ratelimit import RateLimiter

CDX_BASE = "http://web.archive.org/cdx/search/cdx"

# URL patterns for AI share platforms
PLATFORM_PATTERNS = [
    ("chatgpt.com/share/*", "chatgpt"),
    ("chat.openai.com/share/*", "chatgpt"),
    ("claude.ai/share/*", "claude_anthropic"),
    ("claude.ai/artifacts/*", "claude_artifact"),
    ("gemini.google.com/share/*", "gemini"),
    ("bard.google.com/share/*", "gemini"),
    ("perplexity.ai/search/*", "perplexity"),
    ("perplexity.ai/page/*", "perplexity_pages"),
    ("grok.com/share/*", "grok"),
    ("x.com/i/grok/share/*", "grok"),
    ("poe.com/s/*", "poe"),
    ("chat.deepseek.com/share/*", "deepseek"),  # fixed: was deepseek.com/share/*
    ("notebooklm.google.com/*", "notebooklm"),
    ("gamma.app/public/*", "gamma_app"),
    ("*.gradio.live/*", "huggingface_spaces"),
    # Extended coverage
    ("copilot.microsoft.com/sl/*", "copilot_microsoft"),
    ("chat.mistral.ai/share/*", "mistral_lechat"),
    ("kimi.moonshot.cn/share/*", "kimi"),
    ("manus.im/share/*", "manus"),
    ("phind.com/agent*", "phind"),
    ("chatgpt.com/g/g-*", "gpt_store"),
    ("huggingface.co/spaces/*/*", "huggingface_spaces"),
    ("colab.research.google.com/drive/*", "colab"),
    ("kaggle.com/code/*/*", "kaggle_notebook"),
    ("*.replit.com/*", "replit"),
    ("*.streamlit.app/*", "streamlit_cloud"),
    ("*.vercel.app/*", "vercel_preview"),
    ("bolt.new/*", "bolt_new"),
    ("v0.dev/r/*", "v0_dev"),
    ("lovable.dev/projects/*", "lovable_dev"),
    ("character.ai/c/*", "character_ai"),
]


class WaybackCDXChannel:
    channel_id = "c2_archive.wayback"

    def __init__(self, rate_limiter: RateLimiter | None = None):
        self.rate = rate_limiter or RateLimiter(per_host_rps=2.0)

    async def search_pattern(
        self, pattern: str, platform: str, client: httpx.AsyncClient,
        generation: int = 0
    ) -> AsyncIterator[Hit]:
        params = {
            "url": pattern,
            "output": "json",
            "collapse": "urlkey",
            "filter": "statuscode:200",
            "fl": "original,timestamp,statuscode",
            "limit": "50000",
        }
        await self.rate.wait(CDX_BASE)
        resp = await client.get(CDX_BASE, params=params, timeout=60)
        if resp.status_code != 200:
            return
        rows = resp.json()
        if not rows:
            return
        # Skip header row
        for row in rows[1:]:
            if len(row) < 2:
                continue
            url, ts = row[0], row[1]
            yield Hit(
                url=url,
                url_norm=url.rstrip("/"),
                platform=platform,
                channel="c2_archive",
                engine="wayback_cdx",
                title="",
                snippet=f"Archived: {ts}",
                generation=generation,
            )

    async def search_seed(
        self, seed_term: str, client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        """Search CDX for seed_term appearing in any archived URL."""
        params = {
            "url": f"*/*{seed_term}*",
            "output": "json",
            "collapse": "urlkey",
            "filter": "statuscode:200",
            "fl": "original,timestamp",
            "limit": "5000",
            "matchType": "domain",
        }
        await self.rate.wait(CDX_BASE)
        # For seed search, use text search
        search_params = {
            "url": "*",
            "output": "json",
            "fl": "original",
            "filter": [f"original:.*{seed_term}.*", "statuscode:200"],
            "collapse": "urlkey",
            "limit": "2000",
        }
        resp = await client.get(CDX_BASE, params=search_params, timeout=60)
        if resp.status_code != 200:
            return
        try:
            rows = resp.json()
        except Exception:
            return
        for row in (rows[1:] if rows else []):
            url = row[0] if row else ""
            if not url:
                continue
            yield Hit(
                url=url,
                url_norm=url,
                platform="unknown",
                channel="c2_archive",
                engine="wayback_cdx",
                title="",
                snippet=f"CDX seed match: {seed_term}",
                generation=generation,
            )
