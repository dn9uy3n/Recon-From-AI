from __future__ import annotations
from typing import AsyncIterator
import httpx
from ....core.models import Hit
from ....core.ratelimit import RateLimiter

REDDIT_SEARCH = "https://www.reddit.com/search.json"


class RedditChannel:
    channel_id = "c5_social.reddit"

    def __init__(self, rate_limiter: RateLimiter | None = None):
        self.rate = rate_limiter or RateLimiter(per_host_rps=0.5)

    async def search(
        self, query: str, client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        params = {"q": query, "type": "link", "limit": 100, "sort": "new"}
        await self.rate.wait(REDDIT_SEARCH)
        resp = await client.get(
            REDDIT_SEARCH,
            params=params,
            headers={"User-Agent": "ai-leak-recon/0.1"},
            timeout=20,
        )
        if resp.status_code != 200:
            return
        data = resp.json()
        for child in data.get("data", {}).get("children", []):
            post = child.get("data", {})
            url = post.get("url", "")
            if not url:
                continue
            yield Hit(
                url=url,
                url_norm=url,
                platform="reddit",
                channel="c5_social",
                engine="reddit",
                title=post.get("title", ""),
                snippet=post.get("selftext", "")[:200],
                generation=generation,
            )
