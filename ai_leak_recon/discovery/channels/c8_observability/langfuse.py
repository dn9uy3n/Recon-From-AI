from __future__ import annotations
from typing import AsyncIterator
import httpx
from ....core.models import Hit
from ....core.ratelimit import RateLimiter

LANGFUSE_SEARCH = "https://cloud.langfuse.com"


class LangfuseChannel:
    """
    Searches for publicly-accessible Langfuse projects/traces.
    Public traces expose full prompt+response+metadata including API keys.
    """
    channel_id = "c8_observability.langfuse"

    def __init__(self, rate_limiter: RateLimiter | None = None):
        self.rate = rate_limiter or RateLimiter(per_host_rps=0.5)

    async def search_public_projects(
        self, seed_terms: list[str], client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        # Langfuse public projects are discoverable via search engines
        # This channel generates dork queries — actual search via C1
        for term in seed_terms:
            # Yield synthetic hits pointing to Langfuse search (for C1 to expand)
            url = f"https://cloud.langfuse.com/search?q={term}"
            yield Hit(
                url=url,
                url_norm=url,
                platform="langfuse",
                channel="c8_observability",
                engine="langfuse_api",
                title=f"Langfuse search: {term}",
                generation=generation,
            )
