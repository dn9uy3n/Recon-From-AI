from __future__ import annotations
import hashlib
import re
from abc import ABC, abstractmethod
from typing import AsyncIterator
import httpx
from ....core.models import Hit, Query
from ....core.ratelimit import RateLimiter

DENYLIST_SUBSTRINGS = [
    "example.com", "w3schools.com", "stackoverflow.com/questions/",
]

def normalize_url(url: str) -> str:
    """Strip tracking params and normalize."""
    url = re.sub(r"[?&](utm_[^&]+|fbclid=[^&]+|ref=[^&]+)", "", url)
    url = url.rstrip("?&")
    return url.strip()

def url_hash(url: str) -> str:
    return hashlib.sha256(normalize_url(url).encode()).hexdigest()[:16]


class SearchAdapter(ABC):
    engine_id: str = ""
    supports_date_slice: bool = False
    max_results: int = 100

    def __init__(self, config: dict, rate_limiter: RateLimiter | None = None):
        self.config = config
        self.rate = rate_limiter or RateLimiter(per_host_rps=0.5)

    def translate_query(self, raw: str) -> str:
        """Translate universal dork syntax to engine-specific syntax."""
        return raw

    @abstractmethod
    async def search(
        self, query: Query, client: httpx.AsyncClient
    ) -> AsyncIterator[Hit]:
        """Yield Hit objects for this query."""
        ...
