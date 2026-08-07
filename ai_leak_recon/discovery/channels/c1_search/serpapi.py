from __future__ import annotations
import os
from typing import AsyncIterator
import httpx
from .base import SearchAdapter, normalize_url
from ....core.models import Hit, Query


class SerpApiAdapter(SearchAdapter):
    engine_id = "serpapi"
    supports_date_slice = True
    max_results = 100

    async def search(self, query: Query, client: httpx.AsyncClient) -> AsyncIterator[Hit]:
        api_key = self.config.get("api_key") or os.environ.get("SERPAPI_KEY", "")
        if not api_key:
            return

        params = {
            "q": query.native,
            "engine": "google",
            "api_key": api_key,
            "num": 10,
            "start": 0,
            "gl": "us",
            "hl": "en",
        }

        # Date range filter when time_slice provided
        if query.date_range:
            after, before = query.date_range
            params["tbs"] = f"cdr:1,cd_min:{after},cd_max:{before}"

        fetched = 0
        while fetched < self.max_results:
            await self.rate.wait("https://serpapi.com")
            resp = await client.get(
                "https://serpapi.com/search",
                params=params,
                timeout=20,
            )
            if resp.status_code != 200:
                return
            data = resp.json()
            results = data.get("organic_results", [])
            if not results:
                return
            for r in results:
                url = r.get("link", "")
                if not url:
                    continue
                yield Hit(
                    url=url,
                    url_norm=normalize_url(url),
                    platform="unknown",
                    channel="c1_search",
                    engine=self.engine_id,
                    title=r.get("title", ""),
                    snippet=r.get("snippet", ""),
                    query_id=query.id,
                    generation=query.generation,
                )
                fetched += 1
            if len(results) < 10:
                return
            params["start"] = fetched
