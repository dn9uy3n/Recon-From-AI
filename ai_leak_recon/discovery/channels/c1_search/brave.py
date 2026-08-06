from __future__ import annotations
import os
from typing import AsyncIterator
import httpx
from .base import SearchAdapter, normalize_url
from ....core.models import Hit, Query


class BraveAdapter(SearchAdapter):
    engine_id = "brave"
    supports_date_slice = False
    max_results = 200

    async def search(self, query: Query, client: httpx.AsyncClient) -> AsyncIterator[Hit]:
        api_key = self.config.get("api_key") or os.environ.get("BRAVE_SEARCH_KEY", "")
        if not api_key:
            return

        params = {
            "q": query.native,
            "count": 20,
            "offset": 0,
        }
        fetched = 0
        while fetched < self.max_results:
            await self.rate.wait("https://api.search.brave.com")
            resp = await client.get(
                "https://api.search.brave.com/res/v1/web/search",
                params=params,
                headers={"Accept": "application/json", "X-Subscription-Token": api_key},
                timeout=15,
            )
            if resp.status_code != 200:
                return
            data = resp.json()
            results = data.get("web", {}).get("results", [])
            if not results:
                return
            for r in results:
                url = r.get("url", "")
                if not url:
                    continue
                yield Hit(
                    url=url,
                    url_norm=normalize_url(url),
                    platform="unknown",
                    channel="c1_search",
                    engine=self.engine_id,
                    title=r.get("title", ""),
                    snippet=r.get("description", ""),
                    query_id=query.id,
                    generation=query.generation,
                )
                fetched += 1
            if len(results) < 20:
                return
            params["offset"] = fetched
