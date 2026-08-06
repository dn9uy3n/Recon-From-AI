from __future__ import annotations
import os
from typing import AsyncIterator
import httpx
from .base import SearchAdapter, normalize_url, url_hash
from ....core.models import Hit, Query


class GoogleCSEAdapter(SearchAdapter):
    engine_id = "google_cse"
    supports_date_slice = True
    max_results = 100

    async def search(self, query: Query, client: httpx.AsyncClient) -> AsyncIterator[Hit]:
        api_key = self.config.get("api_key") or os.environ.get("GOOGLE_CSE_API_KEY", "")
        cx = self.config.get("cx") or os.environ.get("GOOGLE_CSE_CX", "")
        if not api_key or not cx:
            return

        params: dict = {
            "key": api_key,
            "cx": cx,
            "q": query.native,
            "num": 10,
        }
        if query.time_slice:
            params["dateRestrict"] = query.time_slice

        start = 1
        fetched = 0
        while fetched < self.max_results:
            params["start"] = start
            await self.rate.wait("https://www.googleapis.com")
            resp = await client.get(
                "https://www.googleapis.com/customsearch/v1",
                params=params,
                timeout=15,
            )
            if resp.status_code == 429:
                return  # quota exhausted — caller handles
            if resp.status_code != 200:
                return
            data = resp.json()
            items = data.get("items", [])
            if not items:
                return
            for item in items:
                url = item.get("link", "")
                if not url:
                    continue
                yield Hit(
                    url=url,
                    url_norm=normalize_url(url),
                    platform="unknown",
                    channel="c1_search",
                    engine=self.engine_id,
                    title=item.get("title", ""),
                    snippet=item.get("snippet", ""),
                    query_id=query.id,
                    generation=query.generation,
                )
                fetched += 1
            if len(items) < 10:
                return
            start += 10
