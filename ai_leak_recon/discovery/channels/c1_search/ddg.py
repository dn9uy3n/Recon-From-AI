from __future__ import annotations
import re
from typing import AsyncIterator
import httpx
from .base import SearchAdapter, normalize_url
from ....core.models import Hit, Query


class DDGAdapter(SearchAdapter):
    engine_id = "ddg"
    supports_date_slice = False
    max_results = 30

    def translate_query(self, raw: str) -> str:
        # DDG doesn't support intext: / intitle: — strip to keyword only
        q = re.sub(r"\b(?:intext|intitle|inurl|site|filetype|ext):", "", raw)
        q = re.sub(r'"([^"]+)"', r"\1", q)
        return q.strip()

    async def search(self, query: Query, client: httpx.AsyncClient) -> AsyncIterator[Hit]:
        await self.rate.wait("https://html.duckduckgo.com")
        resp = await client.post(
            "https://html.duckduckgo.com/html/",
            data={"q": query.native, "b": ""},
            headers={"User-Agent": "ai-leak-recon/0.1 (+contact@example.com)"},
            timeout=20,
            follow_redirects=True,
        )
        if resp.status_code != 200:
            return
        for m in re.finditer(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>([^<]*)</a>', resp.text):
            url, title = m.group(1), m.group(2)
            if not url.startswith("http"):
                continue
            yield Hit(
                url=url,
                url_norm=normalize_url(url),
                platform="unknown",
                channel="c1_search",
                engine=self.engine_id,
                title=title.strip(),
                query_id=query.id,
                generation=query.generation,
            )
