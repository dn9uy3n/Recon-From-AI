from __future__ import annotations
import os
from typing import AsyncIterator
import httpx
from ....core.models import Hit
from ....core.ratelimit import RateLimiter

SHODAN_SEARCH = "https://api.shodan.io/shodan/host/search"

# Fingerprints for self-hosted AI services (zero-auth by default)
AI_SERVICE_QUERIES = [
    ('product:"Ollama" port:11434', "ollama"),
    ('http.title:"Open WebUI"', "open_webui"),
    ('http.title:"Langflow"', "langflow"),
    ('http.title:"Flowise"', "flowise"),
    ('http.title:"AnythingLLM"', "anythingllm"),
    ('http.favicon.hash:-611623273 port:6333', "qdrant"),  # Qdrant
    ('http.title:"Qdrant"', "qdrant"),
    ('http.title:"Weaviate"', "weaviate"),
    ('http.title:"Chroma"', "chroma"),
    ('http.title:"Jupyter" port:8888', "jupyter"),
    # Extended: additional self-hosted inference and orchestration services
    ('http.title:"text-generation-webui"', "oobabooga"),
    ('http.title:"vLLM"', "vllm"),
    ('http.title:"LiteLLM"', "litellm"),
    ('http.title:"LocalAI"', "localai"),
    ('port:1234 http.title:"LM Studio"', "lm_studio"),
    ('port:1337 http.title:"Jan"', "jan_ai"),
    ('http.title:"Dify"', "dify"),
    ('http.title:"n8n"', "n8n"),
]


class ShodanChannel:
    channel_id = "c7_hostintel.shodan"

    def __init__(self, api_key: str | None = None, rate_limiter: RateLimiter | None = None):
        self.api_key = api_key or os.environ.get("SHODAN_API_KEY", "")
        self.rate = rate_limiter or RateLimiter(per_host_rps=0.5)

    async def search(
        self, query: str, platform: str, org_asn: str | None,
        client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        if not self.api_key:
            return

        full_query = query
        if org_asn:
            full_query += f" asn:{org_asn}"

        params = {"key": self.api_key, "query": full_query, "page": 1}
        await self.rate.wait(SHODAN_SEARCH)
        resp = await client.get(SHODAN_SEARCH, params=params, timeout=30)
        if resp.status_code != 200:
            return
        data = resp.json()
        for match in data.get("matches", []):
            ip = match.get("ip_str", "")
            port = match.get("port", 80)
            scheme = "https" if port in (443, 8443) else "http"
            url = f"{scheme}://{ip}:{port}"
            yield Hit(
                url=url,
                url_norm=url,
                platform=platform,
                channel="c7_hostintel",
                engine="shodan",
                title=match.get("http", {}).get("title", ""),
                snippet=match.get("data", "")[:200],
                generation=generation,
            )
