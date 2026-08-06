from __future__ import annotations
import os
from typing import AsyncIterator
import httpx
from ....core.models import Hit, Query
from ....core.ratelimit import RateLimiter

GH_CODE_SEARCH = "https://api.github.com/search/code"
GH_SEARCH = "https://api.github.com/search/repositories"

# Files that frequently contain API keys in AI tool configs
AI_CONFIG_FILES = [
    "filename:.mcp.json",
    "filename:claude_desktop_config.json",
    "filename:.cursor/mcp.json",
    "filename:mcp.json",
    "filename:.continue/config.json",
    "filename:.aider.conf.yml",
    "filename:.env language:Dotenv",
    "filename:.windsurfrules",
    "filename:dify.env",
]

# Dork patterns for AI chat share links in GitHub
SHARE_LINK_PATTERNS = [
    '"chatgpt.com/share"',
    '"claude.ai/share"',
    '"perplexity.ai/search"',
    '"gemini.google.com/share"',
    '"chat.openai.com/share"',
    '"grok.com/share"',
    '"poe.com/s/"',
    '"chat.deepseek.com/share"',
    '"copilot.microsoft.com/sl/"',
    '"bolt.new"',
    '"v0.dev/r/"',
]

# Chat history export files (exported from AI platforms)
CHAT_EXPORT_PATTERNS = [
    'filename:conversations.json "mapping"',   # ChatGPT export
    'filename:conversations.json "message"',
    'extension:json "chatgpt" "messages"',
    'extension:md "## Human" "## Assistant"',
    'extension:json "claude" "conversation"',
    'filename:gemini_conversation.json',
    'extension:json "perplexity" "messages"',
    'filename:copilot_chat_export.json',
]


class GitHubCodeChannel:
    channel_id = "c4_code.github"

    def __init__(self, token: str | None = None, rate_limiter: RateLimiter | None = None):
        self.token = token or os.environ.get("GITHUB_TOKEN", "")
        self.rate = rate_limiter or RateLimiter(per_host_rps=0.5)

    def _headers(self) -> dict:
        h = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    async def search_code(
        self, q: str, client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        params = {"q": q, "per_page": 100}
        await self.rate.wait(GH_CODE_SEARCH)
        resp = await client.get(
            GH_CODE_SEARCH,
            params=params,
            headers=self._headers(),
            timeout=30,
        )
        if resp.status_code == 403:
            return  # rate limited
        if resp.status_code != 200:
            return
        data = resp.json()
        for item in data.get("items", []):
            url = item.get("html_url", "")
            raw_url = item.get("url", "").replace(
                "api.github.com/repos", "raw.githubusercontent.com"
            ).replace("/contents/", "/")
            repo = item.get("repository", {})
            yield Hit(
                url=url,
                url_norm=url,
                platform="github",
                channel="c4_code",
                engine="github_code_search",
                title=item.get("name", ""),
                snippet=f"{repo.get('full_name', '')} — {item.get('path', '')}",
                generation=generation,
            )

    async def search_ai_configs(
        self, org: str | None, client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        """Search for AI tool config files that leak API keys."""
        for pattern in AI_CONFIG_FILES:
            q = pattern
            if org:
                q += f" org:{org}"
            async for hit in self.search_code(q, client, generation):
                yield hit

    async def search_chat_exports(
        self, seed: str, client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        """Search for exported AI chat history files containing seed term."""
        for pattern in CHAT_EXPORT_PATTERNS:
            q = f'{pattern} "{seed}"'
            async for hit in self.search_code(q, client, generation):
                yield hit

    async def search_share_links(
        self, seed: str, client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        """Search for AI share links containing seed term."""
        for link_pattern in SHARE_LINK_PATTERNS:
            q = f'{link_pattern} "{seed}"'
            async for hit in self.search_code(q, client, generation):
                yield hit

    async def search_gist(
        self, seed: str, client: httpx.AsyncClient, generation: int = 0
    ) -> AsyncIterator[Hit]:
        """Search GitHub Gists for seed term."""
        q = f'"{seed}" extension:json'
        params = {"q": q, "per_page": 30}
        await self.rate.wait("https://api.github.com/search/code")
        resp = await client.get(
            "https://api.github.com/search/code",
            params={**params, "q": q + " type:gist"},
            headers=self._headers(),
            timeout=30,
        )
        if resp.status_code != 200:
            return
        for item in resp.json().get("items", []):
            url = item.get("html_url", "")
            yield Hit(
                url=url, url_norm=url, platform="github_gist",
                channel="c4_code", engine="github_gist_search",
                title=item.get("name", ""), generation=generation,
            )
