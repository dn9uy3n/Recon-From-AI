from __future__ import annotations
import re
from pathlib import Path
from typing import AsyncIterator
import httpx
import yaml
from ....core.models import Hit
from ....core.ratelimit import RateLimiter

PLATFORMS_YAML = Path(__file__).parent.parent.parent.parent / "config" / "platforms.yaml"


class AIPlatformChannel:
    """
    Generates discovery queries for all AI platforms from platforms.yaml.
    Dorks focused on finding share links by seed terms.
    """
    channel_id = "c6_aiplatform"

    def __init__(self, rate_limiter: RateLimiter | None = None):
        self.rate = rate_limiter or RateLimiter(per_host_rps=0.5)
        self._platforms: list[dict] = []

    def load_platforms(self) -> list[dict]:
        if not self._platforms and PLATFORMS_YAML.exists():
            data = yaml.safe_load(PLATFORMS_YAML.read_text(encoding="utf-8"))
            self._platforms = (data or {}).get("platforms", [])
        return self._platforms

    def generate_dorks(self, seed_term: str) -> list[tuple[str, str]]:
        """Generate (dork_query, platform_name) pairs for a seed term."""
        platforms = self.load_platforms()
        dorks = []
        for p in platforms:
            name = p.get("name", "")
            for pattern in p.get("url_patterns", []):
                # Extract domain from pattern
                domain_match = re.match(r'^(?:https?://)?([^/]+)', pattern)
                if domain_match:
                    domain = domain_match.group(1).lstrip("*.")
                    if "{id}" in pattern:
                        dorks.append((f'site:{domain} "{seed_term}"', name))
                        break
        return dorks[:20]  # cap per seed term
