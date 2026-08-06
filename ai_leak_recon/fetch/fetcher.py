from __future__ import annotations
import asyncio
import hashlib
import logging
import os
import re
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, urljoin
import httpx
from ..core.models import Document, Hit
from ..core.ssrf import validate_url, SSRFError
from ..core.ratelimit import RateLimiter

log = logging.getLogger(__name__)

MAX_BYTES_DEFAULT = 2 * 1024 * 1024  # 2 MB

USER_AGENT = (
    "ai-leak-recon/0.1 (security-research; authorized-recon; "
    "+https://github.com/ai-leak-recon)"
)

# Allowlist of content types worth fetching
ALLOWED_CONTENT_TYPES = {
    "text/html", "text/plain", "application/json", "application/javascript",
    "text/markdown", "text/x-markdown", "application/yaml", "text/yaml",
    "application/pdf", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/x-ipynb+json", "text/csv", "application/x-pem-file",
    "application/zip", "application/x-tar", "application/gzip",
    "application/octet-stream",  # fetch and inspect content-type from magic bytes
}

# Blocked extensions — binaries we can't meaningfully scan
BLOCKED_EXTENSIONS = {".exe", ".dll", ".so", ".bin", ".img", ".iso", ".dmg",
                      ".mp4", ".avi", ".mkv", ".mp3", ".wav", ".png", ".jpg",
                      ".jpeg", ".gif", ".bmp", ".webp", ".ico"}


def _ext(url: str) -> str:
    path = urlparse(url).path
    return Path(path).suffix.lower()


def _is_blocked_ext(url: str) -> bool:
    return _ext(url) in BLOCKED_EXTENSIONS


def _content_type_ok(ct: str) -> bool:
    ct_base = ct.split(";")[0].strip().lower()
    return any(ct_base.startswith(a) for a in ALLOWED_CONTENT_TYPES)


class RobotsCache:
    def __init__(self):
        self._cache: dict[str, set[str]] = {}

    async def is_allowed(
        self, url: str, client: httpx.AsyncClient, force: bool = False
    ) -> bool:
        if force:
            return True
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in self._cache:
            try:
                r = await client.get(
                    f"{origin}/robots.txt",
                    headers={"User-Agent": USER_AGENT},
                    timeout=5,
                )
                disallowed: set[str] = set()
                if r.status_code == 200:
                    for line in r.text.splitlines():
                        line = line.strip()
                        if line.lower().startswith("disallow:"):
                            path = line.split(":", 1)[1].strip()
                            if path:
                                disallowed.add(path)
                self._cache[origin] = disallowed
            except Exception:
                self._cache[origin] = set()
        path = parsed.path or "/"
        for blocked in self._cache[origin]:
            if blocked and path.startswith(blocked):
                return False
        return True


class Fetcher:
    def __init__(
        self,
        max_bytes: int = MAX_BYTES_DEFAULT,
        timeout: int = 20,
        rate_limiter: RateLimiter | None = None,
        force_robots: bool = False,
        ssrf_force: bool = False,
        cache_dir: Path | None = None,
    ):
        self.max_bytes = max_bytes
        self.timeout = timeout
        self.rate = rate_limiter or RateLimiter(per_host_rps=1.0)
        self.force_robots = force_robots
        self.ssrf_force = ssrf_force
        self.cache_dir = cache_dir
        self.robots = RobotsCache()
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self):
        self._client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            follow_redirects=False,  # Manual redirect loop validates each hop
            http2=True,
        )
        return self

    async def __aexit__(self, *_):
        if self._client:
            await self._client.aclose()

    def _cache_path(self, url: str) -> Path | None:
        if not self.cache_dir:
            return None
        h = hashlib.sha256(url.encode()).hexdigest()
        return self.cache_dir / h[:2] / f"{h}.txt"

    def _read_cache(self, url: str) -> str | None:
        p = self._cache_path(url)
        if p and p.exists():
            return p.read_text(encoding="utf-8", errors="replace")
        return None

    def _write_cache(self, url: str, text: str) -> None:
        p = self._cache_path(url)
        if p:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")

    async def _resolve_safe(
        self, url: str, client: httpx.AsyncClient, authorized: bool
    ) -> str | None:
        """Walk redirect chain, validating each URL BEFORE following.

        Returns the final (non-redirect) URL, or None if any hop fails the
        SSRF guard or the chain exceeds MAX_HOPS.
        """
        MAX_HOPS = 5
        current = url
        for _ in range(MAX_HOPS):
            log.debug("Redirect hop %d: %s", _ + 1, current)
            try:
                validate_url(current, force=self.ssrf_force and authorized)
            except SSRFError:
                return None
            try:
                resp = await client.get(current, follow_redirects=False, timeout=5)
            except httpx.HTTPError:
                return None
            if resp.status_code not in (301, 302, 303, 307, 308):
                return current
            loc = resp.headers.get("location", "").strip()
            if not loc:
                return current
            current = urljoin(current, loc)
        return None  # too many hops

    async def fetch(self, hit: Hit, authorized: bool = False) -> Document | None:
        url = hit.url
        client = self._client
        if not client:
            raise RuntimeError("Use Fetcher as async context manager")

        if _is_blocked_ext(url):
            log.debug("Skip (blocked ext): %s", url)
            return None

        # Cache
        cached = self._read_cache(url)
        if cached is not None:
            return Document(
                url=url,
                resolved_via="cache",
                platform=hit.platform,
                content_type="text/html",
                text=cached,
                sha256=hashlib.sha256(cached.encode()).hexdigest(),
            )

        # Walk redirect chain, SSRF-validating each hop before following
        final_url = await self._resolve_safe(url, client, authorized)
        if final_url is None:
            return None

        log.info("Fetch  %s", final_url)

        # Robots check
        if not await self.robots.is_allowed(final_url, client, force=self.force_robots or authorized):
            log.debug("Skip (robots.txt): %s", final_url)
            return None

        # Rate limit
        await self.rate.wait(final_url)

        # Stream the validated final URL (follow_redirects=False on client,
        # so no further hops can occur after _resolve_safe cleared it)
        try:
            async with client.stream(
                "GET", final_url, follow_redirects=False, timeout=self.timeout
            ) as resp:
                ct = resp.headers.get("content-type", "")
                log.info("       → %d %s  %s", resp.status_code, ct.split(";")[0].strip(), final_url)
                if not _content_type_ok(ct) and resp.status_code == 200:
                    return None

                chunks = []
                total = 0
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    total += len(chunk)
                    if total > self.max_bytes:
                        break
                    chunks.append(chunk)
                raw = b"".join(chunks)
        except (httpx.HTTPError, OSError):
            return None

        if not raw:
            return None

        # Decode text
        text = raw.decode("utf-8", errors="replace")

        # Extract text from HTML
        ct_base = ct.split(";")[0].strip().lower()
        if "html" in ct_base:
            from ..extract.html import extract_text_from_html
            text = extract_text_from_html(raw, url)

        self._write_cache(url, text)

        doc = Document(
            url=final_url,
            url_norm=final_url,
            resolved_via="html",
            platform=hit.platform,
            content_type=ct_base or "text/plain",
            text=text,
            sha256=hashlib.sha256(text.encode()).hexdigest(),
        )
        return doc
