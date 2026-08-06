from __future__ import annotations
import asyncio
import time
from collections import defaultdict
from urllib.parse import urlparse


class TokenBucket:
    def __init__(self, rate: float, burst: float = 1.0):
        self.rate = rate      # tokens per second
        self.burst = burst
        self._tokens = burst
        self._last = time.monotonic()

    def consume(self) -> float:
        """Returns seconds to wait (0 if immediate)."""
        now = time.monotonic()
        elapsed = now - self._last
        self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
        self._last = now
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return 0.0
        wait = (1.0 - self._tokens) / self.rate
        return wait


class RateLimiter:
    """Per-host rate limiter + global delay floor."""

    def __init__(self, per_host_rps: float = 1.0, global_delay: float = 0.0):
        self.per_host_rps = per_host_rps
        self.global_delay = global_delay
        self._buckets: dict[str, TokenBucket] = defaultdict(
            lambda: TokenBucket(per_host_rps)
        )
        self._lock = asyncio.Lock()

    def _host(self, url: str) -> str:
        return urlparse(url).hostname or url

    async def wait(self, url: str) -> None:
        host = self._host(url)
        async with self._lock:
            bucket = self._buckets[host]
            wait_sec = bucket.consume()
        if wait_sec > 0:
            await asyncio.sleep(wait_sec)
        if self.global_delay > 0:
            await asyncio.sleep(self.global_delay)
