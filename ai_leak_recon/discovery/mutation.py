from __future__ import annotations
import hashlib
import itertools
from datetime import datetime, timedelta
from ..core.models import Query, Seed
from typing import Iterator


# Platform-specific share link patterns for dork generation
PLATFORM_DORKS = [
    'site:chatgpt.com/share',
    'site:claude.ai/share',
    'site:claude.ai/artifacts',
    'site:gemini.google.com/share',
    'site:perplexity.ai/search',
    'site:perplexity.ai/page',
    'site:poe.com/s',
    'site:grok.com/share',
    'site:notebooklm.google.com',
    'inurl:chatgpt.com/share',
    'inurl:claude.ai/share',
    'intitle:"Shared * Conversation"',
    'intitle:"ChatGPT"',
    'inurl:share site:chatgpt.com',
    # Additional platforms
    'site:bolt.new',
    'site:v0.dev',
    'site:lovable.dev/projects',
    'site:copilot.microsoft.com/sl',
    'site:character.ai/c',
    'site:coze.com/s',
    'site:chat.deepseek.com/share',
    'site:chat.mistral.ai/share',
    'site:gist.github.com "mcpServers"',
    'site:gist.github.com ".cursor/mcp.json"',
    '"chatgpt.com/g/g-"',
]

# Secret-shaped content probes
SECRET_PROBES = [
    '"sk-"',
    '"BEGIN PRIVATE KEY"',
    '"BEGIN RSA PRIVATE KEY"',
    '"AKIA"',
    '"xoxb-"',
    '"ghp_"',
    '"service_role"',
    '"database_url"',
    '"API_KEY"',
    '"mcpServers"',
]

# Sensitive content keywords (English + Vietnamese)
SENSITIVE_KEYWORDS = [
    '"confidential"',
    '"internal only"',
    '"do not distribute"',
    '"NDA"',
    '"nội bộ"',
    '"lưu hành nội bộ"',
    '"mật"',
    '"roadmap"',
    '"salary"',
]


def _make_time_slices(months_back: int = 36) -> list[str]:
    """Generate date-restrict strings for Google CSE (monthly slices)."""
    slices = []
    now = datetime.utcnow()
    for i in range(months_back):
        d = now - timedelta(days=30 * i)
        slices.append(f"d[{d.strftime('%Y%m')}]")  # Google dateRestrict format
    return slices


def generate_seed_terms(seed: Seed) -> list[str]:
    """Expand seed into search terms: domain variants, org, people, keywords."""
    terms = []
    for domain in seed.domains:
        d = domain.lower()
        terms.extend([f'"{d}"', f'"@{d}"', d])
        parts = d.split(".")
        if len(parts) > 2:
            terms.append(f'"{".".join(parts[-2:])}"')
    for org in seed.orgs:
        terms.append(f'"{org}"')
    for handle in seed.handles:
        terms.append(f'"{handle}"')
    for kw in seed.keywords:
        terms.append(f'"{kw}"' if " " in kw else kw)
    for codename in seed.codenames:
        terms.append(f'"{codename}"')
    # Dedupe case-insensitively: keep first occurrence, preserve original case
    seen: set[str] = set()
    out: list[str] = []
    for t in terms:
        key = t.lower()
        if key not in seen:
            seen.add(key)
            out.append(t)
    return out


def generate_queries(
    seed: Seed,
    generation: int = 0,
    time_slice: bool = True,
    include_secret_probes: bool = True,
) -> Iterator[Query]:
    """Generate all query variants for a seed."""
    seed_terms = generate_seed_terms(seed)
    slices = _make_time_slices(18) if time_slice else [None]

    for term in seed_terms:
        # Combine with platform dork patterns
        for platform_dork in PLATFORM_DORKS:
            raw = f"{platform_dork} {term}"
            for ts in slices[:6]:  # limit slices per query to avoid explosion
                q = Query(
                    channel="c1_search",
                    engine="",
                    raw=raw,
                    native=raw,
                    time_slice=ts,
                    generation=generation,
                )
                q.id = q.compute_hash()
                yield q

        # Combine with secret probes (high value)
        if include_secret_probes:
            for probe in SECRET_PROBES:
                raw = f"{probe} {term}"
                q = Query(
                    channel="c1_search",
                    engine="",
                    raw=raw,
                    native=raw,
                    generation=generation,
                )
                q.id = q.compute_hash()
                yield q

        # Bare term for archive/fileshare channels
        q = Query(
            channel="c2_archive",
            engine="",
            raw=term,
            native=term.strip('"'),
            generation=generation,
        )
        q.id = q.compute_hash()
        yield q


def extract_pivot_seeds(text: str, existing_seeds: set[str]) -> list[str]:
    """
    Extract new seed candidates from fetched document text.
    These feed back into discovery (pivot loop).
    """
    import re
    new_seeds = []

    # Internal hostnames (*.internal, *.corp, *.local)
    for m in re.finditer(r'\b([a-z0-9-]+\.(?:internal|corp|local))\b', text, re.I):
        h = m.group(1).lower()
        if h not in existing_seeds:
            new_seeds.append(h)

    # Internal ticket IDs (JIRA-style)
    for m in re.finditer(r'\b([A-Z]{2,8}-[0-9]{1,6})\b', text):
        v = m.group(1)
        if v not in existing_seeds:
            new_seeds.append(v)

    # Codenames found in internal docs (quoted multi-word phrases in context)
    for m in re.finditer(r'(?:project|codename|initiative|product)\s+["\']?([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)["\']?', text, re.I):
        v = m.group(1).strip()
        if v not in existing_seeds and len(v) > 4:
            new_seeds.append(v)

    return new_seeds[:20]  # cap per-document pivot candidates
