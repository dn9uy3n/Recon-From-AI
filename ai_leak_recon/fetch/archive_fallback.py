from __future__ import annotations
import httpx
from ..core.models import Document, Hit

WAYBACK_API = "http://archive.org/wayback/available"


async def fetch_archive_snapshot(
    url: str, hit: Hit, client: httpx.AsyncClient
) -> Document | None:
    """Try to fetch latest Wayback Machine snapshot for a 404/gone URL."""
    try:
        resp = await client.get(
            WAYBACK_API,
            params={"url": url},
            timeout=15,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        snapshot = data.get("archived_snapshots", {}).get("closest", {})
        if not snapshot.get("available"):
            return None
        wayback_url = snapshot["url"]
    except Exception:
        return None

    try:
        r = await client.get(wayback_url, timeout=20, follow_redirects=True)
        if r.status_code != 200:
            return None
        text = r.text
    except Exception:
        return None

    import hashlib
    from ..extract.html import extract_text_from_html
    extracted = extract_text_from_html(text.encode(), wayback_url)

    return Document(
        url=url,
        resolved_via="archive",
        platform=hit.platform,
        content_type="text/html",
        text=extracted,
        sha256=hashlib.sha256(extracted.encode()).hexdigest(),
        archive_ref=wayback_url,
        still_public_via_archive=True,
    )
