from __future__ import annotations
import re
from ..core.models import Document

# Patterns to find linked artifacts/files within fetched document text
ARTIFACT_LINK_PATTERNS = [
    # GitHub Gist links
    r'https?://gist\.github\.com/[A-Za-z0-9_-]+/[A-Za-z0-9]+',
    # Pastebin raw
    r'https?://pastebin\.com/(?:raw/)?[A-Za-z0-9]+',
    # Google Drive
    r'https?://drive\.google\.com/file/d/[A-Za-z0-9_-]+',
    # Dropbox
    r'https?://(?:www\.)?dropbox\.com/s/[A-Za-z0-9]+/[^\s"\'<>]+',
    # Other AI share links (pivot)
    r'https?://chatgpt\.com/share/[0-9a-f-]{36}',
    r'https?://claude\.ai/share/[0-9a-f-]{36}',
    r'https?://claude\.ai/artifacts/[0-9a-f-]{36}',
    r'https?://perplexity\.ai/search/[A-Za-z0-9_-]+',
    # Raw file links
    r'https?://raw\.githubusercontent\.com/[^\s"\'<>]+\.(?:env|json|yaml|yml|pem|key|txt)',
]

def extract_artifact_urls(doc: Document) -> list[str]:
    """Find linked artifact URLs in document text for further fetching."""
    found = []
    for pattern in ARTIFACT_LINK_PATTERNS:
        matches = re.findall(pattern, doc.text, re.I)
        found.extend(matches)
    return list(dict.fromkeys(found))  # dedupe
