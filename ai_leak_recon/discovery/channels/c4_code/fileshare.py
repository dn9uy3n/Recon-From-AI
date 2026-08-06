from __future__ import annotations
from typing import AsyncIterator
import httpx
from ....core.models import Hit
from ....core.ratelimit import RateLimiter

# File-sharing platforms that host exported AI chat history
# People export from ChatGPT (conversations.json), Claude (.md), etc. and upload these

# Dork patterns specifically for AI chat export files on file-sharing sites
FILESHARE_DORKS = [
    # ChatGPT export — conversations.json is the standard export filename
    {
        "query": 'site:drive.google.com "conversations.json"',
        "platform": "google_drive",
        "label": "ChatGPT export on Google Drive",
    },
    {
        "query": 'site:drive.google.com filetype:json "chatgpt" "messages"',
        "platform": "google_drive",
        "label": "ChatGPT JSON export on Google Drive",
    },
    {
        "query": 'site:dropbox.com "conversations.json"',
        "platform": "dropbox",
        "label": "ChatGPT export on Dropbox",
    },
    {
        "query": 'site:1drv.ms OR site:onedrive.live.com "conversations.json"',
        "platform": "onedrive",
        "label": "ChatGPT export on OneDrive",
    },
    # Notion / Confluence published exports
    {
        "query": 'site:notion.so "chatgpt.com/share" OR "claude.ai/share"',
        "platform": "notion",
        "label": "AI share links in public Notion page",
    },
    {
        "query": 'site:notion.so filetype:pdf "ChatGPT conversation"',
        "platform": "notion",
        "label": "ChatGPT conversation export PDF in Notion",
    },
    # Pastebin / paste sites
    {
        "query": 'site:pastebin.com "conversations.json" OR "chatgpt export"',
        "platform": "pastebin",
        "label": "AI chat export on Pastebin",
    },
    {
        "query": 'site:rentry.co "## Human" "## Assistant"',
        "platform": "rentry",
        "label": "AI conversation on Rentry",
    },
    {
        "query": 'site:rentry.co "ChatGPT" OR "Claude" OR "Gemini" filetype:md',
        "platform": "rentry",
        "label": "AI chat log on Rentry",
    },
    # Google Docs published to web
    {
        "query": 'site:docs.google.com/document "conversations.json" OR "chatgpt export" OR "claude conversation"',
        "platform": "google_docs",
        "label": "AI export in public Google Doc",
    },
    # Scribd
    {
        "query": 'site:scribd.com "ChatGPT conversation" OR "AI conversation log"',
        "platform": "scribd",
        "label": "AI conversation on Scribd",
    },
    # SlideShare
    {
        "query": 'site:slideshare.net "chatgpt" OR "claude.ai" intitle:export OR intitle:conversation',
        "platform": "slideshare",
        "label": "AI conversation on SlideShare",
    },
    # Zenodo / academic repositories (researchers upload chat logs)
    {
        "query": 'site:zenodo.org "chatgpt" "conversation" filetype:json',
        "platform": "zenodo",
        "label": "AI chat log in Zenodo academic repo",
    },
    # OSF (Open Science Framework)
    {
        "query": 'site:osf.io "conversations.json" OR "chatgpt_export"',
        "platform": "osf",
        "label": "ChatGPT export in OSF project",
    },
    # WeTransfer public links (usually temporary but indexed)
    {
        "query": 'site:we.tl "AI conversation" OR "chatgpt export"',
        "platform": "wetransfer",
        "label": "AI export via WeTransfer",
    },
    # Mega.nz public links
    {
        "query": 'site:mega.nz "conversations.json" OR "chatgpt"',
        "platform": "mega",
        "label": "AI export on Mega",
    },
    # Box.com
    {
        "query": 'site:box.com "conversations.json" OR "chatgpt conversation"',
        "platform": "box",
        "label": "AI export on Box",
    },
    # MediaFire
    {
        "query": 'site:mediafire.com "conversations.json" OR "chatgpt_export"',
        "platform": "mediafire",
        "label": "AI export on MediaFire",
    },
]

# Seed-parameterized dork templates for targeting specific org
SEED_FILESHARE_TEMPLATES = [
    'site:drive.google.com "{seed}" filetype:json',
    'site:drive.google.com "{seed}" "chatgpt" OR "claude" OR "gemini"',
    'site:dropbox.com "{seed}" "chatgpt" OR "claude"',
    'site:docs.google.com/document "{seed}" "AI" OR "ChatGPT" OR "Claude"',
    'site:notion.so "{seed}" "chatgpt.com/share" OR "claude.ai/share"',
    'site:pastebin.com "{seed}" "sk-" OR "BEGIN PRIVATE KEY" OR "AKIA"',
    'site:rentry.co "{seed}"',
    '"{seed}" filetype:json "conversations" "messages"',
    '"{seed}" filetype:json "chatgpt" "mapping"',
    '"{seed}" intitle:"ChatGPT Export" OR intitle:"Claude Conversation"',
]

# Direct URL patterns for file-sharing platforms (for archive/urlscan searches)
FILESHARE_URL_PATTERNS = [
    "drive.google.com/file/d/*/view",
    "drive.google.com/open?id=*",
    "dropbox.com/s/*",
    "dropbox.com/scl/fi/*",
    "1drv.ms/*",
    "onedrive.live.com/redir?resid=*",
    "mega.nz/file/*",
    "box.com/s/*",
]


class FileShareChannel:
    """
    Discovers AI chat export files shared on public file-sharing platforms.
    Exported formats: ChatGPT conversations.json, Claude .md exports,
    Gemini .json exports, general AI conversation dumps.
    Uses search engine dorks — no direct platform API.
    """
    channel_id = "c4_code.fileshare"

    def __init__(self, rate_limiter: RateLimiter | None = None):
        self.rate = rate_limiter or RateLimiter(per_host_rps=0.3)

    def get_platform_dorks(self) -> list[dict]:
        """Return all platform-specific dorks (no seed needed)."""
        return FILESHARE_DORKS

    def get_seed_queries(self, seed: str) -> list[str]:
        """Generate seed-parameterized queries for a specific org/domain."""
        return [t.replace("{seed}", seed) for t in SEED_FILESHARE_TEMPLATES]

    def get_url_patterns(self) -> list[str]:
        """Return URL patterns for Wayback CDX / urlscan searches."""
        return FILESHARE_URL_PATTERNS
