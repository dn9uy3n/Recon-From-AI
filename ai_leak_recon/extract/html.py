from __future__ import annotations


def extract_text_from_html(raw: bytes, url: str = "") -> str:
    """Extract readable text from HTML, preserving code blocks."""
    try:
        from readability import Document as ReadDoc
        doc = ReadDoc(raw.decode("utf-8", errors="replace"))
        html_content = doc.summary()
    except Exception:
        html_content = raw.decode("utf-8", errors="replace")

    # Preserve code blocks before stripping tags
    import re
    # Extract code block content
    code_blocks = re.findall(r'<(?:code|pre)[^>]*>(.*?)</(?:code|pre)>', html_content, re.DOTALL | re.I)

    try:
        from selectolax.parser import HTMLParser
        tree = HTMLParser(html_content)
        # Remove script/style
        for tag in tree.css("script, style, nav, footer, header"):
            tag.decompose()
        text = tree.text(separator="\n")
    except Exception:
        text = re.sub(r'<[^>]+>', ' ', html_content)

    # Re-inject code blocks (secrets live here)
    for block in code_blocks:
        # Unescape HTML entities
        block = block.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").replace("&#39;", "'").replace("&quot;", '"')
        text += "\n" + block

    return text.strip()
