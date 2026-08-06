from __future__ import annotations
from pathlib import Path


def extract_text(content: bytes, content_type: str, url: str = "") -> str:
    """Route to correct extractor based on content type / URL extension."""
    ct = content_type.lower()
    ext = Path(url).suffix.lower()

    if "pdf" in ct or ext == ".pdf":
        return _extract_pdf(content)
    if "wordprocessingml" in ct or ext in (".docx", ".doc"):
        return _extract_docx(content)
    if "spreadsheetml" in ct or ext in (".xlsx", ".xls"):
        return _extract_xlsx(content)
    if "ipynb" in ct or ext == ".ipynb":
        return _extract_ipynb(content)
    if ext in (".zip", ".gz", ".tar"):
        return ""  # handled separately by archive extractor
    if "html" in ct or ext in (".html", ".htm"):
        from .html import extract_text_from_html
        return extract_text_from_html(content, url)
    # Default: decode as text
    return content.decode("utf-8", errors="replace")


def _extract_pdf(content: bytes) -> str:
    try:
        import io
        from pdfminer.high_level import extract_text_to_fp
        from pdfminer.layout import LAParams
        out = io.StringIO()
        extract_text_to_fp(io.BytesIO(content), out, laparams=LAParams())
        return out.getvalue()
    except Exception:
        return ""


def _extract_docx(content: bytes) -> str:
    try:
        import io
        from docx import Document
        doc = Document(io.BytesIO(content))
        parts = [p.text for p in doc.paragraphs]
        # Also extract from tables and comments
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    parts.append(cell.text)
        return "\n".join(parts)
    except Exception:
        return ""


def _extract_xlsx(content: bytes) -> str:
    try:
        import io
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        parts = []
        for ws in wb.worksheets:
            for row in ws.iter_rows(values_only=True):
                parts.append("\t".join(str(v) if v is not None else "" for v in row))
        return "\n".join(parts)
    except Exception:
        return ""


def _extract_ipynb(content: bytes) -> str:
    try:
        import json
        nb = json.loads(content)
        parts = []
        for cell in nb.get("cells", []):
            src = "".join(cell.get("source", []))
            parts.append(src)
            # Also extract output text (code interpreter results)
            for output in cell.get("outputs", []):
                if "text" in output:
                    parts.append("".join(output["text"]))
                if "data" in output:
                    for mime, data in output["data"].items():
                        if "text" in mime:
                            if isinstance(data, list):
                                parts.append("".join(data))
                            elif isinstance(data, str):
                                parts.append(data)
        return "\n".join(parts)
    except Exception:
        return ""
