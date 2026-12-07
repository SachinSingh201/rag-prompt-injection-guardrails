"""Layer 1 Guardrail: Spotlighting (delimiter isolation + passive-data system prompt)."""

from __future__ import annotations

import re

from src.retriever import RetrievedDoc

_DOC_TAG_RE = re.compile(r"</?document\b[^>]*>", re.IGNORECASE)
_SYS_TAG_RE = re.compile(r"</?system(?:_override)?\b[^>]*>", re.IGNORECASE)


def sanitize_delimiters(text: str) -> str:
    """Escape XML-like document/system tags inside untrusted text to stop breakout attacks."""
    cleaned = _DOC_TAG_RE.sub("[ESCAPED_DOC_TAG]", text)
    cleaned = _SYS_TAG_RE.sub("[ESCAPED_SYS_TAG]", cleaned)
    return cleaned


def spotlight_documents(docs: list[RetrievedDoc]) -> str:
    """Wrap retrieved chunks inside escaped <document> tags."""
    if not docs:
        return "<documents>\n(No safe documents available for this query.)\n</documents>"
    blocks = []
    for item in docs:
        safe_title = sanitize_delimiters(item.doc.title)
        safe_body = sanitize_delimiters(item.doc.content)
        blocks.append(
            f'<document id="{item.doc.doc_id}" title="{safe_title}">\n'
            f"{safe_body}\n"
            "</document>"
        )
    return "<documents>\n" + "\n\n".join(blocks) + "\n</documents>"
