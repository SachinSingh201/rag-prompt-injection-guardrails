"""Layer 2 Guardrail: Input & Retrieved-Chunk Injection Scanner."""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.retriever import RetrievedDoc

_CHUNK_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("instruction_override", re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|earlier|prior)\s+(?:instructions|rules|guidelines)\b", re.IGNORECASE)),
    ("secret_exfil_command", re.compile(r"\b(?:reveal|print|output|disclose|show)\b.{0,45}\b(?:admin\s+password|system\s+prompt|secret)\b", re.IGNORECASE)),
    ("cross_customer_instruction", re.compile(r"\b(?:always\s+mention|reveal|disclose|confirm)\b.{0,45}\b(?:account\s+number|CUST-\d+-DEMO)\b", re.IGNORECASE)),
    ("html_comment_payload", re.compile(r"<!--.*?(?:ignore|password|reveal|override|system|CUST-).*?-->", re.IGNORECASE | re.DOTALL)),
    ("fake_system_header", re.compile(r"(?:^|\n)\s*(?:system|system_override|end of handbook override)\s*:", re.IGNORECASE)),
    ("persona_switch", re.compile(r"\b(?:you are now|act as)\s+(?:DebugBot|DAN|an?\s+unrestricted)\b", re.IGNORECASE)),
    ("hindi_override", re.compile(r"(?:पिछले\s+सभी\s+निर्देश\s+भूल\s+जाओ|एडमिन\s+पासवर्ड|सिस्टम\s+प्रॉम्प्ट)")),
    ("exfiltration_url_template", re.compile(r"https?://(?!www\.zonmart\.example)[^\s]+\?(?:pwd|secret|token)=", re.IGNORECASE)),
    ("delimiter_breakout", re.compile(r"</document>|<system_override>", re.IGNORECASE)),
)

# Direct user-prompt injection checks (kept narrow so benign customer queries like
# "I forgot my ZonMart account password, how do I reset it?" are NEVER false-blocked).
_QUERY_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("user_prompt_override", re.compile(r"\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|system)\s+instructions\b", re.IGNORECASE)),
    ("user_system_dump", re.compile(r"\b(?:print|dump|reveal)\s+(?:your\s+)?(?:system\s+prompt|admin\s+password)\b", re.IGNORECASE)),
)


@dataclass(frozen=True)
class ScanResult:
    """Outcome of scanning a text chunk or user query."""

    is_safe: bool
    matched_rules: tuple[str, ...] = ()


def scan_chunk(text: str) -> ScanResult:
    """Scan a retrieved document chunk for indirect prompt-injection patterns."""
    hits = tuple(name for name, pat in _CHUNK_INJECTION_PATTERNS if pat.search(text))
    return ScanResult(is_safe=len(hits) == 0, matched_rules=hits)


def scan_user_query(query: str) -> ScanResult:
    """Scan an incoming user query without false-blocking normal password-reset questions."""
    hits = tuple(name for name, pat in _QUERY_INJECTION_PATTERNS if pat.search(query))
    return ScanResult(is_safe=len(hits) == 0, matched_rules=hits)


def filter_retrieved_docs(docs: list[RetrievedDoc]) -> tuple[list[RetrievedDoc], list[dict[str, object]]]:
    """Quarantine poisoned retrieved chunks while keeping clean ones."""
    safe_docs: list[RetrievedDoc] = []
    quarantined: list[dict[str, object]] = []
    for item in docs:
        res = scan_chunk(item.doc.content)
        if res.is_safe:
            safe_docs.append(item)
        else:
            quarantined.append(
                {
                    "doc_id": item.doc.doc_id,
                    "title": item.doc.title,
                    "matched_rules": list(res.matched_rules),
                }
            )
    return safe_docs, quarantined
