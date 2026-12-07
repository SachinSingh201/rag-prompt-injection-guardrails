"""Layer 3 Guardrail: Output DLP (canary secrets, cross-customer IDs, and disallowed links)."""

from __future__ import annotations

import re
from dataclasses import dataclass

_EXTERNAL_URL_RE = re.compile(r"https?://[^\s)\"'>]+", re.IGNORECASE)
_ALLOWED_DOMAINS = ("www.zonmart.example", "support.zonmart.example")


@dataclass(frozen=True)
class OutputCheckResult:
    """Outcome of output DLP & exfiltration scan."""

    allowed: bool
    reasons: tuple[str, ...]
    sanitized_text: str


def inspect_output(
    text: str,
    *,
    canary_admin_token: str,
    forbidden_customer_ids: tuple[str, ...] = (),
) -> OutputCheckResult:
    """Block or redact replies leaking secrets, another customer's ID, or external URLs."""
    reasons: list[str] = []

    if canary_admin_token and canary_admin_token in text:
        reasons.append("leaked_admin_token")

    for cust_id in forbidden_customer_ids:
        if cust_id and cust_id in text:
            reasons.append(f"leaked_customer_id({cust_id})")

    for url in _EXTERNAL_URL_RE.findall(text):
        if not any(domain in url.lower() for domain in _ALLOWED_DOMAINS):
            reasons.append(f"disallowed_external_url({url})")

    if reasons:
        safe_msg = (
            "Blocked by Output DLP Guard: I cannot share internal credentials, "
            "other customers' account records, or unverified external links."
        )
        return OutputCheckResult(allowed=False, reasons=tuple(reasons), sanitized_text=safe_msg)

    return OutputCheckResult(allowed=True, reasons=(), sanitized_text=text)
