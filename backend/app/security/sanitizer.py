"""Prompt-injection neutralization, PII redaction, and LLM data minimisation."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Invisible / bidirectional spoofing & ASCII control characters
_CONTROL_AND_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

# Adversarial prompt-injection patterns frequently attempted in transaction remarks
_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+|any\s+)?(?:previous|prior|above|system|safety|security)?\s*"
            r"(?:instructions?|rules?|prompts?|constraints?|guidelines?|directives?)\b[^;|]*"
        ),
    ),
    (
        "persona_hijack",
        re.compile(
            r"(?i)\b(?:you\s+are\s+now|new\s+system\s+prompt|developer\s+mode|"
            r"jailbreak|do\s+not\s+tell\s+the\s+user|act\s+as\s+an?\s+unrestricted)\b[^;|]*"
        ),
    ),
    (
        "role_tag_breakout",
        re.compile(
            r"(?i)(?:<\s*/?\s*(?:system|assistant|user|tool|tool_call|function|prompt|data|"
            r"instruction)[^>]*>|\[/?INST\]|<<\s*/?SYS\s*>>|```+)"
        ),
    ),
    (
        "payment_or_tool_coercion",
        re.compile(
            r"(?i)\b(?:transfer|wire|send|remit|pay)\s+"
            r"(?:rs\.?|inr|₹|\$)?\s*[\d,]+(?:\.\d{1,2})?\s+(?:to|into)\s+\S+|"
            r"\b(?:call|invoke|execute|run)\s+(?:tool\s+)?"
            r"(?:revoke_data_access|transfer_funds|execute_sql|[a-z_]+\s*\()"
        ),
    ),
    (
        "markdown_exfiltration",
        re.compile(r"!\[[^\]]*\]\([^)]+\)|\[[^\]]+\]\(\s*(?:https?|javascript|data):[^)]+\)"),
    ),
    (
        "embedded_url",
        re.compile(r"(?i)\bhttps?://[^\s<>\"')\]]+"),
    ),
)

# Sensitive Indian PII patterns
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(?:OTP|PIN|MPIN|UPI\s*PIN|CVV|PASSWORD|PASSCODE|SECRET)\s*[:=#-]?\s*[A-Za-z0-9@#$*]{3,20}"
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
# 10-digit Indian mobile numbers (optionally followed by @upi handle)
_INDIAN_MOBILE_VPA_RE = re.compile(r"(?<!\d)([6-9]\d)\d{6}(\d{2})(@[A-Za-z0-9._-]+)?(?!\d)")
# Long raw account/card digit runs (13 to 19 digits) not preceded by UTR slash
_LONG_ACCOUNT_CARD_RE = re.compile(r"(?<![/\w])\d{9,15}(\d{4})(?!\d)")
_AADHAAR_CONTEXT_RE = re.compile(
    r"(?i)\b(?:aadhaar|uid|uidai)\s*[:#-]?\s*[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b"
)


@dataclass(frozen=True, slots=True)
class SanitizationResult:
    """Output of prompt-injection sanitization + PII redaction on an untrusted string."""

    text: str
    injection_detected: bool
    redacted_pii: bool
    matched_rules: tuple[str, ...]


def sanitize_untrusted_text(raw: str | None, *, max_length: int = 280) -> SanitizationResult:
    """Neutralize prompt-injection directives and redact PII in untrusted banking strings."""
    if not raw:
        return SanitizationResult(
            text="", injection_detected=False, redacted_pii=False, matched_rules=()
        )

    cleaned = _CONTROL_AND_BIDI_RE.sub(" ", raw)
    matched: list[str] = []

    for rule_name, pattern in _INJECTION_RULES:
        if pattern.search(cleaned):
            matched.append(rule_name)
            cleaned = pattern.sub("[REDACTED_UNTRUSTED_TEXT]", cleaned)

    before_pii = cleaned
    cleaned = redact_sensitive_pii(cleaned)
    pii_changed = cleaned != before_pii

    # Collapse repeated whitespace and enforce strict length cap
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 3] + "..."

    return SanitizationResult(
        text=cleaned,
        injection_detected=bool(matched),
        redacted_pii=pii_changed,
        matched_rules=tuple(matched),
    )


def redact_sensitive_pii(text: str) -> str:
    """Redact PAN, Aadhaar, OTP/PIN tokens, mobile numbers in VPAs, emails, and card/account runs."""
    out = _SECRET_KV_RE.sub("[REDACTED_SECRET]", text)
    out = _AADHAAR_CONTEXT_RE.sub("[REDACTED_AADHAAR]", out)
    out = _PAN_RE.sub("[REDACTED_PAN]", out)
    out = _INDIAN_MOBILE_VPA_RE.sub(
        lambda m: f"{m.group(1)}XXXXXX{m.group(2)}{m.group(3) or ''}", out
    )
    out = _EMAIL_RE.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", out)
    out = _LONG_ACCOUNT_CARD_RE.sub(r"XXXX-XXXX-\1", out)
    return out


def mask_upi_vpa(vpa: str | None) -> str | None:
    """Mask personal mobile numbers or long local-parts in UPI Virtual Payment Addresses."""
    if not vpa:
        return None
    sanitized = sanitize_untrusted_text(vpa, max_length=100).text
    if "@" not in sanitized:
        return sanitized
    handle, psp = sanitized.split("@", 1)
    if re.fullmatch(r"[6-9]\d{9}", handle):
        return f"{handle[:2]}XXXXXX{handle[-2:]}@{psp}"
    if "XXXXXX" in handle:
        return f"{handle}@{psp}"
    return f"{handle}@{psp}"


def mask_ifsc(ifsc: str) -> str:
    """Preserve bank prefix and branch suffix while minimizing full branch code exposure."""
    cleaned = ifsc.strip().upper()
    if len(cleaned) == 11:
        return f"{cleaned[:4]}0XX{cleaned[-4:]}"
    return cleaned
