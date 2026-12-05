"""Secret redaction for logs, prompts and exported reports.

Redaction never changes the number of lines in the text, so line numbers stay valid.
"""
from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.S,
)
_TOKEN_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
]
_BEARER = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}")
_URL_CREDS = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s/:@'\"]+:)[^\s/@'\"]+(@)")
_ASSIGNMENT = re.compile(
    r"""(?ix)
    ((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|
        private[_-]?key|auth|credential|client[_-]?secret)[\w-]*["']?\s*[:=]\s*)
    (["'])([^"'\r\n]{4,})\2
    """
)


def _blank_keep_newlines(match: "re.Match[str]") -> str:
    return "[REDACTED PRIVATE KEY]" + "\n" * match.group(0).count("\n")


def redact(text: str) -> str:
    """Return ``text`` with likely secrets replaced. Preserves line count."""
    if not text:
        return text
    text = _PRIVATE_KEY.sub(_blank_keep_newlines, text)
    for pattern in _TOKEN_PATTERNS:
        text = pattern.sub(REDACTED, text)
    text = _BEARER.sub(lambda m: m.group(1) + REDACTED, text)
    text = _URL_CREDS.sub(lambda m: m.group(1) + REDACTED + m.group(2), text)
    text = _ASSIGNMENT.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}{m.group(2)}", text)
    return text
