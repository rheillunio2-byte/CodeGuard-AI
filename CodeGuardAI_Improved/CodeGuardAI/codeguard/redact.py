"""Secret redaction used for evidence snippets, AI prompts and reports.

Anything that looks like a credential is replaced with a placeholder so that
secrets are never repeated in the UI, exported reports or Gemini requests.
"""
from __future__ import annotations

import re

PLACEHOLDER = "<REDACTED>"

# Names that suggest the assigned value is a credential.
SECRET_NAME = (
    r"(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|auth(?:[_-]?token)?|credential[s]?|bearer)"
)

# High-precision, provider-specific token formats.
TOKEN_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
]

# name = "value"   /   "name": "value"   (group 2 is the quote character)
_ASSIGNED = re.compile(
    r"(?i)([\w.\-]*" + SECRET_NAME + r"[\w.\-]*[\"']?(?:\s*:\s*[A-Za-z_][\w\[\], .]*)?\s*[:=]\s*[bfru]{0,2}([\"']))([^\"'\n]{3,})(\2)"
)


def redact_text(text: str) -> str:
    """Return ``text`` with credential-looking values replaced."""
    if not text:
        return text
    text = _ASSIGNED.sub(lambda m: f"{m.group(1)}{PLACEHOLDER}{m.group(4)}", text)
    for _label, pattern in TOKEN_PATTERNS:
        text = pattern.sub(PLACEHOLDER, text)
    return text


def mask_value(value: str) -> str:
    """Short masked preview such as ``ab…yz (24 chars)`` for display."""
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:2]}…{value[-2:]} ({len(value)} chars)"
