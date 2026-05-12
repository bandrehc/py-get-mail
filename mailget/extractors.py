"""Email extraction and normalisation.

All regex patterns are compiled once at import time — callers must NOT
re-compile them inside loops.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

# ── Module-level compiled patterns ────────────────────────────────────────────

EMAIL_RE = re.compile(
    r"(?:mailto:)?([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})"
)

# Used by the crawler to pull links; compiled once here, reused everywhere.
HREF_RE = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)

_DEOBFUSCATE: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\s*\[\s*at\s*\]\s*", re.I), "@"),
    (re.compile(r"\s+at\s+", re.I), "@"),
    (re.compile(r"\s*\(\s*at\s*\)\s*", re.I), "@"),
    (re.compile(r"\s*\[\s*dot\s*\]\s*", re.I), "."),
    (re.compile(r"\s+dot\s+", re.I), "."),
    (re.compile(r"\s*\(\s*dot\s*\)\s*", re.I), "."),
]

_MAILTO_LEN = len("mailto:")


# ── Public API ────────────────────────────────────────────────────────────────

def normalize_email(raw: str) -> str:
    """Deobfuscate and clean a raw email string."""
    s = raw.strip()
    for pat, rep in _DEOBFUSCATE:
        s = pat.sub(rep, s)
    if s.lower().startswith("mailto:"):
        s = s[_MAILTO_LEN:]
    s = s.replace("\\", "")
    return s.strip("<> ,;")


def should_exclude(email: str, exclude_keywords: Tuple[str, ...]) -> bool:
    low = email.lower()
    return any(kw in low for kw in exclude_keywords)


def extract_emails(
    text: Optional[str],
    exclude_keywords: Tuple[str, ...] = (),
) -> List[str]:
    """Extract, normalise and deduplicate emails from *text*."""
    if not text:
        return []
    seen: set[str] = set()
    result: List[str] = []
    for raw in EMAIL_RE.findall(text):
        email = normalize_email(raw)
        key = email.lower()
        if (
            "@" in email
            and not email.endswith("@")
            and key not in seen
            and not should_exclude(email, exclude_keywords)
        ):
            seen.add(key)
            result.append(email)
    return result


def unique_emails(
    emails: List[str],
    exclude_keywords: Tuple[str, ...] = (),
) -> List[str]:
    """Deduplicate a list of already-normalised emails (preserves first occurrence)."""
    seen: set[str] = set()
    result: List[str] = []
    for email in emails:
        key = email.lower()
        if (
            "@" in email
            and not email.endswith("@")
            and key not in seen
            and not should_exclude(email, exclude_keywords)
        ):
            seen.add(key)
            result.append(email)
    return result


def extract_hrefs(html: str) -> List[str]:
    """Return all href attribute values from *html*."""
    return HREF_RE.findall(html)
