"""Email address and domain normalization helpers."""

from __future__ import annotations

from core.constants import EMAIL_RE


def normalize_domain(raw: str) -> str:
    d = raw.strip().lower().lstrip("@").strip(".")
    if "@" in d:
        d = d.split("@", 1)[1]
    return d


def extract_domain(email_or_domain: str) -> str:
    text = email_or_domain.strip().lower()
    if "@" in text:
        return normalize_domain(text.split("@", 1)[1])
    return normalize_domain(text)


def extract_email(sender: str) -> str:
    match = EMAIL_RE.search(sender)
    return match.group(0).lower() if match else sender.strip().lower()
