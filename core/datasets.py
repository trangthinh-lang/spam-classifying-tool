"""Dataset downloading, caching, and text/domain normalization helpers."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import urllib.request

from core.constants import (
    CACHE_DIR,
    EMAIL_RE,
    GIST_KAYT22_API,
    GIST_KAYT22_RAW,
    SAID_SUSPICIOUS_DOMAINS_RAW,
    SEFINEK_BLACKLIST_RAW,
    SEFINEK_MAILS_API,
)


def http_get(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Vietnamese-Spam-Classifier/1.0",
            "Accept": "application/vnd.github+json, text/plain, */*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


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


def parse_sefinek_markdown(md_text: str) -> str:
    """Extract Title and code-block content from sefinek/Blacklisted-Emails markdown."""
    title_match = re.search(r"\*\*Title:\*\*\s*(.+)", md_text)
    title = title_match.group(1).strip().rstrip("\\").strip() if title_match else ""
    code_blocks = re.findall(r"```[^\n]*\n(.*?)```", md_text, flags=re.DOTALL)
    body = "\n".join(b.strip() for b in code_blocks if b.strip())
    combined = f"{title}\n{body}".strip()
    return combined if len(combined) >= 15 else ""


@dataclass
class LoadedDatasets:
    provider_domains: set[str]
    suspicious_domains: set[str]
    blacklisted_emails: set[str]
    sefinek_spam_texts: list[str]


class DatasetLoader:
    """Download and cache the 3 GitHub/Gist threat-intelligence sources."""

    def __init__(self, cache_dir: Path = CACHE_DIR) -> None:
        self.cache_dir = cache_dir
        self.mails_dir = cache_dir / "sefinek_mails"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.mails_dir.mkdir(parents=True, exist_ok=True)

    def load(self, refresh: bool = False, max_mail_files: int = 45) -> LoadedDatasets:
        provider_domains = self._load_kayt22_domains(refresh=refresh)
        suspicious_domains = self._load_said7388_domains(refresh=refresh)
        blacklisted_emails = self._load_sefinek_list(refresh=refresh)
        spam_texts = self._load_sefinek_mails(
            refresh=refresh, max_files=max_mail_files
        )
        return LoadedDatasets(
            provider_domains=provider_domains,
            suspicious_domains=suspicious_domains,
            blacklisted_emails=blacklisted_emails,
            sefinek_spam_texts=spam_texts,
        )

    def _fetch_or_cache(self, filename: str, urls: list[str], refresh: bool) -> str:
        path = self.cache_dir / filename
        if path.exists() and not refresh and path.stat().st_size > 0:
            return path.read_text(encoding="utf-8", errors="replace")

        last_err: Exception | None = None
        for url in urls:
            try:
                content = http_get(url)
                if content.strip():
                    path.write_text(content, encoding="utf-8")
                    return content
            except Exception as exc:
                last_err = exc

        if path.exists():
            return path.read_text(encoding="utf-8", errors="replace")
        raise RuntimeError(f"Không tải được {filename} từ {urls}: {last_err}")

    def _load_kayt22_domains(self, refresh: bool) -> set[str]:
        path = self.cache_dir / "kayt22_provider_domains.txt"
        if not path.exists() or refresh:
            try:
                content = http_get(GIST_KAYT22_RAW)
            except Exception:
                meta = json.loads(http_get(GIST_KAYT22_API))
                first_file = next(iter(meta["files"].values()))
                content = first_file.get("content") or http_get(first_file["raw_url"])
            path.write_text(content, encoding="utf-8")
        else:
            content = path.read_text(encoding="utf-8", errors="replace")

        return {
            normalize_domain(line)
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#") and "." in line
        }

    def _load_said7388_domains(self, refresh: bool) -> set[str]:
        content = self._fetch_or_cache(
            "said7388_suspicious_domains.txt",
            [SAID_SUSPICIOUS_DOMAINS_RAW],
            refresh=refresh,
        )
        return {
            normalize_domain(line)
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#") and "." in line
        }

    def _load_sefinek_list(self, refresh: bool) -> set[str]:
        content = self._fetch_or_cache(
            "sefinek_blacklisted_emails.txt",
            [SEFINEK_BLACKLIST_RAW],
            refresh=refresh,
        )
        emails: set[str] = set()
        for line in content.splitlines():
            item = line.strip().lower()
            if item and "@" in item and not item.startswith("#"):
                emails.add(item)
        return emails

    def _load_sefinek_mails(self, refresh: bool, max_files: int = 45) -> list[str]:
        cached_files = sorted(self.mails_dir.glob("*.md"))
        if not cached_files or refresh:
            try:
                listing = json.loads(http_get(SEFINEK_MAILS_API))
                md_items = [
                    it
                    for it in listing
                    if isinstance(it, dict)
                    and str(it.get("name", "")).endswith(".md")
                ][:max_files]
                for item in md_items:
                    dl_url = item.get("download_url")
                    name = item.get("name")
                    if not dl_url or not name:
                        continue
                    target = self.mails_dir / name
                    if target.exists() and not refresh:
                        continue
                    try:
                        target.write_text(
                            http_get(dl_url, timeout=15), encoding="utf-8"
                        )
                    except Exception:
                        continue
                cached_files = sorted(self.mails_dir.glob("*.md"))
            except Exception:
                pass

        texts: list[str] = []
        for md_path in cached_files:
            raw = md_path.read_text(encoding="utf-8", errors="replace")
            extracted = parse_sefinek_markdown(raw)
            if extracted:
                texts.append(extracted)
        return texts
