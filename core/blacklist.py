"""Persistent thread-safe email & domain blacklist manager (JSON + TXT)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import threading

from core.constants import BLACKLIST_JSON, BLACKLIST_TXT, SHARED_PUBLIC_PROVIDERS
from core.datasets import extract_domain, extract_email


@dataclass
class BlacklistEntry:
    value: str  # email or domain
    kind: str  # "email" or "domain"
    reason: str
    score: float
    source: str
    added_at: str


class BlacklistManager:
    """Stores, queries, and automatically updates blacklisted emails and domains."""

    def __init__(
        self,
        json_path: Path = BLACKLIST_JSON,
        txt_path: Path = BLACKLIST_TXT,
    ) -> None:
        self.json_path = json_path
        self.txt_path = txt_path
        try:
            self.json_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        self._lock = threading.RLock()
        self.emails: dict[str, BlacklistEntry] = {}
        self.domains: dict[str, BlacklistEntry] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            if not self.json_path.exists():
                return
            try:
                data = json.loads(self.json_path.read_text(encoding="utf-8"))
                self.emails = {
                    key.lower(): BlacklistEntry(**raw)
                    for key, raw in data.get("emails", {}).items()
                }
                self.domains = {
                    key.lower(): BlacklistEntry(**raw)
                    for key, raw in data.get("domains", {}).items()
                }
            except Exception:
                self.emails = {}
                self.domains = {}

    def save(self) -> None:
        with self._lock:
            payload = {
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "total_emails": len(self.emails),
                "total_domains": len(self.domains),
                "emails": {k: asdict(v) for k, v in sorted(self.emails.items())},
                "domains": {k: asdict(v) for k, v in sorted(self.domains.items())},
            }
            json_content = json.dumps(payload, ensure_ascii=False, indent=2)
            lines = ["# Blacklisted Emails"] + sorted(self.emails.keys())
            if self.domains:
                lines += ["", "# Blacklisted Domains"] + sorted(self.domains.keys())
            txt_content = "\n".join(lines) + "\n"
            try:
                self.json_path.write_text(json_content, encoding="utf-8")
                self.txt_path.write_text(txt_content, encoding="utf-8")
            except OSError:
                # Serverless read-only filesystem fallback (e.g. Vercel /var/task)
                fallback_dir = Path(tempfile.gettempdir()) / "spam-guard"
                try:
                    fallback_dir.mkdir(parents=True, exist_ok=True)
                    (fallback_dir / self.json_path.name).write_text(
                        json_content, encoding="utf-8"
                    )
                    (fallback_dir / self.txt_path.name).write_text(
                        txt_content, encoding="utf-8"
                    )
                except OSError:
                    pass

    def seed_from_sefinek(self, emails: set[str]) -> int:
        with self._lock:
            added = 0
            now = datetime.now(timezone.utc).isoformat()
            for em in emails:
                norm = em.strip().lower()
                if norm and norm not in self.emails:
                    self.emails[norm] = BlacklistEntry(
                        value=norm,
                        kind="email",
                        reason="Seeded from sefinek/Blacklisted-Emails",
                        score=1.0,
                        source="sefinek/Blacklisted-Emails",
                        added_at=now,
                    )
                    added += 1
            if added:
                self.save()
            return added

    def add_email(
        self, email: str, reason: str, score: float = 1.0, source: str = "auto-detector"
    ) -> bool:
        with self._lock:
            norm = extract_email(email)
            if not norm or "@" not in norm:
                return False
            existed = norm in self.emails
            self.emails[norm] = BlacklistEntry(
                value=norm,
                kind="email",
                reason=reason,
                score=round(score, 4),
                source=source,
                added_at=datetime.now(timezone.utc).isoformat(),
            )
            self.save()
            return not existed

    def add_domain(
        self,
        domain: str,
        reason: str,
        score: float = 1.0,
        source: str = "auto-detector",
    ) -> bool:
        with self._lock:
            norm = extract_domain(domain)
            if not norm or "." not in norm or norm in SHARED_PUBLIC_PROVIDERS:
                return False
            existed = norm in self.domains
            self.domains[norm] = BlacklistEntry(
                value=norm,
                kind="domain",
                reason=reason,
                score=round(score, 4),
                source=source,
                added_at=datetime.now(timezone.utc).isoformat(),
            )
            self.save()
            return not existed

    def remove(self, value: str) -> bool:
        with self._lock:
            norm = value.strip().lower()
            removed = False
            if norm in self.emails:
                del self.emails[norm]
                removed = True
            if norm in self.domains:
                del self.domains[norm]
                removed = True
            if removed:
                self.save()
            return removed

    def is_blacklisted_email(self, email: str) -> bool:
        with self._lock:
            return extract_email(email) in self.emails

    def is_blacklisted_domain(self, domain: str) -> bool:
        with self._lock:
            return extract_domain(domain) in self.domains

    def list_entries(
        self,
        *,
        kind: str | None = None,
        query: str = "",
        limit: int = 50,
    ) -> list[dict[str, object]]:
        with self._lock:
            entries: list[BlacklistEntry] = []
            if kind in (None, "", "all", "email"):
                entries.extend(self.emails.values())
            if kind in (None, "", "all", "domain"):
                entries.extend(self.domains.values())
            q = query.strip().lower()
            if q:
                entries = [
                    e
                    for e in entries
                    if q in e.value.lower()
                    or q in e.reason.lower()
                    or q in e.source.lower()
                ]
            entries.sort(key=lambda e: e.added_at, reverse=True)
            return [asdict(e) for e in entries[: max(1, min(limit, 500))]]
