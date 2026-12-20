"""Thread-safe application service lazily wrapping SpamClassifier and BlacklistManager."""

from __future__ import annotations

from dataclasses import asdict
import threading
from typing import TYPE_CHECKING, Any

from core.constants import DEMO_SAMPLES
from core.eml_parser import parse_email_payload
from core.file_extractor import extract_messages_from_file

if TYPE_CHECKING:
    from core.classifier import SpamClassifier


def _risk_level(score: float, is_spam: bool) -> str:
    if is_spam or score >= 0.75:
        return "high"
    if score >= 0.40:
        return "medium"
    return "low"


class SpamGuardService:
    """Orchestrates email/message spam classification, batch checks, stats, and blacklist."""

    def __init__(self, classifier: SpamClassifier | None = None) -> None:
        self._classifier: SpamClassifier | None = classifier
        self._lock = threading.RLock()

    @property
    def classifier(self) -> SpamClassifier:
        with self._lock:
            if self._classifier is None:
                from core.classifier import SpamClassifier

                self._classifier = SpamClassifier()
            return self._classifier

    def classify_message(
        self,
        *,
        sender: str,
        subject: str = "",
        body: str = "",
        auto_blacklist: bool = True,
        email_auth: dict[str, str] | None = None,
        reply_to: str = "",
        attachments: list[str] | None = None,
        extra_links: list[str] | None = None,
    ) -> dict[str, Any]:
        clean_sender = str(sender or "").strip()
        clean_subject = str(subject or "").strip()
        clean_body = str(body or "").strip()
        if not clean_sender and not clean_subject and not clean_body:
            raise ValueError(
                "Cần nhập ít nhất địa chỉ người gửi, tiêu đề hoặc nội dung thư."
            )
        with self._lock:
            result = self.classifier.classify(
                sender=clean_sender,
                subject=clean_subject,
                body=clean_body,
                auto_blacklist=bool(auto_blacklist),
                email_auth=email_auth,
                reply_to=reply_to,
                attachments=attachments,
                extra_links=extra_links,
            )
            payload = asdict(result)
            payload["verdict"] = "SPAM" if result.is_spam else "HAM"
            payload["risk_level"] = _risk_level(result.risk_score, result.is_spam)
            return payload

    def parse_eml(
        self,
        raw: bytes | str,
        *,
        filename: str = "",
        encoding: str = "utf-8",
    ) -> dict[str, Any]:
        parsed_list = parse_email_payload(
            raw, filename=filename, encoding=encoding
        )
        emails = [asdict(item) for item in parsed_list]
        return {"count": len(emails), "emails": emails}

    def classify_eml(
        self,
        raw: bytes | str,
        *,
        filename: str = "",
        encoding: str = "utf-8",
        auto_blacklist: bool = True,
    ) -> dict[str, Any]:
        parsed_list = parse_email_payload(
            raw, filename=filename, encoding=encoding
        )
        items: list[dict[str, Any]] = []
        for parsed in parsed_list:
            cls_result = self.classify_message(
                sender=parsed.sender,
                subject=parsed.subject,
                body=parsed.body,
                auto_blacklist=auto_blacklist,
                email_auth=parsed.auth or None,
                reply_to=parsed.reply_to,
                attachments=parsed.attachments or None,
                extra_links=parsed.links or None,
            )
            items.append(
                {
                    "email": asdict(parsed),
                    "classification": cls_result,
                }
            )
        spam_count = sum(1 for it in items if it["classification"]["is_spam"])
        return {
            "total": len(items),
            "spamCount": spam_count,
            "hamCount": len(items) - spam_count,
            "items": items,
        }

    def parse_file(
        self,
        raw: bytes | str,
        *,
        filename: str = "",
        encoding: str = "utf-8",
        max_messages: int = 100,
    ) -> dict[str, Any]:
        parsed_list, file_type = extract_messages_from_file(
            raw, filename=filename, encoding=encoding, max_messages=max_messages
        )
        messages = [asdict(item) for item in parsed_list]
        return {
            "filename": filename,
            "fileType": file_type,
            "count": len(messages),
            "messages": messages,
        }

    def classify_file(
        self,
        raw: bytes | str,
        *,
        filename: str = "",
        encoding: str = "utf-8",
        auto_blacklist: bool = True,
        max_messages: int = 100,
    ) -> dict[str, Any]:
        parsed_list, file_type = extract_messages_from_file(
            raw, filename=filename, encoding=encoding, max_messages=max_messages
        )
        if not parsed_list:
            raise ValueError(
                f"Không trích xuất được tin nhắn nào từ tệp '{filename or file_type}'."
            )
        items: list[dict[str, Any]] = []
        for parsed in parsed_list:
            cls_result = self.classify_message(
                sender=parsed.sender,
                subject=parsed.subject,
                body=parsed.body,
                auto_blacklist=auto_blacklist,
                email_auth=parsed.auth or None,
                reply_to=parsed.reply_to,
                attachments=parsed.attachments or None,
                extra_links=parsed.links or None,
            )
            items.append(
                {
                    "email": asdict(parsed),
                    "classification": cls_result,
                }
            )
        total = len(items)
        spam_count = sum(1 for it in items if it["classification"]["is_spam"])
        return {
            "filename": filename,
            "fileType": file_type,
            "total": total,
            "spamCount": spam_count,
            "hamCount": total - spam_count,
            "spamRate": round(spam_count / total, 4) if total else 0.0,
            "items": items,
        }

    def batch_classify(
        self,
        messages: list[dict[str, Any]],
        *,
        auto_blacklist: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(messages, list) or not messages:
            raise ValueError("Danh sách messages phải là mảng không rỗng.")
        if len(messages) > 50:
            raise ValueError("Tối đa 50 thư mỗi lần kiểm tra hàng loạt.")

        items: list[dict[str, Any]] = []
        for entry in messages:
            if not isinstance(entry, dict):
                continue
            sender = (
                entry.get("sender")
                or entry.get("email")
                or entry.get("from")
                or ""
            )
            subject = entry.get("subject") or entry.get("title") or ""
            body = (
                entry.get("body")
                or entry.get("text")
                or entry.get("content")
                or entry.get("message")
                or ""
            )
            items.append(
                self.classify_message(
                    sender=str(sender),
                    subject=str(subject),
                    body=str(body),
                    auto_blacklist=bool(entry.get("autoBlacklist", auto_blacklist)),
                )
            )
        spam_count = sum(1 for it in items if it["is_spam"])
        return {
            "total": len(items),
            "spamCount": spam_count,
            "hamCount": len(items) - spam_count,
            "items": items,
        }

    def run_demo(self, *, auto_blacklist: bool = False) -> dict[str, Any]:
        return self.batch_classify(DEMO_SAMPLES, auto_blacklist=auto_blacklist)

    def list_blacklist(
        self,
        *,
        kind: str = "all",
        query: str = "",
        limit: int = 50,
    ) -> dict[str, Any]:
        with self._lock:
            bl = self.classifier.blacklist
            entries = bl.list_entries(kind=kind, query=query, limit=limit)
            return {
                "totalEmails": len(bl.emails),
                "totalDomains": len(bl.domains),
                "returned": len(entries),
                "entries": entries,
            }

    def add_blacklist(
        self, value: str, *, reason: str = "Manual add", source: str = "manual"
    ) -> dict[str, Any]:
        clean = str(value or "").strip()
        if not clean:
            raise ValueError("Vui lòng nhập email hoặc tên miền cần thêm.")
        with self._lock:
            bl = self.classifier.blacklist
            if "@" in clean:
                added = bl.add_email(clean, reason or "Manual add", 1.0, source)
                kind = "email"
            else:
                added = bl.add_domain(clean, reason or "Manual add", 1.0, source)
                kind = "domain"
                if not added and clean.lower() not in bl.domains:
                    raise ValueError(
                        f"Không thể chặn tên miền '{clean}' (không hợp lệ hoặc thuộc nhà cung cấp email công cộng)."
                    )
            return {
                "value": clean.lower(),
                "kind": kind,
                "created": added,
                "totalEmails": len(bl.emails),
                "totalDomains": len(bl.domains),
            }

    def remove_blacklist(self, value: str) -> dict[str, Any]:
        clean = str(value or "").strip()
        if not clean:
            raise ValueError("Vui lòng nhập email hoặc tên miền cần xóa.")
        with self._lock:
            bl = self.classifier.blacklist
            removed = bl.remove(clean)
            return {
                "value": clean.lower(),
                "removed": removed,
                "totalEmails": len(bl.emails),
                "totalDomains": len(bl.domains),
            }

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            clf = self.classifier
            if not clf.is_ready:
                clf.load()
            bl = clf.blacklist
            content_meta = clf.metrics.get("content_model", {})
            return {
                "modelReady": clf.is_ready,
                "threshold": clf.threshold,
                "suspiciousDomainsCount": int(content_meta.get("spam_samples", 0)),
                "trustedProvidersCount": int(content_meta.get("ham_samples", 0)),
                "blacklist": {
                    "emails": len(bl.emails),
                    "domains": len(bl.domains),
                },
                "metrics": clf.metrics,
                "sources": [
                    "spam classification AI / processed_data (TREC)",
                    "spam classification AI / completeSpamAssassin",
                    "spam classification AI / sms_spam_en + vietnamese_dataset",
                ],
            }


_DEFAULT_SERVICE: SpamGuardService | None = None
_SERVICE_LOCK = threading.Lock()


def get_spam_service() -> SpamGuardService:
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        with _SERVICE_LOCK:
            if _DEFAULT_SERVICE is None:
                _DEFAULT_SERVICE = SpamGuardService()
    return _DEFAULT_SERVICE
