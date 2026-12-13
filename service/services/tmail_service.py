"""TMail API client and forwarded-email spam inspection service (zero external deps)."""

from __future__ import annotations

from dataclasses import asdict
import json
import re
import secrets
import string
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from core.forward_parser import extract_forwarded_email
from service.config import (
    get_tmail_api_key,
    get_tmail_base_url,
    get_tmail_default_domain,
)
from service.services.spam_service import SpamGuardService, get_spam_service

_ALNUM = string.ascii_lowercase + string.digits
_SAFE_USER_RE = re.compile(r"[^a-z0-9]")


class TMailError(RuntimeError):
    """Raised when the upstream TMail API returns an error."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


class TMailClient:
    """Pure-stdlib client for TMail REST API (https://tmail.hp.gl/docs/)."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        default_domain: str | None = None,
        timeout: int = 15,
    ) -> None:
        self._base_url = base_url
        self._api_key = api_key
        self._default_domain = default_domain
        self.timeout = timeout

    @property
    def base_url(self) -> str:
        return (self._base_url or get_tmail_base_url()).rstrip("/")

    @property
    def api_key(self) -> str:
        return self._api_key or get_tmail_api_key()

    @property
    def default_domain(self) -> str:
        return (self._default_domain or get_tmail_default_domain()).lower()

    def _request(self, method: str, path: str) -> str:
        url = f"{self.base_url}{path}"
        req = urllib.request.Request(
            url,
            method=method.upper(),
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; VietOps-SpamClassifier/2.1)",
                "Accept": "application/json, text/plain, */*",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8", errors="replace").strip()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace").strip()
            try:
                parsed = json.loads(detail)
                if isinstance(parsed, str):
                    detail = parsed
                elif isinstance(parsed, dict):
                    detail = str(parsed.get("message") or parsed.get("error") or detail)
            except json.JSONDecodeError:
                pass
            raise TMailError(
                detail or f"TMail API error HTTP {exc.code}",
                status_code=exc.code,
            ) from exc
        except urllib.error.URLError as exc:
            raise TMailError(f"Không thể kết nối TMail API: {exc.reason}", 502) from exc

    def list_domains(self) -> list[str]:
        raw = self._request("GET", f"/api/domains/{urllib.parse.quote(self.api_key, safe='')}")
        data = json.loads(raw)
        if not isinstance(data, list):
            return [self.default_domain]
        domains = [str(d).strip().lower() for d in data if str(d).strip()]
        return domains or [self.default_domain]

    def create_email(
        self,
        *,
        username: str = "",
        prefix: str = "tnt",
        domain: str = "",
    ) -> str:
        """Create and validate an @imail.edu.vn address (TMail enforces username length 3..15)."""
        target_domain = (domain or self.default_domain).strip().lower()
        if username:
            local = _SAFE_USER_RE.sub("", username.split("@", 1)[0].lower())
            if len(local) < 3 or len(local) > 15:
                raise ValueError(
                    "Tên hộp thư (phần trước @) phải từ 3 đến 15 ký tự chữ/số."
                )
        else:
            clean_prefix = _SAFE_USER_RE.sub("", prefix.lower())[:5] or "tnt"
            rand_len = max(6, min(10, 14 - len(clean_prefix)))
            suffix = "".join(secrets.choice(_ALNUM) for _ in range(rand_len))
            local = (clean_prefix + suffix)[:15]

        candidate = f"{local}@{target_domain}"
        encoded_email = urllib.parse.quote(candidate, safe="@.")
        encoded_key = urllib.parse.quote(self.api_key, safe="")
        raw = self._request("GET", f"/api/email/{encoded_email}/{encoded_key}")
        # TMail returns either plain text `abc@imail.edu.vn` or a JSON string `"abc@imail.edu.vn"`
        sanitized = raw.strip().strip('"').strip("'").lower()
        return sanitized if "@" in sanitized else candidate

    def fetch_messages(self, email: str) -> list[dict[str, Any]]:
        clean_email = email.strip().lower()
        if "@" not in clean_email:
            raise ValueError("Địa chỉ email hộp thư tạm không hợp lệ.")
        encoded_email = urllib.parse.quote(clean_email, safe="@.")
        encoded_key = urllib.parse.quote(self.api_key, safe="")
        raw = self._request("GET", f"/api/messages/{encoded_email}/{encoded_key}")
        if not raw:
            return []
        data = json.loads(raw)
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict) and isinstance(data.get("data"), list):
            return [item for item in data["data"] if isinstance(item, dict)]
        return []

    def delete_message(self, message_id: str | int) -> dict[str, Any]:
        clean_id = str(message_id or "").strip()
        if not clean_id:
            raise ValueError("Thiếu message_id cần xóa.")
        encoded_id = urllib.parse.quote(clean_id, safe="")
        encoded_key = urllib.parse.quote(self.api_key, safe="")
        raw = self._request("DELETE", f"/api/message/{encoded_id}/{encoded_key}")
        return {"deleted": True, "id": clean_id, "raw": raw}


class ForwardedInboxService:
    """Generates temporary @imail.edu.vn inboxes and analyzes forwarded emails for SPAM."""

    def __init__(
        self,
        *,
        client: TMailClient | None = None,
        spam_service: SpamGuardService | None = None,
    ) -> None:
        self._client = client or TMailClient()
        self._spam_service = spam_service

    @property
    def client(self) -> TMailClient:
        return self._client

    @property
    def spam_service(self) -> SpamGuardService:
        return self._spam_service if self._spam_service is not None else get_spam_service()

    def list_domains(self) -> list[str]:
        return self.client.list_domains()

    def create_inbox(
        self,
        *,
        prefix: str = "tnt",
        username: str = "",
        domain: str = "",
    ) -> dict[str, Any]:
        email = self.client.create_email(
            username=username, prefix=prefix, domain=domain
        )
        return {
            "email": email,
            "domain": email.split("@", 1)[1],
            "provider": self.client.base_url,
        }

    def fetch_and_analyze(
        self,
        email: str,
        *,
        auto_blacklist: bool = False,
    ) -> dict[str, Any]:
        clean_email = email.strip().lower()
        raw_messages = self.client.fetch_messages(clean_email)
        items: list[dict[str, Any]] = []

        for msg in raw_messages:
            origin = extract_forwarded_email(msg)
            # Never auto-blacklist the user who forwarded the email if the original sender could not be parsed
            can_auto_bl = bool(auto_blacklist) and (
                not origin.is_forwarded
                or (
                    bool(origin.original_sender)
                    and origin.original_sender != origin.forwarded_by_email
                )
            )
            cls_result = self.spam_service.classify_message(
                sender=origin.original_sender,
                subject=origin.original_subject,
                body=origin.original_body,
                auto_blacklist=can_auto_bl,
                attachments=origin.attachments or None,
                extra_links=origin.links or None,
            )
            items.append(
                {
                    "id": str(msg.get("id", "")),
                    "receivedAt": str(msg.get("date") or msg.get("timestamp") or ""),
                    "dateDiff": str(msg.get("datediff") or ""),
                    "origin": asdict(origin),
                    "classification": cls_result,
                }
            )

        total = len(items)
        spam_count = sum(1 for it in items if it["classification"]["is_spam"])
        return {
            "email": clean_email,
            "total": total,
            "spamCount": spam_count,
            "hamCount": total - spam_count,
            "items": items,
        }

    def delete_message(self, message_id: str | int) -> dict[str, Any]:
        return self.client.delete_message(message_id)


_DEFAULT_INBOX_SERVICE: ForwardedInboxService | None = None


def get_inbox_service() -> ForwardedInboxService:
    global _DEFAULT_INBOX_SERVICE
    if _DEFAULT_INBOX_SERVICE is None:
        _DEFAULT_INBOX_SERVICE = ForwardedInboxService()
    return _DEFAULT_INBOX_SERVICE
