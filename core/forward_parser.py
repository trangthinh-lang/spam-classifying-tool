"""Extract original sender, subject, and body from forwarded emails (Gmail/Outlook/Apple Mail)."""

from __future__ import annotations

from dataclasses import dataclass, field
import html as html_lib
import re
from typing import Any

from core.datasets import extract_domain, extract_email
from core.eml_parser import _HTMLToTextExtractor, _URL_RE

_FWD_SUBJECT_PREFIX_RE = re.compile(
    r"^\s*(?:(?:fwd?|fw|chuyển tiếp|chuyen tiep|tr|wg)\s*[:：]\s*)+",
    re.IGNORECASE,
)

# Matches common forwarded header dividers across Gmail, Outlook, Apple Mail, Thunderbird (EN & VI)
_FWD_MARKER_RE = re.compile(
    r"(?:"
    r"-{2,}\s*(?:Forwarded message|Original Message|Thư đã chuyển tiếp|Thư gốc|Tin nhắn đã chuyển tiếp)\s*-{2,}"
    r"|Begin forwarded message\s*:"
    r"|Bắt đầu thư được chuyển tiếp\s*:"
    r")",
    re.IGNORECASE,
)

# Header key patterns inside forwarded message blocks (English & Vietnamese)
_FROM_LINE_RE = re.compile(
    r"^\s*(?:From|Từ|Người gửi|Sender|Reply-To)\s*[:：]\s*(.+)$",
    re.IGNORECASE,
)
_SUBJECT_LINE_RE = re.compile(
    r"^\s*(?:Subject|Chủ đề|Tiêu đề)\s*[:：]\s*(.+)$",
    re.IGNORECASE,
)
_DATE_LINE_RE = re.compile(
    r"^\s*(?:Date|Sent|Ngày|Đã gửi|Thời gian)\s*[:：]\s*(.+)$",
    re.IGNORECASE,
)
_TO_LINE_RE = re.compile(
    r"^\s*(?:To|Đến|Người nhận|Cc)\s*[:：]\s*(.+)$",
    re.IGNORECASE,
)
_EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_HTML_TAG_RE = re.compile(
    r"<(?:!doctype|html|head|body|div|p|br|span|a|table|tr|td|th|ul|ol|li|"
    r"strong|em|b|i|u|h[1-6]|img|meta|style|blockquote|pre|hr|font)\b",
    re.IGNORECASE,
)


@dataclass
class ForwardedOrigin:
    """Resolved source details of an email received in a temporary forwarding inbox."""

    is_forwarded: bool
    original_sender: str
    original_sender_raw: str
    original_domain: str
    original_subject: str
    original_body: str
    original_date: str = ""
    forwarded_by_email: str = ""
    forwarded_by_name: str = ""
    outer_subject: str = ""
    links: list[str] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)


def _html_to_text_and_links(raw_content: str) -> tuple[str, list[str]]:
    if not raw_content:
        return "", []
    looks_html = bool(_HTML_TAG_RE.search(raw_content))
    links: list[str] = []
    if looks_html:
        extractor = _HTMLToTextExtractor()
        try:
            extractor.feed(raw_content)
            extractor.close()
            text = extractor.get_text()
            links.extend(extractor.links)
        except Exception:
            text = html_lib.unescape(re.sub(r"<[^>]+>", " ", raw_content))
    else:
        text = raw_content.strip()

    for url in _URL_RE.findall(text):
        links.append(url.rstrip(".,;:!?"))
    return text, list(dict.fromkeys(links))


def _parse_header_block(lines: list[str]) -> tuple[dict[str, str], int]:
    """Parse consecutive From/Date/Subject/To lines starting at the top of `lines`."""
    found: dict[str, str] = {}
    end_idx = 0
    started = False
    for idx, raw_line in enumerate(lines[:20]):
        line = raw_line.strip().lstrip(">").strip()
        if not line:
            if started:
                end_idx = idx + 1
                break
            continue

        m_from = _FROM_LINE_RE.match(line)
        if m_from and "from" not in found:
            found["from"] = m_from.group(1).strip()
            started = True
            end_idx = idx + 1
            continue

        m_subj = _SUBJECT_LINE_RE.match(line)
        if m_subj and "subject" not in found:
            found["subject"] = m_subj.group(1).strip()
            started = True
            end_idx = idx + 1
            continue

        m_date = _DATE_LINE_RE.match(line)
        if m_date and "date" not in found:
            found["date"] = m_date.group(1).strip()
            started = True
            end_idx = idx + 1
            continue

        m_to = _TO_LINE_RE.match(line)
        if m_to:
            started = True
            end_idx = idx + 1
            continue

        if started:
            # Stop once normal body text starts
            break

    return found, end_idx


def _extract_attachments(raw_attachments: Any) -> list[str]:
    names: list[str] = []
    if not isinstance(raw_attachments, list):
        return names
    for item in raw_attachments:
        if isinstance(item, str) and item.strip():
            names.append(item.strip())
        elif isinstance(item, dict):
            name = (
                item.get("file")
                or item.get("filename")
                or item.get("name")
                or item.get("url")
            )
            if name:
                names.append(str(name).strip())
    return list(dict.fromkeys(names))


def extract_forwarded_email(raw_msg: dict[str, Any]) -> ForwardedOrigin:
    """Identify the true original sender/subject/body inside a TMail received message."""
    outer_subject = str(raw_msg.get("subject") or "").strip()
    outer_sender_email = extract_email(str(raw_msg.get("sender_email") or ""))
    outer_sender_name = str(raw_msg.get("sender_name") or "").strip()
    outer_date = str(raw_msg.get("date") or raw_msg.get("timestamp") or "").strip()
    raw_content = str(raw_msg.get("content") or "")
    attachments = _extract_attachments(raw_msg.get("attachments"))

    clean_text, links = _html_to_text_and_links(raw_content)
    subject_looks_fwd = bool(_FWD_SUBJECT_PREFIX_RE.match(outer_subject))
    stripped_subject = _FWD_SUBJECT_PREFIX_RE.sub("", outer_subject).strip()

    # 1. Look for explicit forwarded divider ("---------- Forwarded message ---------", etc.)
    marker_match = _FWD_MARKER_RE.search(clean_text)
    header_info: dict[str, str] = {}
    body_text = clean_text

    if marker_match:
        after_marker = clean_text[marker_match.end() :]
        lines = after_marker.splitlines()
        header_info, body_start = _parse_header_block(lines)
        candidate_body = "\n".join(lines[body_start:]).strip()
        if candidate_body:
            body_text = candidate_body
    else:
        # 2. Fallback: scan top lines for From:/Từ: + Subject:/Chủ đề: block (Outlook/plain forward)
        lines = clean_text.splitlines()
        for offset in range(min(len(lines), 15)):
            if _FROM_LINE_RE.match(lines[offset].strip().lstrip(">").strip()):
                candidate_info, rel_end = _parse_header_block(lines[offset:])
                if "from" in candidate_info and (
                    subject_looks_fwd
                    or "subject" in candidate_info
                    or "date" in candidate_info
                ):
                    header_info = candidate_info
                    candidate_body = "\n".join(lines[offset + rel_end :]).strip()
                    if candidate_body:
                        body_text = candidate_body
                    break

    orig_from_raw = header_info.get("from", "").strip()
    orig_email = ""
    if orig_from_raw:
        m_email = _EMAIL_IN_TEXT_RE.search(orig_from_raw)
        if m_email:
            orig_email = m_email.group(0).lower()

    is_forwarded = bool(marker_match or subject_looks_fwd or orig_email)
    if is_forwarded and orig_email:
        final_sender = orig_email
        final_sender_raw = orig_from_raw
    else:
        final_sender = outer_sender_email
        final_sender_raw = (
            f"{outer_sender_name} <{outer_sender_email}>".strip()
            if outer_sender_name and outer_sender_email
            else (outer_sender_email or outer_sender_name)
        )

    final_subject = (
        header_info.get("subject", "").strip()
        or stripped_subject
        or outer_subject
    )
    final_date = header_info.get("date", "").strip() or outer_date
    final_domain = extract_domain(final_sender) if final_sender else ""

    return ForwardedOrigin(
        is_forwarded=is_forwarded,
        original_sender=final_sender,
        original_sender_raw=final_sender_raw,
        original_domain=final_domain,
        original_subject=final_subject,
        original_body=body_text or clean_text,
        original_date=final_date,
        forwarded_by_email=outer_sender_email if is_forwarded else "",
        forwarded_by_name=outer_sender_name if is_forwarded else "",
        outer_subject=outer_subject,
        links=links,
        attachments=attachments,
    )
