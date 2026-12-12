"""Pure-Python RFC 5322 (.eml) and MBOX email parser (zero external dependencies)."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
import re
from typing import Iterable

from core.datasets import extract_email

_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
_AUTH_TOKEN_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)", re.IGNORECASE
)
_MBOX_SPLIT_RE = re.compile(rb"(?:^|\r?\n)From [^\r\n]+\r?\n")


class _HTMLToTextExtractor(HTMLParser):
    """Lightweight stdlib HTML-to-text converter that also collects anchor hrefs."""

    _BLOCK_TAGS = frozenset(
        {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "hr"}
    )
    _SKIP_TAGS = frozenset({"script", "style", "head", "noscript"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0
        self.links: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        lower = tag.lower()
        if lower in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if lower == "a":
            for attr_name, attr_val in attrs:
                if attr_name.lower() == "href" and attr_val:
                    href = attr_val.strip()
                    if href.lower().startswith(("http://", "https://")):
                        self.links.append(href)
        if lower in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if not self._skip_depth and lower in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip_depth and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [line.strip() for line in raw.splitlines()]
        collapsed: list[str] = []
        for line in lines:
            if line:
                collapsed.append(line)
            elif collapsed and collapsed[-1] != "":
                collapsed.append("")
        return "\n".join(collapsed).strip()


@dataclass
class ParsedEmail:
    """Structured email fields extracted from an .eml or .mbox message."""

    sender: str
    sender_raw: str
    subject: str
    body: str
    to: str = ""
    reply_to: str = ""
    return_path: str = ""
    date: str = ""
    message_id: str = ""
    links: list[str] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    auth: dict[str, str] = field(default_factory=dict)
    filename: str = ""


def _decode_part_text(part: EmailMessage) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            charset = part.get_content_charset() or "utf-8"
            return content.decode(charset, errors="replace")
    except Exception:
        pass
    payload = part.get_payload(decode=True)
    if isinstance(payload, bytes):
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")
    return str(payload or "")


def _parse_auth_headers(msg: EmailMessage) -> dict[str, str]:
    auth: dict[str, str] = {}
    auth_headers = (
        list(msg.get_all("Authentication-Results", []))
        + list(msg.get_all("ARC-Authentication-Results", []))
    )
    for raw_hdr in auth_headers:
        text = str(raw_hdr)
        for key, value in _AUTH_TOKEN_RE.findall(text):
            k = key.lower()
            v = value.lower()
            # Keep the first (outermost receiving server) verdict for each protocol
            if k not in auth:
                auth[k] = v
    if "spf" not in auth:
        rec_spf = str(msg.get("Received-SPF", "")).strip().lower()
        if rec_spf:
            first_word = rec_spf.split()[0].rstrip(";")
            if first_word in (
                "pass",
                "fail",
                "softfail",
                "neutral",
                "none",
                "temperror",
                "permerror",
            ):
                auth["spf"] = first_word
    return auth


def _extract_address(header_value: str) -> str:
    _, addr = parseaddr(header_value)
    if addr and "@" in addr:
        return addr.strip().lower()
    extracted = extract_email(header_value)
    return extracted if "@" in extracted else ""


def parse_eml_bytes(raw_bytes: bytes, *, filename: str = "") -> ParsedEmail:
    """Parse a single RFC 5322 / MIME .eml byte payload into a ParsedEmail."""
    parser = BytesParser(policy=policy.default)
    msg = parser.parsebytes(raw_bytes)

    from_raw = str(msg.get("From", "")).strip()
    reply_to_raw = str(msg.get("Reply-To", "")).strip()
    return_path_raw = str(msg.get("Return-Path", "")).strip()
    to_raw = str(msg.get("To", "")).strip()
    subject = str(msg.get("Subject", "")).strip()
    date_raw = str(msg.get("Date", "")).strip()
    message_id = str(msg.get("Message-Id", "") or msg.get("Message-ID", "")).strip()

    sender = (
        _extract_address(from_raw)
        or _extract_address(reply_to_raw)
        or _extract_address(return_path_raw)
    )
    reply_to = _extract_address(reply_to_raw)
    return_path = _extract_address(return_path_raw)

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[str] = []
    links: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = str(part.get_content_disposition() or "").lower()
            part_filename = part.get_filename()
            if disposition == "attachment" or part_filename:
                if part_filename:
                    attachments.append(str(part_filename))
                continue
            ctype = part.get_content_type().lower()
            if ctype == "text/plain":
                text = _decode_part_text(part).strip()
                if text:
                    plain_parts.append(text)
            elif ctype == "text/html":
                html_text = _decode_part_text(part).strip()
                if html_text:
                    html_parts.append(html_text)
    else:
        ctype = msg.get_content_type().lower()
        content = _decode_part_text(msg).strip()
        if ctype == "text/html":
            html_parts.append(content)
        elif content:
            plain_parts.append(content)

    # Extract links from HTML parts even when plain text is chosen as the primary body
    html_texts: list[str] = []
    for html_doc in html_parts:
        extractor = _HTMLToTextExtractor()
        try:
            extractor.feed(html_doc)
            extractor.close()
        except Exception:
            pass
        links.extend(extractor.links)
        extracted_text = extractor.get_text()
        if extracted_text:
            html_texts.append(extracted_text)

    if plain_parts:
        body = "\n\n".join(plain_parts).strip()
    elif html_texts:
        body = "\n\n".join(html_texts).strip()
    else:
        body = ""

    for url in _URL_RE.findall(f"{subject}\n{body}"):
        cleaned = url.rstrip(".,;:!?")
        links.append(cleaned)

    # Deduplicate preserving order
    unique_links = list(dict.fromkeys(links))
    unique_attachments = list(dict.fromkeys(attachments))

    return ParsedEmail(
        sender=sender,
        sender_raw=from_raw,
        subject=subject,
        body=body,
        to=to_raw,
        reply_to=reply_to,
        return_path=return_path,
        date=date_raw,
        message_id=message_id,
        links=unique_links,
        attachments=unique_attachments,
        auth=_parse_auth_headers(msg),
        filename=filename,
    )


def parse_email_payload(
    raw: bytes | str,
    *,
    filename: str = "",
    encoding: str = "utf-8",
    max_messages: int = 50,
) -> list[ParsedEmail]:
    """Parse an .eml or .mbox payload (raw bytes, UTF-8 text, or base64 string)."""
    if isinstance(raw, str):
        if encoding.lower() == "base64":
            raw_bytes = base64.b64decode(raw, validate=False)
        else:
            raw_bytes = raw.encode("utf-8", errors="replace")
    else:
        raw_bytes = raw

    stripped = raw_bytes.lstrip()
    if not stripped:
        raise ValueError("Nội dung tệp email rỗng.")

    # Detect MBOX format (starts with `From ` separator line)
    is_mbox = filename.lower().endswith(".mbox") or stripped.startswith(b"From ")
    if is_mbox:
        chunks = [
            chunk.strip()
            for chunk in _MBOX_SPLIT_RE.split(stripped)
            if chunk.strip()
        ]
        if chunks:
            return [
                parse_eml_bytes(
                    chunk,
                    filename=f"{filename}#{idx}" if filename else f"message-{idx}",
                )
                for idx, chunk in enumerate(chunks[:max_messages], start=1)
            ]

    return [parse_eml_bytes(raw_bytes, filename=filename)]


def parse_email_files(paths: Iterable[Path]) -> list[ParsedEmail]:
    """Parse one or more .eml / .mbox files (or directories containing them)."""
    results: list[ParsedEmail] = []
    for path in paths:
        if path.is_dir():
            files = sorted(
                p
                for p in path.iterdir()
                if p.is_file() and p.suffix.lower() in (".eml", ".mbox", ".txt")
            )
            for file_path in files:
                results.extend(
                    parse_email_payload(
                        file_path.read_bytes(), filename=file_path.name
                    )
                )
        elif path.is_file():
            results.extend(
                parse_email_payload(path.read_bytes(), filename=path.name)
            )
    return results
