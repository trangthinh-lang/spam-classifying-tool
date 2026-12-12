"""Pure-Python multi-format message extractor for uploaded user files.

Supported formats (zero external dependencies):
  - Email archives : .eml, .mbox
  - Tabular data   : .csv, .tsv, .xlsx
  - Structured data: .json, .jsonl, .ndjson
  - Documents/text : .txt, .log, .md, .html, .htm, .docx
  - Archives       : .zip (safely scans supported files inside)
"""

from __future__ import annotations

import base64
import csv
import io
import json
from pathlib import Path
import re
from typing import Any, Iterable
import xml.etree.ElementTree as ET
import zipfile

from core.datasets import extract_email
from core.eml_parser import (
    ParsedEmail,
    _HTMLToTextExtractor,
    _URL_RE,
    parse_email_payload,
)

SUPPORTED_FILE_EXTENSIONS = (
    ".eml",
    ".mbox",
    ".csv",
    ".tsv",
    ".xlsx",
    ".docx",
    ".json",
    ".jsonl",
    ".ndjson",
    ".txt",
    ".log",
    ".md",
    ".html",
    ".htm",
    ".zip",
)

_MAX_UNCOMPRESSED_BYTES = 10 * 1024 * 1024  # 10 MB zip-bomb safety cap
_RFC_HEADER_RE = re.compile(
    rb"^(?:Delivered-To|Return-Path|Received|From|Subject|MIME-Version|Message-Id):",
    re.IGNORECASE | re.MULTILINE,
)
_SEPARATOR_LINE_RE = re.compile(r"^\s*(?:[-=]{3,}|_{3,})\s*$")

_SENDER_KEYS = (
    "sender",
    "from",
    "email",
    "sender_email",
    "from_email",
    "author",
    "user",
    "nguoi_gui",
    "người gửi",
    "email người gửi",
)
_SUBJECT_KEYS = (
    "subject",
    "title",
    "headline",
    "tieu_de",
    "tiêu đề",
    "tiêu đề thư",
)
_BODY_KEYS = (
    "body",
    "message",
    "text",
    "content",
    "sms",
    "mail",
    "msg",
    "noi_dung",
    "nội dung",
    "tin nhắn",
    "description",
)


def _decode_bytes(raw_bytes: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "utf-16", "cp1258", "latin-1"):
        try:
            return raw_bytes.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw_bytes.decode("utf-8", errors="replace")


def _extract_links(text: str) -> list[str]:
    links = [u.rstrip(".,;:!?") for u in _URL_RE.findall(text)]
    return list(dict.fromkeys(links))


def _make_message(
    *,
    sender: str = "",
    subject: str = "",
    body: str = "",
    filename: str = "",
    links: list[str] | None = None,
) -> ParsedEmail:
    clean_sender_raw = str(sender or "").strip()
    clean_subject = str(subject or "").strip()
    clean_body = str(body or "").strip()
    sender_addr = extract_email(clean_sender_raw) if clean_sender_raw else ""
    if not sender_addr and "@" in clean_body:
        maybe = extract_email(clean_body)
        if "@" in maybe:
            sender_addr = maybe
    all_links = list(links or []) + _extract_links(f"{clean_subject}\n{clean_body}")
    return ParsedEmail(
        sender=sender_addr,
        sender_raw=clean_sender_raw or sender_addr,
        subject=clean_subject,
        body=clean_body,
        links=list(dict.fromkeys(all_links)),
        filename=filename,
    )


def _pick_field(mapping: dict[str, Any], candidates: tuple[str, ...]) -> str:
    lowered = {str(k).strip().lower(): v for k, v in mapping.items()}
    for key in candidates:
        val = lowered.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


def _record_to_message(item: Any, *, label: str) -> ParsedEmail | None:
    if isinstance(item, str):
        text = item.strip()
        if not text:
            return None
        return _make_message(body=text, filename=label)
    if isinstance(item, dict):
        sender = _pick_field(item, _SENDER_KEYS)
        subject = _pick_field(item, _SUBJECT_KEYS)
        body = _pick_field(item, _BODY_KEYS)
        if not sender and not subject and not body:
            # Fallback: join non-empty string values
            parts = [str(v).strip() for v in item.values() if isinstance(v, str) and v.strip()]
            body = " ".join(parts)
        if not sender and not subject and not body:
            return None
        return _make_message(
            sender=sender, subject=subject, body=body, filename=label
        )
    return None


def _rows_to_messages(
    rows: list[list[str]], *, filename: str, max_messages: int
) -> list[ParsedEmail]:
    cleaned_rows = [
        [str(cell or "").strip() for cell in row]
        for row in rows
        if any(str(cell or "").strip() for cell in row)
    ]
    if not cleaned_rows:
        return []

    first_lower = [c.lower() for c in cleaned_rows[0]]
    all_known = set(_SENDER_KEYS) | set(_SUBJECT_KEYS) | set(_BODY_KEYS)
    has_header = any(col in all_known for col in first_lower)

    messages: list[ParsedEmail] = []
    if has_header:
        headers = cleaned_rows[0]
        for idx, row in enumerate(cleaned_rows[1:], start=2):
            if len(messages) >= max_messages:
                break
            row_dict = {
                headers[i]: row[i] if i < len(row) else ""
                for i in range(len(headers))
                if headers[i]
            }
            msg = _record_to_message(row_dict, label=f"{filename}#row{idx}")
            if msg is not None:
                messages.append(msg)
        return messages

    for idx, row in enumerate(cleaned_rows, start=1):
        if len(messages) >= max_messages:
            break
        non_empty = [c for c in row if c]
        if len(non_empty) == 1:
            msg = _make_message(body=non_empty[0], filename=f"{filename}#row{idx}")
        elif len(non_empty) == 2:
            if "@" in non_empty[0]:
                msg = _make_message(
                    sender=non_empty[0],
                    body=non_empty[1],
                    filename=f"{filename}#row{idx}",
                )
            else:
                msg = _make_message(
                    subject=non_empty[0],
                    body=non_empty[1],
                    filename=f"{filename}#row{idx}",
                )
        else:
            msg = _make_message(
                sender=non_empty[0] if "@" in non_empty[0] else "",
                subject=non_empty[1] if "@" in non_empty[0] else non_empty[0],
                body=" ".join(non_empty[2:] if "@" in non_empty[0] else non_empty[1:]),
                filename=f"{filename}#row{idx}",
            )
        messages.append(msg)
    return messages


def _parse_csv_bytes(
    raw_bytes: bytes, *, filename: str, max_messages: int
) -> list[ParsedEmail]:
    text = _decode_bytes(raw_bytes)
    delimiter = "\t" if filename.lower().endswith(".tsv") else ","
    sample = text[:4096]
    if delimiter == ",":
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
            delimiter = dialect.delimiter
        except csv.Error:
            delimiter = ","
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows = list(reader)
    return _rows_to_messages(rows, filename=filename, max_messages=max_messages)


def _parse_json_bytes(
    raw_bytes: bytes, *, filename: str, max_messages: int
) -> list[ParsedEmail]:
    text = _decode_bytes(raw_bytes).strip()
    if not text:
        return []

    messages: list[ParsedEmail] = []
    if filename.lower().endswith((".jsonl", ".ndjson")):
        for idx, line in enumerate(text.splitlines(), start=1):
            if len(messages) >= max_messages:
                break
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            msg = _record_to_message(obj, label=f"{filename}#line{idx}")
            if msg is not None:
                messages.append(msg)
        return messages

    parsed = json.loads(text)
    if isinstance(parsed, dict):
        for container_key in ("messages", "emails", "items", "data", "records"):
            if isinstance(parsed.get(container_key), list):
                parsed = parsed[container_key]
                break

    if isinstance(parsed, list):
        for idx, item in enumerate(parsed, start=1):
            if len(messages) >= max_messages:
                break
            msg = _record_to_message(item, label=f"{filename}#{idx}")
            if msg is not None:
                messages.append(msg)
        return messages

    single = _record_to_message(parsed, label=filename)
    return [single] if single is not None else []


def _parse_html_bytes(raw_bytes: bytes, *, filename: str) -> list[ParsedEmail]:
    html_text = _decode_bytes(raw_bytes)
    extractor = _HTMLToTextExtractor()
    extractor.feed(html_text)
    extractor.close()
    body = extractor.get_text()
    title_match = re.search(
        r"<title[^>]*>(.*?)</title>", html_text, flags=re.IGNORECASE | re.DOTALL
    )
    subject = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""
    if not body and not subject:
        return []
    return [
        _make_message(
            subject=subject,
            body=body,
            links=extractor.links,
            filename=filename,
        )
    ]


def _parse_docx_bytes(raw_bytes: bytes, *, filename: str) -> list[ParsedEmail]:
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Tệp .docx không hợp lệ (thiếu word/document.xml).")
        info = zf.getinfo("word/document.xml")
        if info.file_size > _MAX_UNCOMPRESSED_BYTES:
            raise ValueError("Tệp .docx vượt quá giới hạn giải nén 10 MB.")
        xml_bytes = zf.read("word/document.xml")

    root = ET.fromstring(xml_bytes)
    ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    paragraphs: list[str] = []
    for para in root.iter(f"{ns}p"):
        texts = [node.text for node in para.iter(f"{ns}t") if node.text]
        line = "".join(texts).strip()
        if line:
            paragraphs.append(line)
    full_text = "\n".join(paragraphs).strip()
    if not full_text:
        return []
    return _parse_text_string(full_text, filename=filename, max_messages=100)


def _col_ref_to_index(ref: str) -> int:
    letters = "".join(ch for ch in ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def _parse_xlsx_bytes(
    raw_bytes: bytes, *, filename: str, max_messages: int
) -> list[ParsedEmail]:
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_info = zf.getinfo("xl/sharedStrings.xml")
            if ss_info.file_size <= _MAX_UNCOMPRESSED_BYTES:
                ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                for si in ss_root.iter():
                    if si.tag.endswith("}si") or si.tag == "si":
                        parts = [
                            t.text
                            for t in si.iter()
                            if (t.tag.endswith("}t") or t.tag == "t") and t.text
                        ]
                        shared_strings.append("".join(parts))

        sheet_names = sorted(
            n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
        )
        if not sheet_names:
            raise ValueError("Tệp .xlsx không có worksheet hợp lệ.")

        rows: list[list[str]] = []
        for sheet_name in sheet_names[:3]:
            info = zf.getinfo(sheet_name)
            if info.file_size > _MAX_UNCOMPRESSED_BYTES:
                continue
            sheet_root = ET.fromstring(zf.read(sheet_name))
            for row_el in sheet_root.iter():
                if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
                    continue
                row_vals: dict[int, str] = {}
                for cell in row_el:
                    if not (cell.tag.endswith("}c") or cell.tag == "c"):
                        continue
                    ref = cell.attrib.get("r", "")
                    col_idx = _col_ref_to_index(ref) if ref else len(row_vals)
                    cell_type = cell.attrib.get("t", "")
                    val_text = ""
                    if cell_type == "inlineStr":
                        val_text = "".join(
                            t.text
                            for t in cell.iter()
                            if (t.tag.endswith("}t") or t.tag == "t") and t.text
                        )
                    else:
                        v_el = next(
                            (
                                c
                                for c in cell
                                if c.tag.endswith("}v") or c.tag == "v"
                            ),
                            None,
                        )
                        if v_el is not None and v_el.text is not None:
                            if cell_type == "s":
                                try:
                                    val_text = shared_strings[int(v_el.text)]
                                except (ValueError, IndexError):
                                    val_text = v_el.text
                            else:
                                val_text = v_el.text
                    row_vals[col_idx] = val_text.strip()
                if row_vals:
                    width = max(row_vals) + 1
                    rows.append([row_vals.get(i, "") for i in range(width)])

    return _rows_to_messages(rows, filename=filename, max_messages=max_messages)


def _parse_text_string(
    text: str, *, filename: str, max_messages: int
) -> list[ParsedEmail]:
    stripped = text.strip()
    if not stripped:
        return []

    raw_bytes = stripped.encode("utf-8", errors="replace")
    # 1. Check if raw RFC 5322 email / MBOX stored inside a .txt file
    if stripped.startswith("From ") or len(_RFC_HEADER_RE.findall(raw_bytes[:2048])) >= 2:
        return parse_email_payload(raw_bytes, filename=filename, max_messages=max_messages)

    lines = [line.rstrip() for line in stripped.splitlines()]
    non_empty = [line.strip() for line in lines if line.strip()]

    # 2. Check pipe-delimited multi-message file (`sender | subject | body`)
    pipe_lines = [line for line in non_empty if "|" in line]
    if len(pipe_lines) >= 2 and len(pipe_lines) >= len(non_empty) * 0.6:
        messages: list[ParsedEmail] = []
        for idx, line in enumerate(non_empty[:max_messages], start=1):
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 3:
                messages.append(
                    _make_message(
                        sender=parts[0],
                        subject=parts[1],
                        body=" | ".join(parts[2:]),
                        filename=f"{filename}#line{idx}",
                    )
                )
            elif len(parts) == 2:
                messages.append(
                    _make_message(
                        sender=parts[0] if "@" in parts[0] else "",
                        subject="" if "@" in parts[0] else parts[0],
                        body=parts[1],
                        filename=f"{filename}#line{idx}",
                    )
                )
            else:
                messages.append(
                    _make_message(body=line, filename=f"{filename}#line{idx}")
                )
        return messages

    # 3. Check explicitly separated blocks (`---` or `===` separator lines)
    if any(_SEPARATOR_LINE_RE.match(line) for line in lines):
        blocks: list[list[str]] = [[]]
        for line in lines:
            if _SEPARATOR_LINE_RE.match(line):
                if blocks[-1]:
                    blocks.append([])
            else:
                blocks[-1].append(line)
        messages = []
        for idx, blk in enumerate(blocks, start=1):
            if len(messages) >= max_messages:
                break
            chunk = "\n".join(blk).strip()
            if not chunk:
                continue
            messages.append(_make_message(body=chunk, filename=f"{filename}#part{idx}"))
        if messages:
            return messages

    # 4. Otherwise treat entire text file as 1 message
    return [_make_message(body=stripped, filename=filename)]


def _parse_zip_bytes(
    raw_bytes: bytes, *, filename: str, max_messages: int
) -> list[ParsedEmail]:
    messages: list[ParsedEmail] = []
    total_uncompressed = 0
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir() or len(messages) >= max_messages:
                continue
            inner_name = Path(info.filename).name
            if not inner_name or inner_name.startswith(".") or "__MACOSX" in info.filename:
                continue
            ext = Path(inner_name).suffix.lower()
            if ext not in SUPPORTED_FILE_EXTENSIONS or ext == ".zip":
                continue
            total_uncompressed += info.file_size
            if total_uncompressed > _MAX_UNCOMPRESSED_BYTES:
                break
            inner_bytes = zf.read(info)
            extracted, _ = extract_messages_from_file(
                inner_bytes,
                filename=f"{filename}/{inner_name}",
                max_messages=max_messages - len(messages),
            )
            messages.extend(extracted)
    return messages


def extract_messages_from_file(
    raw: bytes | str,
    *,
    filename: str = "",
    encoding: str = "utf-8",
    max_messages: int = 100,
) -> tuple[list[ParsedEmail], str]:
    """Extract one or more messages from any supported user-uploaded file.

    Returns `(messages, detected_file_type)`.
    """
    if isinstance(raw, str):
        if encoding.lower() == "base64":
            raw_bytes = base64.b64decode(raw, validate=False)
        else:
            raw_bytes = raw.encode("utf-8", errors="replace")
    else:
        raw_bytes = raw

    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Tệp tải lên bị rỗng.")

    ext = Path(filename).suffix.lower() if filename else ""

    if ext in (".eml", ".mbox"):
        return (
            parse_email_payload(raw_bytes, filename=filename, max_messages=max_messages),
            ext.lstrip("."),
        )
    if ext in (".csv", ".tsv"):
        return (
            _parse_csv_bytes(raw_bytes, filename=filename, max_messages=max_messages),
            ext.lstrip("."),
        )
    if ext in (".json", ".jsonl", ".ndjson"):
        return (
            _parse_json_bytes(raw_bytes, filename=filename, max_messages=max_messages),
            ext.lstrip("."),
        )
    if ext in (".html", ".htm"):
        return _parse_html_bytes(raw_bytes, filename=filename), "html"
    if ext == ".docx":
        return _parse_docx_bytes(raw_bytes, filename=filename), "docx"
    if ext == ".xlsx":
        return (
            _parse_xlsx_bytes(raw_bytes, filename=filename, max_messages=max_messages),
            "xlsx",
        )
    if ext == ".zip":
        return (
            _parse_zip_bytes(raw_bytes, filename=filename, max_messages=max_messages),
            "zip",
        )

    # Auto-detect when extension is .txt/.log/.md or missing
    if raw_bytes[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            names = set(zf.namelist())
        if "word/document.xml" in names:
            return _parse_docx_bytes(raw_bytes, filename=filename), "docx"
        if any(n.startswith("xl/worksheets/") for n in names):
            return (
                _parse_xlsx_bytes(raw_bytes, filename=filename, max_messages=max_messages),
                "xlsx",
            )
        return (
            _parse_zip_bytes(raw_bytes, filename=filename, max_messages=max_messages),
            "zip",
        )

    text = _decode_bytes(raw_bytes)
    trimmed = text.lstrip()
    if trimmed.startswith(("{", "[")):
        try:
            return (
                _parse_json_bytes(raw_bytes, filename=filename or "upload.json", max_messages=max_messages),
                "json",
            )
        except json.JSONDecodeError:
            pass
    if trimmed.lower().startswith(("<!doctype html", "<html")):
        return _parse_html_bytes(raw_bytes, filename=filename or "upload.html"), "html"

    return (
        _parse_text_string(text, filename=filename or "upload.txt", max_messages=max_messages),
        ext.lstrip(".") or "txt",
    )


def extract_messages_from_paths(paths: Iterable[Path]) -> list[ParsedEmail]:
    """Extract messages from one or more file paths or directories."""
    results: list[ParsedEmail] = []
    for path in paths:
        if path.is_dir():
            for child in sorted(path.iterdir()):
                if child.is_file() and child.suffix.lower() in SUPPORTED_FILE_EXTENSIONS:
                    msgs, _ = extract_messages_from_file(
                        child.read_bytes(), filename=child.name
                    )
                    results.extend(msgs)
        elif path.is_file():
            msgs, _ = extract_messages_from_file(
                path.read_bytes(), filename=path.name
            )
            results.extend(msgs)
    return results
