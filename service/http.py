"""Shared ASGI request/response helpers enforcing VietOps HTTP headers."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import secrets
from typing import Any

from service.config import MAX_BODY_BYTES

# Mandatory VietOps SuperTools headers on all API/UI responses
_VIETOPS_BASE_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"server", b"VIETOPS Server"),
    (b"x-powered-by", b"ASP.NET"),
    (b"x-content-type-options", b"nosniff"),
)


def iso_utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


async def read_body(receive: Any) -> bytes | None:
    chunks: list[bytes] = []
    total = 0
    while True:
        message = await receive()
        if message["type"] != "http.request":
            return None
        chunk = message.get("body", b"")
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            return b"x" * (MAX_BODY_BYTES + 1)
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks)


async def read_request_body(
    send: Any,
    receive: Any,
    headers: dict[str, str],
    language: str,
) -> bytes | None:
    content_length = headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except ValueError:
            await send_json(
                send,
                400,
                {
                    "status": "error",
                    "summary": "Invalid Content-Length header.",
                    "message": "Invalid Content-Length header.",
                },
                language,
            )
            return None
        if declared_length < 0:
            await send_json(
                send,
                400,
                {
                    "status": "error",
                    "summary": "Invalid Content-Length header.",
                    "message": "Invalid Content-Length header.",
                },
                language,
            )
            return None
        if declared_length > MAX_BODY_BYTES:
            await send_json(
                send,
                413,
                {
                    "status": "error",
                    "summary": "Request body exceeds 2 MB limit.",
                    "message": "Request body exceeds 2 MB limit.",
                },
                language,
            )
            return None

    raw_body = await read_body(receive)
    if raw_body is None:
        return None
    if len(raw_body) > MAX_BODY_BYTES:
        await send_json(
            send,
            413,
            {
                "status": "error",
                "summary": "Request body exceeds 2 MB limit.",
                "message": "Request body exceeds 2 MB limit.",
            },
            language,
        )
        return None
    return raw_body


async def parse_json_object(
    raw_body: bytes,
    send: Any,
    language: str,
) -> dict[str, Any] | None:
    if not raw_body.strip():
        return {}
    try:
        parsed = json.loads(raw_body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        await send_json(
            send,
            400,
            {
                "status": "error",
                "summary": "Request body must be valid JSON.",
                "message": "Request body must be valid JSON.",
            },
            language,
        )
        return None
    if not isinstance(parsed, dict):
        await send_json(
            send,
            400,
            {
                "status": "error",
                "summary": "JSON body must be an object.",
                "message": "JSON body must be an object.",
            },
            language,
        )
        return None
    return parsed


async def send_json(
    send: Any,
    status_code: int,
    body: dict[str, Any],
    language: str = "vi",
    *,
    extra_headers: tuple[tuple[bytes, bytes], ...] = (),
) -> None:
    encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
    response_headers = [
        *_VIETOPS_BASE_HEADERS,
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-language", language.encode("ascii")),
        (b"content-length", str(len(encoded)).encode("ascii")),
    ]
    response_headers.extend(extra_headers)
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": response_headers,
        }
    )
    await send({"type": "http.response.body", "body": encoded})


async def send_html(
    send: Any,
    html_text: str,
    language: str = "vi",
    *,
    status_code: int = 200,
    extra_headers: tuple[tuple[bytes, bytes], ...] = (),
) -> None:
    encoded = html_text.encode("utf-8")
    response_headers = [
        *_VIETOPS_BASE_HEADERS,
        (b"content-type", b"text/html; charset=utf-8"),
        (b"content-language", language.encode("ascii")),
        (b"content-length", str(len(encoded)).encode("ascii")),
    ]
    response_headers.extend(extra_headers)
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": response_headers,
        }
    )
    await send({"type": "http.response.body", "body": encoded})


async def send_text(
    send: Any,
    text: str,
    *,
    status_code: int = 200,
    language: str = "vi",
    extra_headers: tuple[tuple[bytes, bytes], ...] = (),
) -> None:
    encoded = text.encode("utf-8")
    response_headers = [
        *_VIETOPS_BASE_HEADERS,
        (b"content-type", b"text/plain; charset=utf-8"),
        (b"content-language", language.encode("ascii")),
        (b"content-length", str(len(encoded)).encode("ascii")),
    ]
    response_headers.extend(extra_headers)
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": response_headers,
        }
    )
    await send({"type": "http.response.body", "body": encoded})


def language_for(
    headers: dict[str, str], request_data: dict[str, Any] | None = None
) -> str:
    context = request_data.get("context") if isinstance(request_data, dict) else None
    context_lang = context.get("lang") if isinstance(context, dict) else None
    requested = (
        headers.get("x-lang")
        or headers.get("x-language")
        or headers.get("accept-language")
        or context_lang
        or "vi"
    )
    return (
        "en"
        if isinstance(requested, str) and requested.lower().startswith("en")
        else "vi"
    )


def request_id_for(
    headers: dict[str, str], request_data: dict[str, Any] | None = None
) -> str:
    req_id = headers.get("x-vietops-request-id", "")
    if not req_id and isinstance(request_data, dict):
        context = request_data.get("context")
        if isinstance(context, dict):
            req_id = str(context.get("requestId") or "")
    if req_id and len(req_id) <= 128:
        return req_id
    return "vops_" + secrets.token_hex(8)
