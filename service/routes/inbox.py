"""Forwarded temporary email inbox router backed by TMail API (@imail.edu.vn)."""

from __future__ import annotations

import asyncio

from service.context import RequestContext
from service.router import Router
from service.services import TMailError, get_inbox_service

router = Router(prefix="/inbox")

_NO_CACHE_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"cache-control", b"no-store, no-cache, must-revalidate, max-age=0"),
    (b"pragma", b"no-cache"),
)


@router.get("/domains", alias="ui-inbox-domains")
async def list_domains(ctx: RequestContext) -> None:
    try:
        domains = await asyncio.to_thread(get_inbox_service().list_domains)
        await ctx.send_json(
            200, {"ok": True, "data": {"domains": domains}}, extra_headers=_NO_CACHE_HEADERS
        )
    except TMailError as exc:
        await ctx.send_json(
            exc.status_code,
            {"ok": False, "error": str(exc)},
            extra_headers=_NO_CACHE_HEADERS,
        )


@router.post("/create", alias="ui-inbox-create")
async def create_inbox(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return
    try:
        data = await asyncio.to_thread(
            get_inbox_service().create_inbox,
            prefix=str(body.get("prefix") or "tnt"),
            username=str(body.get("username") or ""),
            domain=str(body.get("domain") or ""),
        )
        await ctx.send_json(
            200, {"ok": True, "data": data}, extra_headers=_NO_CACHE_HEADERS
        )
    except ValueError as exc:
        await ctx.send_json(
            400, {"ok": False, "error": str(exc)}, extra_headers=_NO_CACHE_HEADERS
        )
    except TMailError as exc:
        await ctx.send_json(
            exc.status_code,
            {"ok": False, "error": str(exc)},
            extra_headers=_NO_CACHE_HEADERS,
        )


@router.get("/messages", alias="ui-inbox-messages")
async def fetch_and_analyze_messages(ctx: RequestContext) -> None:
    email = ctx.query_param("email").strip()
    if not email:
        await ctx.send_json(
            400,
            {"ok": False, "error": "Thiếu tham số email hộp thư cần kiểm tra."},
            extra_headers=_NO_CACHE_HEADERS,
        )
        return
    auto_bl = ctx.query_param("autoBlacklist", "false").lower() in (
        "1",
        "true",
        "yes",
    )
    try:
        data = await asyncio.to_thread(
            get_inbox_service().fetch_and_analyze,
            email,
            auto_blacklist=auto_bl,
        )
        await ctx.send_json(
            200, {"ok": True, "data": data}, extra_headers=_NO_CACHE_HEADERS
        )
    except ValueError as exc:
        await ctx.send_json(
            400, {"ok": False, "error": str(exc)}, extra_headers=_NO_CACHE_HEADERS
        )
    except TMailError as exc:
        await ctx.send_json(
            exc.status_code,
            {"ok": False, "error": str(exc)},
            extra_headers=_NO_CACHE_HEADERS,
        )


@router.delete("/message", alias="ui-inbox-delete")
async def delete_inbox_message(ctx: RequestContext) -> None:
    msg_id = ctx.query_param("id").strip()
    if not msg_id:
        body = await ctx.read_json()
        if body is None:
            return
        msg_id = str(body.get("id") or body.get("messageId") or "").strip()
    if not msg_id:
        await ctx.send_json(
            400,
            {"ok": False, "error": "Thiếu id thư cần xóa."},
            extra_headers=_NO_CACHE_HEADERS,
        )
        return
    try:
        data = await asyncio.to_thread(get_inbox_service().delete_message, msg_id)
        await ctx.send_json(
            200, {"ok": True, "data": data}, extra_headers=_NO_CACHE_HEADERS
        )
    except ValueError as exc:
        await ctx.send_json(
            400, {"ok": False, "error": str(exc)}, extra_headers=_NO_CACHE_HEADERS
        )
    except TMailError as exc:
        await ctx.send_json(
            exc.status_code,
            {"ok": False, "error": str(exc)},
            extra_headers=_NO_CACHE_HEADERS,
        )
