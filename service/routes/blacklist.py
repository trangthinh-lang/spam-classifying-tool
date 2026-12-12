"""3b. Embedded UI API router for managing the email/domain blacklist."""

from __future__ import annotations

from service.context import RequestContext
from service.router import Router
from service.services import get_spam_service

router = Router()


@router.get("/blacklist", alias="ui-blacklist")
async def list_blacklist(ctx: RequestContext) -> None:
    kind = ctx.query_param("kind", "all")
    query = ctx.query_param("q", "")
    raw_limit = ctx.query_param("limit", "50")
    try:
        limit = int(raw_limit)
    except ValueError:
        await ctx.send_json(400, {"ok": False, "error": "Invalid limit parameter"})
        return

    data = get_spam_service().list_blacklist(kind=kind, query=query, limit=limit)
    await ctx.send_json(200, {"ok": True, "data": data})


@router.post("/blacklist", alias="ui-blacklist")
async def add_blacklist(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return
    try:
        data = get_spam_service().add_blacklist(
            str(body.get("value", "")),
            reason=str(body.get("reason") or "Manual add"),
            source="ui-manual",
        )
        await ctx.send_json(200, {"ok": True, "data": data})
    except ValueError as exc:
        await ctx.send_json(400, {"ok": False, "error": str(exc)})


@router.delete("/blacklist", alias="ui-blacklist")
async def remove_blacklist(ctx: RequestContext) -> None:
    value = ctx.query_param("value", "")
    if not value:
        body = await ctx.read_json()
        if body is None:
            return
        value = str(body.get("value", ""))
    try:
        data = get_spam_service().remove_blacklist(value)
        await ctx.send_json(200, {"ok": True, "data": data})
    except ValueError as exc:
        await ctx.send_json(400, {"ok": False, "error": str(exc)})
