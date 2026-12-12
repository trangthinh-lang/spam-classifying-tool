"""3. Embedded UI API router for spam classification, batch demo, and ML stats."""

from __future__ import annotations

from service.context import RequestContext
from service.router import Router
from service.services import get_spam_service

router = Router()


@router.post("/classify", alias="ui-classify")
async def classify_message(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return
    try:
        data = get_spam_service().classify_message(
            sender=str(body.get("sender", "")),
            subject=str(body.get("subject", "")),
            body=str(body.get("body", "")),
            auto_blacklist=bool(body.get("autoBlacklist", True)),
        )
        await ctx.send_json(200, {"ok": True, "data": data})
    except (ValueError, TypeError) as exc:
        await ctx.send_json(400, {"ok": False, "error": str(exc)})


@router.post("/batch", alias="ui-batch")
async def batch_classify(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return
    try:
        svc = get_spam_service()
        if body.get("demo"):
            data = svc.run_demo(auto_blacklist=bool(body.get("autoBlacklist", False)))
        else:
            data = svc.batch_classify(
                body.get("messages", []),
                auto_blacklist=bool(body.get("autoBlacklist", False)),
            )
        await ctx.send_json(200, {"ok": True, "data": data})
    except (ValueError, TypeError) as exc:
        await ctx.send_json(400, {"ok": False, "error": str(exc)})


@router.post("/demo", alias="ui-demo")
async def run_demo_batch(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return
    auto_bl = bool(body.get("autoBlacklist", False))
    data = get_spam_service().run_demo(auto_blacklist=auto_bl)
    await ctx.send_json(200, {"ok": True, "data": data})


@router.get("/stats", alias="ui-stats")
async def get_stats(ctx: RequestContext) -> None:
    await ctx.send_json(200, {"ok": True, "data": get_spam_service().get_stats()})
