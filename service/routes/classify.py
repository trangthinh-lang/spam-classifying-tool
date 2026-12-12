"""3. Embedded UI API router for spam classification, .eml/.mbox parsing, batch, and ML stats."""

from __future__ import annotations

from typing import Any

from service.context import RequestContext
from service.router import Router
from service.services import get_spam_service

router = Router()


async def _extract_eml_request(
    ctx: RequestContext,
) -> tuple[bytes | str, str, str, bool] | None:
    """Read either JSON `{content, encoding, filename, autoBlacklist}` or raw `.eml` bytes."""
    ctype = ctx.header("content-type").lower()
    if "application/json" in ctype or not ctype:
        body = await ctx.read_json()
        if body is None:
            return None
        content = body.get("content") or body.get("eml") or body.get("base64") or ""
        if not isinstance(content, str) or not content.strip():
            await ctx.send_json(
                400, {"ok": False, "error": "Thiếu nội dung tệp email (content)."}
            )
            return None
        encoding = str(
            body.get("encoding") or ("base64" if body.get("base64") else "utf-8")
        )
        filename = str(body.get("filename") or "")
        auto_bl = bool(body.get("autoBlacklist", True))
        return content, filename, encoding, auto_bl

    raw_bytes = await ctx.read_raw_body()
    if raw_bytes is None:
        return None
    filename = ctx.query_param("filename") or ctx.header("x-filename")
    auto_bl = ctx.query_param("autoBlacklist", "true").lower() not in ("0", "false", "no")
    return raw_bytes, filename, "utf-8", auto_bl


@router.post("/classify", alias="ui-classify")
async def classify_message(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return
    try:
        raw_auth = body.get("emailAuth") or body.get("auth")
        email_auth: dict[str, str] | None = (
            {str(k).lower(): str(v).lower() for k, v in raw_auth.items()}
            if isinstance(raw_auth, dict)
            else None
        )
        raw_attachments = body.get("attachments")
        attachments = (
            [str(a) for a in raw_attachments]
            if isinstance(raw_attachments, list)
            else None
        )
        raw_links = body.get("links")
        links = [str(u) for u in raw_links] if isinstance(raw_links, list) else None

        data = get_spam_service().classify_message(
            sender=str(body.get("sender", "")),
            subject=str(body.get("subject", "")),
            body=str(body.get("body", "")),
            auto_blacklist=bool(body.get("autoBlacklist", True)),
            email_auth=email_auth,
            reply_to=str(body.get("replyTo") or body.get("reply_to") or ""),
            attachments=attachments,
            extra_links=links,
        )
        await ctx.send_json(200, {"ok": True, "data": data})
    except (ValueError, TypeError) as exc:
        await ctx.send_json(400, {"ok": False, "error": str(exc)})


@router.post("/parse-eml", alias="ui-parse-eml")
async def parse_eml_file(ctx: RequestContext) -> None:
    parsed_req = await _extract_eml_request(ctx)
    if parsed_req is None:
        return
    raw, filename, encoding, _ = parsed_req
    try:
        data = get_spam_service().parse_eml(
            raw, filename=filename, encoding=encoding
        )
        await ctx.send_json(200, {"ok": True, "data": data})
    except (ValueError, TypeError) as exc:
        await ctx.send_json(400, {"ok": False, "error": str(exc)})


@router.post("/classify-eml", alias="ui-classify-eml")
async def classify_eml_file(ctx: RequestContext) -> None:
    parsed_req = await _extract_eml_request(ctx)
    if parsed_req is None:
        return
    raw, filename, encoding, auto_bl = parsed_req
    try:
        data = get_spam_service().classify_eml(
            raw,
            filename=filename,
            encoding=encoding,
            auto_blacklist=auto_bl,
        )
        await ctx.send_json(200, {"ok": True, "data": data})
    except (ValueError, TypeError) as exc:
        await ctx.send_json(400, {"ok": False, "error": str(exc)})


@router.post("/parse-file", alias="ui-parse-file")
async def parse_uploaded_file(ctx: RequestContext) -> None:
    parsed_req = await _extract_eml_request(ctx)
    if parsed_req is None:
        return
    raw, filename, encoding, _ = parsed_req
    try:
        data = get_spam_service().parse_file(
            raw, filename=filename, encoding=encoding
        )
        await ctx.send_json(200, {"ok": True, "data": data})
    except Exception as exc:
        await ctx.send_json(400, {"ok": False, "error": str(exc)})


@router.post("/classify-file", alias="ui-classify-file")
async def classify_uploaded_file(ctx: RequestContext) -> None:
    parsed_req = await _extract_eml_request(ctx)
    if parsed_req is None:
        return
    raw, filename, encoding, auto_bl = parsed_req
    try:
        data = get_spam_service().classify_file(
            raw,
            filename=filename,
            encoding=encoding,
            auto_blacklist=auto_bl,
        )
        await ctx.send_json(200, {"ok": True, "data": data})
    except Exception as exc:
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
