"""3c. VietOps Embed Proxy session inspection router (GET /ui/api/session)."""

from __future__ import annotations

from service.context import RequestContext
from service.http import iso_utc_now
from service.router import Router
from service.security import extract_proxy_context

router = Router()

_NO_STORE_HEADERS = ((b"cache-control", b"no-store"),)


@router.get("/session", alias="ui-session")
async def get_session(ctx: RequestContext) -> None:
    proxy_ctx = extract_proxy_context(ctx.headers)
    user_id = str(proxy_ctx["userId"])
    is_verified = bool(proxy_ctx["isProxyVerified"])
    await ctx.send_json(
        200,
        {
            "ok": True,
            "status": "ok",
            "isProxyVerified": is_verified,
            "authenticated": bool(is_verified and user_id),
            "user": {
                "id": user_id,
                "email": proxy_ctx["userEmail"],
                "name": proxy_ctx["userName"],
                "role": proxy_ctx["userRole"],
            },
            "requestId": ctx.request_id,
            "lang": ctx.language,
            "timestamp": iso_utc_now(),
        },
        extra_headers=_NO_STORE_HEADERS,
    )
