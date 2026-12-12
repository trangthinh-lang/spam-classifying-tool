"""Embedded Web UI router (GET /, /ui, /ui/) serving the Spam Classifier app."""

from __future__ import annotations

from service.context import RequestContext
from service.router import Router
from service.security import extract_proxy_context
from service.templates import render_ui_html

router = Router()

_UI_HEADERS = (
    (
        b"content-security-policy",
        b"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'self' https://vietops.com",
    ),
)


@router.get("/", alias="ui")
@router.get("/ui", alias="ui")
@router.get("/ui/", alias="ui")
async def render_embedded_ui(ctx: RequestContext) -> None:
    proxy_ctx = extract_proxy_context(ctx.headers)
    theme = "dark" if ctx.query_param("theme") == "dark" else "light"
    html_text = render_ui_html(
        lang=ctx.language,
        theme=theme,
        user_id=str(proxy_ctx["userId"]),
        user_name=str(proxy_ctx["userName"]),
        user_email=str(proxy_ctx["userEmail"]),
        user_role=str(proxy_ctx["userRole"]),
        is_proxy_verified=bool(proxy_ctx["isProxyVerified"]),
    )
    await ctx.send_html(html_text, extra_headers=_UI_HEADERS)


@router.get("/favicon.ico", alias="favicon")
async def favicon(ctx: RequestContext) -> None:
    await ctx.send(
        {
            "type": "http.response.start",
            "status": 204,
            "headers": [
                (b"server", b"VIETOPS Server"),
                (b"x-powered-by", b"ASP.NET"),
                (b"cache-control", b"public, max-age=86400"),
            ],
        }
    )
    await ctx.send({"type": "http.response.body", "body": b""})
