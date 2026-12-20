"""1. Lightweight health-check router (GET /health) compliant with VietOps Hub spec."""

from __future__ import annotations

import time

from core.constants import (
    LITE_MODEL_PATH,
    MODEL_PATH,
    SPAM_AI_LITE_MODEL_PATH,
    SPAM_AI_MODEL_PATH,
)
from service.config import (
    SERVICE_VERSION,
    STARTED_AT,
    allow_public_health,
    get_service_slug,
    is_secret_configured,
)
from service.context import RequestContext
from service.http import iso_utc_now
from service.router import Router
from service.security import verify_health_headers_detailed

router = Router()


@router.get("/health", alias="health")
async def get_health(ctx: RequestContext) -> None:
    secret_configured = is_secret_configured()
    must_verify = secret_configured and not allow_public_health()
    if must_verify:
        ok, reason = verify_health_headers_detailed(ctx.headers)
        if not ok:
            summary = (
                "Invalid health check signature."
                if ctx.language == "en"
                else "Chữ ký health check không hợp lệ."
            )
            await ctx.send_json(
                401,
                {
                    "status": "error",
                    "summary": summary,
                    "message": summary,
                    "reason": reason,
                    "requestId": ctx.request_id,
                    "lang": ctx.language,
                    "timestamp": iso_utc_now(),
                },
            )
            return

    await ctx.send_json(
        200,
        {
            "status": "healthy",
            "service": get_service_slug(),
            "version": SERVICE_VERSION,
            "uptimeSeconds": int(time.time() - STARTED_AT),
            "capabilities": ["FORM_API", "EMBED_PROXY"],
            "modelReady": (
                SPAM_AI_MODEL_PATH.exists()
                or SPAM_AI_LITE_MODEL_PATH.exists()
                or LITE_MODEL_PATH.exists()
                or MODEL_PATH.exists()
            ),
            "signatureVerified": must_verify,
            "timestamp": iso_utc_now(),
        },
    )
