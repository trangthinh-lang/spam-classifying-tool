"""VietOps HMAC-SHA256 & Embed Proxy signature verification and middlewares."""

from __future__ import annotations

import hashlib
import hmac
import time
from urllib.parse import unquote

from service.config import (
    SIGNATURE_TOLERANCE_SECONDS,
    allow_direct_ui_api,
    get_configured_secret,
    get_service_slug,
    is_secret_configured,
)
from service.context import RequestContext
from service.http import iso_utc_now
from service.router import RouteHandler


def is_fresh_timestamp(value: str) -> bool:
    """Validate unix timestamp in seconds (10 digits) or milliseconds (13 digits)."""
    cleaned = value.strip()
    if not cleaned or not cleaned.isascii() or not cleaned.isdecimal():
        return False
    if len(cleaned) <= 11:
        ts_seconds = int(cleaned)
    elif len(cleaned) <= 14:
        ts_seconds = int(cleaned) / 1000.0
    else:
        return False
    return abs(time.time() - ts_seconds) <= SIGNATURE_TOLERANCE_SECONDS


def sign_hmac(payload: str | bytes, timestamp: str, secret: str) -> str:
    key = secret.strip().encode("utf-8")
    raw_payload = payload.encode("utf-8") if isinstance(payload, str) else payload
    message = timestamp.strip().encode("ascii", errors="ignore") + b"." + raw_payload
    digest = hmac.new(key, message, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hmac(
    payload: str | bytes,
    timestamp: str,
    signature_header: str,
    *,
    secret: str | None = None,
    check_freshness: bool = True,
) -> bool:
    resolved_secret = (
        secret.strip() if secret is not None else get_configured_secret()
    )
    if not resolved_secret:
        return False
    ts = timestamp.strip()
    sig = signature_header.strip().lower()
    if not ts or not sig:
        return False
    if check_freshness and not is_fresh_timestamp(ts):
        return False
    expected = sign_hmac(payload, ts, resolved_secret)
    return hmac.compare_digest(expected, sig)


def verify_health_headers_detailed(
    headers: dict[str, str], *, secret: str | None = None
) -> tuple[bool, str]:
    """Verify VietOps Hub health-check HMAC headers (`timestamp.health`) with diagnostic reason."""
    resolved_secret = (
        secret.strip() if secret is not None else get_configured_secret()
    )
    if not resolved_secret:
        return False, "missing_shared_secret"
    if headers.get("x-vietops-health-check", "").strip() != "1":
        return False, "missing_health_check_header"
    ts = headers.get("x-vietops-timestamp", "").strip()
    if not is_fresh_timestamp(ts):
        return False, "stale_or_invalid_timestamp"
    sig = headers.get("x-vietops-signature", "").strip().lower()
    if not sig:
        return False, "missing_signature"
    expected = sign_hmac("health", ts, resolved_secret)
    if not hmac.compare_digest(expected, sig):
        return False, "signature_mismatch"
    return True, "ok"


def verify_health_headers(
    headers: dict[str, str], *, secret: str | None = None
) -> bool:
    ok, _ = verify_health_headers_detailed(headers, secret=secret)
    return ok


def verify_proxy_headers(
    headers: dict[str, str],
    *,
    require_proxy_flag: bool = False,
    secret: str | None = None,
) -> bool:
    """Verify VietOps Embed Proxy HMAC signature headers."""
    proxy_flag = headers.get("x-vietops-proxy", "").strip()
    if require_proxy_flag and proxy_flag != "1":
        return False
    if proxy_flag and proxy_flag != "1":
        return False

    slug = headers.get("x-vietops-tool-slug", "").strip() or get_service_slug()
    user_id = headers.get("x-vietops-user-id", "").strip()
    user_email = headers.get("x-vietops-user-email", "").strip()
    ts = headers.get("x-vietops-timestamp", "").strip()
    proxy_sig = headers.get("x-vietops-proxy-signature", "").strip()
    if not ts or not proxy_sig:
        return False

    payloads = [f"{slug}.{user_id or 'guest'}.{user_email}"]
    if not user_id and user_email:
        payloads.append(f"{slug}.guest.")
    return any(
        verify_hmac(payload, ts, proxy_sig, secret=secret) for payload in payloads
    )


def extract_proxy_context(headers: dict[str, str]) -> dict[str, object]:
    """Extract display metadata and proxy verification state from VietOps headers."""
    slug = headers.get("x-vietops-tool-slug", "").strip() or get_service_slug()
    user_id = headers.get("x-vietops-user-id", "").strip()
    user_email = headers.get("x-vietops-user-email", "").strip() or "guest"
    user_name = unquote(headers.get("x-vietops-user-name", "").strip() or "Guest")
    user_role = headers.get("x-vietops-user-role", "").strip() or "GUEST"
    return {
        "slug": slug,
        "userId": user_id,
        "userEmail": user_email,
        "userName": user_name,
        "userRole": user_role,
        "isProxyVerified": verify_proxy_headers(headers),
    }


async def require_hmac_signature(
    ctx: RequestContext, call_next: RouteHandler
) -> None:
    """Router middleware enforcing `X-VietOps-Signature` over raw request body."""
    secret = get_configured_secret()
    if not secret:
        msg = (
            "Missing VIETOPS_SHARED_SECRET configuration."
            if ctx.language == "en"
            else "Thiếu cấu hình VIETOPS_SHARED_SECRET."
        )
        await ctx.send_json(
            503,
            {
                "status": "error",
                "summary": msg,
                "message": msg,
                "reason": "missing_shared_secret",
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
        return

    raw_body = await ctx.read_raw_body()
    if raw_body is None:
        return

    ts = ctx.header("x-vietops-timestamp").strip()
    sig = ctx.header("x-vietops-signature").strip()
    if not is_fresh_timestamp(ts):
        reason = "stale_or_invalid_timestamp"
        sig_ok = False
    elif not sig:
        reason = "missing_signature"
        sig_ok = False
    else:
        sig_ok = verify_hmac(raw_body, ts, sig, secret=secret, check_freshness=False)
        reason = "ok" if sig_ok else "signature_mismatch"

    if not sig_ok:
        msg = (
            "Invalid X-VietOps-Signature"
            if ctx.language == "en"
            else "Chữ ký X-VietOps-Signature không hợp lệ."
        )
        await ctx.send_json(
            401,
            {
                "status": "error",
                "summary": msg,
                "message": "Invalid X-VietOps-Signature",
                "reason": reason,
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
        return

    ctx.state["signature_verified"] = True
    await call_next(ctx)


async def require_proxy_in_production(
    ctx: RequestContext, call_next: RouteHandler
) -> None:
    """Enforce VietOps Embed Proxy signature on `/ui/api/*` when a shared secret is configured."""
    if is_secret_configured() and not allow_direct_ui_api():
        if not verify_proxy_headers(ctx.headers, require_proxy_flag=True):
            msg = (
                "UI API requests must pass through VietOps Embed Proxy."
                if ctx.language == "en"
                else "Yêu cầu giao diện phải đi qua VietOps Embed Proxy."
            )
            await ctx.send_json(
                401,
                {
                    "ok": False,
                    "status": "error",
                    "summary": msg,
                    "error": msg,
                    "requestId": ctx.request_id,
                    "lang": ctx.language,
                    "timestamp": iso_utc_now(),
                },
                extra_headers=((b"cache-control", b"no-store"),),
            )
            return
    await call_next(ctx)
