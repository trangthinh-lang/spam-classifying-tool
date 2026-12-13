"""2. Headless Execution router (POST /v1/execute, HMAC-signed, VietOps FORM_API spec)."""

from __future__ import annotations

import asyncio
from typing import Any

from service.context import RequestContext
from service.http import iso_utc_now
from service.router import Router
from service.security import require_hmac_signature
from service.services import TMailError, get_inbox_service, get_spam_service

router = Router(prefix="/v1", middlewares=(require_hmac_signature,))


def _summarize(action: str, output: Any, lang: str) -> str:
    is_en = lang == "en"
    if action == "classify" and isinstance(output, dict):
        score = float(output.get("risk_score", 0.0)) * 100
        if output.get("is_spam"):
            return (
                f"SPAM detected (risk {score:.1f}%)."
                if is_en
                else f"Phát hiện thư rác SPAM (rủi ro {score:.1f}%)."
            )
        return (
            f"Safe message / HAM (risk {score:.1f}%)."
            if is_en
            else f"Thư an toàn / HAM (rủi ro {score:.1f}%)."
        )
    if action == "batch_classify" and isinstance(output, dict):
        total = output.get("total", 0)
        spam_count = output.get("spamCount", 0)
        return (
            f"Analyzed {total} messages ({spam_count} SPAM)."
            if is_en
            else f"Đã kiểm tra {total} thư ({spam_count} thư rác)."
        )
    if action == "blacklist_list" and isinstance(output, dict):
        return (
            f"Blacklist: {output.get('totalEmails', 0)} emails, {output.get('totalDomains', 0)} domains."
            if is_en
            else f"Blacklist: {output.get('totalEmails', 0)} email, {output.get('totalDomains', 0)} tên miền."
        )
    if action == "blacklist_add" and isinstance(output, dict):
        val = output.get("value", "")
        return (
            f"Added '{val}' to blacklist."
            if is_en
            else f"Đã thêm '{val}' vào blacklist."
        )
    if action == "blacklist_remove" and isinstance(output, dict):
        val = output.get("value", "")
        if output.get("removed"):
            return (
                f"Removed '{val}' from blacklist."
                if is_en
                else f"Đã gỡ '{val}' khỏi blacklist."
            )
        return (
            f"'{val}' was not found in blacklist."
            if is_en
            else f"Không tìm thấy '{val}' trong blacklist."
        )
    if action == "parse_eml" and isinstance(output, dict):
        count = output.get("count", 0)
        return (
            f"Extracted {count} email(s) from EML/MBOX file."
            if is_en
            else f"Đã trích xuất {count} email từ tệp EML/MBOX."
        )
    if action == "classify_eml" and isinstance(output, dict):
        total = output.get("total", 0)
        spam_count = output.get("spamCount", 0)
        return (
            f"Analyzed {total} EML message(s) ({spam_count} SPAM)."
            if is_en
            else f"Đã phân tích {total} tệp email ({spam_count} thư rác)."
        )
    if action == "parse_file" and isinstance(output, dict):
        count = output.get("count", 0)
        ftype = output.get("fileType", "file")
        return (
            f"Extracted {count} message(s) from {ftype} file."
            if is_en
            else f"Đã trích xuất {count} tin nhắn từ tệp {ftype}."
        )
    if action == "classify_file" and isinstance(output, dict):
        total = output.get("total", 0)
        spam_count = output.get("spamCount", 0)
        ftype = output.get("fileType", "file")
        return (
            f"Scanned {total} message(s) from {ftype} ({spam_count} SPAM)."
            if is_en
            else f"Đã quét {total} tin nhắn từ tệp {ftype} ({spam_count} SPAM)."
        )
    if action == "inbox_create" and isinstance(output, dict):
        email = output.get("email", "")
        return (
            f"Created temporary forwarding address: {email}"
            if is_en
            else f"Đã tạo hộp thư chuyển tiếp: {email}"
        )
    if action == "inbox_check" and isinstance(output, dict):
        total = output.get("total", 0)
        spam_count = output.get("spamCount", 0)
        return (
            f"Checked forwarded inbox: {total} message(s) ({spam_count} SPAM)."
            if is_en
            else f"Đã kiểm tra hộp thư chuyển tiếp: {total} thư ({spam_count} SPAM)."
        )
    if action == "inbox_delete" and isinstance(output, dict):
        return (
            f"Deleted inbox message {output.get('id', '')}."
            if is_en
            else f"Đã xóa thư {output.get('id', '')} khỏi hộp thư tạm."
        )
    if action == "stats":
        return (
            "Retrieved ML model and blacklist statistics."
            if is_en
            else "Đã lấy thống kê mô hình ML và blacklist."
        )
    return "Success" if is_en else "Thành công"


@router.post("/execute", alias="execute")
async def execute_action(ctx: RequestContext) -> None:
    body = await ctx.read_json()
    if body is None:
        return

    ctx.update_from_payload(body)
    action = str(body.get("action") or "classify")
    input_data = body.get("input") or {}
    if not isinstance(input_data, dict):
        msg = (
            "input must be an object."
            if ctx.language == "en"
            else "Trường input phải là object."
        )
        await ctx.send_json(
            400,
            {
                "status": "error",
                "action": action,
                "summary": msg,
                "message": msg,
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
        return

    svc = get_spam_service()
    try:
        if action in ("classify", "check", "spam_check"):
            sender = (
                input_data.get("sender")
                or input_data.get("email")
                or input_data.get("from")
                or ""
            )
            subject = input_data.get("subject") or input_data.get("title") or ""
            msg_body = (
                input_data.get("body")
                or input_data.get("text")
                or input_data.get("content")
                or input_data.get("message")
                or ""
            )
            output: Any = svc.classify_message(
                sender=str(sender),
                subject=str(subject),
                body=str(msg_body),
                auto_blacklist=bool(input_data.get("autoBlacklist", True)),
            )
            canonical = "classify"
        elif action in ("batch_classify", "batch"):
            output = svc.batch_classify(
                input_data.get("messages", []),
                auto_blacklist=bool(input_data.get("autoBlacklist", False)),
            )
            canonical = "batch_classify"
        elif action == "parse_eml":
            raw_content = (
                input_data.get("content")
                or input_data.get("eml")
                or input_data.get("base64")
                or ""
            )
            enc = str(
                input_data.get("encoding")
                or ("base64" if input_data.get("base64") else "utf-8")
            )
            output = svc.parse_eml(
                str(raw_content),
                filename=str(input_data.get("filename", "")),
                encoding=enc,
            )
            canonical = "parse_eml"
        elif action == "classify_eml":
            raw_content = (
                input_data.get("content")
                or input_data.get("eml")
                or input_data.get("base64")
                or ""
            )
            enc = str(
                input_data.get("encoding")
                or ("base64" if input_data.get("base64") else "utf-8")
            )
            output = svc.classify_eml(
                str(raw_content),
                filename=str(input_data.get("filename", "")),
                encoding=enc,
                auto_blacklist=bool(input_data.get("autoBlacklist", True)),
            )
            canonical = "classify_eml"
        elif action == "parse_file":
            raw_content = (
                input_data.get("content")
                or input_data.get("base64")
                or input_data.get("file")
                or ""
            )
            enc = str(
                input_data.get("encoding")
                or ("base64" if input_data.get("base64") else "utf-8")
            )
            output = svc.parse_file(
                str(raw_content),
                filename=str(input_data.get("filename", "")),
                encoding=enc,
            )
            canonical = "parse_file"
        elif action == "classify_file":
            raw_content = (
                input_data.get("content")
                or input_data.get("base64")
                or input_data.get("file")
                or ""
            )
            enc = str(
                input_data.get("encoding")
                or ("base64" if input_data.get("base64") else "utf-8")
            )
            output = svc.classify_file(
                str(raw_content),
                filename=str(input_data.get("filename", "")),
                encoding=enc,
                auto_blacklist=bool(input_data.get("autoBlacklist", True)),
            )
            canonical = "classify_file"
        elif action == "blacklist_list":
            output = svc.list_blacklist(
                kind=str(input_data.get("kind", "all")),
                query=str(input_data.get("q", "")),
                limit=int(input_data.get("limit", 50)),
            )
            canonical = action
        elif action == "blacklist_add":
            output = svc.add_blacklist(
                str(input_data.get("value", "")),
                reason=str(input_data.get("reason", "Added via /v1/execute")),
                source="v1-execute",
            )
            canonical = action
        elif action == "blacklist_remove":
            output = svc.remove_blacklist(str(input_data.get("value", "")))
            canonical = action
        elif action == "stats":
            output = svc.get_stats()
            canonical = action
        elif action == "inbox_create":
            output = await asyncio.to_thread(
                get_inbox_service().create_inbox,
                prefix=str(input_data.get("prefix") or "tnt"),
                username=str(input_data.get("username") or ""),
                domain=str(input_data.get("domain") or ""),
            )
            canonical = "inbox_create"
        elif action == "inbox_check":
            output = await asyncio.to_thread(
                get_inbox_service().fetch_and_analyze,
                str(input_data.get("email") or ""),
                auto_blacklist=bool(input_data.get("autoBlacklist", False)),
            )
            canonical = "inbox_check"
        elif action == "inbox_delete":
            output = await asyncio.to_thread(
                get_inbox_service().delete_message,
                str(input_data.get("messageId") or input_data.get("id") or ""),
            )
            canonical = "inbox_delete"
        else:
            msg = (
                "Unsupported action. Use one of: classify, batch_classify, "
                "parse_eml, classify_eml, parse_file, classify_file, "
                "inbox_create, inbox_check, inbox_delete, "
                "blacklist_list, blacklist_add, blacklist_remove, stats."
            )
            await ctx.send_json(
                400,
                {
                    "status": "error",
                    "action": action,
                    "summary": msg,
                    "message": msg,
                    "requestId": ctx.request_id,
                    "lang": ctx.language,
                    "timestamp": iso_utc_now(),
                },
            )
            return

        await ctx.send_json(
            200,
            {
                "status": "ok",
                "summary": _summarize(canonical, output, ctx.language),
                "action": action,
                "signatureVerified": bool(ctx.state.get("signature_verified")),
                "output": output,
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
    except (ValueError, TypeError, TMailError) as exc:
        msg = str(exc)
        status_code = exc.status_code if isinstance(exc, TMailError) else 400
        await ctx.send_json(
            status_code,
            {
                "status": "error",
                "action": action,
                "summary": msg,
                "message": msg,
                "requestId": ctx.request_id,
                "lang": ctx.language,
                "timestamp": iso_utc_now(),
            },
        )
