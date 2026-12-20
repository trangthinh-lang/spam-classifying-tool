"""Comprehensive tests for Spam Classifier core, domain routers, VietOps HMAC/Proxy auth, and UI."""

from __future__ import annotations

import asyncio
from http.server import ThreadingHTTPServer
import base64
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest.mock import patch
import urllib.request
import zipfile

from api.index import app as vercel_app
from core import BlacklistManager, MODEL_PATH, SpamClassifier
from server import _make_handler
from service.app import create_app
from service.config import SERVICE_SLUG
from service.security import sign_hmac
from service.services.spam_service import SpamGuardService
from service.services.tmail_service import ForwardedInboxService, TMailClient


async def _call_asgi(
    asgi_app: Any,
    method: str,
    path: str,
    *,
    query_string: str = "",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query_string.encode("latin-1"),
        "headers": raw_headers,
    }
    sent: list[dict[str, Any]] = []
    consumed = False

    async def receive() -> dict[str, Any]:
        nonlocal consumed
        if not consumed:
            consumed = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await asgi_app(scope, receive, send)
    status = sent[0]["status"]
    resp_headers = {
        k.decode("latin-1").lower(): v.decode("latin-1")
        for k, v in sent[0].get("headers", [])
    }
    resp_body = b"".join(msg.get("body", b"") for msg in sent[1:])
    return status, resp_headers, resp_body


class SpamClassifierServiceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        tmp_dir = Path(self._tmp.name)
        bl = BlacklistManager(
            json_path=tmp_dir / "blacklist.json",
            txt_path=tmp_dir / "blacklist.txt",
        )
        clf = SpamClassifier(model_path=MODEL_PATH, blacklist=bl)
        self.svc = SpamGuardService(classifier=clf)
        self.app = create_app()
        self.secret = "vhmac_test_spam_classifier_secret"

        self._patches = [
            patch("service.routes.v1.get_spam_service", return_value=self.svc),
            patch("service.routes.classify.get_spam_service", return_value=self.svc),
            patch("service.routes.blacklist.get_spam_service", return_value=self.svc),
            patch.dict(os.environ, {}, clear=False),
        ]
        for p in self._patches:
            p.start()
        os.environ.pop("VIETOPS_SHARED_SECRET", None)
        os.environ.pop("SHARED_SECRET", None)
        os.environ.pop("ALLOW_DIRECT_UI_API", None)
        os.environ.pop("ALLOW_PUBLIC_HEALTH", None)

    def tearDown(self) -> None:
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    async def test_health_returns_200_when_unconfigured_even_with_hub_headers(
        self,
    ) -> None:
        for path, qs in [("/health", ""), ("/api", "route=health")]:
            with self.subTest(path=path, qs=qs):
                status, headers, body = await _call_asgi(
                    self.app, "GET", path, query_string=qs
                )
                self.assertEqual(status, 200)
                self.assertEqual(headers["server"], "VIETOPS Server")
                self.assertEqual(headers["x-powered-by"], "ASP.NET")
                self.assertEqual(headers["content-language"], "vi")
                data = json.loads(body)
                self.assertEqual(data["status"], "healthy")
                self.assertEqual(data["service"], SERVICE_SLUG)
                self.assertEqual(data["capabilities"], ["FORM_API", "EMBED_PROXY"])
                self.assertFalse(data["signatureVerified"])

        # When VIETOPS_SHARED_SECRET is not set yet, VietOps Hub health check still succeeds
        status, _, body = await _call_asgi(
            self.app,
            "GET",
            "/health",
            headers={
                "x-vietops-health-check": "1",
                "x-vietops-timestamp": str(int(time.time())),
                "x-vietops-signature": "sha256=deadbeef",
            },
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["status"], "healthy")
        self.assertFalse(data["signatureVerified"])

    async def test_health_strict_hmac_seconds_millis_and_trimmed_secret(self) -> None:
        with patch.dict(os.environ, {"VIETOPS_SHARED_SECRET": f"  {self.secret}\n"}):
            status, _, body = await _call_asgi(self.app, "GET", "/health")
            self.assertEqual(status, 401)
            self.assertEqual(json.loads(body)["reason"], "missing_health_check_header")

            ts_sec = str(int(time.time()))
            status, _, body = await _call_asgi(
                self.app,
                "GET",
                "/health",
                headers={
                    "x-vietops-health-check": "1",
                    "x-vietops-timestamp": ts_sec,
                    "x-vietops-signature": "sha256=0000",
                },
            )
            self.assertEqual(status, 401)
            self.assertEqual(json.loads(body)["reason"], "signature_mismatch")

            sig_sec = sign_hmac("health", ts_sec, self.secret).upper()
            status, headers, body = await _call_asgi(
                self.app,
                "GET",
                "/health",
                headers={
                    "x-vietops-health-check": "1",
                    "x-vietops-timestamp": ts_sec,
                    "x-vietops-signature": sig_sec,
                    "x-lang": "en",
                },
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers["content-language"], "en")
            self.assertEqual(json.loads(body)["status"], "healthy")

            ts_ms = str(int(time.time() * 1000))
            sig_ms = sign_hmac("health", ts_ms, self.secret)
            status, _, _ = await _call_asgi(
                self.app,
                "GET",
                "/health",
                headers={
                    "x-vietops-health-check": "1",
                    "x-vietops-timestamp": ts_ms,
                    "x-vietops-signature": sig_ms,
                },
            )
            self.assertEqual(status, 200)

    async def test_v1_execute_hmac_and_actions(self) -> None:
        payload = json.dumps(
            {
                "action": "classify",
                "input": {
                    "sender": "scammer@0-mail.com",
                    "subject": "URGENT: Account Suspended",
                    "body": "Click here immediately to verify your password and OTP.",
                    "autoBlacklist": True,
                },
                "context": {
                    "requestId": "vops_req_999",
                    "lang": "en",
                    "callerType": "WEB_USER",
                },
            }
        ).encode("utf-8")

        status, _, body = await _call_asgi(self.app, "POST", "/v1/execute", body=payload)
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)["reason"], "missing_shared_secret")

        with patch.dict(os.environ, {"VIETOPS_SHARED_SECRET": self.secret}):
            status, headers, body = await _call_asgi(
                self.app, "POST", "/v1/execute", body=payload
            )
            self.assertEqual(status, 401)
            self.assertEqual(headers["server"], "VIETOPS Server")
            self.assertEqual(json.loads(body)["message"], "Invalid X-VietOps-Signature")

            ts = str(int(time.time()))
            sig = sign_hmac(payload, ts, self.secret)
            req_headers = {"x-vietops-timestamp": ts, "x-vietops-signature": sig}

            status, resp_headers, body = await _call_asgi(
                self.app, "POST", "/v1/execute", headers=req_headers, body=payload
            )
            self.assertEqual(status, 200)
            self.assertEqual(resp_headers["content-language"], "en")
            data = json.loads(body)
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["requestId"], "vops_req_999")
            self.assertEqual(data["lang"], "en")
            self.assertIn("SPAM detected", data["summary"])
            self.assertEqual(data["output"]["verdict"], "SPAM")
            self.assertEqual(data["output"]["risk_level"], "high")
            self.assertTrue(data["output"]["blacklisted_email"])

            ham_payload = json.dumps(
                {
                    "action": "check",
                    "input": {
                        "email": "minh.nguyen@gmail.com",
                        "title": "Báo cáo tuần",
                        "text": "Chào anh, em gửi báo cáo tiến độ tuần này ạ.",
                        "autoBlacklist": True,
                    },
                }
            ).encode("utf-8")
            ham_sig = sign_hmac(ham_payload, ts, self.secret)
            status, _, body = await _call_asgi(
                self.app,
                "POST",
                "/api",
                query_string="route=execute",
                headers={"x-vietops-timestamp": ts, "x-vietops-signature": ham_sig},
                body=ham_payload,
            )
            self.assertEqual(status, 200)
            ham_data = json.loads(body)
            self.assertEqual(ham_data["output"]["verdict"], "HAM")
            self.assertIn("Thư an toàn", ham_data["summary"])

    async def test_ui_api_enforces_embed_proxy_in_production(self) -> None:
        with patch.dict(os.environ, {"VIETOPS_SHARED_SECRET": self.secret}):
            status, headers, _ = await _call_asgi(self.app, "GET", "/ui/api/session")
            self.assertEqual(status, 401)
            self.assertEqual(headers["cache-control"], "no-store")

            ts = str(int(time.time()))
            sig = sign_hmac(f"{SERVICE_SLUG}.u-7.dev@vietops.com", ts, self.secret)
            proxy_headers = {
                "x-vietops-proxy": "1",
                "x-vietops-tool-slug": SERVICE_SLUG,
                "x-vietops-user-id": "u-7",
                "x-vietops-user-email": "dev@vietops.com",
                "x-vietops-user-name": "VietOps%20Dev",
                "x-vietops-user-role": "ADMIN",
                "x-vietops-timestamp": ts,
                "x-vietops-proxy-signature": sig,
            }
            status, headers, body = await _call_asgi(
                self.app, "GET", "/ui/api/session", headers=proxy_headers
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers["cache-control"], "no-store")
            data = json.loads(body)
            self.assertTrue(data["authenticated"])
            self.assertEqual(data["user"]["email"], "dev@vietops.com")
            self.assertEqual(data["user"]["name"], "VietOps Dev")

    async def test_ui_api_classify_batch_stats_and_blacklist_crud(self) -> None:
        req = json.dumps(
            {
                "sender": "winner@free-lottery-prize.xyz",
                "subject": "Congratulations! You won 1,000,000 USD",
                "body": "Claim your cash prize now!",
                "autoBlacklist": False,
            }
        ).encode("utf-8")
        status, _, body = await _call_asgi(self.app, "POST", "/ui/api/classify", body=req)
        self.assertEqual(status, 200)
        cls_data = json.loads(body)["data"]
        self.assertTrue(cls_data["is_spam"])
        self.assertEqual(cls_data["verdict"], "SPAM")

        # Batch demo via /ui/api/batch
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/batch",
            body=b'{"demo": true, "autoBlacklist": false}',
        )
        self.assertEqual(status, 200)
        batch_data = json.loads(body)["data"]
        self.assertEqual(batch_data["total"], 5)
        self.assertEqual(len(batch_data["items"]), 5)
        self.assertGreaterEqual(batch_data["spamCount"], 2)

        # Stats
        status, _, body = await _call_asgi(self.app, "GET", "/ui/api/stats")
        self.assertEqual(status, 200)
        stats_data = json.loads(body)["data"]
        self.assertTrue(stats_data["modelReady"])
        self.assertEqual(len(stats_data["sources"]), 3)

        # Blacklist add email, reject public provider domain, search, delete
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/blacklist",
            body=json.dumps({"value": "bad@evil.test", "reason": "Test block"}).encode(),
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["data"]["created"])

        status, _, _ = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/blacklist",
            body=json.dumps({"value": "gmail.com"}).encode(),
        )
        self.assertEqual(status, 400)

        status, _, body = await _call_asgi(
            self.app, "GET", "/ui/api/blacklist", query_string="q=evil.test&kind=email"
        )
        self.assertEqual(status, 200)
        entries = json.loads(body)["data"]["entries"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["value"], "bad@evil.test")

        status, _, body = await _call_asgi(
            self.app,
            "DELETE",
            "/ui/api/blacklist",
            body=json.dumps({"value": "bad@evil.test"}).encode(),
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["data"]["removed"])

    async def test_eml_and_mbox_parse_and_classify_endpoints(self) -> None:
        # Realistic RFC 5322 / MIME UTF-8 base64 .eml (matching Gmail/UIT export format)
        plain_b64 = base64.b64encode(
            (
                "Chào bạn, nhóm mình họp hướng dẫn đồ án và báo cáo tiến độ tuần này "
                "vào 14h chiều thứ Năm nhé. Link tài liệu: https://tirc.twaea.org.tw/vn-survey2026/"
            ).encode("utf-8")
        ).decode("ascii")
        legit_eml = (
            "Authentication-Results: mx.google.com;\r\n"
            "       dkim=pass header.i=@uit.edu.vn;\r\n"
            "       spf=pass smtp.mailfrom=smtp40@uit.edu.vn;\r\n"
            "       dmarc=pass header.from=uit.edu.vn\r\n"
            "From: =?utf-8?b?SOG7hyB0aOG7kW5n?= UMS-UIT <no-reply@uit.edu.vn>\r\n"
            "To: student@gm.uit.edu.vn\r\n"
            "Subject: =?utf-8?b?TeG7nWkgdGhhbSBnaWEga2jhuqNvIHPDoXQ=?=\r\n"
            "Date: Thu, 10 Dec 2026 03:05:22 -0000\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/alternative; boundary="bnd1"\r\n'
            "\r\n"
            "--bnd1\r\n"
            'Content-Type: text/plain; charset="utf-8"\r\n'
            "Content-Transfer-Encoding: base64\r\n"
            "\r\n"
            f"{plain_b64}\r\n"
            "--bnd1--\r\n"
        ).encode("utf-8")

        # 1. Parse via JSON base64
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/parse-eml",
            body=json.dumps(
                {
                    "content": base64.b64encode(legit_eml).decode("ascii"),
                    "encoding": "base64",
                    "filename": "uit_survey.eml",
                }
            ).encode("utf-8"),
        )
        self.assertEqual(status, 200)
        parsed = json.loads(body)["data"]
        self.assertEqual(parsed["count"], 1)
        em = parsed["emails"][0]
        self.assertEqual(em["sender"], "no-reply@uit.edu.vn")
        self.assertEqual(em["subject"], "Mời tham gia khảo sát")
        self.assertEqual(em["auth"]["spf"], "pass")
        self.assertEqual(em["auth"]["dkim"], "pass")
        self.assertEqual(em["auth"]["dmarc"], "pass")
        self.assertIn("https://tirc.twaea.org.tw/vn-survey2026/", em["links"])

        # 2. Classify via raw message/rfc822 upload -> legitimate UIT email is HAM
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/api/classify-eml",
            query_string="filename=uit_survey.eml&autoBlacklist=false",
            headers={"content-type": "message/rfc822"},
            body=legit_eml,
        )
        self.assertEqual(status, 200)
        cls_out = json.loads(body)["data"]
        self.assertEqual(cls_out["total"], 1)
        self.assertFalse(cls_out["items"][0]["classification"]["is_spam"])

        # 3. Spoofed phishing .eml with SPF/DMARC fail + .zip attachment -> SPAM
        phish_eml = (
            "Authentication-Results: mx.example.com; spf=fail; dmarc=fail\r\n"
            "From: Billing <alert@free-crypto-bonus.xyz>\r\n"
            "Subject: URGENT: Unpaid Invoice\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/mixed; boundary="phish1"\r\n'
            "\r\n"
            "--phish1\r\n"
            'Content-Type: text/plain; charset="utf-8"\r\n'
            "\r\n"
            "Your account is suspended. Click here immediately to verify your password.\r\n"
            "--phish1\r\n"
            'Content-Type: application/zip; name="urgent_invoice.zip"\r\n'
            'Content-Disposition: attachment; filename="urgent_invoice.zip"\r\n'
            "\r\n"
            "PK\x03\x04\r\n"
            "--phish1--\r\n"
        ).encode("utf-8")
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/classify-eml",
            headers={"content-type": "message/rfc822"},
            body=phish_eml,
        )
        self.assertEqual(status, 200)
        phish_res = json.loads(body)["data"]["items"][0]
        self.assertTrue(phish_res["classification"]["is_spam"])
        self.assertIn("urgent_invoice.zip", phish_res["email"]["attachments"])

        # 4. MBOX with 2 messages -> parses & classifies both
        mbox_bytes = (
            b"From sender1@uit.edu.vn Thu Dec 10 03:05:22 2026\r\n"
            + legit_eml
            + b"\r\nFrom scam@bad.xyz Thu Dec 10 04:00:00 2026\r\n"
            + phish_eml
        )
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/classify-eml",
            query_string="filename=inbox.mbox&autoBlacklist=false",
            headers={"content-type": "application/octet-stream"},
            body=mbox_bytes,
        )
        self.assertEqual(status, 200)
        mbox_data = json.loads(body)["data"]
        self.assertEqual(mbox_data["total"], 2)
        self.assertEqual(mbox_data["spamCount"], 1)
        self.assertEqual(mbox_data["hamCount"], 1)

    async def test_universal_classify_file_formats_csv_json_txt_html_docx_xlsx_zip(
        self,
    ) -> None:
        # 1. CSV with Vietnamese/English messages
        csv_bytes = (
            "sender,subject,body\n"
            "promo@0-mail.com,Trúng thưởng 500 triệu!,Nhấn vào http://0-mail.com/claim nhận quà ngay!\n"
            "minh.nguyen@gmail.com,Lịch họp tuần,Chào anh em gửi báo cáo tiến độ tuần này ạ.\n"
        ).encode("utf-8")
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/classify-file",
            body=json.dumps(
                {
                    "content": base64.b64encode(csv_bytes).decode("ascii"),
                    "encoding": "base64",
                    "filename": "messages.csv",
                    "autoBlacklist": False,
                }
            ).encode("utf-8"),
        )
        self.assertEqual(status, 200)
        csv_data = json.loads(body)["data"]
        self.assertEqual(csv_data["fileType"], "csv")
        self.assertEqual(csv_data["total"], 2)
        self.assertEqual(csv_data["spamCount"], 1)
        self.assertEqual(csv_data["hamCount"], 1)

        # 2. JSON array of messages
        json_bytes = json.dumps(
            [
                {
                    "email": "scammer@free-crypto-bonus.xyz",
                    "title": "URGENT: Account Suspended",
                    "text": "Verify your password and PIN immediately.",
                },
                {
                    "email": "sarah.chen@outlook.com",
                    "title": "Architecture Review",
                    "text": "Hi team, please review the quarterly report before Tuesday.",
                },
            ]
        ).encode("utf-8")
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/api/classify-file",
            query_string="filename=export.json&autoBlacklist=false",
            headers={"content-type": "application/octet-stream"},
            body=json_bytes,
        )
        self.assertEqual(status, 200)
        j_data = json.loads(body)["data"]
        self.assertEqual(j_data["fileType"], "json")
        self.assertEqual(j_data["total"], 2)
        self.assertEqual(j_data["spamCount"], 1)

        # 3. Pipe-delimited TXT
        txt_bytes = (
            "winner@0-mail.com | Lottery Prize | Claim your 1,000,000 USD cash prize now!\n"
            "linh@gmail.com | Họp nhóm | Chiều nay 14h họp trên Google Meet nhé.\n"
        ).encode("utf-8")
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/classify-file",
            query_string="filename=chat.txt&autoBlacklist=false",
            headers={"content-type": "text/plain"},
            body=txt_bytes,
        )
        self.assertEqual(status, 200)
        t_data = json.loads(body)["data"]
        self.assertEqual(t_data["total"], 2)
        self.assertEqual(t_data["spamCount"], 1)

        # 4. HTML file with phishing link
        html_bytes = (
            "<html><head><title>URGENT Verify Account</title></head>"
            '<body><p>Your account is suspended. <a href="http://0-mail.com/verify">Click here</a> immediately!</p></body></html>'
        ).encode("utf-8")
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/classify-file",
            query_string="filename=alert.html&autoBlacklist=false",
            headers={"content-type": "text/html"},
            body=html_bytes,
        )
        self.assertEqual(status, 200)
        h_data = json.loads(body)["data"]
        self.assertEqual(h_data["fileType"], "html")
        self.assertTrue(h_data["items"][0]["classification"]["is_spam"])

        # 5. DOCX (minimal valid OOXML document)
        docx_buf = io.BytesIO()
        with zipfile.ZipFile(docx_buf, "w") as zf:
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body>"
                "<w:p><w:r><w:t>Chúc mừng bạn đã trúng thưởng 500 triệu đồng! Nhấn vào http://0-mail.com/claim ngay.</w:t></w:r></w:p>"
                "</w:body></w:document>",
            )
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/classify-file",
            query_string="filename=notice.docx&autoBlacklist=false",
            headers={"content-type": "application/octet-stream"},
            body=docx_buf.getvalue(),
        )
        self.assertEqual(status, 200)
        d_data = json.loads(body)["data"]
        self.assertEqual(d_data["fileType"], "docx")
        self.assertTrue(d_data["items"][0]["classification"]["is_spam"])

        # 6. XLSX (minimal valid OOXML workbook with 2 rows)
        xlsx_buf = io.BytesIO()
        with zipfile.ZipFile(xlsx_buf, "w") as zf:
            zf.writestr(
                "xl/sharedStrings.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<si><t>sender</t></si><si><t>body</t></si>"
                "<si><t>scam@0-mail.com</t></si>"
                "<si><t>URGENT: Click here to claim your lottery cash prize!</t></si>"
                "<si><t>nam@gmail.com</t></si>"
                "<si><t>Cảm ơn bạn đã hỗ trợ xử lý lỗi đăng nhập sáng nay.</t></si>"
                "</sst>",
            )
            zf.writestr(
                "xl/worksheets/sheet1.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<sheetData>"
                '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>'
                '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2" t="s"><v>3</v></c></row>'
                '<row r="3"><c r="A3" t="s"><v>4</v></c><c r="B3" t="s"><v>5</v></c></row>'
                "</sheetData></worksheet>",
            )
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/classify-file",
            query_string="filename=inbox.xlsx&autoBlacklist=false",
            headers={"content-type": "application/octet-stream"},
            body=xlsx_buf.getvalue(),
        )
        self.assertEqual(status, 200)
        x_data = json.loads(body)["data"]
        self.assertEqual(x_data["fileType"], "xlsx")
        self.assertEqual(x_data["total"], 2)
        self.assertEqual(x_data["spamCount"], 1)
        self.assertEqual(x_data["hamCount"], 1)

        # 7. ZIP archive containing both CSV and HTML
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("a.csv", csv_bytes)
            zf.writestr("b.html", html_bytes)
        status, _, body = await _call_asgi(
            self.app,
            "POST",
            "/ui/api/classify-file",
            query_string="filename=bundle.zip&autoBlacklist=false",
            headers={"content-type": "application/zip"},
            body=zip_buf.getvalue(),
        )
        self.assertEqual(status, 200)
        z_data = json.loads(body)["data"]
        self.assertEqual(z_data["fileType"], "zip")
        self.assertEqual(z_data["total"], 3)
        self.assertEqual(z_data["spamCount"], 2)
        self.assertEqual(z_data["hamCount"], 1)

    async def test_forwarded_inbox_create_fetch_origin_extract_and_delete(self) -> None:
        class _FakeTMailClient(TMailClient):
            def __init__(self) -> None:
                super().__init__(
                    base_url="https://imail.edu.vn",
                    api_key="test_key",
                    default_domain="imail.edu.vn",
                )
                self.deleted_ids: list[str] = []

            def list_domains(self) -> list[str]:
                return ["imail.edu.vn"]

            def create_email(
                self, *, username: str = "", prefix: str = "tnt", domain: str = ""
            ) -> str:
                return f"{prefix}abc12345@imail.edu.vn"

            def fetch_messages(self, email: str) -> list[dict[str, Any]]:
                return [
                    {
                        "id": 9001,
                        "subject": "Fwd: Chúc mừng trúng thưởng 500 triệu!",
                        "sender_name": "Minh Nguyen",
                        "sender_email": "minh.nguyen@gmail.com",
                        "date": "13 Dec 2026 09:00 AM",
                        "datediff": "1 min ago",
                        "content": (
                            "<div>---------- Thư đã chuyển tiếp ---------<br>"
                            "Từ: Khuyến Mãi &lt;promo-alert@0-mail.com&gt;<br>"
                            "Ngày: T7, 12 thg 12, 2026<br>"
                            "Chủ đề: Chúc mừng trúng thưởng 500 triệu!<br>"
                            "Đến: minh.nguyen@gmail.com<br><br>"
                            'Chúc mừng bạn đã trúng thưởng 500 triệu đồng! Nhấn vào '
                            '<a href="http://0-mail.com/claim">link nhận quà</a> ngay!</div>'
                        ),
                        "attachments": [],
                    },
                    {
                        "id": 9002,
                        "subject": "Fwd: Tuesday Architecture Review",
                        "sender_name": "Minh Nguyen",
                        "sender_email": "minh.nguyen@gmail.com",
                        "date": "13 Dec 2026 09:05 AM",
                        "datediff": "just now",
                        "content": (
                            "---------- Forwarded message ---------\n"
                            "From: Sarah Chen <sarah.chen@outlook.com>\n"
                            "Date: Sat, Dec 12, 2026 at 10:00 AM\n"
                            "Subject: Tuesday Architecture Review\n"
                            "To: minh.nguyen@gmail.com\n\n"
                            "Hi team, please review the attached quarterly report before our Tuesday meeting."
                        ),
                        "attachments": [],
                    },
                ]

            def delete_message(self, message_id: str | int) -> dict[str, Any]:
                self.deleted_ids.append(str(message_id))
                return {"deleted": True, "id": str(message_id), "raw": "OK"}

        fake_client = _FakeTMailClient()
        inbox_svc = ForwardedInboxService(client=fake_client, spam_service=self.svc)

        with (
            patch("service.routes.inbox.get_inbox_service", return_value=inbox_svc),
            patch("service.routes.v1.get_inbox_service", return_value=inbox_svc),
        ):
            # 1. Domains
            status, _, body = await _call_asgi(self.app, "GET", "/ui/api/inbox/domains")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["data"]["domains"], ["imail.edu.vn"])

            # 2. Create random @imail.edu.vn address
            status, _, body = await _call_asgi(
                self.app,
                "POST",
                "/ui/api/inbox/create",
                body=json.dumps({"prefix": "tnt"}).encode("utf-8"),
            )
            self.assertEqual(status, 200)
            created_email = json.loads(body)["data"]["email"]
            self.assertTrue(created_email.endswith("@imail.edu.vn"))

            # 3. Fetch & analyze forwarded emails — must identify true spammer and NOT blacklist forwarder
            status, headers, body = await _call_asgi(
                self.app,
                "GET",
                "/api/inbox/messages",
                query_string=f"email={created_email}&autoBlacklist=true",
            )
            self.assertEqual(status, 200)
            self.assertIn("no-store", headers.get("cache-control", ""))
            data = json.loads(body)["data"]
            self.assertEqual(data["total"], 2)
            self.assertEqual(data["spamCount"], 1)
            self.assertEqual(data["hamCount"], 1)
            self.assertIn("fetchMs", data)
            self.assertIn("totalMs", data)

            spam_item = data["items"][0]
            self.assertTrue(spam_item["origin"]["is_forwarded"])
            self.assertEqual(spam_item["origin"]["original_sender"], "promo-alert@0-mail.com")
            self.assertEqual(spam_item["origin"]["forwarded_by_email"], "minh.nguyen@gmail.com")
            self.assertTrue(spam_item["classification"]["is_spam"])
            # Forwarder's personal gmail must NEVER be blacklisted
            self.assertFalse(
                self.svc.classifier.blacklist.is_blacklisted_email("minh.nguyen@gmail.com")
            )
            self.assertTrue(
                self.svc.classifier.blacklist.is_blacklisted_email("promo-alert@0-mail.com")
            )

            ham_item = data["items"][1]
            self.assertEqual(ham_item["origin"]["original_sender"], "sarah.chen@outlook.com")
            self.assertFalse(ham_item["classification"]["is_spam"])

            # 4. Delete message
            status, _, body = await _call_asgi(
                self.app, "DELETE", "/ui/api/inbox/message", query_string="id=9001"
            )
            self.assertEqual(status, 200)
            self.assertEqual(fake_client.deleted_ids, ["9001"])

    async def test_forwarded_inbox_coalescing_and_message_cache(self) -> None:
        fetch_calls = 0

        class _SlowTMailClient(TMailClient):
            def fetch_messages(self, email: str) -> list[dict[str, Any]]:
                nonlocal fetch_calls
                fetch_calls += 1
                time.sleep(0.08)
                return [
                    {
                        "id": 7777,
                        "subject": "Weekly sync",
                        "sender_name": "An",
                        "sender_email": "an@gmail.com",
                        "date": "13 Dec 2026 10:00 AM",
                        "datediff": "just now",
                        "content": "Hi team, meeting at 2pm today.",
                        "attachments": [],
                    }
                ]

        inbox_svc = ForwardedInboxService(
            client=_SlowTMailClient(base_url="https://imail.edu.vn", api_key="k"),
            spam_service=self.svc,
        )
        # Concurrent calls for same inbox must coalesce into ONE upstream fetch
        results = await asyncio.gather(
            asyncio.to_thread(inbox_svc.fetch_and_analyze, "tnt12345@imail.edu.vn"),
            asyncio.to_thread(inbox_svc.fetch_and_analyze, "tnt12345@imail.edu.vn"),
            asyncio.to_thread(inbox_svc.fetch_and_analyze, "tnt12345@imail.edu.vn"),
        )
        self.assertEqual(fetch_calls, 1)
        for res in results:
            self.assertEqual(res["total"], 1)
            self.assertEqual(res["items"][0]["id"], "7777")

        # Subsequent call should hit per-message classification cache without re-running classify_message
        with patch.object(self.svc, "classify_message", side_effect=AssertionError("should be cached")):
            cached_res = inbox_svc.fetch_and_analyze("tnt12345@imail.edu.vn")
            self.assertEqual(cached_res["total"], 1)
            self.assertEqual(cached_res["items"][0]["id"], "7777")

    async def test_ui_page_is_frameless_and_syncs_theme_with_hub(self) -> None:
        with patch.dict(os.environ, {"VIETOPS_SHARED_SECRET": self.secret}):
            ts = str(int(time.time()))
            sig_payload = f"{SERVICE_SLUG}.u-42.alice@vietops.com"
            proxy_sig = sign_hmac(sig_payload, ts, self.secret)

            status, headers, body = await _call_asgi(
                self.app,
                "GET",
                "/ui",
                query_string="theme=dark",
                headers={
                    "x-lang": "en",
                    "x-vietops-proxy": "1",
                    "x-vietops-tool-slug": SERVICE_SLUG,
                    "x-vietops-user-id": "u-42",
                    "x-vietops-user-email": "alice@vietops.com",
                    "x-vietops-user-name": "%3Cscript%3EAlice%3C/script%3E",
                    "x-vietops-user-role": "ADMIN",
                    "x-vietops-timestamp": ts,
                    "x-vietops-proxy-signature": proxy_sig,
                },
            )
            self.assertEqual(status, 200)
            self.assertIn("text/html", headers["content-type"])
            self.assertIn(
                "frame-ancestors 'self' https://vietops.com",
                headers["content-security-policy"],
            )
            html_str = body.decode("utf-8")
            self.assertIn('data-theme="dark"', html_str)
            self.assertIn("VIETOPS_THEME_CHANGE", html_str)
            self.assertIn("Analyze Spam Risk", html_str)
            self.assertNotIn("<header", html_str)
            self.assertNotIn("<script>Alice</script>", html_str)

    async def test_404_and_405_allow_header(self) -> None:
        # Trailing slashes, mirrored /api/* paths, doubled /ui/ui/*, catch-all ?path=, and /favicon.ico
        for method, path, qs, expected in [
            ("GET", "/health/", "", 200),
            ("GET", "/ui/health", "", 200),
            ("GET", "/ui/ui", "", 200),
            ("GET", "/ui/ui/", "", 200),
            ("GET", "/api", "", 200),
            ("GET", "/api/stats", "", 200),
            ("GET", "/ui/ui/api/stats", "", 200),
            ("GET", "/api", "path=/ui/ui/api/stats", 200),
            ("GET", "/api", "path=/ui/health", 200),
            ("GET", "/favicon.ico", "", 204),
        ]:
            with self.subTest(method=method, path=path, qs=qs):
                status, _, _ = await _call_asgi(self.app, method, path, query_string=qs)
                self.assertEqual(status, expected)

        status, _, body = await _call_asgi(self.app, "GET", "/nonexistent")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)["path"], "/nonexistent")

        status, headers, _ = await _call_asgi(self.app, "PUT", "/ui/api/blacklist")
        self.assertEqual(status, 405)
        self.assertEqual(headers["allow"], "DELETE, GET, POST")

    def test_local_http_server_bridge_and_vercel_entrypoint(self) -> None:
        self.assertIsNotNone(vercel_app)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.app))
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("Server"), "VIETOPS Server")
                self.assertEqual(resp.headers.get("X-Powered-By"), "ASP.NET")
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["status"], "healthy")
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/ui", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn(b"tab-analyze", resp.read())
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
