"""Comprehensive tests for Spam Classifier core, domain routers, VietOps HMAC/Proxy auth, and UI."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import base64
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

from api.index import app as vercel_app
from core import BlacklistManager, MODEL_PATH, SpamClassifier
from server import _make_handler
from service.app import create_app
from service.config import SERVICE_SLUG
from service.security import sign_hmac
from service.services.spam_service import SpamGuardService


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
            "Kính gửi bạn, mời tham gia khảo sát tại https://tirc.twaea.org.tw/vn-survey2026/".encode(
                "utf-8"
            )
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
