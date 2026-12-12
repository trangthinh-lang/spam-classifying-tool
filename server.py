"""Pure-Python local HTTP server bridging ThreadingHTTPServer to ASGI `app`."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from service.app import app as default_app
from service.config import HOST, PORT, SERVICE_SLUG


def _make_handler(asgi_app: Any) -> type[BaseHTTPRequestHandler]:
    class ASGIBridgeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _dispatch(self) -> None:
            parsed = urlsplit(self.path)
            content_length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(content_length) if content_length > 0 else b""
            raw_headers = [
                (k.lower().encode("latin-1"), v.encode("latin-1"))
                for k, v in self.headers.items()
            ]
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": self.command,
                "scheme": "http",
                "path": parsed.path,
                "query_string": parsed.query.encode("latin-1"),
                "headers": raw_headers,
            }

            consumed = False
            status_code = 500
            response_headers: list[tuple[bytes, bytes]] = []
            response_chunks: list[bytes] = []

            async def receive() -> dict[str, Any]:
                nonlocal consumed
                if not consumed:
                    consumed = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}

            async def send(message: dict[str, Any]) -> None:
                nonlocal status_code, response_headers
                if message["type"] == "http.response.start":
                    status_code = int(message["status"])
                    response_headers = list(message.get("headers", []))
                elif message["type"] == "http.response.body":
                    chunk = message.get("body", b"")
                    if chunk:
                        response_chunks.append(chunk)

            asyncio.run(asgi_app(scope, receive, send))

            payload = b"".join(response_chunks)
            self.log_request(status_code)
            self.send_response_only(status_code)
            self.send_header("Date", self.date_time_string())
            has_length = False
            for key, value in response_headers:
                k_str = key.decode("latin-1")
                if k_str.lower() == "content-length":
                    has_length = True
                self.send_header(k_str, value.decode("latin-1"))
            if not has_length:
                self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        def do_GET(self) -> None:
            self._dispatch()

        def do_POST(self) -> None:
            self._dispatch()

        def do_DELETE(self) -> None:
            self._dispatch()

        def do_PUT(self) -> None:
            self._dispatch()

        def do_PATCH(self) -> None:
            self._dispatch()

        def do_HEAD(self) -> None:
            self._dispatch()

        def do_OPTIONS(self) -> None:
            self._dispatch()

    return ASGIBridgeHandler


def run_server(
    host: str = HOST, port: int = PORT, asgi_app: Any = default_app
) -> None:
    server = ThreadingHTTPServer((host, port), _make_handler(asgi_app))
    print(f"[spam-guard:{SERVICE_SLUG}] Listening on http://{host}:{port}")
    print(f"  - Health   : http://localhost:{port}/health")
    print(f"  - UI       : http://localhost:{port}/ui")
    print(f"  - Execute  : POST http://localhost:{port}/v1/execute")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
