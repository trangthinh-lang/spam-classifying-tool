"""ASGI application factory wiring all Spam Classifier domain routers."""

from __future__ import annotations

from service.router import ASGIApplication
from service.routes import (
    health_router,
    root_api_router,
    ui_api_router,
    ui_router,
    v1_router,
)


def create_app() -> ASGIApplication:
    """Create and configure the ASGI application with all domain routers."""
    application = ASGIApplication()

    # 1. Health Check: GET /health
    application.include_router(health_router)

    # 2. Headless Execution (HMAC-signed FORM_API): POST /v1/execute
    application.include_router(v1_router)

    # 3. Embedded UI APIs under /ui/api/* and mirrored under /api/*
    application.include_router(ui_api_router)
    application.include_router(root_api_router)

    # 4. Embedded Web Interface: GET /, /ui, /ui/, /favicon.ico
    application.include_router(ui_router)

    return application


app = create_app()
