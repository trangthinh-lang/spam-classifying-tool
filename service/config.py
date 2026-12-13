"""Runtime configuration for the Spam Classifier VietOps microservice."""

from __future__ import annotations

import os
import time

PORT = int(os.environ.get("PORT", "4102"))
HOST = os.environ.get("HOST", "0.0.0.0")
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB
SIGNATURE_TOLERANCE_SECONDS = 300

SERVICE_SLUG = (
    os.environ.get("VIETOPS_TOOL_SLUG", "spam-classifying-tool").strip()
    or "spam-classifying-tool"
)
SERVICE_VERSION = "2.1.0"
STARTED_AT = time.time()

TMAIL_BASE_URL = (
    os.environ.get("TMAIL_BASE_URL", "https://imail.edu.vn").strip().rstrip("/")
)
TMAIL_DEFAULT_DOMAIN = (
    os.environ.get("TMAIL_DEFAULT_DOMAIN", "imail.edu.vn").strip().lower()
    or "imail.edu.vn"
)
_DEFAULT_TMAIL_API_KEY = "c3VueamzsMPQ0dZX7YGJ"


def get_tmail_base_url() -> str:
    return (
        os.environ.get("TMAIL_BASE_URL", TMAIL_BASE_URL).strip().rstrip("/")
        or "https://imail.edu.vn"
    )


def get_tmail_api_key() -> str:
    return (
        os.environ.get("TMAIL_API_KEY", _DEFAULT_TMAIL_API_KEY).strip()
        or _DEFAULT_TMAIL_API_KEY
    )


def get_tmail_default_domain() -> str:
    return (
        os.environ.get("TMAIL_DEFAULT_DOMAIN", TMAIL_DEFAULT_DOMAIN).strip().lower()
        or "imail.edu.vn"
    )


def get_service_slug() -> str:
    return (
        os.environ.get("VIETOPS_TOOL_SLUG", SERVICE_SLUG).strip()
        or "spam-classifying-tool"
    )


def get_configured_secret() -> str | None:
    """Return stripped VietOps shared secret from env, or None if unconfigured."""
    for env_key in (
        "VIETOPS_SHARED_SECRET",
        "SHARED_SECRET",
        "VIETOPS_HMAC_SECRET",
        "HMAC_SECRET",
    ):
        raw = os.environ.get(env_key)
        if raw and raw.strip():
            return raw.strip()
    return None


def is_secret_configured() -> bool:
    """Return True when either VIETOPS_SHARED_SECRET or SHARED_SECRET is configured."""
    return get_configured_secret() is not None


def allow_direct_ui_api() -> bool:
    return os.environ.get("ALLOW_DIRECT_UI_API", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def allow_public_health() -> bool:
    return os.environ.get("ALLOW_PUBLIC_HEALTH", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
