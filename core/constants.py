"""Shared constants and paths pointing exclusively to the `spam classification AI` core."""

from __future__ import annotations

from pathlib import Path
import re

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
BLACKLIST_JSON = DATA_DIR / "blacklist.json"
BLACKLIST_TXT = DATA_DIR / "blacklist.txt"

# Exclusive spam classification core folder
SPAM_AI_DIR = BASE_DIR / "spam classification AI"
SPAM_AI_MODEL_PATH = SPAM_AI_DIR / "spam-detector.pkl"
SPAM_AI_LITE_MODEL_PATH = SPAM_AI_DIR / "spam_ai_lite.json.gz"
SPAM_AI_META_PATH = SPAM_AI_DIR / "model_meta.json"
SPAM_AI_DB_PATH = SPAM_AI_DIR / "spam_classifier.db"

# Backwards-compatible aliases pointing to `spam classification AI`
MODEL_PATH = SPAM_AI_MODEL_PATH
LITE_MODEL_PATH = SPAM_AI_LITE_MODEL_PATH

# Public email providers — never blacklist the whole domain, only specific spam addresses.
SHARED_PUBLIC_PROVIDERS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "yahoo.com",
        "yahoo.com.vn",
        "icloud.com",
        "me.com",
        "protonmail.com",
        "proton.me",
        "zoho.com",
        "aol.com",
        "gmx.com",
        "mail.com",
        "yandex.com",
        "yandex.ru",
        "qq.com",
        "163.com",
        "126.com",
    }
)

DEMO_SAMPLES: list[dict[str, str]] = [
    {
        "sender": "promo-alert@0-mail.com",
        "subject": "Chúc mừng trúng thưởng 500 triệu!",
        "body": "Chúc mừng bạn đã trúng thưởng 500 triệu đồng! Nhấn vào link http://0-mail.com/claim để nhận quà miễn phí.",
    },
    {
        "sender": "7.11.95sr@gmail.com",
        "subject": "Re: Donation 1,000,000 EUR",
        "body": "Dear friend, contact my lawyer urgently to claim 1,000,000 EUR inheritance transfer.",
    },
    {
        "sender": "scammer.vip@free-crypto-bonus.xyz",
        "subject": "URGENT: Account Suspended",
        "body": "Your bank account has been suspended. Click here immediately to verify your password and OTP.",
    },
    {
        "sender": "minh.nguyen@gmail.com",
        "subject": "Báo cáo tiến độ tuần 12",
        "body": "Chào anh, em gửi lại báo cáo tiến độ tuần này và kế hoạch triển khai tuần sau ạ.",
    },
    {
        "sender": "sarah.chen@outlook.com",
        "subject": "Tuesday Architecture Review",
        "body": "Hi team, please review the attached quarterly report before our Tuesday 10am meeting.",
    },
]

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
