"""Shared constants, dataset URLs, regex patterns, and bilingual training seeds."""

from __future__ import annotations

from pathlib import Path
import re

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CACHE_DIR = DATA_DIR / "cache"
MAILS_CACHE_DIR = CACHE_DIR / "sefinek_mails"
MODEL_PATH = DATA_DIR / "spam_model.joblib"
LITE_MODEL_PATH = DATA_DIR / "spam_model.json.gz"
BLACKLIST_JSON = DATA_DIR / "blacklist.json"
BLACKLIST_TXT = DATA_DIR / "blacklist.txt"

# New bilingual SVM + SQLite spam classification core folder
SPAM_AI_DIR = BASE_DIR / "spam classification AI"
SPAM_AI_MODEL_PATH = SPAM_AI_DIR / "spam-detector.pkl"
SPAM_AI_LITE_MODEL_PATH = SPAM_AI_DIR / "spam_ai_lite.json.gz"
SPAM_AI_META_PATH = SPAM_AI_DIR / "model_meta.json"
SPAM_AI_DB_PATH = SPAM_AI_DIR / "spam_classifier.db"

GIST_KAYT22_API = "https://api.github.com/gists/e63f5753098231395e13d049ec3ae41e"
GIST_KAYT22_RAW = (
    "https://gist.githubusercontent.com/KayT22/e63f5753098231395e13d049ec3ae41e"
    "/raw/all_email_provider_domains.txt"
)
SAID_SUSPICIOUS_DOMAINS_RAW = (
    "https://raw.githubusercontent.com/said7388/suspicious-email-domains/main/domains.txt"
)
SEFINEK_BLACKLIST_RAW = (
    "https://raw.githubusercontent.com/sefinek/Blacklisted-Emails/main/blacklist/LIST.txt"
)
SEFINEK_MAILS_API = (
    "https://api.github.com/repos/sefinek/Blacklisted-Emails/contents/blacklist/mails"
)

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

EXTRA_SPAM_MESSAGES: list[str] = [
    "Congratulations! You have won 1,000,000 USD in our international lottery. Reply with your bank account now!",
    "URGENT: Your bank account has been suspended. Click here immediately to verify your password and PIN.",
    "Free crypto giveaway! Send 0.1 BTC to receive 1.0 BTC instantly. Limited time offer!",
    "Dear beneficiary, our late client left $5,500,000 inheritance for you. Contact barrister urgently.",
    "Make $5000 per week working from home with zero experience! Click link to register free.",
    "Buy cheap Viagra Cialis pharmacy pills online 90% discount no prescription required.",
    "Your PayPal account has unusual activity. Login at http://paypal-verify-alert.tk now or be locked.",
    "Exclusive investment opportunity guaranteed 300% profit in 7 days. Transfer funds today!",
    "Chúc mừng bạn đã trúng thưởng 500 triệu đồng và xe SH! Nhấn vào link ngay để nhận quà miễn phí.",
    "KHẨN CẤP: Tài khoản ngân hàng của bạn sắp bị khóa. Truy cập liên kết để xác minh OTP ngay lập tức.",
    "Việc nhẹ lương cao tại nhà kiếm 3 triệu mỗi ngày, không cần kinh nghiệm, đăng ký nhận hoa hồng ngay!",
    "Ưu đãi vay tiền online lãi suất 0% giải ngân trong 5 phút không cần thế chấp, bấm vào đây ngay.",
    "Cảnh báo: Gói cước của bạn trúng giải thưởng đặc biệt, nạp thẻ cào để xác nhận nhận thưởng ngay.",
    "Đầu tư forex tiền ảo cam kết lợi nhuận 200% mỗi tuần, inbox nhận kèo VIP miễn phí hôm nay.",
    "Khuyến mãi sốc giảm giá 95% chỉ hôm nay, click link nhận mã giảm giá và quà tặng tiền mặt.",
    "Thông báo thừa kế tài sản 2.500.000 EUR từ luật sư quốc tế, vui lòng gửi thông tin tài khoản.",
    "Your parcel could not be delivered. Pay $2.99 customs fee at http://track-parcel-now.xyz immediately.",
    "Final notice: Unpaid invoice attached. Download urgent_invoice.zip and enable macros.",
    "You have been selected for an exclusive cash prize! Claim your reward within 24 hours.",
    "Nhận ngay 200k miễn phí khi đăng ký tài khoản game đổi thưởng rút tiền siêu tốc 24/7.",
]

EXTRA_HAM_MESSAGES: list[str] = [
    "Hi team, please review the attached quarterly report before our Tuesday 10am meeting.",
    "Hey, are we still on for lunch today at 12:30 near the office?",
    "Thanks for sending over the updated API specification. I will test the endpoints this afternoon.",
    "Your GitHub pull request #42 has been approved and merged into main.",
    "Reminder: Dentist appointment scheduled for Friday at 3:00 PM.",
    "Can you share the slides from yesterday's architecture review session?",
    "Hello, your order #88231 has been shipped and is expected to arrive on Thursday.",
    "Let's schedule a quick sync tomorrow morning to finalize the sprint backlog.",
    "Thank you for your payment. Attached is your monthly electricity bill receipt.",
    "Please find the meeting notes and action items from today's standup below.",
    "Chào anh, em gửi lại báo cáo tiến độ tuần này và kế hoạch triển khai tuần sau ạ.",
    "Hôm nay 14h nhóm mình họp review thiết kế giao diện trên Google Meet nhé mọi người.",
    "Cảm ơn bạn đã hỗ trợ xử lý lỗi đăng nhập sáng nay, hệ thống đã chạy ổn định rồi.",
    "Nhắc lịch: Tối nay 19h đi ăn cùng gia đình ở quận 1 nha.",
    "Em đã cập nhật tài liệu hướng dẫn cài đặt vào README, nhờ anh kiểm tra giúp em.",
    "Xác nhận lịch phỏng vấn vị trí Kỹ sư Phần mềm vào lúc 9h00 thứ Năm tuần tới.",
    "Đơn hàng sách của bạn đã được giao thành công đến địa chỉ văn phòng.",
    "Thầy ơi cho em xin phép nộp bài tập lớn môn Học máy vào tối nay ạ.",
    "Cuối tuần này cậu có rảnh đi cà phê trao đổi đồ án tốt nghiệp không?",
    "Biên bản cuộc họp dự án tháng 12 đã được lưu trong thư mục dùng chung của nhóm.",
    "Hi Sarah, nice catching up yesterday! Here is the photo from the conference.",
    "Your flight itinerary for VN214 Hanoi to Ho Chi Minh City is confirmed.",
    "We noticed a new sign-in to your workspace from Chrome on Windows. If this was you, ignore this email.",
    "Please remember to submit your timesheet before 5 PM Friday.",
    "Mình gửi bạn file hợp đồng đã ký và hóa đơn VAT cho đợt thanh toán tháng này.",
    "Thông báo lịch bảo trì máy chủ định kỳ vào 2h sáng Chủ Nhật, dự kiến kéo dài 30 phút.",
    "Chào bạn, tài liệu khóa học Python cơ bản mình đã chia sẻ qua Google Drive rồi nhé.",
    "Good morning, could you double-check the database migration script before we deploy to staging?",
    "Happy birthday! Wishing you a wonderful year ahead filled with health and happiness.",
    "Chúc mừng sinh nhật bạn nhé, chúc bạn tuổi mới nhiều sức khỏe và thành công!",
]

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
URL_DOMAIN_RE = re.compile(r"https?://([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", re.IGNORECASE)
SUSPICIOUS_KEYWORDS_RE = re.compile(
    r"\b("
    r"lottery|winner|beneficiary|inheritance|urgent|suspended|verify your account|"
    r"click here|claim your|bitcoin|crypto giveaway|guaranteed profit|viagra|cialis|"
    r"trúng thưởng|nhận quà|khẩn cấp|xác minh otp|việc nhẹ lương cao|giải ngân|"
    r"lãi suất 0%|đổi thưởng|rút tiền siêu tốc|thừa kế|tài khoản.*bị khóa"
    r")\b",
    re.IGNORECASE,
)
