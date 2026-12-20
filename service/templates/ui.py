"""Frameless embedded Spam Classifier UI designed to blend seamlessly inside VietOps."""

from __future__ import annotations

import html
import json


def render_ui_html(
    *,
    lang: str,
    theme: str,
    user_id: str,
    user_name: str,
    user_email: str,
    user_role: str,
    is_proxy_verified: bool,
) -> str:
    # user_name / user_email / user_role / is_proxy_verified are managed by the parent VietOps shell;
    # keep user_id only to scope browser localStorage history per account without duplicating hub UI.
    del user_name, user_email, user_role, is_proxy_verified

    is_en = lang == "en"
    initial_theme = "dark" if theme == "dark" else "light"

    t = {
        "pageTitle": "Spam Classifier" if is_en else "Công cụ phân biệt thư rác",
        "themeToggle": "Dark / Light" if is_en else "Sáng / Tối",
        "tabAnalyze": "Analyze Message" if is_en else "Kiểm tra thư",
        "tabInbox": "Forward Email" if is_en else "Nhận mail chuyển tiếp",
        "tabBatch": "Batch Check" if is_en else "Kiểm tra hàng loạt",
        "tabBlacklist": "Blacklist & Stats" if is_en else "Blacklist & Thống kê",
        "tabHistory": "History" if is_en else "Lịch sử",
        "formTitle": "Message Details" if is_en else "Thông tin thư cần kiểm tra",
        "sampleLabel": "Quick samples:" if is_en else "Mẫu thử nhanh:",
        "sampleSpamVn": "VN Scam" if is_en else "Lừa đảo VN",
        "sampleSpamEn": "EN Phishing" if is_en else "Phishing EN",
        "sampleHam": "Safe Email" if is_en else "Thư an toàn",
        "senderLabel": "Sender Email" if is_en else "Email người gửi",
        "senderPh": "e.g. promo-alert@0-mail.com" if is_en else "VD: promo-alert@0-mail.com",
        "subjectLabel": "Subject" if is_en else "Tiêu đề thư",
        "subjectPh": "Enter email subject..." if is_en else "Nhập tiêu đề thư...",
        "bodyLabel": "Message Body" if is_en else "Nội dung thư",
        "bodyPh": "Paste message content or links here..." if is_en else "Dán nội dung tin nhắn hoặc liên kết cần kiểm tra...",
        "autoBl": "Auto-blacklist sender when SPAM is detected" if is_en else "Tự động đưa người gửi vào Blacklist khi phát hiện SPAM",
        "analyzeBtn": "Analyze Spam Risk" if is_en else "Phân tích thư rác",
        "clearBtn": "Clear" if is_en else "Xóa trắng",
        "resultTitle": "Analysis Result" if is_en else "Kết quả phân tích",
        "emptyTitle": "Ready to inspect" if is_en else "Sẵn sàng kiểm tra",
        "emptyDesc": (
            "Enter a sender, subject, or body to evaluate spam risk using the spam classification AI engine:"
            if is_en
            else "Nhập người gửi, tiêu đề hoặc nội dung để phân tích bằng bộ nhận diện spam classification AI:"
        ),
        "layers": (
            [
                "Bilingual VN + EN preprocessing & spam signal extraction (URL, money, phone, OTP, leet-speak)",
                "TF-IDF (40,000 word 1-2 grams) + Calibrated LinearSVC trained on 72,653 labeled emails",
                "Self-learning feedback overrides from spam_classifier.db (SQLite)",
                "Explainable top SPAM / HAM feature weights directly from the SVM hyperplane",
                "Local manual & auto-detected sender blacklist management",
            ]
            if is_en
            else [
                "Tiền xử lý song ngữ Việt - Anh & trích xuất tín hiệu (URL, số tiền, SĐT, OTP, ký tự né lọc)",
                "Mô hình TF-IDF (40.000 từ/cụm 1-2 gram) + Calibrated LinearSVC huấn luyện trên 72.653 email",
                "Ghi nhận các mẫu tự học (user feedback) từ SQLite spam_classifier.db",
                "Giải thích trực tiếp các từ khóa/tín hiệu kéo về SPAM hoặc AN TOÀN từ trọng số SVM",
                "Quản lý Blacklist cục bộ (thủ công & tự động chặn khi phát hiện SPAM)",
            ]
        ),
        "batchTitle": "Batch Spam Screening" if is_en else "Kiểm tra hàng loạt",
        "batchHint": (
            "One message per line: sender | subject | body (or run the 5 built-in bilingual samples)."
            if is_en
            else "Mỗi thư một dòng theo định dạng: email_người_gửi | tiêu_đề | nội_dung (hoặc chạy 5 mẫu song ngữ)."
        ),
        "batchBtn": "Analyze Batch" if is_en else "Phân tích hàng loạt",
        "demoBtn": "Run 5 Bilingual Samples" if is_en else "Chạy 5 mẫu Việt - Anh",
        "blTitle": "Blacklist Management" if is_en else "Quản lý Danh sách đen (Blacklist)",
        "blSearchPh": "Search email, domain, or reason..." if is_en else "Tìm email, tên miền hoặc lý do...",
        "blAll": "All" if is_en else "Tất cả",
        "blEmail": "Emails" if is_en else "Email",
        "blDomain": "Domains" if is_en else "Tên miền",
        "blAddPh": "Email or domain to block (e.g. scam@bad.xyz)" if is_en else "Email hoặc tên miền cần chặn (VD: scam@bad.xyz)",
        "blReasonPh": "Reason (optional)" if is_en else "Lý do chặn (tùy chọn)",
        "blAddBtn": "Add to Blacklist" if is_en else "Thêm vào Blacklist",
        "blReload": "Refresh" if is_en else "Làm mới",
        "histTitle": "Recent Checks (This Browser)" if is_en else "Lịch sử kiểm tra gần đây (Trình duyệt này)",
        "histClear": "Clear History" if is_en else "Xóa lịch sử",
        "histEmpty": "No checks recorded yet." if is_en else "Chưa có lượt kiểm tra nào được lưu.",
        "verdictSpam": "SPAM DETECTED" if is_en else "PHÁT HIỆN THƯ RÁC (SPAM)",
        "verdictHam": "SAFE MESSAGE (HAM)" if is_en else "THƯ AN TOÀN (HAM)",
        "riskTotal": "Overall Risk Score" if is_en else "Tổng điểm rủi ro",
        "riskDomain": "Domain ML Score" if is_en else "Điểm ML tên miền",
        "riskContent": "Content ML Score" if is_en else "Điểm ML nội dung",
        "reasonsHeading": "Detection Signals & Reasons" if is_en else "Lý do & Tín hiệu phát hiện",
        "rawJson": "Inspect raw JSON" if is_en else "Xem dữ liệu JSON chi tiết",
        "blEmailTagged": "Sender email blacklisted" if is_en else "Email đã nằm trong Blacklist",
        "blDomainTagged": "Sender domain blacklisted" if is_en else "Tên miền đã nằm trong Blacklist",
        "blockSender": "Block sender" if is_en else "Chặn email này",
        "unblockSender": "Remove from blacklist" if is_en else "Gỡ khỏi Blacklist",
        "statEmails": "Blacklisted Emails" if is_en else "Email bị chặn",
        "statDomains": "Blacklisted Domains" if is_en else "Tên miền bị chặn",
        "statSuspicious": "Suspicious DB Domains" if is_en else "Miền đáng ngờ (CSDL)",
        "statAccuracy": "ML Model F1 (Dom / Msg)" if is_en else "F1 Mô hình ML (Miền / Nội dung)",
        "colSender": "Sender" if is_en else "Người gửi",
        "colVerdict": "Verdict" if is_en else "Kết quả",
        "colRisk": "Risk" if is_en else "Rủi ro",
        "colReason": "Primary Reason" if is_en else "Lý do chính",
        "colType": "Type" if is_en else "Loại",
        "colValue": "Value" if is_en else "Giá trị",
        "colSource": "Source" if is_en else "Nguồn",
        "colAction": "Action" if is_en else "Thao tác",
        "removeBtn": "Remove" if is_en else "Gỡ",
        "loadBtn": "Reload" if is_en else "Mở lại",
        "analyzing": "Analyzing..." if is_en else "Đang phân tích...",
        "loading": "Loading..." if is_en else "Đang tải...",
        "noResults": "No matching blacklist entries." if is_en else "Không có mục blacklist nào phù hợp.",
        "totalLabel": "Total" if is_en else "Tổng cộng",
        "spamLabel": "SPAM" if is_en else "Thư rác",
        "hamLabel": "Safe" if is_en else "An toàn",
        "emlDropTitle": (
            "Drop files here or click to scan for SPAM"
            if is_en
            else "Kéo thả tệp vào đây hoặc bấm để tải tệp quét SPAM"
        ),
        "emlDropSub": (
            "Supports .eml, .mbox, .csv, .tsv, .xlsx, .docx, .json, .jsonl, .txt, .html, .zip (single or multiple files)."
            if is_en
            else "Hỗ trợ .eml, .mbox, .csv, .tsv, .xlsx, .docx, .json, .jsonl, .txt, .html, .zip (chọn 1 hoặc nhiều tệp)."
        ),
        "emlParsing": "Scanning uploaded file(s)..." if is_en else "Đang đọc và phân tích tệp tải lên...",
        "emlLoaded": "Imported from" if is_en else "Đã trích xuất từ",
        "uploadBatchBtn": "Upload File(s) to Scan" if is_en else "Tải tệp lên quét SPAM",
        "filterAll": "All" if is_en else "Tất cả",
        "filterSpam": "SPAM only" if is_en else "Chỉ SPAM",
        "filterHam": "Safe only" if is_en else "Chỉ An toàn",
        "colPreview": "Source / Preview" if is_en else "Nguồn / Nội dung",
        "inboxTitle": (
            "Forwarded Email Inspection (@imail.edu.vn)"
            if is_en
            else "Nhận & phân tích email chuyển tiếp (@imail.edu.vn)"
        ),
        "inboxHint": (
            "Forward any suspicious email from Gmail/Outlook to the random @imail.edu.vn address below. The system extracts the true original sender and scans it for SPAM."
            if is_en
            else "Chuyển tiếp (Forward) email nghi ngờ từ Gmail/Outlook tới địa chỉ @imail.edu.vn ngẫu nhiên bên dưới. Hệ thống sẽ tự tách nguồn gửi gốc và phân tích dấu hiệu SPAM."
        ),
        "inboxCopy": "Copy Address" if is_en else "Sao chép",
        "inboxCopied": "Copied!" if is_en else "Đã sao chép!",
        "inboxNew": "New Random Email" if is_en else "Tạo mail mới",
        "inboxCheck": "Check Inbox" if is_en else "Kiểm tra hộp thư",
        "inboxAutoPoll": "Auto-listen for new mail (3s)" if is_en else "Tự động nhận thư mới (3 giây)",
        "inboxLiveStatus": "Listening · Last checked" if is_en else "Đang tự động chờ thư · Cập nhật",
        "inboxRetrying": "Mail server is slow, retrying..." if is_en else "Máy chủ mail đang phản hồi chậm, tự thử lại...",
        "inboxAutoBl": (
            "Auto-blacklist detected SPAM original sender"
            if is_en
            else "Tự động đưa nguồn SPAM gốc vào Blacklist"
        ),
        "inboxEmpty": (
            "No forwarded emails received yet. Forward an email to this address and click Check Inbox."
            if is_en
            else "Chưa có thư nào gửi tới địa chỉ này. Hãy chuyển tiếp email từ Gmail/Outlook tới địa chỉ trên rồi bấm Kiểm tra hộp thư."
        ),
        "inboxOriginLabel": "Original source" if is_en else "Nguồn gửi gốc",
        "inboxFwdByLabel": "Forwarded by" if is_en else "Người chuyển tiếp",
        "inboxFwdBadge": "Forwarded origin extracted" if is_en else "Đã tách nguồn chuyển tiếp",
        "inboxDirectBadge": "Direct email" if is_en else "Gửi trực tiếp",
        "inboxOpenBtn": "Open in Analyzer" if is_en else "Mở sang Kiểm tra",
        "inboxDelBtn": "Delete" if is_en else "Xóa thư",
        "inboxCreating": "Generating @imail.edu.vn address..." if is_en else "Đang tạo địa chỉ @imail.edu.vn...",
        "inboxChecking": "Checking inbox & analyzing..." if is_en else "Đang kiểm tra hộp thư & phân tích...",
    }

    layers_html = "".join(f"<li>{html.escape(item)}</li>" for item in t["layers"])

    js_config = {
        "userId": user_id or "guest",
        "lang": lang,
        "text": {
            "verdictSpam": t["verdictSpam"],
            "verdictHam": t["verdictHam"],
            "riskTotal": t["riskTotal"],
            "riskDomain": t["riskDomain"],
            "riskContent": t["riskContent"],
            "reasonsHeading": t["reasonsHeading"],
            "rawJson": t["rawJson"],
            "blEmailTagged": t["blEmailTagged"],
            "blDomainTagged": t["blDomainTagged"],
            "blockSender": t["blockSender"],
            "unblockSender": t["unblockSender"],
            "removeBtn": t["removeBtn"],
            "loadBtn": t["loadBtn"],
            "analyzing": t["analyzing"],
            "loading": t["loading"],
            "noResults": t["noResults"],
            "histEmpty": t["histEmpty"],
            "totalLabel": t["totalLabel"],
            "spamLabel": t["spamLabel"],
            "hamLabel": t["hamLabel"],
            "emlParsing": t["emlParsing"],
            "emlLoaded": t["emlLoaded"],
            "colPreview": t["colPreview"],
            "inboxCopied": t["inboxCopied"],
            "inboxCopy": t["inboxCopy"],
            "inboxEmpty": t["inboxEmpty"],
            "inboxOriginLabel": t["inboxOriginLabel"],
            "inboxFwdByLabel": t["inboxFwdByLabel"],
            "inboxFwdBadge": t["inboxFwdBadge"],
            "inboxDirectBadge": t["inboxDirectBadge"],
            "inboxOpenBtn": t["inboxOpenBtn"],
            "inboxDelBtn": t["inboxDelBtn"],
            "inboxCreating": t["inboxCreating"],
            "inboxChecking": t["inboxChecking"],
            "inboxLiveStatus": t["inboxLiveStatus"],
            "inboxRetrying": t["inboxRetrying"],
            "colSender": t["colSender"],
            "colVerdict": t["colVerdict"],
            "colRisk": t["colRisk"],
            "colReason": t["colReason"],
            "colType": t["colType"],
            "colValue": t["colValue"],
            "colSource": t["colSource"],
            "colAction": t["colAction"],
        },
        "samples": {
            "spamVn": {
                "sender": "promo-alert@0-mail.com",
                "subject": "Chúc mừng bạn đã trúng thưởng 500 triệu đồng!",
                "body": "Chúc mừng tài khoản của bạn trúng giải đặc biệt 500 triệu và xe SH. Nhấn vào http://0-mail.com/claim để xác minh OTP nhận quà ngay!",
            },
            "spamEn": {
                "sender": "security-alert@free-crypto-bonus.xyz",
                "subject": "URGENT: Your bank account has been suspended",
                "body": "Unusual activity detected. Click here immediately to verify your password and PIN within 24 hours or your account will be permanently locked.",
            },
            "ham": {
                "sender": "minh.nguyen@gmail.com",
                "subject": "Báo cáo tiến độ tuần 12 & lịch họp nhóm",
                "body": "Chào anh, em gửi lại báo cáo tiến độ tuần này và kế hoạch triển khai tuần sau ạ. 14h chiều nay nhóm mình họp review trên Google Meet nhé.",
            },
        },
    }

    return f"""<!DOCTYPE html>
<html lang="{html.escape(lang)}" data-theme="{initial_theme}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{html.escape(t['pageTitle'])}</title>
  <style>
    :root {{
      --bg: #ffffff;
      --surface: #fafafa;
      --surface-2: #f4f4f5;
      --text: #000000;
      --muted: #666666;
      --border: #e5e5e5;
      --accent: #000000;
      --accent-text: #ffffff;
      --spam: #dc2626;
      --spam-bg: #fef2f2;
      --spam-border: #fecaca;
      --ham: #16a34a;
      --ham-bg: #f0fdf4;
      --ham-border: #bbf7d0;
      --warn: #d97706;
      --radius: 10px;
    }}
    html[data-theme="dark"] {{
      --bg: #000000;
      --surface: #0a0a0a;
      --surface-2: #141414;
      --text: #ffffff;
      --muted: #a3a3a3;
      --border: #262626;
      --accent: #ffffff;
      --accent-text: #000000;
      --spam: #f87171;
      --spam-bg: rgba(239, 68, 68, .12);
      --spam-border: rgba(239, 68, 68, .35);
      --ham: #4ade80;
      --ham-bg: rgba(34, 197, 94, .12);
      --ham-border: rgba(34, 197, 94, .35);
      --warn: #fbbf24;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 13.5px;
      line-height: 1.5;
      padding: 12px 14px 20px;
      transition: background .15s, color .15s;
    }}
    .workspace {{ width: 100%; max-width: 1160px; margin: 0 auto; display: grid; gap: 14px; }}
    .nav-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      border-bottom: 1px solid var(--border);
      padding-bottom: 10px;
    }}
    .tabs {{ display: flex; gap: 6px; flex-wrap: wrap; }}
    .tab {{
      background: transparent;
      color: var(--muted);
      border: 1px solid transparent;
      padding: 7px 13px;
      border-radius: 8px;
      font-weight: 600;
      font-size: 12.5px;
      cursor: pointer;
    }}
    .tab:hover {{ color: var(--text); background: var(--surface-2); }}
    .tab.active {{ background: var(--accent); color: var(--accent-text); }}
    .standalone-only {{ display: none; }}
    .panel {{ display: none; }}
    .panel.active {{ display: block; }}
    .two-col {{ display: grid; grid-template-columns: minmax(0, 1.05fr) minmax(0, 0.95fr); gap: 14px; }}
    @media (max-width: 820px) {{ .two-col {{ grid-template-columns: 1fr; }} }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px;
    }}
    .card h2 {{ margin: 0 0 10px; font-size: 14.5px; font-weight: 700; }}
    .hint {{ margin: 0 0 12px; font-size: 12.5px; color: var(--muted); }}
    label.field {{ display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 5px; }}
    input[type="text"], input[type="email"], select, textarea {{
      width: 100%;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 11px;
      font: inherit;
      font-size: 13px;
      margin-bottom: 11px;
      outline: none;
    }}
    textarea {{ min-height: 116px; resize: vertical; }}
    input:focus, select:focus, textarea:focus {{ border-color: var(--text); }}
    .chips {{ display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-bottom: 12px; }}
    .chips span {{ font-size: 12px; color: var(--muted); font-weight: 600; }}
    .chip {{
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 3px 10px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }}
    .chip:hover {{ border-color: var(--text); }}
    .check-row {{
      display: flex;
      align-items: center;
      gap: 8px;
      margin: 2px 0 14px;
      font-size: 12.5px;
      cursor: pointer;
    }}
    .btn-row {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
    button.primary {{
      background: var(--accent);
      color: var(--accent-text);
      border: 1px solid var(--accent);
      padding: 8px 15px;
      border-radius: 8px;
      font-weight: 600;
      font-size: 12.5px;
      cursor: pointer;
    }}
    button.primary:hover {{ opacity: .86; }}
    button.primary:disabled {{ opacity: .5; cursor: wait; }}
    button.secondary {{
      background: transparent;
      color: var(--text);
      border: 1px solid var(--border);
      padding: 7px 12px;
      border-radius: 8px;
      font-weight: 600;
      font-size: 12.5px;
      cursor: pointer;
    }}
    button.secondary:hover {{ border-color: var(--text); background: var(--surface-2); }}
    button.danger-sm {{
      background: var(--spam-bg);
      color: var(--spam);
      border: 1px solid var(--spam-border);
      padding: 4px 9px;
      border-radius: 7px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }}
    .empty-box {{
      border: 1px dashed var(--border);
      border-radius: 9px;
      padding: 16px;
      color: var(--muted);
    }}
    .empty-box h3 {{ margin: 0 0 6px; font-size: 13.5px; color: var(--text); }}
    .empty-box ul {{ margin: 8px 0 0; padding-left: 18px; font-size: 12.5px; display: grid; gap: 4px; }}
    .verdict-banner {{
      border-radius: 9px;
      padding: 13px 15px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 14px;
      border: 1px solid var(--border);
    }}
    .verdict-banner.spam {{ background: var(--spam-bg); border-color: var(--spam-border); color: var(--spam); }}
    .verdict-banner.ham {{ background: var(--ham-bg); border-color: var(--ham-border); color: var(--ham); }}
    .verdict-title {{ font-size: 14.5px; font-weight: 800; }}
    .verdict-sub {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
    .score-big {{ font-size: 24px; font-weight: 800; font-variant-numeric: tabular-nums; }}
    .bars {{ display: grid; gap: 10px; margin-bottom: 14px; }}
    .bar-head {{ display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 4px; }}
    .bar-track {{ height: 7px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }}
    .bar-fill {{ height: 100%; border-radius: 999px; transition: width .25s ease; }}
    .bar-fill.high {{ background: var(--spam); }}
    .bar-fill.med {{ background: var(--warn); }}
    .bar-fill.low {{ background: var(--ham); }}
    .reasons {{ list-style: none; margin: 8px 0 14px; padding: 0; display: grid; gap: 6px; }}
    .reasons li {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 10px;
      font-size: 12.5px;
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      border: 1px solid var(--border);
    }}
    .badge.spam {{ background: var(--spam-bg); color: var(--spam); border-color: var(--spam-border); }}
    .badge.ham {{ background: var(--ham-bg); color: var(--ham); border-color: var(--ham-border); }}
    .badge.neutral {{ background: var(--surface-2); color: var(--text); }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-bottom: 14px; }}
    .kpi {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 11px 13px;
    }}
    .kpi .k-label {{ font-size: 11.5px; color: var(--muted); font-weight: 600; }}
    .kpi .k-val {{ font-size: 19px; font-weight: 800; margin-top: 3px; font-variant-numeric: tabular-nums; }}
    .toolbar {{ display: grid; grid-template-columns: 1fr 140px auto; gap: 8px; margin-bottom: 10px; }}
    .add-bar {{ display: grid; grid-template-columns: 1fr 1fr auto; gap: 8px; margin-bottom: 12px; }}
    @media (max-width: 720px) {{
      .toolbar, .add-bar {{ grid-template-columns: 1fr; }}
    }}
    .table-wrap {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 9px; background: var(--bg); }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
    th, td {{ text-align: left; padding: 9px 11px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ background: var(--surface); color: var(--muted); font-weight: 700; font-size: 11px; text-transform: uppercase; letter-spacing: .03em; }}
    tr:last-child td {{ border-bottom: 0; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
    .status-msg {{ font-size: 12.5px; color: var(--muted); min-height: 1.4em; margin: 6px 0 0; }}
    .status-msg.err {{ color: var(--spam); }}
    .dropzone {{
      border: 1.5px dashed var(--border);
      border-radius: 9px;
      padding: 12px 14px;
      margin-bottom: 12px;
      background: var(--bg);
      cursor: pointer;
      transition: border-color .15s, background .15s;
    }}
    .dropzone:hover, .dropzone.dragover {{
      border-color: var(--text);
      background: var(--surface-2);
    }}
    .dropzone-title {{ font-size: 12.5px; font-weight: 700; }}
    .dropzone-sub {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; }}
    .eml-meta {{
      display: none;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 11px;
      padding: 8px 10px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      font-size: 11.5px;
    }}
    details {{ margin-top: 12px; }}
    summary {{ cursor: pointer; font-size: 12px; color: var(--muted); font-weight: 600; }}
    pre.raw {{
      margin: 8px 0 0;
      padding: 10px;
      border-radius: 8px;
      background: var(--bg);
      border: 1px solid var(--border);
      font-size: 11.5px;
      overflow: auto;
      max-height: 220px;
    }}
    .inbox-addr-box {{
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      align-items: center;
      margin-bottom: 12px;
    }}
    .inbox-addr-input {{
      flex: 1 1 260px;
      margin: 0 !important;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-weight: 700;
      font-size: 13.5px !important;
      background: var(--surface-2) !important;
    }}
    .inbox-list {{ display: grid; gap: 12px; margin-top: 12px; }}
    .inbox-item {{
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px;
      background: var(--bg);
    }}
    .inbox-item-head {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 10px;
      flex-wrap: wrap;
      margin-bottom: 10px;
    }}
    .inbox-item-meta {{
      display: grid;
      gap: 4px;
      font-size: 12.5px;
      margin-bottom: 10px;
    }}
  </style>
</head>
<body>
  <main class="workspace">
    <nav class="nav-row" role="tablist">
      <div class="tabs">
        <button type="button" class="tab active" data-tab="analyze" role="tab">{html.escape(t['tabAnalyze'])}</button>
        <button type="button" class="tab" data-tab="inbox" role="tab">{html.escape(t['tabInbox'])}</button>
        <button type="button" class="tab" data-tab="batch" role="tab">{html.escape(t['tabBatch'])}</button>
        <button type="button" class="tab" data-tab="blacklist" role="tab">{html.escape(t['tabBlacklist'])}</button>
        <button type="button" class="tab" data-tab="history" role="tab">{html.escape(t['tabHistory'])}</button>
      </div>
      <button type="button" class="secondary standalone-only" id="themeBtn">{html.escape(t['themeToggle'])}</button>
    </nav>

    <!-- TAB 1: SINGLE ANALYSIS -->
    <section id="tab-analyze" class="panel active">
      <div class="two-col">
        <div class="card">
          <h2>{html.escape(t['formTitle'])}</h2>
          <div id="emlDropzone" class="dropzone" tabindex="0" role="button">
            <div class="dropzone-title">{html.escape(t['emlDropTitle'])}</div>
            <div class="dropzone-sub">{html.escape(t['emlDropSub'])}</div>
            <input id="emlFileInput" type="file" accept=".eml,.mbox,.csv,.tsv,.xlsx,.docx,.json,.jsonl,.ndjson,.txt,.log,.md,.html,.htm,.zip,message/rfc822" multiple hidden />
          </div>
          <div id="emlMetaBar" class="eml-meta"></div>
          <div class="chips">
            <span>{html.escape(t['sampleLabel'])}</span>
            <button type="button" class="chip" data-sample="spamVn">{html.escape(t['sampleSpamVn'])}</button>
            <button type="button" class="chip" data-sample="spamEn">{html.escape(t['sampleSpamEn'])}</button>
            <button type="button" class="chip" data-sample="ham">{html.escape(t['sampleHam'])}</button>
          </div>
          <form id="analyzeForm">
            <label class="field" for="sender">{html.escape(t['senderLabel'])}</label>
            <input id="sender" type="text" placeholder="{html.escape(t['senderPh'])}" />

            <label class="field" for="subject">{html.escape(t['subjectLabel'])}</label>
            <input id="subject" type="text" placeholder="{html.escape(t['subjectPh'])}" />

            <label class="field" for="body">{html.escape(t['bodyLabel'])}</label>
            <textarea id="body" placeholder="{html.escape(t['bodyPh'])}"></textarea>

            <label class="check-row">
              <input id="autoBlacklist" type="checkbox" checked />
              <span>{html.escape(t['autoBl'])}</span>
            </label>

            <div class="btn-row">
              <button type="submit" class="primary" id="analyzeBtn">{html.escape(t['analyzeBtn'])}</button>
              <button type="button" class="secondary" id="clearFormBtn">{html.escape(t['clearBtn'])}</button>
            </div>
            <p class="status-msg" id="analyzeStatus"></p>
          </form>
        </div>

        <div class="card">
          <h2>{html.escape(t['resultTitle'])}</h2>
          <div id="resultContainer">
            <div class="empty-box">
              <h3>{html.escape(t['emptyTitle'])}</h3>
              <p style="margin:0;font-size:12.5px;">{html.escape(t['emptyDesc'])}</p>
              <ul>{layers_html}</ul>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 1.5: FORWARDED EMAIL INBOX (@imail.edu.vn) -->
    <section id="tab-inbox" class="panel">
      <div class="card">
        <h2>{html.escape(t['inboxTitle'])}</h2>
        <p class="hint">{html.escape(t['inboxHint'])}</p>
        <div class="inbox-addr-box">
          <input id="inboxEmailInput" class="inbox-addr-input" type="text" readonly value="" placeholder="tntxxxxxxxx@imail.edu.vn" />
          <button type="button" class="secondary" id="inboxCopyBtn">{html.escape(t['inboxCopy'])}</button>
          <button type="button" class="secondary" id="inboxNewBtn">{html.escape(t['inboxNew'])}</button>
          <button type="button" class="primary" id="inboxCheckBtn">{html.escape(t['inboxCheck'])}</button>
        </div>
        <div class="btn-row" style="gap:16px;margin-bottom:6px;">
          <label class="check-row" style="margin:0;">
            <input id="inboxAutoPoll" type="checkbox" checked />
            <span>{html.escape(t['inboxAutoPoll'])}</span>
          </label>
          <label class="check-row" style="margin:0;">
            <input id="inboxAutoBl" type="checkbox" />
            <span>{html.escape(t['inboxAutoBl'])}</span>
          </label>
        </div>
        <p class="status-msg" id="inboxStatus"></p>
        <div id="inboxSummary" class="kpi-grid" style="display:none;margin-top:10px;"></div>
        <div id="inboxList" class="inbox-list"></div>
      </div>
    </section>

    <!-- TAB 2: BATCH SCREENING -->
    <section id="tab-batch" class="panel">
      <div class="card">
        <h2>{html.escape(t['batchTitle'])}</h2>
        <p class="hint">{html.escape(t['batchHint'])}</p>
        <textarea id="batchInput" placeholder="promo-alert@0-mail.com | Trúng thưởng 500 triệu | Nhấn vào http://0-mail.com/claim ngay&#10;minh.nguyen@gmail.com | Lịch họp tuần | 14h chiều nay nhóm mình họp review nhé"></textarea>
        <div class="btn-row" style="margin-bottom:12px;">
          <button type="button" class="primary" id="runBatchBtn">{html.escape(t['batchBtn'])}</button>
          <button type="button" class="secondary" id="uploadBatchBtn">{html.escape(t['uploadBatchBtn'])}</button>
          <button type="button" class="secondary" id="runDemoBtn">{html.escape(t['demoBtn'])}</button>
        </div>
        <p class="status-msg" id="batchStatus"></p>
        <div id="batchSummary" class="kpi-grid" style="display:none;margin-top:12px;"></div>
        <div id="batchFilterBar" class="chips" style="display:none;margin-bottom:10px;">
          <button type="button" class="chip batch-filter" data-filter="all">{html.escape(t['filterAll'])}</button>
          <button type="button" class="chip batch-filter" data-filter="spam">{html.escape(t['filterSpam'])}</button>
          <button type="button" class="chip batch-filter" data-filter="ham">{html.escape(t['filterHam'])}</button>
        </div>
        <div id="batchTableWrap" class="table-wrap" style="display:none;"></div>
      </div>
    </section>

    <!-- TAB 3: BLACKLIST & ML STATS -->
    <section id="tab-blacklist" class="panel">
      <div class="card">
        <h2>{html.escape(t['blTitle'])}</h2>
        <div class="kpi-grid">
          <div class="kpi"><div class="k-label">{html.escape(t['statEmails'])}</div><div class="k-val" id="statEmails">—</div></div>
          <div class="kpi"><div class="k-label">{html.escape(t['statDomains'])}</div><div class="k-val" id="statDomains">—</div></div>
          <div class="kpi"><div class="k-label">{html.escape(t['statSuspicious'])}</div><div class="k-val" id="statSuspicious">—</div></div>
          <div class="kpi"><div class="k-label">{html.escape(t['statAccuracy'])}</div><div class="k-val" id="statF1">—</div></div>
        </div>

        <div class="toolbar">
          <input id="blSearch" type="text" placeholder="{html.escape(t['blSearchPh'])}" style="margin:0;" />
          <select id="blKind" style="margin:0;">
            <option value="all">{html.escape(t['blAll'])}</option>
            <option value="email">{html.escape(t['blEmail'])}</option>
            <option value="domain">{html.escape(t['blDomain'])}</option>
          </select>
          <button type="button" class="secondary" id="blReloadBtn">{html.escape(t['blReload'])}</button>
        </div>

        <form id="blAddForm" class="add-bar">
          <input id="blAddValue" type="text" placeholder="{html.escape(t['blAddPh'])}" style="margin:0;" />
          <input id="blAddReason" type="text" placeholder="{html.escape(t['blReasonPh'])}" style="margin:0;" />
          <button type="submit" class="primary">{html.escape(t['blAddBtn'])}</button>
        </form>
        <p class="status-msg" id="blStatus"></p>
        <div id="blTableWrap" class="table-wrap" style="margin-top:10px;"></div>
      </div>
    </section>

    <!-- TAB 4: LOCAL HISTORY -->
    <section id="tab-history" class="panel">
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px;">
          <h2 style="margin:0;">{html.escape(t['histTitle'])}</h2>
          <button type="button" class="secondary" id="clearHistoryBtn">{html.escape(t['histClear'])}</button>
        </div>
        <div id="historyWrap"></div>
      </div>
    </section>
  </main>

  <script>
    const CFG = {json.dumps(js_config, ensure_ascii=False)};
    const T = CFG.text;
    const HISTORY_KEY = 'vietops-spam-classifier:history:' + encodeURIComponent(CFG.userId);

    // Show standalone theme button ONLY when opened directly outside VietOps iframe
    const themeBtn = document.getElementById('themeBtn');
    if (window.self === window.top) {{
      themeBtn.style.display = 'inline-flex';
    }}
    themeBtn.addEventListener('click', () => {{
      const cur = document.documentElement.getAttribute('data-theme');
      document.documentElement.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
    }});

    // Sync theme automatically from parent VietOps hub
    window.addEventListener('message', (ev) => {{
      const d = ev.data || {{}};
      if (d.type === 'VIETOPS_THEME_CHANGE' && (d.theme === 'dark' || d.theme === 'light')) {{
        document.documentElement.setAttribute('data-theme', d.theme);
      }}
    }});

    function apiUrl(endpoint) {{
      const p = location.pathname || '/';
      if (p === '/' || p === '/api' || p === '/api/' || p === '/api/index') {{
        return '/api/' + endpoint;
      }}
      const base = p.endsWith('/') ? p : p + '/';
      return base + 'api/' + endpoint;
    }}

    async function apiFetch(endpoint, options = {{}}) {{
      const headers = Object.assign({{ 'X-Lang': CFG.lang }}, options.headers || {{}});
      const res = await fetch(
        apiUrl(endpoint),
        Object.assign({{ cache: 'no-store' }}, options, {{ headers }})
      );
      const json = await res.json();
      if (!res.ok || json.ok === false) {{
        throw new Error(json.error || json.summary || json.message || ('HTTP ' + res.status));
      }}
      return json.data;
    }}

    // Tab navigation
    let blLoaded = false;
    let inboxInitialized = false;
    let activeTabName = 'analyze';
    function activateTab(name) {{
      activeTabName = name;
      document.querySelectorAll('.tab').forEach((btn) => btn.classList.toggle('active', btn.dataset.tab === name));
      document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + name));
      if (name === 'inbox') {{
        if (!inboxInitialized) {{
          inboxInitialized = true;
          initForwardedInbox();
        }} else {{
          scheduleInboxPoll(true);
        }}
      }} else {{
        stopInboxPolling();
      }}
      if (name === 'blacklist' && !blLoaded) {{
        blLoaded = true;
        refreshStatsAndBlacklist();
      }}
      if (name === 'history') renderHistory();
    }}
    document.querySelectorAll('.tab').forEach((btn) => {{
      btn.addEventListener('click', () => activateTab(btn.dataset.tab));
    }});

    // EML / MBOX file extraction & analysis
    let importedEmlMeta = null;
    const emlDropzone = document.getElementById('emlDropzone');
    const emlFileInput = document.getElementById('emlFileInput');
    const emlMetaBar = document.getElementById('emlMetaBar');

    function clearEmlMeta() {{
      importedEmlMeta = null;
      emlMetaBar.style.display = 'none';
      emlMetaBar.replaceChildren();
    }}

    function renderEmlMeta(emailObj) {{
      importedEmlMeta = {{
        emailAuth: emailObj.auth || null,
        replyTo: emailObj.reply_to || '',
        attachments: emailObj.attachments || [],
        links: emailObj.links || []
      }};
      emlMetaBar.replaceChildren();
      emlMetaBar.style.display = 'flex';

      const fileBadge = document.createElement('span');
      fileBadge.className = 'badge neutral';
      fileBadge.textContent = T.emlLoaded + ': ' + (emailObj.filename || 'email.eml');
      emlMetaBar.appendChild(fileBadge);

      const auth = emailObj.auth || {{}};
      ['spf', 'dkim', 'dmarc'].forEach((k) => {{
        if (!auth[k]) return;
        const b = document.createElement('span');
        const val = String(auth[k]).toLowerCase();
        b.className = 'badge ' + (val === 'pass' ? 'ham' : (val === 'fail' || val === 'softfail' ? 'spam' : 'neutral'));
        b.textContent = k.toUpperCase() + ': ' + val;
        emlMetaBar.appendChild(b);
      }});

      if (emailObj.links && emailObj.links.length) {{
        const lb = document.createElement('span');
        lb.className = 'badge neutral';
        lb.textContent = 'Links: ' + emailObj.links.length;
        emlMetaBar.appendChild(lb);
      }}
      if (emailObj.attachments && emailObj.attachments.length) {{
        const ab = document.createElement('span');
        ab.className = 'badge neutral';
        ab.textContent = 'Files: ' + emailObj.attachments.join(', ');
        emlMetaBar.appendChild(ab);
      }}
    }}

    function readFileAsBase64(file) {{
      return new Promise((resolve, reject) => {{
        const reader = new FileReader();
        reader.onload = () => {{
          const res = String(reader.result || '');
          const idx = res.indexOf(',');
          resolve(idx >= 0 ? res.slice(idx + 1) : res);
        }};
        reader.onerror = () => reject(new Error('Could not read file: ' + file.name));
        reader.readAsDataURL(file);
      }});
    }}

    async function handleEmlFiles(fileList) {{
      const files = Array.from(fileList || []);
      if (!files.length) return;
      const status = document.getElementById('analyzeStatus');
      const batchStatus = document.getElementById('batchStatus');
      status.className = 'status-msg';
      status.textContent = T.emlParsing;
      batchStatus.className = 'status-msg';
      batchStatus.textContent = T.emlParsing;
      const autoBl = document.getElementById('autoBlacklist').checked;
      try {{
        if (files.length === 1) {{
          const b64 = await readFileAsBase64(files[0]);
          const data = await apiFetch('classify-file', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify({{
              content: b64,
              encoding: 'base64',
              filename: files[0].name,
              autoBlacklist: autoBl
            }})
          }});
          if (data.total === 1 && data.items && data.items.length === 1) {{
            const entry = data.items[0];
            document.getElementById('sender').value = entry.email.sender || '';
            document.getElementById('subject').value = entry.email.subject || '';
            document.getElementById('body').value = entry.email.body || '';
            renderEmlMeta(entry.email);
            renderSingleResult(entry.classification);
            saveHistoryEntry({{
              sender: entry.email.sender || '',
              subject: entry.email.subject || '',
              body: entry.email.body || ''
            }}, entry.classification);
            if (entry.classification.is_spam && autoBl) blLoaded = false;
            status.textContent = '';
            batchStatus.textContent = '';
            activateTab('analyze');
          }} else {{
            const batchItems = (data.items || []).map((it) => Object.assign({{}}, it.classification, {{
              _source: (it.email && it.email.filename) || files[0].name,
              _preview: ((it.email && it.email.subject) || (it.email && it.email.body) || '').slice(0, 120)
            }}));
            status.textContent = '';
            batchStatus.textContent = '';
            activateTab('batch');
            renderBatchResult({{
              total: data.total,
              spamCount: data.spamCount,
              hamCount: data.hamCount,
              items: batchItems
            }});
          }}
        }} else {{
          const allItems = [];
          for (const file of files) {{
            const b64 = await readFileAsBase64(file);
            const data = await apiFetch('classify-file', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{
                content: b64,
                encoding: 'base64',
                filename: file.name,
                autoBlacklist: autoBl
              }})
            }});
            (data.items || []).forEach((it) => allItems.push(Object.assign({{}}, it.classification, {{
              _source: (it.email && it.email.filename) || file.name,
              _preview: ((it.email && it.email.subject) || (it.email && it.email.body) || '').slice(0, 120)
            }})));
          }}
          const spamCount = allItems.filter((it) => it.is_spam).length;
          status.textContent = '';
          batchStatus.textContent = '';
          activateTab('batch');
          renderBatchResult({{
            total: allItems.length,
            spamCount,
            hamCount: allItems.length - spamCount,
            items: allItems
          }});
        }}
      }} catch (err) {{
        status.className = 'status-msg err';
        status.textContent = err.message;
        batchStatus.className = 'status-msg err';
        batchStatus.textContent = err.message;
      }} finally {{
        emlFileInput.value = '';
      }}
    }}

    document.getElementById('uploadBatchBtn').addEventListener('click', () => emlFileInput.click());

    emlDropzone.addEventListener('click', () => emlFileInput.click());
    emlDropzone.addEventListener('keydown', (e) => {{
      if (e.key === 'Enter' || e.key === ' ') {{ e.preventDefault(); emlFileInput.click(); }}
    }});
    emlFileInput.addEventListener('change', (e) => handleEmlFiles(e.target.files));
    emlDropzone.addEventListener('dragover', (e) => {{
      e.preventDefault();
      emlDropzone.classList.add('dragover');
    }});
    emlDropzone.addEventListener('dragleave', () => emlDropzone.classList.remove('dragover'));
    emlDropzone.addEventListener('drop', (e) => {{
      e.preventDefault();
      emlDropzone.classList.remove('dragover');
      handleEmlFiles(e.dataTransfer && e.dataTransfer.files);
    }});

    // Quick samples
    document.querySelectorAll('.chip[data-sample]').forEach((chip) => {{
      chip.addEventListener('click', () => {{
        const s = CFG.samples[chip.dataset.sample];
        if (!s) return;
        clearEmlMeta();
        document.getElementById('sender').value = s.sender;
        document.getElementById('subject').value = s.subject;
        document.getElementById('body').value = s.body;
      }});
    }});
    document.getElementById('clearFormBtn').addEventListener('click', () => {{
      clearEmlMeta();
      document.getElementById('sender').value = '';
      document.getElementById('subject').value = '';
      document.getElementById('body').value = '';
      document.getElementById('analyzeStatus').textContent = '';
    }});

    function pct(v) {{
      return (Number(v || 0) * 100).toFixed(1) + '%';
    }}
    function barTone(v) {{
      const n = Number(v || 0);
      return n >= 0.65 ? 'high' : (n >= 0.4 ? 'med' : 'low');
    }}
    function makeBar(label, score) {{
      const wrap = document.createElement('div');
      const head = document.createElement('div');
      head.className = 'bar-head';
      const l = document.createElement('span');
      l.textContent = label;
      const r = document.createElement('strong');
      r.textContent = pct(score);
      head.append(l, r);
      const track = document.createElement('div');
      track.className = 'bar-track';
      const fill = document.createElement('div');
      fill.className = 'bar-fill ' + barTone(score);
      fill.style.width = Math.max(2, Math.min(100, Number(score || 0) * 100)) + '%';
      track.appendChild(fill);
      wrap.append(head, track);
      return wrap;
    }}

    function renderSingleResult(data) {{
      const root = document.getElementById('resultContainer');
      root.replaceChildren();

      const banner = document.createElement('div');
      banner.className = 'verdict-banner ' + (data.is_spam ? 'spam' : 'ham');
      const left = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'verdict-title';
      title.textContent = data.is_spam ? T.verdictSpam : T.verdictHam;
      const sub = document.createElement('div');
      sub.className = 'verdict-sub mono';
      sub.textContent = (data.sender || 'N/A') + (data.domain ? ' · ' + data.domain : '');
      left.append(title, sub);
      const big = document.createElement('div');
      big.className = 'score-big';
      big.textContent = pct(data.risk_score);
      banner.append(left, big);
      root.appendChild(banner);

      const bars = document.createElement('div');
      bars.className = 'bars';
      bars.append(
        makeBar(T.riskTotal, data.risk_score),
        makeBar(T.riskDomain, data.domain_ml_score),
        makeBar(T.riskContent, data.content_ml_score)
      );
      root.appendChild(bars);

      const rTitle = document.createElement('div');
      rTitle.style.fontSize = '12px';
      rTitle.style.fontWeight = '700';
      rTitle.style.color = 'var(--muted)';
      rTitle.textContent = T.reasonsHeading;
      root.appendChild(rTitle);

      const list = document.createElement('ul');
      list.className = 'reasons';
      (data.reasons || []).forEach((reason) => {{
        const li = document.createElement('li');
        li.textContent = reason;
        list.appendChild(li);
      }});
      root.appendChild(list);

      const actionBar = document.createElement('div');
      actionBar.className = 'btn-row';
      if (data.blacklisted_email) {{
        const b = document.createElement('span');
        b.className = 'badge spam';
        b.textContent = T.blEmailTagged;
        actionBar.appendChild(b);
      }}
      if (data.blacklisted_domain) {{
        const b = document.createElement('span');
        b.className = 'badge spam';
        b.textContent = T.blDomainTagged;
        actionBar.appendChild(b);
      }}
      if (data.sender && data.sender.includes('@')) {{
        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = data.blacklisted_email ? 'secondary' : 'danger-sm';
        toggleBtn.textContent = data.blacklisted_email ? T.unblockSender : T.blockSender;
        toggleBtn.addEventListener('click', async () => {{
          toggleBtn.disabled = true;
          try {{
            if (data.blacklisted_email) {{
              await apiFetch('blacklist', {{
                method: 'DELETE',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify({{ value: data.sender }})
              }});
              data.blacklisted_email = false;
            }} else {{
              await apiFetch('blacklist', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify({{ value: data.sender, reason: 'Manual block from analysis result' }})
              }});
              data.blacklisted_email = true;
            }}
            renderSingleResult(data);
            blLoaded = false;
          }} catch (err) {{
            document.getElementById('analyzeStatus').textContent = err.message;
          }}
        }});
        actionBar.appendChild(toggleBtn);
      }}
      root.appendChild(actionBar);

      const det = document.createElement('details');
      const sum = document.createElement('summary');
      sum.textContent = T.rawJson;
      const pre = document.createElement('pre');
      pre.className = 'raw';
      pre.textContent = JSON.stringify(data, null, 2);
      det.append(sum, pre);
      root.appendChild(det);
    }}

    // History helpers
    function loadHistory() {{
      try {{
        const raw = localStorage.getItem(HISTORY_KEY);
        const parsed = raw ? JSON.parse(raw) : [];
        return Array.isArray(parsed) ? parsed : [];
      }} catch {{
        return [];
      }}
    }}
    function saveHistoryEntry(input, output) {{
      try {{
        const items = loadHistory();
        items.unshift({{
          createdAt: Date.now(),
          sender: input.sender,
          subject: input.subject,
          body: input.body,
          is_spam: output.is_spam,
          risk_score: output.risk_score,
          reason: (output.reasons && output.reasons[0]) || ''
        }});
        localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 30)));
      }} catch {{}}
    }}
    function renderHistory() {{
      const wrap = document.getElementById('historyWrap');
      wrap.replaceChildren();
      const items = loadHistory();
      if (!items.length) {{
        const p = document.createElement('p');
        p.className = 'hint';
        p.textContent = T.histEmpty;
        wrap.appendChild(p);
        return;
      }}
      const tw = document.createElement('div');
      tw.className = 'table-wrap';
      const table = document.createElement('table');
      const thead = document.createElement('thead');
      const hr = document.createElement('tr');
      [T.colSender, T.colVerdict, T.colRisk, T.colReason, T.colAction].forEach((c) => {{
        const th = document.createElement('th');
        th.textContent = c;
        hr.appendChild(th);
      }});
      thead.appendChild(hr);
      const tbody = document.createElement('tbody');
      items.forEach((it) => {{
        const tr = document.createElement('tr');
        const tdS = document.createElement('td');
        tdS.className = 'mono';
        tdS.textContent = it.sender || '(no sender)';
        const tdV = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'badge ' + (it.is_spam ? 'spam' : 'ham');
        badge.textContent = it.is_spam ? 'SPAM' : 'HAM';
        tdV.appendChild(badge);
        const tdR = document.createElement('td');
        tdR.textContent = pct(it.risk_score);
        const tdReason = document.createElement('td');
        tdReason.textContent = it.reason;
        const tdA = document.createElement('td');
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'secondary';
        btn.style.padding = '4px 9px';
        btn.style.fontSize = '12px';
        btn.textContent = T.loadBtn;
        btn.addEventListener('click', () => {{
          document.getElementById('sender').value = it.sender || '';
          document.getElementById('subject').value = it.subject || '';
          document.getElementById('body').value = it.body || '';
          activateTab('analyze');
        }});
        tdA.appendChild(btn);
        tr.append(tdS, tdV, tdR, tdReason, tdA);
        tbody.appendChild(tr);
      }});
      table.append(thead, tbody);
      tw.appendChild(table);
      wrap.appendChild(tw);
    }}
    document.getElementById('clearHistoryBtn').addEventListener('click', () => {{
      try {{ localStorage.removeItem(HISTORY_KEY); }} catch {{}}
      renderHistory();
    }});

    // Single classification submit
    document.getElementById('analyzeForm').addEventListener('submit', async (ev) => {{
      ev.preventDefault();
      const btn = document.getElementById('analyzeBtn');
      const status = document.getElementById('analyzeStatus');
      const input = Object.assign({{
        sender: document.getElementById('sender').value,
        subject: document.getElementById('subject').value,
        body: document.getElementById('body').value,
        autoBlacklist: document.getElementById('autoBlacklist').checked
      }}, importedEmlMeta || {{}});
      btn.disabled = true;
      status.className = 'status-msg';
      status.textContent = T.analyzing;
      try {{
        const data = await apiFetch('classify', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify(input)
        }});
        status.textContent = '';
        renderSingleResult(data);
        saveHistoryEntry(input, data);
        if (data.is_spam && input.autoBlacklist) blLoaded = false;
      }} catch (err) {{
        status.className = 'status-msg err';
        status.textContent = err.message;
      }} finally {{
        btn.disabled = false;
      }}
    }});

    // Batch screening
    let lastBatchData = null;
    let activeBatchFilter = 'all';

    function renderBatchResult(data, filterMode = 'all') {{
      lastBatchData = data;
      activeBatchFilter = filterMode;
      const sum = document.getElementById('batchSummary');
      const filterBar = document.getElementById('batchFilterBar');
      const wrap = document.getElementById('batchTableWrap');
      sum.style.display = 'grid';
      filterBar.style.display = 'flex';
      wrap.style.display = 'block';
      document.querySelectorAll('.batch-filter').forEach((btn) => {{
        btn.style.borderColor = btn.dataset.filter === filterMode ? 'var(--text)' : 'var(--border)';
      }});
      sum.replaceChildren();
      [
        [T.totalLabel, data.total],
        [T.spamLabel, data.spamCount],
        [T.hamLabel, data.hamCount]
      ].forEach(([lbl, val]) => {{
        const k = document.createElement('div');
        k.className = 'kpi';
        const kl = document.createElement('div');
        kl.className = 'k-label';
        kl.textContent = lbl;
        const kv = document.createElement('div');
        kv.className = 'k-val';
        kv.textContent = String(val);
        k.append(kl, kv);
        sum.appendChild(k);
      }});

      const filtered = (data.items || []).filter((it) => {{
        if (filterMode === 'spam') return !!it.is_spam;
        if (filterMode === 'ham') return !it.is_spam;
        return true;
      }});

      wrap.replaceChildren();
      const table = document.createElement('table');
      const thead = document.createElement('thead');
      const hr = document.createElement('tr');
      [T.colSender, T.colPreview, T.colVerdict, T.colRisk, T.colReason].forEach((c) => {{
        const th = document.createElement('th');
        th.textContent = c;
        hr.appendChild(th);
      }});
      thead.appendChild(hr);
      const tbody = document.createElement('tbody');
      filtered.forEach((it) => {{
        const tr = document.createElement('tr');
        const tdS = document.createElement('td');
        tdS.className = 'mono';
        tdS.textContent = it.sender || '(no sender)';
        const tdP = document.createElement('td');
        tdP.textContent = [it._source, it._preview].filter(Boolean).join(' — ') || '—';
        const tdV = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'badge ' + (it.is_spam ? 'spam' : 'ham');
        badge.textContent = it.is_spam ? 'SPAM' : 'HAM';
        tdV.appendChild(badge);
        const tdR = document.createElement('td');
        tdR.textContent = pct(it.risk_score);
        const tdReason = document.createElement('td');
        tdReason.textContent = (it.reasons || []).join(' · ');
        tr.append(tdS, tdP, tdV, tdR, tdReason);
        tbody.appendChild(tr);
      }});
      table.append(thead, tbody);
      wrap.appendChild(table);
    }}

    document.querySelectorAll('.batch-filter').forEach((btn) => {{
      btn.addEventListener('click', () => {{
        if (lastBatchData) renderBatchResult(lastBatchData, btn.dataset.filter);
      }});
    }});

    document.getElementById('runBatchBtn').addEventListener('click', async () => {{
      const status = document.getElementById('batchStatus');
      const lines = document.getElementById('batchInput').value
        .split(/\\r?\\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const messages = lines.map((line) => {{
        const parts = line.split('|').map((p) => p.trim());
        return {{ sender: parts[0] || '', subject: parts[1] || '', body: parts.slice(2).join(' | ') }};
      }});
      status.className = 'status-msg';
      status.textContent = T.analyzing;
      try {{
        const data = await apiFetch('batch', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ messages, autoBlacklist: false }})
        }});
        status.textContent = '';
        renderBatchResult(data);
      }} catch (err) {{
        status.className = 'status-msg err';
        status.textContent = err.message;
      }}
    }});

    document.getElementById('runDemoBtn').addEventListener('click', async () => {{
      const status = document.getElementById('batchStatus');
      status.className = 'status-msg';
      status.textContent = T.analyzing;
      try {{
        const data = await apiFetch('batch', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ demo: true, autoBlacklist: false }})
        }});
        status.textContent = '';
        renderBatchResult(data);
      }} catch (err) {{
        status.className = 'status-msg err';
        status.textContent = err.message;
      }}
    }});

    // Blacklist & Stats
    async function refreshStatsAndBlacklist() {{
      const status = document.getElementById('blStatus');
      status.className = 'status-msg';
      status.textContent = T.loading;
      try {{
        const q = document.getElementById('blSearch').value;
        const kind = document.getElementById('blKind').value;
        const qs = new URLSearchParams({{ q, kind, limit: '50' }}).toString();
        const [stats, bl] = await Promise.all([
          apiFetch('stats'),
          apiFetch('blacklist?' + qs)
        ]);
        document.getElementById('statEmails').textContent = (stats.blacklist.emails || 0).toLocaleString();
        document.getElementById('statDomains').textContent = (stats.blacklist.domains || 0).toLocaleString();
        document.getElementById('statSuspicious').textContent = (stats.suspiciousDomainsCount || 0).toLocaleString();
        const domF1 = stats.metrics && stats.metrics.domain_model ? pct(stats.metrics.domain_model.f1) : '—';
        const msgF1 = stats.metrics && stats.metrics.content_model ? pct(stats.metrics.content_model.f1) : '—';
        document.getElementById('statF1').textContent = domF1 + ' / ' + msgF1;
        renderBlacklistTable(bl.entries || []);
        status.textContent = '';
      }} catch (err) {{
        status.className = 'status-msg err';
        status.textContent = err.message;
      }}
    }}

    function renderBlacklistTable(entries) {{
      const wrap = document.getElementById('blTableWrap');
      wrap.replaceChildren();
      if (!entries.length) {{
        const p = document.createElement('p');
        p.className = 'hint';
        p.style.padding = '14px';
        p.style.margin = '0';
        p.textContent = T.noResults;
        wrap.appendChild(p);
        return;
      }}
      const table = document.createElement('table');
      const thead = document.createElement('thead');
      const hr = document.createElement('tr');
      [T.colType, T.colValue, T.colReason, T.colSource, T.colAction].forEach((c) => {{
        const th = document.createElement('th');
        th.textContent = c;
        hr.appendChild(th);
      }});
      thead.appendChild(hr);
      const tbody = document.createElement('tbody');
      entries.forEach((entry) => {{
        const tr = document.createElement('tr');
        const tdK = document.createElement('td');
        const kb = document.createElement('span');
        kb.className = 'badge neutral';
        kb.textContent = entry.kind;
        tdK.appendChild(kb);
        const tdV = document.createElement('td');
        tdV.className = 'mono';
        tdV.textContent = entry.value;
        const tdR = document.createElement('td');
        tdR.textContent = entry.reason;
        const tdS = document.createElement('td');
        tdS.className = 'mono';
        tdS.textContent = entry.source;
        const tdA = document.createElement('td');
        const del = document.createElement('button');
        del.type = 'button';
        del.className = 'danger-sm';
        del.textContent = T.removeBtn;
        del.addEventListener('click', async () => {{
          del.disabled = true;
          try {{
            await apiFetch('blacklist', {{
              method: 'DELETE',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ value: entry.value }})
            }});
            refreshStatsAndBlacklist();
          }} catch (err) {{
            document.getElementById('blStatus').className = 'status-msg err';
            document.getElementById('blStatus').textContent = err.message;
          }}
        }});
        tdA.appendChild(del);
        tr.append(tdK, tdV, tdR, tdS, tdA);
        tbody.appendChild(tr);
      }});
      table.append(thead, tbody);
      wrap.appendChild(table);
    }}

    document.getElementById('blReloadBtn').addEventListener('click', refreshStatsAndBlacklist);
    document.getElementById('blKind').addEventListener('change', refreshStatsAndBlacklist);
    document.getElementById('blSearch').addEventListener('keydown', (e) => {{
      if (e.key === 'Enter') {{ e.preventDefault(); refreshStatsAndBlacklist(); }}
    }});
    document.getElementById('blAddForm').addEventListener('submit', async (ev) => {{
      ev.preventDefault();
      const valEl = document.getElementById('blAddValue');
      const reasonEl = document.getElementById('blAddReason');
      const status = document.getElementById('blStatus');
      status.className = 'status-msg';
      status.textContent = T.loading;
      try {{
        await apiFetch('blacklist', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ value: valEl.value, reason: reasonEl.value || 'Manual add' }})
        }});
        valEl.value = '';
        reasonEl.value = '';
        refreshStatsAndBlacklist();
      }} catch (err) {{
        status.className = 'status-msg err';
        status.textContent = err.message;
      }}
    }});

    // Forwarded Email Inbox (@imail.edu.vn via TMail API)
    const INBOX_STORAGE_KEY = 'vietops-spam-classifier:tmail:' + encodeURIComponent(CFG.userId);
    const INBOX_POLL_INTERVAL_MS = 3000;
    let inboxPollTimer = null;
    let inboxInFlight = null;
    let inboxInFlightEmail = '';
    let inboxLastSignature = '';
    let inboxCurrentData = null;

    function stopInboxPolling() {{
      if (inboxPollTimer) {{
        clearTimeout(inboxPollTimer);
        inboxPollTimer = null;
      }}
    }}

    function shouldPollInbox() {{
      const toggle = document.getElementById('inboxAutoPoll');
      return !!(toggle && toggle.checked && activeTabName === 'inbox' && !document.hidden);
    }}

    function scheduleInboxPoll(immediate = false) {{
      stopInboxPolling();
      if (!shouldPollInbox()) return;
      if (immediate) {{
        checkForwardedInbox({{ silent: true }});
        return;
      }}
      inboxPollTimer = setTimeout(() => {{
        inboxPollTimer = null;
        if (shouldPollInbox()) {{
          checkForwardedInbox({{ silent: true }});
        }}
      }}, INBOX_POLL_INTERVAL_MS);
    }}

    function renderInboxSummary(data) {{
      const sum = document.getElementById('inboxSummary');
      sum.style.display = 'grid';
      sum.replaceChildren();
      [
        [T.totalLabel, data.total],
        [T.spamLabel, data.spamCount],
        [T.hamLabel, data.hamCount]
      ].forEach(([lbl, val]) => {{
        const k = document.createElement('div');
        k.className = 'kpi';
        const kl = document.createElement('div');
        kl.className = 'k-label';
        kl.textContent = lbl;
        const kv = document.createElement('div');
        kv.className = 'k-val';
        kv.textContent = String(val);
        k.append(kl, kv);
        sum.appendChild(k);
      }});
    }}

    async function createNewInboxAddress() {{
      stopInboxPolling();
      const emailEl = document.getElementById('inboxEmailInput');
      const status = document.getElementById('inboxStatus');
      status.className = 'status-msg';
      status.textContent = T.inboxCreating;
      try {{
        const data = await apiFetch('inbox/create', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ prefix: 'tnt' }})
        }});
        emailEl.value = data.email;
        inboxLastSignature = '';
        inboxCurrentData = {{ email: data.email, total: 0, spamCount: 0, hamCount: 0, items: [] }};
        try {{ localStorage.setItem(INBOX_STORAGE_KEY, data.email); }} catch {{}}
        status.textContent = '';
        document.getElementById('inboxSummary').style.display = 'none';
        renderInboxMessages([]);
        scheduleInboxPoll(false);
      }} catch (err) {{
        status.className = 'status-msg err';
        status.textContent = err.message;
      }}
    }}

    async function initForwardedInbox() {{
      const emailEl = document.getElementById('inboxEmailInput');
      let saved = '';
      try {{ saved = localStorage.getItem(INBOX_STORAGE_KEY) || ''; }} catch {{}}
      if (saved && saved.includes('@')) {{
        emailEl.value = saved;
        await checkForwardedInbox({{ silent: false }});
      }} else {{
        await createNewInboxAddress();
      }}
    }}

    async function checkForwardedInbox(opts = {{}}) {{
      const silent = !!opts.silent;
      const email = document.getElementById('inboxEmailInput').value.trim();
      const status = document.getElementById('inboxStatus');
      if (!email) {{
        await createNewInboxAddress();
        return;
      }}
      // Reuse in-flight request for the same address instead of piling up duplicate IMAP polls
      if (inboxInFlight && inboxInFlightEmail === email) {{
        if (!silent) {{
          status.className = 'status-msg';
          status.textContent = T.inboxChecking;
        }}
        return inboxInFlight;
      }}

      stopInboxPolling();
      const autoBl = document.getElementById('inboxAutoBl').checked ? 'true' : 'false';
      if (!silent || !inboxCurrentData) {{
        status.className = 'status-msg';
        status.textContent = T.inboxChecking;
      }}

      const runPromise = (async () => {{
        const reqStarted = performance.now();
        try {{
          const qs = new URLSearchParams({{
            email,
            autoBlacklist: autoBl,
            _t: String(Date.now())
          }}).toString();
          const data = await apiFetch('inbox/messages?' + qs);
          // Ignore stale response if user switched to a new email while request was in flight
          if (document.getElementById('inboxEmailInput').value.trim() !== email) {{
            return;
          }}
          const elapsedSec = ((performance.now() - reqStarted) / 1000).toFixed(1);
          const nowStr = new Date().toLocaleTimeString();
          status.className = 'status-msg';
          status.textContent = T.inboxLiveStatus + ': ' + nowStr + ' (' + elapsedSec + 's)';

          inboxCurrentData = data;
          const items = data.items || [];
          const sig = email + '|' + items.map((it) => it.id + ':' + (it.dateDiff || '')).join(',');
          renderInboxSummary(data);
          if (sig !== inboxLastSignature || !document.getElementById('inboxList').childElementCount) {{
            inboxLastSignature = sig;
            renderInboxMessages(items);
          }}
          if (data.spamCount > 0 && autoBl === 'true') blLoaded = false;
        }} catch (err) {{
          if (silent && shouldPollInbox()) {{
            status.className = 'status-msg';
            status.textContent = T.inboxRetrying;
          }} else {{
            status.className = 'status-msg err';
            status.textContent = err.message;
          }}
        }} finally {{
          if (inboxInFlight === runPromise) {{
            inboxInFlight = null;
            inboxInFlightEmail = '';
          }}
          scheduleInboxPoll(false);
        }}
      }})();

      inboxInFlight = runPromise;
      inboxInFlightEmail = email;
      return runPromise;
    }}

    function renderInboxMessages(items) {{
      const list = document.getElementById('inboxList');
      list.replaceChildren();
      if (!items.length) {{
        const p = document.createElement('p');
        p.className = 'hint';
        p.textContent = T.inboxEmpty;
        list.appendChild(p);
        return;
      }}
      items.forEach((item) => {{
        const origin = item.origin || {{}};
        const cls = item.classification || {{}};
        const card = document.createElement('div');
        card.className = 'inbox-item';

        const head = document.createElement('div');
        head.className = 'inbox-item-head';
        const left = document.createElement('div');
        const subj = document.createElement('div');
        subj.style.fontWeight = '700';
        subj.style.fontSize = '14px';
        subj.textContent = origin.original_subject || '(no subject)';
        const timeEl = document.createElement('div');
        timeEl.style.fontSize = '11.5px';
        timeEl.style.color = 'var(--muted)';
        timeEl.textContent = [item.receivedAt, item.dateDiff].filter(Boolean).join(' · ');
        left.append(subj, timeEl);

        const right = document.createElement('div');
        right.className = 'btn-row';
        const fwdBadge = document.createElement('span');
        fwdBadge.className = 'badge neutral';
        fwdBadge.textContent = origin.is_forwarded ? T.inboxFwdBadge : T.inboxDirectBadge;
        const vBadge = document.createElement('span');
        vBadge.className = 'badge ' + (cls.is_spam ? 'spam' : 'ham');
        vBadge.textContent = (cls.is_spam ? 'SPAM ' : 'HAM ') + pct(cls.risk_score);
        right.append(fwdBadge, vBadge);
        head.append(left, right);
        card.appendChild(head);

        const meta = document.createElement('div');
        meta.className = 'inbox-item-meta';
        const origLine = document.createElement('div');
        origLine.innerHTML = '';
        const origLbl = document.createElement('strong');
        origLbl.textContent = T.inboxOriginLabel + ': ';
        const origVal = document.createElement('span');
        origVal.className = 'mono';
        origVal.textContent = origin.original_sender_raw || origin.original_sender || 'N/A';
        origLine.append(origLbl, origVal);
        meta.appendChild(origLine);

        if (origin.is_forwarded && origin.forwarded_by_email) {{
          const fwdLine = document.createElement('div');
          fwdLine.style.color = 'var(--muted)';
          const fl = document.createElement('span');
          fl.textContent = T.inboxFwdByLabel + ': ';
          const fv = document.createElement('span');
          fv.className = 'mono';
          fv.textContent = origin.forwarded_by_email;
          fwdLine.append(fl, fv);
          meta.appendChild(fwdLine);
        }}
        card.appendChild(meta);

        const bars = document.createElement('div');
        bars.className = 'bars';
        bars.append(
          makeBar(T.riskTotal, cls.risk_score),
          makeBar(T.riskDomain, cls.domain_ml_score),
          makeBar(T.riskContent, cls.content_ml_score)
        );
        card.appendChild(bars);

        const rList = document.createElement('ul');
        rList.className = 'reasons';
        (cls.reasons || []).forEach((r) => {{
          const li = document.createElement('li');
          li.textContent = r;
          rList.appendChild(li);
        }});
        card.appendChild(rList);

        const actions = document.createElement('div');
        actions.className = 'btn-row';
        const openBtn = document.createElement('button');
        openBtn.type = 'button';
        openBtn.className = 'secondary';
        openBtn.textContent = T.inboxOpenBtn;
        openBtn.addEventListener('click', () => {{
          clearEmlMeta();
          document.getElementById('sender').value = origin.original_sender || '';
          document.getElementById('subject').value = origin.original_subject || '';
          document.getElementById('body').value = origin.original_body || '';
          renderSingleResult(cls);
          activateTab('analyze');
        }});
        actions.appendChild(openBtn);

        if (item.id) {{
          const delBtn = document.createElement('button');
          delBtn.type = 'button';
          delBtn.className = 'danger-sm';
          delBtn.textContent = T.inboxDelBtn;
          delBtn.addEventListener('click', async () => {{
            delBtn.disabled = true;
            try {{
              await apiFetch('inbox/message?id=' + encodeURIComponent(item.id), {{ method: 'DELETE' }});
              if (inboxCurrentData && Array.isArray(inboxCurrentData.items)) {{
                inboxCurrentData.items = inboxCurrentData.items.filter((x) => String(x.id) !== String(item.id));
                inboxCurrentData.total = inboxCurrentData.items.length;
                inboxCurrentData.spamCount = inboxCurrentData.items.filter((x) => x.classification && x.classification.is_spam).length;
                inboxCurrentData.hamCount = inboxCurrentData.total - inboxCurrentData.spamCount;
                inboxLastSignature = '';
                renderInboxSummary(inboxCurrentData);
                renderInboxMessages(inboxCurrentData.items);
              }} else {{
                card.remove();
              }}
            }} catch (err) {{
              document.getElementById('inboxStatus').className = 'status-msg err';
              document.getElementById('inboxStatus').textContent = err.message;
              delBtn.disabled = false;
            }}
          }});
          actions.appendChild(delBtn);
        }}
        card.appendChild(actions);
        list.appendChild(card);
      }});
    }}

    document.getElementById('inboxCopyBtn').addEventListener('click', async () => {{
      const val = document.getElementById('inboxEmailInput').value;
      if (!val) return;
      try {{
        await navigator.clipboard.writeText(val);
        const btn = document.getElementById('inboxCopyBtn');
        btn.textContent = T.inboxCopied;
        setTimeout(() => {{ btn.textContent = T.inboxCopy; }}, 1500);
      }} catch {{}}
    }});
    document.getElementById('inboxNewBtn').addEventListener('click', createNewInboxAddress);
    document.getElementById('inboxCheckBtn').addEventListener('click', () => checkForwardedInbox({{ silent: false }}));
    document.getElementById('inboxAutoPoll').addEventListener('change', (ev) => {{
      if (ev.target.checked) {{
        scheduleInboxPoll(true);
      }} else {{
        stopInboxPolling();
      }}
    }});
    document.addEventListener('visibilitychange', () => {{
      if (document.hidden) {{
        stopInboxPolling();
      }} else if (shouldPollInbox()) {{
        scheduleInboxPoll(true);
      }}
    }});
  </script>
</body>
</html>"""
