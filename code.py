"""CLI entrypoint cho Spam Guard (phân loại SPAM, quản lý Blacklist & chạy web server).

Cách chạy:
  python code.py serve --port 4102          # Khởi động web microservice (/ui, /health, /v1/execute)
  python code.py train                      # Tải dữ liệu (có cache) và huấn luyện mô hình
  python code.py demo                       # Chạy thử phân loại hàng loạt tin nhắn mẫu
  python code.py check --sender ... --subject ... --body ...
  python code.py blacklist list             # Xem danh sách đen hiện tại
  python code.py interactive                # Chế độ tương tác nhập tin nhắn trực tiếp
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from core import (
    BLACKLIST_JSON,
    BLACKLIST_TXT,
    BlacklistEntry,
    BlacklistManager,
    ClassificationResult,
    DEMO_SAMPLES,
    ParsedEmail,
    SpamClassifier,
    extract_messages_from_paths,
    parse_email_files,
)
from service.config import HOST, PORT


def _print_result(res: ClassificationResult) -> None:
    label = "SPAM (ĐÃ ĐƯA VÀO BLACKLIST)" if res.is_spam else "AN TOÀN (HAM)"
    print("-" * 68)
    print(f"Người gửi  : {res.sender} (domain: {res.domain or 'N/A'})")
    print(f"Kết quả    : {label}")
    print(
        f"Điểm rủi ro: {res.risk_score:.2%} "
        f"(ML tên miền: {res.domain_ml_score:.2%} | ML nội dung: {res.content_ml_score:.2%})"
    )
    print("Lý do      :")
    for reason in res.reasons:
        print(f"  - {reason}")
    if res.is_spam:
        bl_info = []
        if res.blacklisted_email:
            bl_info.append(f"email '{res.sender}'")
        if res.blacklisted_domain:
            bl_info.append(f"domain '{res.domain}'")
        if bl_info:
            print(
                f"Blacklist  : Đã ghi nhận {', '.join(bl_info)} vào {BLACKLIST_JSON.name}"
            )


def run_demo(clf: SpamClassifier) -> None:
    clf.ensure_ready()
    print("=== CHẠY THỬ PHÂN LOẠI TIN NHẮN SPAM & TỰ ĐỘNG BLACKLIST ===")
    for item in DEMO_SAMPLES:
        res = clf.classify(
            sender=item["sender"],
            subject=item["subject"],
            body=item["body"],
            auto_blacklist=True,
        )
        _print_result(res)
    print("-" * 68)
    print(
        f"Tổng blacklist hiện tại: {len(clf.blacklist.emails)} email, "
        f"{len(clf.blacklist.domains)} tên miền -> {BLACKLIST_TXT}"
    )


def run_interactive(clf: SpamClassifier) -> None:
    clf.ensure_ready()
    print("=== CHƯƠNG TRÌNH PHÂN LOẠI TIN NHẮN SPAM & BLACKLIST ===")
    print(
        f"Đã sẵn sàng! Blacklist hiện có {len(clf.blacklist.emails)} email và "
        f"{len(clf.blacklist.domains)} tên miền."
    )
    while True:
        print("\nChọn chức năng:")
        print("  1. Kiểm tra tin nhắn (tự động đưa vào blacklist nếu là SPAM)")
        print("  2. Xem danh sách Blacklist (20 mục mới nhất)")
        print("  3. Xóa email/domain khỏi Blacklist")
        print("  4. Huấn luyện lại mô hình từ thư mục spam classification AI (SQLite)")
        print("  0. Thoát")
        choice = input("Nhập lựa chọn: ").strip()
        if choice == "0":
            break
        if choice == "1":
            sender = input("Email người gửi: ").strip()
            subject = input("Tiêu đề (có thể bỏ trống): ").strip()
            body = input("Nội dung tin nhắn: ").strip()
            res = clf.classify(
                sender=sender, subject=subject, body=body, auto_blacklist=True
            )
            _print_result(res)
        elif choice == "2":
            entries = sorted(
                list(clf.blacklist.emails.values())
                + list(clf.blacklist.domains.values()),
                key=lambda e: e.added_at,
                reverse=True,
            )
            print(
                f"\nTổng cộng {len(entries)} mục trong blacklist "
                f"(hiển thị tối đa 20 mục mới nhất):"
            )
            for item in entries[:20]:
                print(
                    f"  [{item.kind:6s}] {item.value} | score={item.score:.2f} | {item.reason}"
                )
        elif choice == "3":
            val = input("Nhập email hoặc domain cần gỡ: ").strip()
            if clf.blacklist.remove(val):
                print(f"Đã gỡ '{val}' khỏi blacklist.")
            else:
                print(f"Không tìm thấy '{val}' trong blacklist.")
        elif choice == "4":
            metrics = clf.train(refresh_data=True)
            print(json.dumps(metrics, ensure_ascii=False, indent=2))
        else:
            print("Lựa chọn không hợp lệ.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Phân loại tin nhắn SPAM và tự động đưa vào Blacklist."
    )
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", help="Khởi động VietOps HTTP microservice")
    p_serve.add_argument("--host", default=HOST, help=f"Địa chỉ bind (mặc định {HOST})")
    p_serve.add_argument(
        "--port", type=int, default=PORT, help=f"Cổng lắng nghe (mặc định {PORT})"
    )

    p_train = sub.add_parser(
        "train", help="Huấn luyện lại mô hình từ thư mục spam classification AI (SQLite)"
    )
    p_train.add_argument(
        "--refresh", action="store_true", help="Tải mới lại dữ liệu từ GitHub"
    )

    p_check = sub.add_parser("check", help="Phân loại 1 tin nhắn")
    p_check.add_argument("--sender", required=True, help="Email người gửi")
    p_check.add_argument("--subject", default="", help="Tiêu đề tin nhắn")
    p_check.add_argument("--body", default="", help="Nội dung tin nhắn")
    p_check.add_argument(
        "--no-blacklist",
        action="store_true",
        help="Chỉ kiểm tra, không ghi blacklist",
    )
    p_check.add_argument("--json", action="store_true", help="Xuất kết quả dạng JSON")

    p_parse_eml = sub.add_parser(
        "parse-eml", help="Trích xuất email từ file .eml/.mbox hoặc thư mục chứa .eml"
    )
    p_parse_eml.add_argument(
        "paths", nargs="+", type=Path, help="Đường dẫn file .eml/.mbox hoặc thư mục"
    )
    p_parse_eml.add_argument("--json", action="store_true", help="Xuất kết quả dạng JSON")

    p_check_eml = sub.add_parser(
        "check-eml", help="Trích xuất và phân loại SPAM từ file .eml/.mbox hoặc thư mục"
    )
    p_check_eml.add_argument(
        "paths", nargs="+", type=Path, help="Đường dẫn file .eml/.mbox hoặc thư mục"
    )
    p_check_eml.add_argument(
        "--no-blacklist",
        action="store_true",
        help="Chỉ kiểm tra, không ghi blacklist",
    )
    p_check_eml.add_argument("--json", action="store_true", help="Xuất kết quả dạng JSON")

    p_check_file = sub.add_parser(
        "check-file",
        help="Quét SPAM trong mọi file tải lên (.eml, .mbox, .csv, .xlsx, .docx, .json, .txt, .html, .zip)",
    )
    p_check_file.add_argument(
        "paths", nargs="+", type=Path, help="Đường dẫn file hoặc thư mục cần quét"
    )
    p_check_file.add_argument(
        "--no-blacklist",
        action="store_true",
        help="Chỉ kiểm tra, không ghi blacklist",
    )
    p_check_file.add_argument("--json", action="store_true", help="Xuất kết quả dạng JSON")

    sub.add_parser("demo", help="Chạy thử với bộ tin nhắn mẫu Việt - Anh")
    sub.add_parser("interactive", help="Chế độ nhập liệu tương tác")

    p_bl = sub.add_parser("blacklist", help="Quản lý danh sách đen")
    p_bl.add_argument("action", choices=["list", "add", "remove"])
    p_bl.add_argument(
        "value", nargs="?", help="Email hoặc domain khi dùng add/remove"
    )
    p_bl.add_argument("--limit", type=int, default=30, help="Số mục tối đa khi list")

    args = parser.parse_args(argv)

    if args.command == "serve":
        from server import run_server

        run_server(host=args.host, port=args.port)
        return 0

    clf = SpamClassifier()

    if args.command == "train":
        metrics = clf.train(refresh_data=args.refresh)
        print("\n=== KẾT QUẢ HUẤN LUYỆN ===")
        print(json.dumps(metrics, ensure_ascii=False, indent=2))
        return 0

    if args.command == "check":
        res = clf.classify(
            sender=args.sender,
            subject=args.subject,
            body=args.body,
            auto_blacklist=not args.no_blacklist,
        )
        if args.json:
            print(json.dumps(asdict(res), ensure_ascii=False, indent=2))
        else:
            _print_result(res)
        return 0

    if args.command == "parse-eml":
        parsed_emails = parse_email_files(args.paths)
        if args.json:
            print(
                json.dumps(
                    [asdict(em) for em in parsed_emails],
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            for idx, em in enumerate(parsed_emails, start=1):
                print("=" * 68)
                print(f"[{idx}] File      : {em.filename or 'N/A'}")
                print(f"    From      : {em.sender_raw or em.sender}")
                print(f"    Email     : {em.sender}")
                print(f"    To        : {em.to}")
                print(f"    Date      : {em.date}")
                print(f"    Subject   : {em.subject}")
                if em.auth:
                    auth_str = ", ".join(f"{k.upper()}={v}" for k, v in em.auth.items())
                    print(f"    Auth      : {auth_str}")
                if em.links:
                    print(f"    Links     : {', '.join(em.links[:5])}")
                if em.attachments:
                    print(f"    Đính kèm  : {', '.join(em.attachments)}")
                preview = em.body[:400] + ("..." if len(em.body) > 400 else "")
                print(f"    Nội dung  :\n{preview}")
        return 0

    if args.command in ("check-eml", "check-file"):
        parsed_emails = (
            parse_email_files(args.paths)
            if args.command == "check-eml"
            else extract_messages_from_paths(args.paths)
        )
        outputs = []
        for em in parsed_emails:
            res = clf.classify(
                sender=em.sender,
                subject=em.subject,
                body=em.body,
                auto_blacklist=not args.no_blacklist,
                email_auth=em.auth or None,
                reply_to=em.reply_to,
                attachments=em.attachments or None,
                extra_links=em.links or None,
            )
            outputs.append({"email": asdict(em), "classification": asdict(res)})
            if not args.json:
                print(f"\n[FILE] {em.filename} | Subject: {em.subject}")
                _print_result(res)
        if args.json:
            print(json.dumps(outputs, ensure_ascii=False, indent=2))
        return 0

    if args.command == "demo":
        run_demo(clf)
        return 0

    if args.command == "blacklist":
        clf.ensure_ready()
        if args.action == "list":
            print(
                f"Blacklist: {len(clf.blacklist.emails)} email, "
                f"{len(clf.blacklist.domains)} domain"
            )
            for item in list(clf.blacklist.emails.values())[: args.limit]:
                print(f"  [email ] {item.value} ({item.source})")
            for item in list(clf.blacklist.domains.values())[: args.limit]:
                print(f"  [domain] {item.value} ({item.source})")
        elif args.action == "add":
            if not args.value:
                print("Vui lòng nhập email hoặc domain cần thêm.", file=sys.stderr)
                return 1
            if "@" in args.value:
                clf.blacklist.add_email(args.value, "Manual add", 1.0, "manual")
            else:
                clf.blacklist.add_domain(args.value, "Manual add", 1.0, "manual")
            print(f"Đã thêm '{args.value}' vào blacklist.")
        elif args.action == "remove":
            if not args.value:
                print("Vui lòng nhập email hoặc domain cần xóa.", file=sys.stderr)
                return 1
            ok = clf.blacklist.remove(args.value)
            print(
                f"Đã xóa '{args.value}'." if ok else f"Không tìm thấy '{args.value}'."
            )
        return 0

    run_interactive(clf)
    return 0


__all__ = [
    "BlacklistEntry",
    "BlacklistManager",
    "ClassificationResult",
    "SpamClassifier",
    "main",
    "run_demo",
    "run_interactive",
]


if __name__ == "__main__":
    raise SystemExit(main())
