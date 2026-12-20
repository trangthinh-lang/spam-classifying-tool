"""Interactive CLI for Multilingual (VN + EN) Spam/Ham Email Analysis with SQLite & Self-Learning."""

from __future__ import annotations

import sys
import time
from pathlib import Path

from classifier import PredictionResult, SpamClassifier, evaluate_cross_validation
from database import (
    DEFAULT_CSV_PATH,
    DEFAULT_DB_PATH,
    add_email,
    get_all_emails,
    get_recent_history,
    get_stats,
    import_dataset,
    log_check,
    seed_from_csv,
)


def configure_utf8_console() -> None:
    """Ensure UTF-8 I/O works smoothly on Windows terminals."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except Exception:
                pass


def format_label(category: str) -> str:
    if category == "spam":
        return "SPAM (Thư rác / Quảng cáo / Lừa đảo)"
    return "HAM (Không phải spam / Email bình thường)"


def make_bar(ratio: float, width: int = 24) -> str:
    filled = int(round(max(0.0, min(1.0, ratio)) * width))
    return "[" + ("#" * filled) + ("-" * (width - filled)) + "]"


def truncate_text(text: str, max_len: int = 90) -> str:
    one_line = " ".join(text.splitlines()).strip()
    if len(one_line) <= max_len:
        return one_line
    return one_line[: max_len - 3] + "..."


def print_header(stats: dict, db_path: Path = DEFAULT_DB_PATH) -> None:
    print("=" * 76)
    print("  HỆ THỐNG PHÂN LOẠI EMAIL SPAM / HAM (VN + EN | SQLite + Tự Học)")
    print("=" * 76)
    print(
        f"  Database: {db_path.name} | "
        f"Tổng mẫu: {stats['total_emails']} "
        f"(SPAM: {stats['spam_count']}, HAM: {stats['ham_count']}) | "
        f"Tự học: {stats['learned_count']}"
    )
    print("=" * 76)


def print_analysis_result(message: str, result: PredictionResult) -> None:
    print("\n" + "-" * 76)
    print("  KẾT QUẢ PHÂN TÍCH EMAIL")
    print("-" * 76)
    print(f"  Nội dung  : {truncate_text(message, 120)}")
    print(f"  Kết luận  : {format_label(result.category)}")
    print(f"  Độ tin cậy: {result.confidence * 100:.2f}%")
    if result.matched_feedback_override:
        print("  Ghi chú   : Khớp trực tiếp với mẫu đã được người dùng chỉnh sửa trước đó.")
    print()
    print(f"  Xác suất SPAM : {make_bar(result.spam_prob)} {result.spam_prob * 100:6.2f}%")
    print(f"  Xác suất HAM  : {make_bar(result.ham_prob)} {result.ham_prob * 100:6.2f}%")

    if result.top_spam_features:
        spam_str = ", ".join(
            f"'{f.feature}' (+{f.score:.2f})" for f in result.top_spam_features
        )
        print(f"\n  Dấu hiệu nghi ngờ SPAM : {spam_str}")

    if result.top_ham_features:
        ham_str = ", ".join(
            f"'{f.feature}' ({f.score:.2f})" for f in result.top_ham_features
        )
        print(f"  Dấu hiệu hướng về HAM  : {ham_str}")

    print("\n  So sánh với dữ liệu đã gắn nhãn trong SQLite (Top tương đồng):")
    if not result.similar_emails:
        print("    (Không tìm thấy mẫu tương đồng rõ rệt trong database)")
    else:
        for idx, sim in enumerate(result.similar_emails, start=1):
            src_tag = "tự học" if sim.source == "user_feedback" else sim.dataset_name
            print(
                f"    {idx}. [{sim.category.upper():4s} | {sim.similarity * 100:5.1f}% | #{sim.email_id} - {src_tag}] "
                f"{truncate_text(sim.message, 74)}"
            )
    print("-" * 76)


def read_email_input() -> str:
    print("\nNhập nội dung email cần kiểm tra (nhập '/multi' để nhập nhiều dòng, bỏ trống để hủy):")
    first_line = input("> ").strip()
    if not first_line:
        return ""

    if first_line.lower() == "/multi":
        print("Nhập nhiều dòng (gõ 'END' trên một dòng riêng để kết thúc):")
        lines: list[str] = []
        while True:
            line = input()
            if line.strip() == "END":
                break
            lines.append(line)
        return "\n".join(lines).strip()

    return first_line


def handle_feedback_and_learn(
    message: str,
    result: PredictionResult,
    classifier: SpamClassifier,
    db_path: Path = DEFAULT_DB_PATH,
) -> None:
    """Ask the user whether the prediction was accurate and self-learn into SQLite."""
    while True:
        ans = input(
            "\nPhân tích trên có chính xác không? (y = Đúng / n = Sai / s = Bỏ qua): "
        ).strip().lower()

        if ans in ("y", "yes", "d", "đ", "dung", "đúng", "1"):
            actual_label = result.category
            new_id = add_email(
                actual_label, message, source="user_feedback", db_path=db_path
            )
            log_check(
                message=message,
                predicted_category=result.category,
                confidence=result.confidence,
                actual_category=actual_label,
                is_correct=True,
                db_path=db_path,
            )
            classifier.learn_incremental(
                {
                    "id": new_id,
                    "category": actual_label,
                    "message": message,
                    "source": "user_feedback",
                    "dataset_name": "user_feedback",
                }
            )
            print(
                f"[Tự học] Đã xác nhận ĐÚNG -> Lưu mẫu #{new_id} với nhãn "
                f"'{actual_label.upper()}' vào SQLite và cập nhật mô hình!"
            )
            return

        if ans in ("n", "no", "k", "khong", "không", "sai", "0"):
            suggested = "ham" if result.category == "spam" else "spam"
            while True:
                corr = input(
                    f"Nhãn đúng của email này là gì? (Enter để chọn '{suggested}', hoặc nhập spam/ham): "
                ).strip().lower()
                if not corr:
                    actual_label = suggested
                    break
                if corr in ("spam", "ham"):
                    actual_label = corr
                    break
                print("Vui lòng chỉ nhập 'spam' hoặc 'ham'.")

            new_id = add_email(
                actual_label, message, source="user_feedback", db_path=db_path
            )
            log_check(
                message=message,
                predicted_category=result.category,
                confidence=result.confidence,
                actual_category=actual_label,
                is_correct=False,
                db_path=db_path,
            )
            classifier.learn_incremental(
                {
                    "id": new_id,
                    "category": actual_label,
                    "message": message,
                    "source": "user_feedback",
                    "dataset_name": "user_feedback",
                }
            )
            print(
                f"[Tự học] Đã ghi nhận phản hồi -> Lưu mẫu #{new_id} với nhãn đúng "
                f"'{actual_label.upper()}' vào SQLite và tự học lại mô hình!"
            )
            return

        if ans in ("s", "skip", "bo qua", "bỏ qua"):
            log_check(
                message=message,
                predicted_category=result.category,
                confidence=result.confidence,
                actual_category=None,
                is_correct=None,
                db_path=db_path,
            )
            print("[Bỏ qua] Không thêm mẫu này vào dữ liệu huấn luyện.")
            return

        print("Lựa chọn không hợp lệ. Vui lòng nhập y, n hoặc s.")


def show_stats(db_path: Path = DEFAULT_DB_PATH) -> None:
    stats = get_stats(db_path)
    print("\n" + "-" * 76)
    print("  THỐNG KÊ DATABASE SQLITE & TỰ HỌC")
    print("-" * 76)
    print(f"  File SQLite           : {db_path}")
    print(f"  Tổng số email đã lưu  : {stats['total_emails']}")
    print(f"    - Từ các dataset    : {stats['dataset_count']}")
    print(f"    - Từ tự học (user)  : {stats['learned_count']}")
    print(f"    - Nhãn SPAM         : {stats['spam_count']}")
    print(f"    - Nhãn HAM          : {stats['ham_count']}")
    if stats.get("by_dataset"):
        print("  Chi tiết theo nguồn:")
        for ds in stats["by_dataset"]:
            print(
                f"    * {ds['dataset_name']:<24s}: {ds['total']:5d} mẫu "
                f"(SPAM: {ds['spam']:4d}, HAM: {ds['ham']:4d})"
            )
    print(f"  Tổng phiên kiểm tra   : {stats['checks_total']}")
    if stats["feedback_total"] > 0:
        print(
            f"  Độ chính xác phản hồi : {stats['feedback_correct']}/{stats['feedback_total']} "
            f"({stats['feedback_accuracy']:.2f}%)"
        )
    else:
        print("  Độ chính xác phản hồi : Chưa có phản hồi từ người dùng")
    print("-" * 76)


def show_history(db_path: Path = DEFAULT_DB_PATH) -> None:
    rows = get_recent_history(limit=10, db_path=db_path)
    print("\n" + "-" * 76)
    print("  LỊCH SỬ 10 PHIÊN KIỂM TRA GẦN NHẤT")
    print("-" * 76)
    if not rows:
        print("  (Chưa có lịch sử kiểm tra nào)")
    else:
        for row in rows:
            status = (
                "ĐÚNG"
                if row["is_correct"] == 1
                else ("SAI" if row["is_correct"] == 0 else "BỎ QUA")
            )
            actual = row["actual_category"].upper() if row["actual_category"] else "-"
            print(
                f"  #{row['id']} [{row['created_at']}] "
                f"Dự đoán: {row['predicted_category'].upper()} ({row['confidence']*100:.1f}%) | "
                f"Thực tế: {actual} ({status})"
            )
            print(f"     Nội dung: {truncate_text(row['message'], 85)}")
    print("-" * 76)


def show_evaluation(db_path: Path = DEFAULT_DB_PATH) -> None:
    emails = get_all_emails(db_path)
    print(f"\nĐang chạy kiểm thử chéo 5-fold trên {len(emails)} mẫu trong SQLite...")
    t0 = time.perf_counter()
    metrics = evaluate_cross_validation(emails, k=5)
    elapsed = time.perf_counter() - t0
    print("-" * 76)
    print(
        f"  KẾT QUẢ ĐÁNH GIÁ {metrics['folds']}-FOLD CROSS-VALIDATION "
        f"({metrics['total']} mẫu | {elapsed:.2f}s)"
    )
    print("-" * 76)
    print(f"  Accuracy  : {metrics['accuracy']:.2f}%")
    print(f"  Precision : {metrics['precision']:.2f}%")
    print(f"  Recall    : {metrics['recall']:.2f}%")
    print(f"  F1-Score  : {metrics['f1']:.2f}%")
    print(
        f"  Confusion : TP={metrics['tp']} | FP={metrics['fp']} | "
        f"TN={metrics['tn']} | FN={metrics['fn']}"
    )
    if metrics.get("per_dataset"):
        print("  Độ chính xác theo từng tập dữ liệu:")
        for ds_name, info in metrics["per_dataset"].items():
            print(
                f"    * {ds_name:<24s}: {info['accuracy']:6.2f}% "
                f"({info['correct']}/{info['total']})"
            )
    print("-" * 76)


def handle_import_dataset(classifier: SpamClassifier, db_path: Path = DEFAULT_DB_PATH) -> None:
    path_str = input("\nNhập đường dẫn file .csv hoặc .zip cần thêm vào SQLite (bỏ trống để hủy): ").strip()
    if not path_str:
        print("Đã hủy.")
        return
    path_str = path_str.strip('"').strip("'")
    try:
        res = import_dataset(path_str, db_path=db_path, deduplicate=True)
        print(
            f"[Import] Đọc {res['total_read']} dòng -> Thêm mới: {res['inserted']} | "
            f"Trùng lặp bỏ qua: {res['skipped_duplicate']} | Không hợp lệ/trống: {res['skipped_invalid']}"
        )
        if res["inserted"] > 0:
            print("Đang huấn luyện lại mô hình với dữ liệu mới...")
            classifier.train(get_all_emails(db_path))
            print("Đã cập nhật mô hình thành công!")
    except Exception as exc:
        print(f"[Lỗi import] {exc}")


def run_cli(db_path: Path = DEFAULT_DB_PATH, csv_path: Path = DEFAULT_CSV_PATH) -> None:
    configure_utf8_console()

    seeded = seed_from_csv(db_path=db_path, csv_path=csv_path)
    if seeded > 0:
        print(f"[Khởi tạo] Đã nạp thêm {seeded} email từ bộ dataset vào SQLite '{db_path.name}'.")

    t0 = time.perf_counter()
    classifier = SpamClassifier()
    classifier.train(get_all_emails(db_path))
    load_sec = time.perf_counter() - t0

    print_header(get_stats(db_path), db_path)
    print(f"  (Đã nạp & huấn luyện mô hình trong {load_sec:.2f}s)")

    while True:
        print("\nChọn chức năng:")
        print("  [1] Phân tích email mới (và tự học)")
        print("  [2] Xem thống kê database & tự học")
        print("  [3] Xem lịch sử phân tích gần đây")
        print("  [4] Đánh giá độ chính xác mô hình (5-fold CV)")
        print("  [5] Import thêm dataset (.csv / .zip) vào SQLite")
        print("  [0] Thoát")

        try:
            choice = input("Lựa chọn của bạn [1]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nTạm biệt!")
            break

        if choice == "" or choice == "1":
            try:
                message = read_email_input()
            except (EOFError, KeyboardInterrupt):
                print("\nĐã hủy.")
                continue

            if not message:
                print("Đã hủy (nội dung trống).")
                continue

            if len(message) <= 10:
                print("mail is not valid")
                continue

            result = classifier.predict(message)
            print_analysis_result(message, result)

            try:
                handle_feedback_and_learn(message, result, classifier, db_path=db_path)
            except (EOFError, KeyboardInterrupt):
                print("\nĐã bỏ qua bước phản hồi.")

        elif choice == "2":
            show_stats(db_path)
        elif choice == "3":
            show_history(db_path)
        elif choice == "4":
            show_evaluation(db_path)
        elif choice == "5":
            handle_import_dataset(classifier, db_path=db_path)
        elif choice == "0" or choice.lower() in ("q", "quit", "exit"):
            print("Tạm biệt!")
            break
        else:
            print("Lựa chọn không hợp lệ, vui lòng chọn 0-5.")


if __name__ == "__main__":
    run_cli()
