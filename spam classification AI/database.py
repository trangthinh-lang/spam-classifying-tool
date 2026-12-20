"""SQLite database management for the Spam/Ham classification system."""

from __future__ import annotations

import csv
import io
import itertools
import re
import sqlite3
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

# Allow reading large email bodies (e.g., SpamAssassin / TREC multi-part messages)
csv.field_size_limit(50 * 1024 * 1024)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "spam_classifier.db"
DEFAULT_CSV_PATH = BASE_DIR / "dataset.csv"
DEFAULT_DATASETS_DIR = BASE_DIR / "datasets"

LABEL_COLUMNS = ("category", "label", "class", "spam", "type")
MESSAGE_COLUMNS = ("message", "body", "text", "content", "email", "v2")
SUBJECT_COLUMNS = ("subject", "title")
PLACEHOLDER_MESSAGES = {"", "empty", "#error!", "nan", "null", "none"}

MIME_TOKEN_RE = re.compile(
    r'(?i)(?:'
    r'Content-Type:\s*[\w/+.-]+(?:\s*;(?:\s*(?:charset|boundary|name|filename|format|delsp|reply-type|protocol|micalg|type)\s*=\s*"?[^"\r\n;]+"?;?)*)?'
    r'|Content-Transfer-Encoding:\s*(?:7bit|8bit|quoted-printable|base64|binary)\b;?'
    r'|Content-Disposition:\s*(?:inline|attachment)(?:\s*;(?:\s*(?:filename|name|size)\s*=\s*"?[^"\r\n;]+"?;?)*)?'
    r'|Content-ID:\s*<[^>]+>'
    r'|MIME-Version:\s*[\d.]+'
    r')'
)
MIME_BOUNDARY_RE = re.compile(r"(?:^|\s)-{4,}=?[A-Za-z0-9_.:\-]{6,}(?:--)?(?=\s|$)")
BASE64_BLOB_RE = re.compile(r"\b[A-Za-z0-9+/=]{48,}\b")
QP_SOFT_BREAK_RE = re.compile(r"=\r?\n")


@contextmanager
def get_connection(db_path: Path | str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Create tables and apply safe schema migrations if needed."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL CHECK(category IN ('spam', 'ham')),
                message TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'dataset',
                dataset_name TEXT NOT NULL DEFAULT 'vietnamese_dataset',
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
            )
            """
        )

        # Safe migration for existing databases created before dataset_name existed
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(emails)").fetchall()
        }
        if "dataset_name" not in cols:
            conn.execute(
                "ALTER TABLE emails ADD COLUMN dataset_name TEXT NOT NULL DEFAULT 'vietnamese_dataset'"
            )
            conn.execute(
                "UPDATE emails SET dataset_name = 'user_feedback' WHERE source = 'user_feedback'"
            )

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_emails_category ON emails(category)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_emails_source ON emails(source)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_emails_dataset_name ON emails(dataset_name)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS check_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                predicted_category TEXT NOT NULL CHECK(predicted_category IN ('spam', 'ham')),
                confidence REAL NOT NULL,
                actual_category TEXT CHECK(actual_category IN ('spam', 'ham')),
                is_correct INTEGER,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
            )
            """
        )


def _normalize_label(raw: str | None) -> str | None:
    if raw is None:
        return None
    val = raw.strip().lower()
    if val in ("spam", "1", "true", "yes"):
        return "spam"
    if val in ("ham", "0", "false", "no", "not spam", "non-spam"):
        return "ham"
    return None


def _detect_columns(
    fieldnames: list[str] | None,
) -> tuple[str | None, str | None, str | None]:
    if not fieldnames:
        return None, None, None
    lower_map = {name.strip().lower(): name for name in fieldnames if name is not None}

    label_col = next((lower_map[c] for c in LABEL_COLUMNS if c in lower_map), None)
    msg_col = next((lower_map[c] for c in MESSAGE_COLUMNS if c in lower_map), None)
    subj_col = next((lower_map[c] for c in SUBJECT_COLUMNS if c in lower_map), None)
    return label_col, msg_col, subj_col


def _clean_email_record(subject: str, body: str, max_chars: int = 5000) -> str:
    """Clean raw MIME headers/boundaries/base64 blobs and combine optional subject + body."""
    subj = (subject or "").strip()
    raw_body = (body or "").strip()
    if raw_body.lower() in PLACEHOLDER_MESSAGES:
        raw_body = ""
    if subj.lower() in PLACEHOLDER_MESSAGES:
        subj = ""

    # Only run MIME/base64 stripping when present or email is very long (preserves short SMS/VN text verbatim)
    if raw_body and (
        len(raw_body) > max_chars
        or "content-" in raw_body[:1000].lower()
        or "boundary=" in raw_body[:1000].lower()
        or "=\n" in raw_body[:2000]
        or "=\r\n" in raw_body[:2000]
    ):
        text = raw_body[:25000]
        text = QP_SOFT_BREAK_RE.sub("", text)
        text = MIME_TOKEN_RE.sub(" ", text)
        text = MIME_BOUNDARY_RE.sub(" ", text)
        text = BASE64_BLOB_RE.sub(" ", text)
        text = re.sub(r"[ \t]{2,}", " ", text)
        text = re.sub(r"\n\s*\n+", "\n", text).strip()
    else:
        text = raw_body

    if subj and text:
        if text.lower().startswith(subj.lower()):
            combined = text
        else:
            combined = f"{subj}\n{text}"
    elif subj:
        combined = subj
    else:
        combined = text
    return combined[:max_chars].strip()


def _parse_csv_stream(text_stream: io.TextIOBase) -> tuple[list[tuple[str, str]], int]:
    """Stream-parse (category, message) pairs from CSV or headerless TSV (label\\tmessage)."""
    first_line = text_stream.readline()
    if not first_line:
        return [], 0

    # Support headerless TSV files like UCI SMSSpamCollection ("ham\\tmessage...")
    if "\t" in first_line:
        parts = first_line.split("\t", 1)
        if _normalize_label(parts[0]) is not None:
            valid_rows: list[tuple[str, str]] = []
            skipped = 0
            for ln in itertools.chain([first_line], text_stream):
                ln = ln.rstrip("\r\n")
                if not ln.strip():
                    continue
                cols = ln.split("\t", 1)
                if len(cols) != 2:
                    skipped += 1
                    continue
                category = _normalize_label(cols[0])
                message = cols[1].strip()
                if not category or message.lower() in PLACEHOLDER_MESSAGES:
                    skipped += 1
                    continue
                valid_rows.append((category, message))
            return valid_rows, skipped

    reader = csv.DictReader(itertools.chain([first_line], text_stream))
    label_col, msg_col, subj_col = _detect_columns(reader.fieldnames)
    if not label_col or not msg_col:
        raise ValueError(
            f"Không nhận diện được cột nhãn/nội dung trong CSV (các cột tìm thấy: {reader.fieldnames})."
        )

    valid_rows = []
    skipped = 0
    for row in reader:
        category = _normalize_label(row.get(label_col))
        if not category:
            skipped += 1
            continue
        raw_msg = row.get(msg_col) or ""
        raw_subj = (row.get(subj_col) or "") if subj_col else ""
        if subj_col:
            message = _clean_email_record(raw_subj, raw_msg)
        else:
            message = raw_msg.strip()
        if not message or message.lower() in PLACEHOLDER_MESSAGES:
            skipped += 1
            continue
        valid_rows.append((category, message))
    return valid_rows, skipped


def import_dataset(
    file_path: Path | str,
    db_path: Path | str = DEFAULT_DB_PATH,
    dataset_name: str | None = None,
    deduplicate: bool = True,
) -> dict[str, int]:
    """Import labeled emails from a .csv or .zip (containing CSVs) into SQLite."""
    init_db(db_path)
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Không tìm thấy file dataset: {path}")

    ds_name = dataset_name or path.stem
    parsed_rows: list[tuple[str, str]] = []
    skipped_invalid = 0

    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path, "r") as zf:
            csv_members = [n for n in zf.namelist() if n.lower().endswith(".csv")]
            if not csv_members:
                raise ValueError(f"File ZIP không chứa file .csv nào: {path}")
            for member in csv_members:
                with zf.open(member, "r") as raw_fh:
                    text = raw_fh.read().decode("utf-8-sig", errors="replace")
                    rows, sk = _parse_csv_stream(io.StringIO(text))
                    parsed_rows.extend(rows)
                    skipped_invalid += sk
    else:
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            rows, sk = _parse_csv_stream(fh)
            parsed_rows.extend(rows)
            skipped_invalid += sk

    with get_connection(db_path) as conn:
        existing_keys: set[tuple[str, str]] = set()
        if deduplicate:
            for row in conn.execute("SELECT category, message FROM emails").fetchall():
                existing_keys.add((row["category"], row["message"]))

        to_insert: list[tuple[str, str, str, str]] = []
        skipped_dup = 0
        for category, message in parsed_rows:
            key = (category, message)
            if deduplicate and key in existing_keys:
                skipped_dup += 1
                continue
            existing_keys.add(key)
            to_insert.append((category, message, "dataset", ds_name))

        if to_insert:
            conn.executemany(
                "INSERT INTO emails (category, message, source, dataset_name) VALUES (?, ?, ?, ?)",
                to_insert,
            )

    return {
        "inserted": len(to_insert),
        "skipped_duplicate": skipped_dup,
        "skipped_invalid": skipped_invalid,
        "total_read": len(parsed_rows) + skipped_invalid,
    }


def seed_from_csv(
    db_path: Path | str = DEFAULT_DB_PATH,
    csv_path: Path | str = DEFAULT_CSV_PATH,
    force: bool = False,
) -> int:
    """Seed initial Vietnamese dataset and any extra datasets in datasets/ folder."""
    init_db(db_path)

    if force:
        with get_connection(db_path) as conn:
            conn.execute("DELETE FROM emails WHERE source = 'dataset'")

    total_inserted = 0

    # 1. Seed primary dataset.csv (Vietnamese)
    primary = Path(csv_path)
    if primary.exists():
        res = import_dataset(
            primary,
            db_path=db_path,
            dataset_name="vietnamese_dataset",
            deduplicate=True,
        )
        total_inserted += res["inserted"]

    # 2. Seed any additional datasets inside datasets/ directory
    datasets_dir = primary.parent / "datasets"
    if datasets_dir.exists() and datasets_dir.is_dir():
        for extra_file in sorted(datasets_dir.iterdir()):
            if extra_file.is_file() and extra_file.suffix.lower() in (".csv", ".zip"):
                res = import_dataset(
                    extra_file,
                    db_path=db_path,
                    dataset_name=extra_file.stem,
                    deduplicate=True,
                )
                total_inserted += res["inserted"]

    return total_inserted


def get_all_emails(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Fetch all labeled emails from SQLite."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, category, message, source, dataset_name, created_at
            FROM emails
            ORDER BY id ASC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def add_email(
    category: str,
    message: str,
    source: str = "user_feedback",
    dataset_name: str | None = None,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    """Insert a newly labeled email into SQLite and return its ID."""
    normalized_cat = _normalize_label(category)
    if not normalized_cat:
        raise ValueError(
            f"Nhãn không hợp lệ: {category}. Chỉ chấp nhận 'spam' hoặc 'ham'."
        )

    cleaned_msg = message.strip()
    if not cleaned_msg:
        raise ValueError("Nội dung email không được để trống.")

    ds_name = dataset_name or ("user_feedback" if source == "user_feedback" else "custom")
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "INSERT INTO emails (category, message, source, dataset_name) VALUES (?, ?, ?, ?)",
            (normalized_cat, cleaned_msg, source, ds_name),
        )
        return int(cursor.lastrowid)


def log_check(
    message: str,
    predicted_category: str,
    confidence: float,
    actual_category: str | None = None,
    is_correct: bool | None = None,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    """Record a CLI check session and optional user feedback."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO check_history (
                message, predicted_category, confidence, actual_category, is_correct
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                message.strip(),
                predicted_category.strip().lower(),
                float(confidence),
                actual_category.strip().lower() if actual_category else None,
                None if is_correct is None else (1 if is_correct else 0),
            ),
        )
        return int(cursor.lastrowid)


def get_stats(db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Return summary statistics of the database, per-dataset counts, and self-learning history."""
    with get_connection(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM emails").fetchone()[0]
        spam_count = conn.execute(
            "SELECT COUNT(*) FROM emails WHERE category = 'spam'"
        ).fetchone()[0]
        ham_count = conn.execute(
            "SELECT COUNT(*) FROM emails WHERE category = 'ham'"
        ).fetchone()[0]
        dataset_count = conn.execute(
            "SELECT COUNT(*) FROM emails WHERE source = 'dataset'"
        ).fetchone()[0]
        learned_count = conn.execute(
            "SELECT COUNT(*) FROM emails WHERE source = 'user_feedback'"
        ).fetchone()[0]

        by_dataset_rows = conn.execute(
            """
            SELECT dataset_name,
                   COUNT(*) AS total,
                   SUM(CASE WHEN category = 'spam' THEN 1 ELSE 0 END) AS spam,
                   SUM(CASE WHEN category = 'ham' THEN 1 ELSE 0 END) AS ham
            FROM emails
            GROUP BY dataset_name
            ORDER BY total DESC
            """
        ).fetchall()

        checks_total = conn.execute("SELECT COUNT(*) FROM check_history").fetchone()[0]
        feedback_total = conn.execute(
            "SELECT COUNT(*) FROM check_history WHERE is_correct IS NOT NULL"
        ).fetchone()[0]
        feedback_correct = conn.execute(
            "SELECT COUNT(*) FROM check_history WHERE is_correct = 1"
        ).fetchone()[0]

    return {
        "total_emails": total,
        "spam_count": spam_count,
        "ham_count": ham_count,
        "dataset_count": dataset_count,
        "learned_count": learned_count,
        "by_dataset": [dict(r) for r in by_dataset_rows],
        "checks_total": checks_total,
        "feedback_total": feedback_total,
        "feedback_correct": feedback_correct,
        "feedback_accuracy": (
            (feedback_correct / feedback_total) * 100.0 if feedback_total > 0 else None
        ),
    }


def get_recent_history(
    limit: int = 10, db_path: Path | str = DEFAULT_DB_PATH
) -> list[dict[str, Any]]:
    """Return recent check sessions."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, message, predicted_category, confidence, actual_category, is_correct, created_at
            FROM check_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


if __name__ == "__main__":
    inserted = seed_from_csv()
    stats = get_stats()
    print(f"Database ready at: {DEFAULT_DB_PATH}")
    print(f"Newly added rows : {inserted}")
    print(f"Total emails     : {stats['total_emails']} (spam={stats['spam_count']}, ham={stats['ham_count']})")
    for ds in stats["by_dataset"]:
        print(f"  - {ds['dataset_name']}: {ds['total']} (spam={ds['spam']}, ham={ds['ham']})")
