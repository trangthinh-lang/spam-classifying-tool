"""ML training pipeline modeled after mohd-musheer/email-spam-detector.

Uses Scikit-Learn's ColumnTransformer + TfidfVectorizer + Calibrated LinearSVC Pipeline,
trained directly from the SQLite database (spam_classifier.db) for both Vietnamese and English emails,
and persists the trained model to spam-detector.pkl.
"""

from __future__ import annotations

import html
import json
import re
import time
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from database import DEFAULT_DB_PATH, get_all_emails, seed_from_csv

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "spam-detector.pkl"
META_PATH = BASE_DIR / "model_meta.json"

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
HTML_TAG_RE = re.compile(r"<[^>]{1,200}>")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", re.IGNORECASE)
PHONE_RE = re.compile(
    r"(?:"
    r"\b(?:0\d{2,3}[\s.-]?\d{3}[\s.-]?\d{3,5}|1[89]00[\s.-]?\d{4,6})\b"
    r"|\b0(?:\.\d){8,10}\b"
    r"|\b(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b"
    r"|\b(?:to|no:?|call|txt|text|send|stop)\s+\d{5,6}\b"
    r")",
    re.IGNORECASE,
)
MONEY_RE = re.compile(
    r"(?:"
    r"\d[\d.,]*\s*(?:vn[đd]|v\.n\.đ|triệu|trieu|củ|cu|tr\d*|k\b|pounds?|gbp|usd|dollars?|ppm\b|p/msg|p/min|p/wk)"
    r"|[£$€]\s*\d[\d.,]*"
    r"|\bvài trăm k\b|\bvai tram k\b|\b0đ\b"
    r")",
    re.IGNORECASE,
)
PERCENT_RE = re.compile(r"(?:\d+|k|tr|triệu|trieu|củ|cu)\s*%", re.IGNORECASE)
OBFUSCATED_WORD_RE = re.compile(r"\b(?:[a-zA-ZÀ-ỹ][._\-]){2,}[a-zA-ZÀ-ỹ]\b")
SPACED_WORD_RE = re.compile(r"\b(?:[a-zA-ZÀ-ỹ]\s){3,}[a-zA-ZÀ-ỹ]\b")
REPEAT_CHAR_RE = re.compile(r"(.)\1{2,}", re.UNICODE)
OTP_6_RE = re.compile(r"\b\d{6}\b")
LEET_TRANS = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "0": "o"})


def strip_accents(text: str) -> str:
    text = text.replace("đ", "d").replace("Đ", "D")
    nfd = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")


def clean_text(text: str) -> str:
    """Bilingual (Vietnamese + English) text cleaner preserving key spam signals as tokens."""
    sample = str(text or "")[:8000]
    signals: list[str] = []

    if URL_RE.search(sample):
        signals.append("urltoken")
    if EMAIL_RE.search(sample):
        signals.append("emailtoken")
    if PHONE_RE.search(sample):
        signals.append("phonetoken")
    if MONEY_RE.search(sample):
        signals.append("moneytoken")
    if PERCENT_RE.search(sample):
        signals.append("percenttoken")
    if "!!" in sample:
        signals.append("exclaimtoken")
    if OTP_6_RE.search(sample):
        signals.append("otptoken")

    alpha_chars = [ch for ch in sample[:1500] if ch.isalpha()]
    if len(alpha_chars) >= 12:
        if sum(1 for ch in alpha_chars if ch.isupper()) / len(alpha_chars) >= 0.55:
            signals.append("allcapstoken")

    cleaned = html.unescape(sample)
    cleaned = HTML_TAG_RE.sub(" ", cleaned)
    cleaned = URL_RE.sub(" urltoken ", cleaned)
    cleaned = EMAIL_RE.sub(" emailtoken ", cleaned)
    cleaned = MONEY_RE.sub(" moneytoken ", cleaned)
    cleaned = PERCENT_RE.sub(" percenttoken ", cleaned)
    cleaned = PHONE_RE.sub(" phonetoken ", cleaned)
    cleaned = OBFUSCATED_WORD_RE.sub(
        lambda m: re.sub(r"[._\-]", "", m.group(0)), cleaned
    )
    cleaned = SPACED_WORD_RE.sub(lambda m: m.group(0).replace(" ", ""), cleaned)
    cleaned = strip_accents(cleaned.lower())

    # Normalize stretched chars and mixed leet words (nh4n -> nhan, mi3n -> mien)
    tokens: list[str] = []
    for raw in re.findall(r"[a-z0-9@]+", cleaned):
        if len(raw) > 24:
            continue
        tok = REPEAT_CHAR_RE.sub(r"\1", raw)
        if any("a" <= c <= "z" for c in tok) and any(c in "@4310" for c in tok):
            if not re.fullmatch(r"\d+(?:k|tr\d*|h|p|km|kg|d|s|st|nd|rd|th|am|pm)", tok):
                tok = tok.translate(LEET_TRANS)
        if tok.isdigit():
            continue
        if len(tok) >= 2:
            tokens.append(tok)
            if len(tokens) >= 400:
                break

    if signals:
        tokens.extend(signals)
    return " ".join(tokens)


def build_pipeline() -> Pipeline:
    """Build Scikit-Learn Pipeline using ColumnTransformer + TF-IDF + Calibrated LinearSVC."""
    preprocess = ColumnTransformer(
        transformers=[
            (
                "tfidf",
                TfidfVectorizer(
                    max_features=40000,
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    min_df=2,
                ),
                "email",
            )
        ]
    )

    base_svm = LinearSVC(C=1.0, class_weight="balanced", random_state=43)
    calibrated_svm = CalibratedClassifierCV(base_svm, cv=3, method="sigmoid")

    return Pipeline(
        [
            ("step", preprocess),
            ("model", calibrated_svm),
        ]
    )


def train_and_save_model(
    db_path: Path | str = DEFAULT_DB_PATH,
    model_path: Path | str = MODEL_PATH,
    meta_path: Path | str = META_PATH,
    run_cv: bool = True,
    evaluate: bool = True,
    precomputed_records: list[dict[str, Any]] | None = None,
    precomputed_cleaned: list[str] | None = None,
) -> dict[str, Any]:
    """Train the Scikit-Learn SVM pipeline from SQLite and export spam-detector.pkl."""
    t0 = time.perf_counter()
    if precomputed_records is not None and precomputed_cleaned is not None:
        records = precomputed_records
        cleaned_texts = precomputed_cleaned
    else:
        seed_from_csv(db_path=db_path)
        records = get_all_emails(db_path=db_path)
        cleaned_texts = [clean_text(r["message"]) for r in records]

    if not records:
        raise RuntimeError("Database SQLite đang trống, không thể huấn luyện mô hình.")

    df = pd.DataFrame(
        {
            "email": cleaned_texts,
            "category": [r["category"] for r in records],
            "source": [r.get("source", "dataset") for r in records],
        }
    )
    df["target"] = df["category"].map({"ham": 0, "spam": 1})
    df = df[df["target"].isin([0, 1])].reset_index(drop=True)

    # Give user self-learning feedback higher sample weight so corrections influence the hyperplane
    sample_weights = np.where(df["source"] == "user_feedback", 5.0, 1.0)

    X = df[["email"]]
    y = df["target"].astype(int)

    prev_meta: dict[str, Any] = {}
    if Path(meta_path).exists():
        try:
            prev_meta = json.loads(Path(meta_path).read_text(encoding="utf-8"))
        except Exception:
            prev_meta = {}

    acc = prev_meta.get("accuracy")
    prec = prev_meta.get("precision")
    rec = prev_meta.get("recall")
    f1 = prev_meta.get("f1_score")
    cm = prev_meta.get("confusion_matrix")
    cv_mean = prev_meta.get("cv_accuracy")

    if evaluate:
        # Hold-out 80/20 evaluation (mirroring reference repo)
        X_train, X_test, y_train, y_test, w_train, _ = train_test_split(
            X, y, sample_weights, test_size=0.2, random_state=43, stratify=y
        )
        eval_pipe = build_pipeline()
        eval_pipe.fit(X_train, y_train, model__sample_weight=w_train)
        y_pred = eval_pipe.predict(X_test)

        acc = round(float(accuracy_score(y_test, y_pred) * 100.0), 2)
        prec = round(float(precision_score(y_test, y_pred, zero_division=0) * 100.0), 2)
        rec = round(float(recall_score(y_test, y_pred, zero_division=0) * 100.0), 2)
        f1 = round(float(f1_score(y_test, y_pred, zero_division=0) * 100.0), 2)
        cm = confusion_matrix(y_test, y_pred).tolist()

    if run_cv:
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=43)
        cv_scores = cross_val_score(build_pipeline(), X, y, cv=cv, scoring="accuracy")
        cv_mean = round(float(cv_scores.mean() * 100.0), 2)

    # Fit final production model on 100% of SQLite records
    final_pipe = build_pipeline()
    final_pipe.fit(X, y, model__sample_weight=sample_weights)

    joblib.dump(final_pipe, str(model_path))

    elapsed = round(time.perf_counter() - t0, 2)
    meta = {
        "model_type": "ColumnTransformer(TfidfVectorizer) + Calibrated LinearSVC",
        "trained_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_samples": int(len(df)),
        "spam_samples": int((y == 1).sum()),
        "ham_samples": int((y == 0).sum()),
        "user_feedback_samples": int((df["source"] == "user_feedback").sum()),
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1_score": f1,
        "cv_accuracy": cv_mean,
        "confusion_matrix": cm,
        "train_seconds": elapsed,
    }
    Path(meta_path).write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return meta


if __name__ == "__main__":
    print("Đang huấn luyện mô hình Scikit-Learn (TF-IDF + SVM) từ SQLite...")
    metrics = train_and_save_model(run_cv=True)
    print(f"Hoàn tất trong {metrics['train_seconds']}s -> Đã lưu '{MODEL_PATH.name}'")
    print(
        f"Hold-out 80/20: Accuracy={metrics['accuracy']}% | "
        f"Precision={metrics['precision']}% | Recall={metrics['recall']}% | F1={metrics['f1_score']}%"
    )
    print(f"5-Fold Cross-Val Mean Accuracy: {metrics['cv_accuracy']}%")
    print(f"Confusion Matrix [[TN, FP], [FN, TP]]: {metrics['confusion_matrix']}")
