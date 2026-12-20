"""FastAPI backend for Email Spam Detector (modeled after mohd-musheer/email-spam-detector).

Combines:
- Scikit-Learn ColumnTransformer + TfidfVectorizer + Calibrated LinearSVC pipeline (spam-detector.pkl)
- SQLite labeled email database (spam_classifier.db) with bilingual VN + EN datasets
- Fast TF-IDF cosine similarity lookup against labeled SQLite records
- Real-time self-learning via POST /feedback
- Modern Web UI served at GET /
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Literal

import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from sklearn.metrics.pairwise import linear_kernel

from database import (
    DEFAULT_DB_PATH,
    add_email,
    get_all_emails,
    get_recent_history,
    get_stats,
    init_db,
    log_check,
    seed_from_csv,
)
from train_model import META_PATH, MODEL_PATH, clean_text, strip_accents, train_and_save_model

BASE_DIR = Path(__file__).resolve().parent
INDEX_HTML_PATH = BASE_DIR / "index.html"

SIGNAL_LABELS = {
    "urltoken": "[Link URL]",
    "emailtoken": "[Email liên hệ]",
    "phonetoken": "[Số điện thoại / Đầu số]",
    "moneytoken": "[Số tiền / Giải thưởng]",
    "percenttoken": "[Phần trăm giảm giá %]",
    "exclaimtoken": "[Nhiều dấu chấm than !!!]",
    "otptoken": "[Mã 6 số OTP]",
    "allcapstoken": "[Viết hoa nhiều]",
}


def _exact_key(text: str) -> str:
    return " ".join(strip_accents(text.strip().lower()).split())


class DataCheck(BaseModel):
    email: str = Field(
        ...,
        min_length=1,
        description="Nội dung email cần phân tích",
        examples=["Congratulations! You won a free iPhone, click the link to claim now!"],
    )


class FeedbackRequest(BaseModel):
    email: str = Field(..., min_length=1, description="Nội dung email đã kiểm tra")
    predicted_category: Literal["spam", "ham"] = Field(
        ..., description="Nhãn mô hình đã dự đoán"
    )
    actual_category: Literal["spam", "ham"] = Field(
        ..., description="Nhãn đúng do người dùng xác nhận"
    )
    confidence: float = Field(0.0, ge=0.0, le=100.0, description="Độ tin cậy (%) khi dự đoán")


class ModelState:
    """Thread-safe container for the loaded sklearn Pipeline and SQLite TF-IDF similarity matrix."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH, model_path: Path = MODEL_PATH) -> None:
        self.db_path = db_path
        self.model_path = model_path
        self.meta_path = META_PATH
        self._lock = threading.RLock()

        self.pipeline: Any = None
        self.meta: dict[str, Any] = {}
        self.records: list[dict[str, Any]] = []
        self.cleaned_corpus: list[str] = []
        self.tfidf_matrix: Any = None
        self.feature_names: np.ndarray | None = None
        self.svm_coefs: np.ndarray | None = None
        self.feedback_exact_map: dict[str, str] = {}

    def load_or_train(self) -> None:
        with self._lock:
            init_db(self.db_path)
            seed_from_csv(db_path=self.db_path)
            if not self.model_path.exists():
                self.meta = train_and_save_model(
                    db_path=self.db_path,
                    model_path=self.model_path,
                    meta_path=self.meta_path,
                    run_cv=False,
                )
            self._reload_locked()

    def _reload_locked(self, refresh_records: bool = True) -> None:
        self.pipeline = joblib.load(str(self.model_path))
        if self.meta_path.exists():
            try:
                self.meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
            except Exception:
                self.meta = {}

        if refresh_records or not self.records:
            self.records = get_all_emails(self.db_path)
            self.cleaned_corpus = [clean_text(r["message"]) for r in self.records]

        self.feedback_exact_map = {
            _exact_key(r["message"]): r["category"]
            for r in self.records
            if r.get("source") == "user_feedback"
        }

        # Reuse the pipeline's fitted TfidfVectorizer for sub-5ms similarity search & feature explainability
        tfidf = self.pipeline.named_steps["step"].named_transformers_["tfidf"]
        self.tfidf_matrix = tfidf.transform(self.cleaned_corpus)
        self.feature_names = tfidf.get_feature_names_out()

        # Average linear SVM weights across calibration folds for exact keyword explainability
        cal_clf = self.pipeline.named_steps["model"]
        coefs = [
            est.estimator.coef_.ravel()
            for est in getattr(cal_clf, "calibrated_classifiers_", [])
            if hasattr(est.estimator, "coef_")
        ]
        self.svm_coefs = np.mean(coefs, axis=0) if coefs else None

    def append_and_retrain(self, new_record: dict[str, Any]) -> dict[str, Any]:
        """Append 1 newly learned email to the cached corpus and retrain SVM quickly."""
        with self._lock:
            self.records.append(new_record)
            self.cleaned_corpus.append(clean_text(new_record["message"]))
            self.meta = train_and_save_model(
                db_path=self.db_path,
                model_path=self.model_path,
                meta_path=self.meta_path,
                run_cv=False,
                evaluate=False,
                precomputed_records=self.records,
                precomputed_cleaned=self.cleaned_corpus,
            )
            self._reload_locked(refresh_records=False)
            return self.meta

    def retrain(self, run_cv: bool = False, evaluate: bool = True) -> dict[str, Any]:
        with self._lock:
            self.records = get_all_emails(self.db_path)
            self.cleaned_corpus = [clean_text(r["message"]) for r in self.records]
            self.meta = train_and_save_model(
                db_path=self.db_path,
                model_path=self.model_path,
                meta_path=self.meta_path,
                run_cv=run_cv,
                evaluate=evaluate,
                precomputed_records=self.records,
                precomputed_cleaned=self.cleaned_corpus,
            )
            self._reload_locked(refresh_records=False)
            return self.meta

    def predict_email(self, email_text: str, top_k_similar: int = 3) -> dict[str, Any]:
        with self._lock:
            if self.pipeline is None:
                self.load_or_train()

            cleaned = clean_text(email_text)
            df_in = pd.DataFrame({"email": [cleaned]})

            pred_int = int(self.pipeline.predict(df_in)[0])
            probs = self.pipeline.predict_proba(df_in)[0]
            ham_prob = float(probs[0])
            spam_prob = float(probs[1])
            category = "spam" if pred_int == 1 else "ham"
            matched_feedback_override = False

            # Honor explicit user feedback on identical message immediately
            key = _exact_key(email_text)
            if key in self.feedback_exact_map:
                fb_cat = self.feedback_exact_map[key]
                if fb_cat != category:
                    category = fb_cat
                    matched_feedback_override = True
                    if fb_cat == "spam":
                        spam_prob = max(spam_prob, 0.88)
                        ham_prob = 1.0 - spam_prob
                    else:
                        ham_prob = max(ham_prob, 0.88)
                        spam_prob = 1.0 - ham_prob

            confidence = max(spam_prob, ham_prob)
            output_message = "SPAM Message" if category == "spam" else "Not Spam Message"

            # Explainability: top contributing TF-IDF * SVM weight features
            tfidf = self.pipeline.named_steps["step"].named_transformers_["tfidf"]
            q_vec = tfidf.transform([cleaned])

            top_spam_signals: list[dict[str, Any]] = []
            top_ham_signals: list[dict[str, Any]] = []
            if self.svm_coefs is not None and self.feature_names is not None:
                nz_indices = q_vec.indices
                nz_values = q_vec.data
                scored_feats = [
                    (
                        SIGNAL_LABELS.get(str(self.feature_names[idx]), str(self.feature_names[idx])),
                        float(val * self.svm_coefs[idx]),
                    )
                    for idx, val in zip(nz_indices, nz_values)
                ]
                spam_feats = sorted(
                    [(f, s) for f, s in scored_feats if s > 0.05],
                    key=lambda x: x[1],
                    reverse=True,
                )[:5]
                ham_feats = sorted(
                    [(f, s) for f, s in scored_feats if s < -0.05],
                    key=lambda x: x[1],
                )[:5]
                top_spam_signals = [{"feature": f, "score": round(s, 3)} for f, s in spam_feats]
                top_ham_signals = [{"feature": f, "score": round(s, 3)} for f, s in ham_feats]

            # Fast cosine similarity against SQLite records
            similar_emails: list[dict[str, Any]] = []
            if self.tfidf_matrix is not None and self.tfidf_matrix.shape[0] > 0 and q_vec.nnz > 0:
                sims = linear_kernel(q_vec, self.tfidf_matrix).ravel()
                top_idx = np.argsort(sims)[::-1][: top_k_similar * 4]
                seen: set[str] = set()
                for idx in top_idx:
                    sim_val = float(sims[idx])
                    if sim_val <= 0.02:
                        break
                    row = self.records[int(idx)]
                    dedup_key = row["message"][:160].strip().lower()
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)
                    similar_emails.append(
                        {
                            "id": int(row["id"]),
                            "category": row["category"],
                            "similarity": round(min(sim_val, 1.0) * 100.0, 1),
                            "source": row.get("source", "dataset"),
                            "dataset_name": row.get("dataset_name", "dataset"),
                            "message": row["message"][:220]
                            + ("..." if len(row["message"]) > 220 else ""),
                        }
                    )
                    if len(similar_emails) >= top_k_similar:
                        break

            return {
                "message": output_message,
                "category": category,
                "is_spam": category == "spam",
                "confidence": round(confidence * 100.0, 2),
                "spam_probability": round(spam_prob * 100.0, 2),
                "ham_probability": round(ham_prob * 100.0, 2),
                "top_spam_signals": top_spam_signals,
                "top_ham_signals": top_ham_signals,
                "similar_emails": similar_emails,
                "matched_feedback_override": matched_feedback_override,
            }


state = ModelState()
state.load_or_train()

app = FastAPI(
    title="Sentinel AI — Email Spam Detector API",
    description=(
        "API phân loại email SPAM / HAM (Tiếng Việt + Tiếng Anh) dùng Scikit-Learn "
        "(ColumnTransformer + TF-IDF + SVM), SQLite và cơ chế tự học."
    ),
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    if not INDEX_HTML_PATH.exists():
        raise HTTPException(status_code=404, detail="index.html not found")
    return HTMLResponse(content=INDEX_HTML_PATH.read_text(encoding="utf-8"))


@app.post("/predict")
def check_spam(m: DataCheck) -> JSONResponse:
    text = m.email.strip()
    if len(text) <= 10:
        raise HTTPException(status_code=400, detail="mail is not valid")
    result = state.predict_email(text)
    return JSONResponse(status_code=200, content=result)


@app.post("/feedback")
def submit_feedback(fb: FeedbackRequest) -> JSONResponse:
    text = fb.email.strip()
    if not text:
        raise HTTPException(status_code=400, detail="Nội dung email không được để trống.")

    is_correct = fb.predicted_category == fb.actual_category
    new_id = add_email(
        category=fb.actual_category,
        message=text,
        source="user_feedback",
        dataset_name="user_feedback",
        db_path=state.db_path,
    )
    log_check(
        message=text,
        predicted_category=fb.predicted_category,
        confidence=fb.confidence / 100.0,
        actual_category=fb.actual_category,
        is_correct=is_correct,
        db_path=state.db_path,
    )

    # Retrain spam-detector.pkl quickly using cached cleaned corpus so self-learning is snappy!
    meta = state.append_and_retrain(
        {
            "id": new_id,
            "category": fb.actual_category,
            "message": text,
            "source": "user_feedback",
            "dataset_name": "user_feedback",
        }
    )
    stats = get_stats(state.db_path)

    return JSONResponse(
        status_code=200,
        content={
            "status": "learned",
            "saved_email_id": new_id,
            "actual_category": fb.actual_category,
            "was_correct": is_correct,
            "message": (
                f"Đã lưu mẫu #{new_id} với nhãn '{fb.actual_category.upper()}' vào SQLite "
                f"và huấn luyện lại mô hình ({meta['train_seconds']}s)."
            ),
            "model": meta,
            "stats": stats,
        },
    )


@app.get("/stats")
def stats_endpoint() -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={
            "stats": get_stats(state.db_path),
            "model": state.meta,
        },
    )


@app.get("/history")
def history_endpoint(limit: int = 15) -> JSONResponse:
    safe_limit = max(1, min(limit, 100))
    return JSONResponse(
        status_code=200,
        content={"history": get_recent_history(limit=safe_limit, db_path=state.db_path)},
    )


@app.post("/retrain")
def retrain_endpoint() -> JSONResponse:
    meta = state.retrain(run_cv=False)
    return JSONResponse(
        status_code=200,
        content={
            "status": "retrained",
            "model": meta,
            "stats": get_stats(state.db_path),
        },
    )


@app.get("/health")
def health() -> JSONResponse:
    stats = get_stats(state.db_path)
    return JSONResponse(
        status_code=200,
        content={
            "health": "OK",
            "model_loaded": state.pipeline is not None,
            "total_emails": stats["total_emails"],
        },
    )
