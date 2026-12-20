"""Bridge engine loading the new bilingual Spam Classification AI core from `spam classification AI/`."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import gzip
import html
import importlib.util
import json
import math
from pathlib import Path
import re
import sqlite3
import sys
import threading
from types import ModuleType
from typing import Any
import unicodedata

from core.constants import (
    SPAM_AI_DB_PATH,
    SPAM_AI_DIR,
    SPAM_AI_LITE_MODEL_PATH,
    SPAM_AI_META_PATH,
    SPAM_AI_MODEL_PATH,
)

SIGNAL_LABELS: dict[str, str] = {
    "urltoken": "[Link URL]",
    "emailtoken": "[Email liên hệ]",
    "phonetoken": "[Số điện thoại / Đầu số]",
    "moneytoken": "[Số tiền / Giải thưởng]",
    "percenttoken": "[Phần trăm giảm giá %]",
    "exclaimtoken": "[Nhiều dấu chấm than !!!]",
    "otptoken": "[Mã 6 số OTP]",
    "allcapstoken": "[Viết hoa nhiều]",
}

# Pure-Python replica of `spam classification AI/train_model.py`'s text cleaner
# so zero-dependency environments (e.g. Vercel Serverless without sklearn/pandas)
# produce identical tokens for `PurePythonCalibratedSVM`.
_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]{1,200}>")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", re.IGNORECASE)
_PHONE_RE = re.compile(
    r"(?:"
    r"\b(?:0\d{2,3}[\s.-]?\d{3}[\s.-]?\d{3,5}|1[89]00[\s.-]?\d{4,6})\b"
    r"|\b0(?:\.\d){8,10}\b"
    r"|\b(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b"
    r"|\b(?:to|no:?|call|txt|text|send|stop)\s+\d{5,6}\b"
    r")",
    re.IGNORECASE,
)
_MONEY_RE = re.compile(
    r"(?:"
    r"\d[\d.,]*\s*(?:vn[đd]|v\.n\.đ|triệu|trieu|củ|cu|tr\d*|k\b|pounds?|gbp|usd|dollars?|ppm\b|p/msg|p/min|p/wk)"
    r"|[£$€]\s*\d[\d.,]*"
    r"|\bvài trăm k\b|\bvai tram k\b|\b0đ\b"
    r")",
    re.IGNORECASE,
)
_PERCENT_RE = re.compile(r"(?:\d+|k|tr|triệu|trieu|củ|cu)\s*%", re.IGNORECASE)
_OBFUSCATED_WORD_RE = re.compile(r"\b(?:[a-zA-ZÀ-ỹ][._\-]){2,}[a-zA-ZÀ-ỹ]\b")
_SPACED_WORD_RE = re.compile(r"\b(?:[a-zA-ZÀ-ỹ]\s){3,}[a-zA-ZÀ-ỹ]\b")
_REPEAT_CHAR_RE = re.compile(r"(.)\1{2,}", re.UNICODE)
_OTP_6_RE = re.compile(r"\b\d{6}\b")
_LEET_TRANS = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "0": "o"})
_TFIDF_WORD_RE = re.compile(r"(?u)\b\w\w+\b")


def _strip_accents_stdlib(text: str) -> str:
    text = text.replace("đ", "d").replace("Đ", "D")
    nfd = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")


def _clean_text_stdlib(text: str) -> str:
    """Zero-dependency mirror of `train_model.clean_text`."""
    sample = str(text or "")[:8000]
    signals: list[str] = []

    if _URL_RE.search(sample):
        signals.append("urltoken")
    if _EMAIL_RE.search(sample):
        signals.append("emailtoken")
    if _PHONE_RE.search(sample):
        signals.append("phonetoken")
    if _MONEY_RE.search(sample):
        signals.append("moneytoken")
    if _PERCENT_RE.search(sample):
        signals.append("percenttoken")
    if "!!" in sample:
        signals.append("exclaimtoken")
    if _OTP_6_RE.search(sample):
        signals.append("otptoken")

    alpha_chars = [ch for ch in sample[:1500] if ch.isalpha()]
    if len(alpha_chars) >= 12:
        if sum(1 for ch in alpha_chars if ch.isupper()) / len(alpha_chars) >= 0.55:
            signals.append("allcapstoken")

    cleaned = html.unescape(sample)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    cleaned = _URL_RE.sub(" urltoken ", cleaned)
    cleaned = _EMAIL_RE.sub(" emailtoken ", cleaned)
    cleaned = _MONEY_RE.sub(" moneytoken ", cleaned)
    cleaned = _PERCENT_RE.sub(" percenttoken ", cleaned)
    cleaned = _PHONE_RE.sub(" phonetoken ", cleaned)
    cleaned = _OBFUSCATED_WORD_RE.sub(
        lambda m: re.sub(r"[._\-]", "", m.group(0)), cleaned
    )
    cleaned = _SPACED_WORD_RE.sub(lambda m: m.group(0).replace(" ", ""), cleaned)
    cleaned = _strip_accents_stdlib(cleaned.lower())

    tokens: list[str] = []
    for raw in re.findall(r"[a-z0-9@]+", cleaned):
        if len(raw) > 24:
            continue
        tok = _REPEAT_CHAR_RE.sub(r"\1", raw)
        if any("a" <= c <= "z" for c in tok) and any(c in "@4310" for c in tok):
            if not re.fullmatch(
                r"\d+(?:k|tr\d*|h|p|km|kg|d|s|st|nd|rd|th|am|pm)", tok
            ):
                tok = tok.translate(_LEET_TRANS)
        if tok.isdigit():
            continue
        if len(tok) >= 2:
            tokens.append(tok)
            if len(tokens) >= 400:
                break

    if signals:
        tokens.extend(signals)
    return " ".join(tokens)


class PurePythonCalibratedSVM:
    """Exact pure-Python inference for `ColumnTransformer(TfidfVectorizer) + CalibratedClassifierCV(LinearSVC)`."""

    def __init__(
        self,
        *,
        ngram_range: tuple[int, int],
        sublinear_tf: bool,
        folds: list[dict[str, float]],
        vocab: dict[str, list[float]],
    ) -> None:
        self.ngram_range = (int(ngram_range[0]), int(ngram_range[1]))
        self.sublinear_tf = bool(sublinear_tf)
        self.folds = folds  # [{"intercept": float, "a": float, "b": float}, ...]
        self.vocab = vocab  # term -> [idf, c0, c1, ..., c_{k-1}]

    @classmethod
    def from_sklearn_pipeline(cls, pipeline: Any) -> PurePythonCalibratedSVM:
        tfidf = pipeline.named_steps["step"].named_transformers_["tfidf"]
        cal_clf = pipeline.named_steps["model"]
        idf = tfidf.idf_
        folds: list[dict[str, float]] = []
        coef_rows: list[Any] = []
        for cc in cal_clf.calibrated_classifiers_:
            est = cc.estimator
            cal = cc.calibrators[0]
            folds.append(
                {
                    "intercept": round(float(est.intercept_[0]), 8),
                    "a": round(float(cal.a_), 8),
                    "b": round(float(cal.b_), 8),
                }
            )
            coef_rows.append(est.coef_.ravel())

        vocab: dict[str, list[float]] = {}
        for term, idx in tfidf.vocabulary_.items():
            entry = [round(float(idf[idx]), 6)]
            for c_row in coef_rows:
                entry.append(round(float(c_row[idx]), 6))
            vocab[term] = entry

        lo, hi = tfidf.ngram_range
        return cls(
            ngram_range=(int(lo), int(hi)),
            sublinear_tf=bool(tfidf.sublinear_tf),
            folds=folds,
            vocab=vocab,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ngram_range": [self.ngram_range[0], self.ngram_range[1]],
            "sublinear_tf": self.sublinear_tf,
            "folds": self.folds,
            "vocab": self.vocab,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PurePythonCalibratedSVM:
        lo, hi = data["ngram_range"]
        return cls(
            ngram_range=(int(lo), int(hi)),
            sublinear_tf=bool(data.get("sublinear_tf", True)),
            folds=list(data["folds"]),
            vocab=data["vocab"],
        )

    def predict_cleaned(
        self, cleaned_text: str
    ) -> tuple[float, list[tuple[str, float]], list[tuple[str, float]]]:
        """Return (spam_prob, top_spam_signals, top_ham_signals) matching sklearn to ~1e-6."""
        tokens = _TFIDF_WORD_RE.findall(cleaned_text.lower())
        lo, hi = self.ngram_range
        vocab = self.vocab
        counts: Counter[str] = Counter()
        n_tok = len(tokens)
        for n in range(lo, hi + 1):
            for i in range(n_tok - n + 1):
                gram = tokens[i] if n == 1 else " ".join(tokens[i : i + n])
                if gram in vocab:
                    counts[gram] += 1

        k = len(self.folds)
        dots = [0.0] * k
        norm_sq = 0.0
        tfidf_vals: list[tuple[str, float, list[float]]] = []
        sublinear = self.sublinear_tf
        for term, tf in counts.items():
            row = vocab[term]
            tf_val = (1.0 + math.log(tf)) if sublinear else float(tf)
            v = tf_val * row[0]
            norm_sq += v * v
            tfidf_vals.append((term, v, row))

        inv_norm = (1.0 / math.sqrt(norm_sq)) if norm_sq > 0.0 else 0.0
        scored: list[tuple[str, float]] = []
        for term, v, row in tfidf_vals:
            nv = v * inv_norm
            avg_c = 0.0
            for fi in range(k):
                c_val = row[fi + 1]
                dots[fi] += nv * c_val
                avg_c += c_val
            avg_c /= k
            scored.append((SIGNAL_LABELS.get(term, term), nv * avg_c))

        prob_sum = 0.0
        for fi, fold in enumerate(self.folds):
            decision = fold["intercept"] + dots[fi]
            z = fold["a"] * decision + fold["b"]
            clamped = max(-60.0, min(60.0, z))
            prob_sum += 1.0 / (1.0 + math.exp(clamped))

        spam_prob = prob_sum / k if k else 0.5
        top_spam = sorted(
            [(f, round(s, 3)) for f, s in scored if s > 0.05],
            key=lambda x: x[1],
            reverse=True,
        )[:5]
        top_ham = sorted(
            [(f, round(s, 3)) for f, s in scored if s < -0.05],
            key=lambda x: x[1],
        )[:5]
        return spam_prob, top_spam, top_ham


@dataclass
class SpamAIPrediction:
    spam_prob: float
    ham_prob: float
    is_spam: bool
    top_spam_signals: list[tuple[str, float]] = field(default_factory=list)
    top_ham_signals: list[tuple[str, float]] = field(default_factory=list)
    matched_feedback_override: bool = False
    engine: str = "spam-classification-ai:svm"


def _load_module_from_file(module_name: str, file_path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Không thể nạp module từ {file_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


class SpamAIEngine:
    """Thread-safe wrapper around the `spam classification AI` folder's core ML & SQLite engine.

    Tier 1 (Primary): Scikit-Learn `ColumnTransformer(TfidfVectorizer) + Calibrated LinearSVC`
                      loaded from `spam classification AI/spam-detector.pkl`.
    Tier 2 (Pure-Python Exact SVM): `spam classification AI/spam_ai_lite.json.gz` via
                      `PurePythonCalibratedSVM` — zero external deps, exact match to Tier 1!
    Tier 3 (Fallback): Pure-Python bilingual Naive Bayes from `spam classification AI/classifier.py`
                       trained from `spam_classifier.db`.
    """

    def __init__(
        self,
        ai_dir: Path = SPAM_AI_DIR,
        model_path: Path = SPAM_AI_MODEL_PATH,
        lite_model_path: Path = SPAM_AI_LITE_MODEL_PATH,
        meta_path: Path = SPAM_AI_META_PATH,
        db_path: Path = SPAM_AI_DB_PATH,
    ) -> None:
        self.ai_dir = ai_dir
        self.model_path = model_path
        self.lite_model_path = lite_model_path
        self.meta_path = meta_path
        self.db_path = db_path
        self._lock = threading.RLock()

        self._train_mod: ModuleType | None = None
        self._db_mod: ModuleType | None = None
        self._nb_mod: ModuleType | None = None

        self._pipeline: Any = None
        self._tfidf: Any = None
        self._cal_clf: Any = None
        self._feature_names: Any = None
        self._svm_coefs: Any = None
        self._lite_svm: PurePythonCalibratedSVM | None = None
        self._nb_classifier: Any = None

        self._feedback_exact_map: dict[str, str] = {}
        self.meta: dict[str, Any] = {}
        self.engine_name: str = ""

    @property
    def is_ready(self) -> bool:
        return (
            (self._tfidf is not None and self._cal_clf is not None)
            or self._lite_svm is not None
            or self._nb_classifier is not None
        )

    def _ensure_modules(self) -> None:
        ai_dir_str = str(self.ai_dir)
        if ai_dir_str not in sys.path:
            sys.path.insert(0, ai_dir_str)

        if self._db_mod is None and (self.ai_dir / "database.py").exists():
            self._db_mod = _load_module_from_file(
                "_spam_ai_database", self.ai_dir / "database.py"
            )
            sys.modules.setdefault("database", self._db_mod)

        if self._nb_mod is None and (self.ai_dir / "classifier.py").exists():
            self._nb_mod = _load_module_from_file(
                "_spam_ai_nb_classifier", self.ai_dir / "classifier.py"
            )

        if self._train_mod is None and (self.ai_dir / "train_model.py").exists():
            try:
                self._train_mod = _load_module_from_file(
                    "_spam_ai_train_model", self.ai_dir / "train_model.py"
                )
            except ImportError:
                self._train_mod = None

    def _clean_text(self, text: str) -> str:
        if self._train_mod is not None and hasattr(self._train_mod, "clean_text"):
            return str(self._train_mod.clean_text(text))
        return _clean_text_stdlib(text)

    def _exact_key(self, text: str) -> str:
        strip_fn = _strip_accents_stdlib
        if self._train_mod is not None and hasattr(self._train_mod, "strip_accents"):
            strip_fn = self._train_mod.strip_accents
        elif self._nb_mod is not None and hasattr(self._nb_mod, "strip_accents"):
            strip_fn = self._nb_mod.strip_accents
        return " ".join(strip_fn(text.strip().lower()).split())

    def _load_meta(self) -> None:
        if self.meta_path.exists():
            try:
                self.meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
                return
            except Exception:
                pass
        self.meta = {}

    def _load_feedback_overrides(self) -> None:
        self._feedback_exact_map = {}
        if not self.db_path.exists():
            return
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(self.db_path))
            rows = conn.execute(
                "SELECT category, message FROM emails WHERE source = 'user_feedback' ORDER BY id ASC"
            ).fetchall()
            for category, message in rows:
                if category in ("spam", "ham") and message:
                    self._feedback_exact_map[self._exact_key(str(message))] = str(
                        category
                    )
        except Exception:
            self._feedback_exact_map = {}
        finally:
            if conn is not None:
                conn.close()

    def export_lite_model(self, pipeline: Any | None = None) -> Path:
        """Export `spam-detector.pkl` into zero-dependency `spam_ai_lite.json.gz`."""
        with self._lock:
            target_pipe = pipeline or self._pipeline
            if target_pipe is None:
                import joblib

                target_pipe = joblib.load(str(self.model_path))
            lite = PurePythonCalibratedSVM.from_sklearn_pipeline(target_pipe)
            payload = json.dumps(
                lite.to_dict(), separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            self.lite_model_path.parent.mkdir(parents=True, exist_ok=True)
            with gzip.open(self.lite_model_path, "wb", compresslevel=9) as fh:
                fh.write(payload)
            self._lite_svm = lite
            return self.lite_model_path

    def load(self) -> bool:
        """Load the trained SVM pipeline (or exact pure-Python SVM / NB fallback)."""
        with self._lock:
            if not self.ai_dir.exists():
                return False

            self._ensure_modules()
            self._load_meta()
            self._load_feedback_overrides()

            # Tier 1: Scikit-Learn Calibrated LinearSVC (`spam-detector.pkl`)
            if self.model_path.exists() and self._train_mod is not None:
                try:
                    import joblib
                    import numpy as np

                    pipeline = joblib.load(str(self.model_path))
                    tfidf = pipeline.named_steps["step"].named_transformers_["tfidf"]
                    cal_clf = pipeline.named_steps["model"]
                    feature_names = tfidf.get_feature_names_out()

                    coefs = [
                        est.estimator.coef_.ravel()
                        for est in getattr(cal_clf, "calibrated_classifiers_", [])
                        if hasattr(est.estimator, "coef_")
                    ]
                    self._pipeline = pipeline
                    self._tfidf = tfidf
                    self._cal_clf = cal_clf
                    self._feature_names = feature_names
                    self._svm_coefs = np.mean(coefs, axis=0) if coefs else None
                    self._lite_svm = None
                    self._nb_classifier = None
                    self.engine_name = "spam-classification-ai:svm"
                    return True
                except Exception:
                    self._pipeline = None
                    self._tfidf = None
                    self._cal_clf = None

            # Tier 2: Pure-Python Exact Calibrated LinearSVC (`spam_ai_lite.json.gz`)
            if self.lite_model_path.exists():
                try:
                    with gzip.open(self.lite_model_path, "rb") as fh:
                        bundle = json.loads(fh.read().decode("utf-8"))
                    self._lite_svm = PurePythonCalibratedSVM.from_dict(bundle)
                    self._nb_classifier = None
                    self.engine_name = "spam-classification-ai:svm-lite"
                    return True
                except Exception:
                    self._lite_svm = None

            # Tier 3: Pure-Python bilingual Naive Bayes (`classifier.py` + `spam_classifier.db`)
            if (
                self._nb_mod is not None
                and self._db_mod is not None
                and self.db_path.exists()
            ):
                try:
                    emails = self._db_mod.get_all_emails(db_path=self.db_path)
                    if emails:
                        nb = self._nb_mod.SpamClassifier()
                        nb.train(emails, build_similarity_index=False)
                        self._nb_classifier = nb
                        self.engine_name = "spam-classification-ai:nb"
                        return True
                except Exception:
                    self._nb_classifier = None

            return False

    def retrain(self, *, run_cv: bool = False, evaluate: bool = True) -> dict[str, Any]:
        """Retrain `spam-detector.pkl` from `spam_classifier.db` and refresh `spam_ai_lite.json.gz`."""
        with self._lock:
            self._ensure_modules()
            if self._train_mod is None:
                raise RuntimeError(
                    "Không thể huấn luyện SVM vì thiếu `spam classification AI/train_model.py` hoặc scikit-learn."
                )
            self.meta = self._train_mod.train_and_save_model(
                db_path=self.db_path,
                model_path=self.model_path,
                meta_path=self.meta_path,
                run_cv=run_cv,
                evaluate=evaluate,
            )
            self.load()
            if self._pipeline is not None:
                self.export_lite_model(self._pipeline)
            return self.get_content_metrics()

    def get_content_metrics(self) -> dict[str, Any]:
        """Return metrics normalized to 0..1 ratios (matching the VietOps UI/API contract)."""
        if not self.meta:
            self._load_meta()

        def _ratio(val: Any) -> float:
            try:
                num = float(val)
            except (TypeError, ValueError):
                return 0.0
            return round(num / 100.0 if num > 1.0 else num, 4)

        total = int(self.meta.get("total_samples") or 0)
        return {
            "engine": self.engine_name or "spam-classification-ai:svm",
            "model_type": self.meta.get(
                "model_type",
                "ColumnTransformer(TfidfVectorizer) + Calibrated LinearSVC",
            ),
            "trained_at": self.meta.get("trained_at", ""),
            "total_samples": total,
            "train_samples": int(round(total * 0.8)) if total else 0,
            "test_samples": int(round(total * 0.2)) if total else 0,
            "spam_samples": int(self.meta.get("spam_samples") or 0),
            "ham_samples": int(self.meta.get("ham_samples") or 0),
            "accuracy": _ratio(self.meta.get("accuracy")),
            "precision": _ratio(self.meta.get("precision")),
            "recall": _ratio(self.meta.get("recall")),
            "f1": _ratio(self.meta.get("f1_score")),
            "cv_accuracy": _ratio(self.meta.get("cv_accuracy")),
        }

    def predict(self, text: str) -> SpamAIPrediction:
        """Predict spam probability & top contributing features for an email text."""
        with self._lock:
            if not self.is_ready and not self.load():
                raise RuntimeError(
                    f"Không thể nạp mô hình từ thư mục '{self.ai_dir}'."
                )

            raw_text = str(text or "").strip()
            if not raw_text:
                return SpamAIPrediction(
                    spam_prob=0.5,
                    ham_prob=0.5,
                    is_spam=False,
                    engine=self.engine_name or "spam-classification-ai:svm",
                )

            top_spam: list[tuple[str, float]] = []
            top_ham: list[tuple[str, float]] = []

            if self._tfidf is not None and self._cal_clf is not None:
                cleaned = self._clean_text(raw_text)
                q_vec = self._tfidf.transform([cleaned])
                probs = self._cal_clf.predict_proba(q_vec)[0]
                ham_prob = float(probs[0])
                spam_prob = float(probs[1])

                if self._svm_coefs is not None and self._feature_names is not None:
                    scored = [
                        (
                            SIGNAL_LABELS.get(
                                str(self._feature_names[idx]),
                                str(self._feature_names[idx]),
                            ),
                            float(val * self._svm_coefs[idx]),
                        )
                        for idx, val in zip(q_vec.indices, q_vec.data)
                    ]
                    top_spam = sorted(
                        [(f, round(s, 3)) for f, s in scored if s > 0.05],
                        key=lambda x: x[1],
                        reverse=True,
                    )[:5]
                    top_ham = sorted(
                        [(f, round(s, 3)) for f, s in scored if s < -0.05],
                        key=lambda x: x[1],
                    )[:5]
            elif self._lite_svm is not None:
                cleaned = self._clean_text(raw_text)
                spam_prob, top_spam, top_ham = self._lite_svm.predict_cleaned(cleaned)
                ham_prob = 1.0 - spam_prob
            elif self._nb_classifier is not None:
                nb_res = self._nb_classifier.predict(raw_text, top_k_similar=0)
                spam_prob = float(nb_res.spam_prob)
                ham_prob = float(nb_res.ham_prob)
                top_spam = [
                    (f.feature, round(float(f.score), 3))
                    for f in nb_res.top_spam_features[:5]
                ]
                top_ham = [
                    (f.feature, round(float(f.score), 3))
                    for f in nb_res.top_ham_features[:5]
                ]
            else:
                return SpamAIPrediction(
                    spam_prob=0.5,
                    ham_prob=0.5,
                    is_spam=False,
                    engine="unavailable",
                )

            category = "spam" if spam_prob >= 0.5 else "ham"
            matched_override = False
            exact_key = self._exact_key(raw_text)
            if exact_key in self._feedback_exact_map:
                fb_cat = self._feedback_exact_map[exact_key]
                if fb_cat != category:
                    matched_override = True
                    category = fb_cat
                    if fb_cat == "spam":
                        spam_prob = max(spam_prob, 0.88)
                        ham_prob = 1.0 - spam_prob
                    else:
                        ham_prob = max(ham_prob, 0.88)
                        spam_prob = 1.0 - ham_prob

            return SpamAIPrediction(
                spam_prob=spam_prob,
                ham_prob=ham_prob,
                is_spam=(category == "spam"),
                top_spam_signals=top_spam,
                top_ham_signals=top_ham,
                matched_feedback_override=matched_override,
                engine=self.engine_name,
            )

    def predict_proba(self, texts: list[str]) -> list[tuple[float, float]]:
        """Duck-typed sklearn-compatible interface returning [(ham_prob, spam_prob), ...]."""
        results: list[tuple[float, float]] = []
        for text in texts:
            pred = self.predict(text)
            results.append((pred.ham_prob, pred.spam_prob))
        return results
