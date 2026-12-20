"""ML + Threat-Intelligence SPAM classifier engine with zero-dependency pure-Python inference."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
import gzip
import json
import math
from pathlib import Path
import random
import re
import threading
from typing import Any

from core.blacklist import BlacklistManager
from core.constants import (
    EMAIL_RE,
    EXTRA_HAM_MESSAGES,
    EXTRA_SPAM_MESSAGES,
    LITE_MODEL_PATH,
    MODEL_PATH,
    SHARED_PUBLIC_PROVIDERS,
    SUSPICIOUS_KEYWORDS_RE,
    URL_DOMAIN_RE,
)
from core.datasets import DatasetLoader, extract_domain, extract_email, normalize_domain
from core.spam_ai_engine import SpamAIEngine, SpamAIPrediction

_WORD_TOKEN_RE = re.compile(r"(?u)\b\w\w+\b")
_NON_WS_RE = re.compile(r"\S+")
_RISKY_ATTACHMENT_EXTS = frozenset(
    {
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".com",
        ".js",
        ".jse",
        ".vbs",
        ".vbe",
        ".ps1",
        ".msi",
        ".hta",
        ".iso",
        ".img",
        ".docm",
        ".xlsm",
        ".pptm",
        ".zip",
        ".rar",
        ".7z",
    }
)


class PurePythonLinearModel:
    """Exact pure-Python inference for sklearn TfidfVectorizer + LogisticRegression."""

    def __init__(
        self,
        *,
        analyzer: str,
        ngram_range: tuple[int, int],
        sublinear_tf: bool,
        intercept: float,
        weights: dict[str, list[float]],
    ) -> None:
        self.analyzer = analyzer
        self.ngram_range = (int(ngram_range[0]), int(ngram_range[1]))
        self.sublinear_tf = bool(sublinear_tf)
        self.intercept = float(intercept)
        self.weights = weights

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PurePythonLinearModel:
        lo, hi = data["ngram_range"]
        return cls(
            analyzer=str(data["analyzer"]),
            ngram_range=(int(lo), int(hi)),
            sublinear_tf=bool(data.get("sublinear_tf", True)),
            intercept=float(data["intercept"]),
            weights=data["weights"],
        )

    @classmethod
    def from_sklearn_pipeline(cls, pipeline: Any) -> PurePythonLinearModel:
        vec = pipeline.named_steps["tfidf"]
        clf = pipeline.named_steps["clf"]
        vocab = vec.vocabulary_
        idf = vec.idf_
        coef = clf.coef_[0]
        weights = {
            term: [round(float(idf[idx]), 6), round(float(coef[idx]), 6)]
            for term, idx in vocab.items()
        }
        return cls(
            analyzer=str(vec.analyzer),
            ngram_range=(int(vec.ngram_range[0]), int(vec.ngram_range[1])),
            sublinear_tf=bool(vec.sublinear_tf),
            intercept=round(float(clf.intercept_[0]), 8),
            weights=weights,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "analyzer": self.analyzer,
            "ngram_range": [self.ngram_range[0], self.ngram_range[1]],
            "sublinear_tf": self.sublinear_tf,
            "intercept": self.intercept,
            "weights": self.weights,
        }

    def predict_one_proba(self, text: str) -> float:
        text_low = text.lower()
        lo, hi = self.ngram_range
        weights = self.weights
        counts: Counter[str] = Counter()

        if self.analyzer == "char_wb":
            for word in _NON_WS_RE.findall(text_low):
                padded = f" {word} "
                length = len(padded)
                for n in range(lo, hi + 1):
                    for i in range(length - n + 1):
                        gram = padded[i : i + n]
                        if gram in weights:
                            counts[gram] += 1
        else:
            tokens = _WORD_TOKEN_RE.findall(text_low)
            length = len(tokens)
            for n in range(lo, hi + 1):
                for i in range(length - n + 1):
                    gram = (
                        tokens[i] if n == 1 else " ".join(tokens[i : i + n])
                    )
                    if gram in weights:
                        counts[gram] += 1

        norm_sq = 0.0
        dot = 0.0
        sublinear = self.sublinear_tf
        for term, tf in counts.items():
            idf_val, coef_val = weights[term]
            tf_val = (1.0 + math.log(tf)) if sublinear else float(tf)
            v = tf_val * idf_val
            norm_sq += v * v
            dot += v * coef_val

        z = self.intercept + (dot / math.sqrt(norm_sq) if norm_sq > 0.0 else 0.0)
        clamped = max(-60.0, min(60.0, z))
        return 1.0 / (1.0 + math.exp(-clamped))

    def predict_proba(self, texts: list[str]) -> list[tuple[float, float]]:
        results: list[tuple[float, float]] = []
        for text in texts:
            p1 = self.predict_one_proba(text)
            results.append((1.0 - p1, p1))
        return results


@dataclass
class ClassificationResult:
    sender: str
    domain: str
    is_spam: bool
    risk_score: float
    domain_ml_score: float
    content_ml_score: float
    reasons: list[str] = field(default_factory=list)
    blacklisted_email: bool = False
    blacklisted_domain: bool = False


class SpamClassifier:
    """Combines the `spam classification AI` SVM/SQLite core with domain ML, threat-intel DB, and auto-blacklist."""

    def __init__(
        self,
        model_path: Path = MODEL_PATH,
        lite_model_path: Path = LITE_MODEL_PATH,
        threshold: float = 0.60,
        blacklist: BlacklistManager | None = None,
        content_engine: SpamAIEngine | None = None,
    ) -> None:
        self.model_path = model_path
        self.lite_model_path = lite_model_path
        self.threshold = threshold
        self._lock = threading.RLock()
        self.domain_model: Any = None
        self.content_engine: SpamAIEngine = (
            content_engine if content_engine is not None else SpamAIEngine()
        )
        self.content_model: Any = None
        self.suspicious_domains: set[str] = set()
        self.trusted_provider_domains: set[str] = set()
        self.metrics: dict[str, Any] = {}
        self.blacklist = blacklist if blacklist is not None else BlacklistManager()

    @property
    def is_ready(self) -> bool:
        return self.content_model is not None and (
            self.domain_model is not None or self.content_engine.is_ready
        )

    def train(self, refresh_data: bool = False, verbose: bool = True) -> dict[str, Any]:
        # Lazy-import scikit-learn only when retraining locally
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.metrics import (
            accuracy_score,
            f1_score,
            precision_score,
            recall_score,
        )
        from sklearn.model_selection import train_test_split
        from sklearn.pipeline import Pipeline

        with self._lock:
            loader = DatasetLoader()
            if verbose:
                print(
                    "[1/4] Đang tải dữ liệu từ 3 nguồn GitHub / Gist (tự động dùng cache nếu có)..."
                )
            datasets = loader.load(refresh=refresh_data)
            if verbose:
                print(
                    f"      - KayT22 provider domains : {len(datasets.provider_domains):,}\n"
                    f"      - said7388 suspicious      : {len(datasets.suspicious_domains):,}\n"
                    f"      - sefinek blacklisted mail : {len(datasets.blacklisted_emails):,}\n"
                    f"      - sefinek spam mail bodies : {len(datasets.sefinek_spam_texts):,}"
                )

            seeded = self.blacklist.seed_from_sefinek(datasets.blacklisted_emails)
            if verbose:
                print(
                    f"      - Đã nạp mới {seeded} email vào blacklist cục bộ "
                    f"(tổng {len(self.blacklist.emails)} email)."
                )

            self.suspicious_domains = (
                set(datasets.suspicious_domains) - SHARED_PUBLIC_PROVIDERS
            )
            clean_domains = (
                datasets.provider_domains - self.suspicious_domains
            ) | SHARED_PUBLIC_PROVIDERS
            self.trusted_provider_domains = set(clean_domains)

            sefinek_domains = {
                extract_domain(em)
                for em in datasets.blacklisted_emails
                if extract_domain(em)
                and extract_domain(em) not in SHARED_PUBLIC_PROVIDERS
            }
            self.suspicious_domains |= sefinek_domains

            if verbose:
                print(
                    "[2/4] Đang huấn luyện mô hình ML phân loại tên miền "
                    "(char n-gram TF-IDF + LogisticRegression)..."
                )
            rng = random.Random(42)
            clean_list = sorted(clean_domains)
            susp_pool = sorted(self.suspicious_domains)
            sample_size = min(len(susp_pool), max(len(clean_list) * 3, 15000))
            susp_sample = rng.sample(susp_pool, sample_size)

            x_dom = clean_list + susp_sample
            y_dom = [0] * len(clean_list) + [1] * len(susp_sample)

            x_dom_tr, x_dom_te, y_dom_tr, y_dom_te = train_test_split(
                x_dom, y_dom, test_size=0.2, random_state=42, stratify=y_dom
            )
            dom_pipe = Pipeline(
                [
                    (
                        "tfidf",
                        TfidfVectorizer(
                            analyzer="char_wb",
                            ngram_range=(2, 5),
                            max_features=40000,
                            sublinear_tf=True,
                        ),
                    ),
                    (
                        "clf",
                        LogisticRegression(
                            max_iter=1000,
                            class_weight="balanced",
                            C=2.0,
                        ),
                    ),
                ]
            )
            dom_pipe.fit(x_dom_tr, y_dom_tr)
            dom_pred = dom_pipe.predict(x_dom_te)
            dom_metrics = {
                "train_samples": len(x_dom_tr),
                "test_samples": len(x_dom_te),
                "accuracy": round(float(accuracy_score(y_dom_te, dom_pred)), 4),
                "precision": round(
                    float(precision_score(y_dom_te, dom_pred, zero_division=0)), 4
                ),
                "recall": round(
                    float(recall_score(y_dom_te, dom_pred, zero_division=0)), 4
                ),
                "f1": round(float(f1_score(y_dom_te, dom_pred, zero_division=0)), 4),
            }

            if verbose:
                print(
                    "[3/4] Đang huấn luyện mô hình ML nội dung mới từ thư mục "
                    "`spam classification AI` (SQLite + TF-IDF + Calibrated LinearSVC)..."
                )
            msg_pipe: Any = None
            if self.content_engine.ai_dir.exists():
                msg_metrics = self.content_engine.retrain(run_cv=False, evaluate=True)
                self.content_model = self.content_engine
            else:
                spam_texts = list(datasets.sefinek_spam_texts) + list(EXTRA_SPAM_MESSAGES)
                ham_texts = list(EXTRA_HAM_MESSAGES)
                x_msg = spam_texts + ham_texts
                y_msg = [1] * len(spam_texts) + [0] * len(ham_texts)

                x_msg_tr, x_msg_te, y_msg_tr, y_msg_te = train_test_split(
                    x_msg, y_msg, test_size=0.2, random_state=42, stratify=y_msg
                )
                msg_pipe = Pipeline(
                    [
                        (
                            "tfidf",
                            TfidfVectorizer(
                                ngram_range=(1, 2),
                                sublinear_tf=True,
                                min_df=1,
                                max_features=25000,
                            ),
                        ),
                        (
                            "clf",
                            LogisticRegression(
                                max_iter=1000,
                                class_weight="balanced",
                                C=3.0,
                            ),
                        ),
                    ]
                )
                msg_pipe.fit(x_msg_tr, y_msg_tr)
                msg_pred = msg_pipe.predict(x_msg_te)
                msg_metrics = {
                    "train_samples": len(x_msg_tr),
                    "test_samples": len(x_msg_te),
                    "accuracy": round(float(accuracy_score(y_msg_te, msg_pred)), 4),
                    "precision": round(
                        float(precision_score(y_msg_te, msg_pred, zero_division=0)), 4
                    ),
                    "recall": round(
                        float(recall_score(y_msg_te, msg_pred, zero_division=0)), 4
                    ),
                    "f1": round(float(f1_score(y_msg_te, msg_pred, zero_division=0)), 4),
                }
                msg_pipe.fit(x_msg, y_msg)
                self.content_model = msg_pipe

            dom_pipe.fit(x_dom, y_dom)

            self.domain_model = dom_pipe
            self.metrics = {
                "trained_at": datetime.now(timezone.utc).isoformat(),
                "content_engine": (
                    self.content_engine.engine_name
                    if self.content_model is self.content_engine
                    else "legacy:logistic"
                ),
                "domain_model": dom_metrics,
                "content_model": msg_metrics,
            }

            if verbose:
                print("[4/4] Đang lưu mô hình xuống đĩa...")
            self.save()
            return self.metrics

    def save(self) -> None:
        with self._lock:
            self.lite_model_path.parent.mkdir(parents=True, exist_ok=True)
            dom_lite = (
                self.domain_model
                if isinstance(self.domain_model, PurePythonLinearModel)
                else PurePythonLinearModel.from_sklearn_pipeline(self.domain_model)
            )
            existing_content_lite: dict[str, Any] | None = None
            if isinstance(self.content_model, SpamAIEngine):
                # `spam classification AI` persists its own `spam-detector.pkl` & `model_meta.json`.
                # Preserve any legacy lite content weights if present so domain bundle stays valid.
                if self.lite_model_path.exists():
                    try:
                        with gzip.open(self.lite_model_path, "rb") as fh:
                            prev = json.loads(fh.read().decode("utf-8"))
                        existing_content_lite = prev.get("content_model")
                    except Exception:
                        existing_content_lite = None
                content_dict = existing_content_lite or {
                    "analyzer": "word",
                    "ngram_range": [1, 2],
                    "sublinear_tf": True,
                    "intercept": 0.0,
                    "weights": {},
                }
            else:
                msg_lite = (
                    self.content_model
                    if isinstance(self.content_model, PurePythonLinearModel)
                    else PurePythonLinearModel.from_sklearn_pipeline(self.content_model)
                )
                content_dict = msg_lite.to_dict()

            lite_payload = {
                "domain_model": dom_lite.to_dict(),
                "content_model": content_dict,
                "suspicious_domains": sorted(self.suspicious_domains),
                "trusted_provider_domains": sorted(self.trusted_provider_domains),
                "metrics": self.metrics,
            }
            encoded = json.dumps(
                lite_payload, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            with gzip.open(self.lite_model_path, "wb", compresslevel=9) as fh:
                fh.write(encoded)

            if not isinstance(self.content_model, SpamAIEngine):
                try:
                    import joblib

                    self.model_path.parent.mkdir(parents=True, exist_ok=True)
                    joblib.dump(
                        {
                            "domain_model": self.domain_model,
                            "content_model": self.content_model,
                            "suspicious_domains": self.suspicious_domains,
                            "trusted_provider_domains": self.trusted_provider_domains,
                            "metrics": self.metrics,
                        },
                        self.model_path,
                        compress=3,
                    )
                except ImportError:
                    pass

    def load(self) -> bool:
        with self._lock:
            loaded_bundle = False
            if self.lite_model_path.exists():
                with gzip.open(self.lite_model_path, "rb") as fh:
                    bundle = json.loads(fh.read().decode("utf-8"))
                self.domain_model = PurePythonLinearModel.from_dict(
                    bundle["domain_model"]
                )
                self.content_model = PurePythonLinearModel.from_dict(
                    bundle["content_model"]
                )
                self.suspicious_domains = set(bundle.get("suspicious_domains", []))
                self.trusted_provider_domains = set(
                    bundle.get("trusted_provider_domains", [])
                )
                self.metrics = dict(bundle.get("metrics", {}))
                loaded_bundle = True
            elif self.model_path.exists():
                try:
                    import joblib

                    bundle = joblib.load(self.model_path)
                    self.domain_model = bundle["domain_model"]
                    self.content_model = bundle["content_model"]
                    self.suspicious_domains = bundle["suspicious_domains"]
                    self.trusted_provider_domains = bundle["trusted_provider_domains"]
                    self.metrics = dict(bundle.get("metrics", {}))
                    loaded_bundle = True
                except ImportError:
                    loaded_bundle = False

            # Replace core spam content classifier with the new `spam classification AI` engine
            if self.content_engine.load():
                self.content_model = self.content_engine
                self.metrics = dict(self.metrics)
                self.metrics["content_engine"] = self.content_engine.engine_name
                self.metrics["content_model"] = self.content_engine.get_content_metrics()
                return True

            return loaded_bundle

    def ensure_ready(self) -> None:
        with self._lock:
            if self.is_ready:
                return
            if not self.load():
                self.train(refresh_data=False)

    def classify(
        self,
        sender: str,
        subject: str = "",
        body: str = "",
        auto_blacklist: bool = True,
        *,
        email_auth: dict[str, str] | None = None,
        reply_to: str = "",
        attachments: list[str] | None = None,
        extra_links: list[str] | None = None,
    ) -> ClassificationResult:
        """Classify an email/message and optionally auto-add spam senders to blacklist."""
        self.ensure_ready()
        assert self.content_model is not None

        email = extract_email(sender)
        domain = extract_domain(email)
        full_text = f"{subject}\n{body}".strip()
        reasons: list[str] = []

        in_email_bl = self.blacklist.is_blacklisted_email(email)
        in_domain_bl = bool(domain) and self.blacklist.is_blacklisted_domain(domain)
        if in_email_bl:
            reasons.append(
                "Email người gửi đã có trong Blacklist (sefinek / tự động chặn)"
            )
        if in_domain_bl:
            reasons.append(f"Tên miền '{domain}' đã có trong Blacklist")

        in_suspicious_db = bool(domain) and domain in self.suspicious_domains
        if in_suspicious_db:
            reasons.append(
                f"Tên miền '{domain}' nằm trong danh sách đáng ngờ (said7388/suspicious-email-domains)"
            )

        embedded_bad_domains: set[str] = set()
        link_sources = list(URL_DOMAIN_RE.findall(full_text))
        for extra_url in extra_links or ():
            link_sources.extend(URL_DOMAIN_RE.findall(extra_url))
        for url_dom in link_sources:
            d = normalize_domain(url_dom)
            if d in self.suspicious_domains or self.blacklist.is_blacklisted_domain(d):
                embedded_bad_domains.add(d)
        for emb_email in EMAIL_RE.findall(full_text):
            d = extract_domain(emb_email)
            if (
                self.blacklist.is_blacklisted_email(emb_email)
                or d in self.suspicious_domains
            ):
                embedded_bad_domains.add(d or emb_email)
        if embedded_bad_domains:
            reasons.append(
                f"Nội dung chứa liên kết/email thuộc miền đáng ngờ: {', '.join(sorted(embedded_bad_domains))}"
            )

        if not domain:
            dom_prob = 0.5
        elif domain in SHARED_PUBLIC_PROVIDERS:
            dom_prob = 0.05
        elif self.domain_model is not None:
            dom_prob = float(self.domain_model.predict_proba([domain])[0][1])
            if dom_prob >= 0.75 and not in_suspicious_db:
                reasons.append(
                    f"Mô hình ML đánh giá tên miền '{domain}' có rủi ro cao ({dom_prob:.0%})"
                )
        else:
            dom_prob = 0.5

        ai_pred: SpamAIPrediction | None = None
        if full_text:
            if isinstance(self.content_model, SpamAIEngine):
                ai_pred = self.content_model.predict(full_text)
                content_prob = ai_pred.spam_prob
                if ai_pred.matched_feedback_override:
                    lbl_txt = "SPAM" if ai_pred.is_spam else "HAM"
                    reasons.append(
                        f"Khớp trực tiếp với mẫu đã tự học trong spam_classifier.db ({lbl_txt})"
                    )
                elif content_prob >= 0.55:
                    sig_str = ", ".join(
                        feat for feat, _ in ai_pred.top_spam_signals[:4]
                    )
                    base_msg = (
                        f"Mô hình AI (spam classification AI) phát hiện dấu hiệu SPAM "
                        f"({content_prob:.0%})"
                    )
                    reasons.append(
                        f"{base_msg} — tín hiệu: {sig_str}" if sig_str else base_msg
                    )
            else:
                content_prob = float(self.content_model.predict_proba([full_text])[0][1])
                if content_prob >= 0.65:
                    reasons.append(
                        f"Mô hình ML nhận diện nội dung có dấu hiệu SPAM ({content_prob:.0%})"
                    )
        else:
            content_prob = 0.5

        kw_hits = SUSPICIOUS_KEYWORDS_RE.findall(full_text)
        heuristic_boost = 0.0
        if kw_hits:
            heuristic_boost += min(0.25, 0.12 * len(kw_hits))
            reasons.append(
                f"Phát hiện từ khóa rủi ro: {', '.join(sorted(set(k.lower() for k in kw_hits))[:4])}"
            )
        if embedded_bad_domains:
            heuristic_boost += 0.30

        # Email header signals from .eml / .mbox files
        if email_auth:
            failed_auth = [
                f"{k.upper()}={v}"
                for k, v in email_auth.items()
                if v in ("fail", "softfail", "permerror")
            ]
            if failed_auth:
                heuristic_boost += 0.25
                reasons.append(
                    f"Xác thực email thất bại ({', '.join(failed_auth)}) — nguy cơ giả mạo người gửi"
                )
            elif (
                email_auth.get("spf") == "pass"
                and email_auth.get("dkim") == "pass"
                and email_auth.get("dmarc") == "pass"
                and not in_email_bl
                and not in_domain_bl
                and not in_suspicious_db
                and not embedded_bad_domains
            ):
                heuristic_boost -= 0.25 if not kw_hits else 0.20
                reasons.append(
                    "Xác thực email từ header .eml hợp lệ (SPF=pass, DKIM=pass, DMARC=pass)"
                )

        if reply_to:
            rt_email = extract_email(reply_to)
            rt_domain = extract_domain(rt_email)
            if rt_email and (
                self.blacklist.is_blacklisted_email(rt_email)
                or (rt_domain and rt_domain in self.suspicious_domains)
            ):
                heuristic_boost += 0.30
                reasons.append(
                    f"Địa chỉ Reply-To '{rt_email}' nằm trong danh sách đáng ngờ/blacklist"
                )

        risky_files = [
            name
            for name in (attachments or ())
            if Path(name).suffix.lower() in _RISKY_ATTACHMENT_EXTS
        ]
        if risky_files:
            heuristic_boost += 0.20
            reasons.append(
                f"Tệp đính kèm có rủi ro cao: {', '.join(risky_files[:3])}"
            )

        if in_email_bl or in_domain_bl:
            risk_score = 1.0
        elif ai_pred is not None and ai_pred.matched_feedback_override:
            risk_score = content_prob
        elif in_suspicious_db:
            risk_score = min(
                1.0, max(0.80, 0.50 + 0.50 * content_prob + max(0.0, heuristic_boost))
            )
        elif not domain:
            risk_score = max(0.0, min(1.0, content_prob + heuristic_boost))
        elif (
            domain in SHARED_PUBLIC_PROVIDERS or domain in self.trusted_provider_domains
        ):
            risk_score = max(
                0.0, min(1.0, 0.90 * content_prob + 0.10 * dom_prob + heuristic_boost)
            )
        else:
            risk_score = max(
                0.0, min(1.0, 0.70 * content_prob + 0.30 * dom_prob + heuristic_boost)
            )

        is_spam = risk_score >= self.threshold
        added_email = False
        added_domain = False

        if is_spam and auto_blacklist:
            reason_summary = (
                "; ".join(reasons) if reasons else f"ML risk score {risk_score:.2f}"
            )
            if "@" in email:
                added_email = self.blacklist.add_email(
                    email, reason_summary, risk_score
                )
            if (
                domain
                and domain not in SHARED_PUBLIC_PROVIDERS
                and (in_suspicious_db or dom_prob >= 0.75)
            ):
                added_domain = self.blacklist.add_domain(
                    domain, reason_summary, risk_score
                )

        return ClassificationResult(
            sender=email,
            domain=domain,
            is_spam=is_spam,
            risk_score=round(risk_score, 4),
            domain_ml_score=round(dom_prob, 4),
            content_ml_score=round(content_prob, 4),
            reasons=reasons or ["Không phát hiện dấu hiệu spam"],
            blacklisted_email=in_email_bl or added_email,
            blacklisted_domain=in_domain_bl or added_domain,
        )
