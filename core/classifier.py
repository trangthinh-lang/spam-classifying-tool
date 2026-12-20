"""Spam classifier core powered exclusively by the `spam classification AI` engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import threading
from typing import Any

from core.blacklist import BlacklistManager
from core.constants import (
    SHARED_PUBLIC_PROVIDERS,
    SPAM_AI_LITE_MODEL_PATH,
    SPAM_AI_MODEL_PATH,
)
from core.datasets import extract_domain, extract_email
from core.spam_ai_engine import SpamAIEngine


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
    """Routes all spam analysis & training exclusively to `spam classification AI`."""

    def __init__(
        self,
        model_path: Path = SPAM_AI_MODEL_PATH,
        lite_model_path: Path = SPAM_AI_LITE_MODEL_PATH,
        threshold: float = 0.50,
        blacklist: BlacklistManager | None = None,
        engine: SpamAIEngine | None = None,
    ) -> None:
        self.model_path = model_path
        self.lite_model_path = lite_model_path
        self.threshold = threshold
        self._lock = threading.RLock()
        self.engine: SpamAIEngine = (
            engine
            if engine is not None
            else SpamAIEngine(
                model_path=model_path,
                lite_model_path=lite_model_path,
            )
        )
        self.metrics: dict[str, Any] = {}
        self.blacklist = blacklist if blacklist is not None else BlacklistManager()

    @property
    def is_ready(self) -> bool:
        return self.engine.is_ready

    def train(self, refresh_data: bool = False, verbose: bool = True) -> dict[str, Any]:
        """Retrain the `spam classification AI` model from `spam_classifier.db`."""
        del refresh_data
        with self._lock:
            if verbose:
                print(
                    "Đang huấn luyện mô hình từ thư mục `spam classification AI` "
                    "(SQLite + TF-IDF + Calibrated LinearSVC)..."
                )
            content_metrics = self.engine.retrain(run_cv=False, evaluate=True)
            self.metrics = {
                "trained_at": content_metrics.get("trained_at", ""),
                "content_engine": self.engine.engine_name,
                "content_model": content_metrics,
            }
            return self.metrics

    def load(self) -> bool:
        """Load trained artifacts exclusively from `spam classification AI`."""
        with self._lock:
            if not self.engine.load():
                return False
            content_metrics = self.engine.get_content_metrics()
            self.metrics = {
                "trained_at": content_metrics.get("trained_at", ""),
                "content_engine": self.engine.engine_name,
                "content_model": content_metrics,
            }
            return True

    def ensure_ready(self) -> None:
        with self._lock:
            if self.is_ready:
                return
            if not self.load():
                self.train(verbose=False)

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
        """Classify a message using `spam classification AI` and optional local blacklist."""
        del email_auth, reply_to, attachments, extra_links
        self.ensure_ready()

        email = extract_email(sender)
        domain = extract_domain(email)
        full_text = f"{subject}\n{body}".strip()
        analysis_text = full_text or email

        reasons: list[str] = []
        in_email_bl = self.blacklist.is_blacklisted_email(email)
        in_domain_bl = bool(domain) and self.blacklist.is_blacklisted_domain(domain)
        if in_email_bl:
            reasons.append("Email người gửi đã có trong Blacklist cục bộ")
        if in_domain_bl:
            reasons.append(f"Tên miền '{domain}' đã có trong Blacklist cục bộ")

        ai_pred = self.engine.predict(analysis_text)
        content_prob = ai_pred.spam_prob

        if ai_pred.matched_feedback_override:
            lbl = "SPAM" if ai_pred.is_spam else "HAM"
            reasons.append(
                f"Khớp trực tiếp với mẫu tự học trong spam_classifier.db ({lbl})"
            )

        if in_email_bl or in_domain_bl:
            risk_score = 1.0
            is_spam = True
        elif ai_pred.matched_feedback_override:
            risk_score = content_prob
            is_spam = ai_pred.is_spam
        else:
            risk_score = content_prob
            is_spam = risk_score >= self.threshold

        if is_spam:
            sig_str = ", ".join(feat for feat, _ in ai_pred.top_spam_signals[:4])
            msg = f"Mô hình AI (spam classification AI) phân loại SPAM ({content_prob:.0%})"
            reasons.append(f"{msg} — tín hiệu: {sig_str}" if sig_str else msg)
        else:
            sig_str = ", ".join(feat for feat, _ in ai_pred.top_ham_signals[:4])
            msg = f"Mô hình AI (spam classification AI) phân loại AN TOÀN ({(1.0 - content_prob):.0%})"
            reasons.append(f"{msg} — tín hiệu: {sig_str}" if sig_str else msg)

        added_email = False
        added_domain = False
        if is_spam and auto_blacklist:
            reason_summary = "; ".join(reasons)
            if "@" in email:
                added_email = self.blacklist.add_email(
                    email, reason_summary, risk_score
                )
            if domain and domain not in SHARED_PUBLIC_PROVIDERS and in_domain_bl:
                added_domain = True

        return ClassificationResult(
            sender=email,
            domain=domain,
            is_spam=is_spam,
            risk_score=round(risk_score, 4),
            domain_ml_score=0.0,
            content_ml_score=round(content_prob, 4),
            reasons=reasons,
            blacklisted_email=in_email_bl or added_email,
            blacklisted_domain=in_domain_bl or added_domain,
        )
