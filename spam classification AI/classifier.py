"""Bilingual (Vietnamese + English) Spam/Ham Naive Bayes classifier with fast TF-IDF similarity & self-learning."""

from __future__ import annotations

import html
import math
import random
import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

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
WORD_RE = re.compile(r"[a-z0-9@]+")

LEET_TRANS = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "0": "o"})

# Cap tokens per email so very long MIME/HTML emails stay fast and balanced against short texts
MAX_TOKENS_PER_DOC = 350

# Common Vietnamese + English filler words excluded from explanatory signal display
STOPWORDS = {
    # Vietnamese
    "va", "cua", "la", "co", "cho", "tai", "voi", "tu", "den", "nay", "da", "se",
    "khi", "chi", "trong", "tren", "de", "duoc", "bi", "ra", "vao", "di", "ve",
    "mot", "nhung", "cac", "thi", "ma", "neu", "lai", "roi",
    # English
    "the", "and", "for", "that", "this", "with", "you", "are", "from", "have",
    "not", "but", "your", "all", "can", "was", "has", "will", "one", "out",
    "they", "its", "about", "what", "when", "there", "been", "would", "their",
    "more", "some", "into", "just", "than", "then", "also", "very", "here",
    "were", "which", "them", "like", "only", "could", "over", "after", "other",
}


def strip_accents(text: str) -> str:
    """Convert accented characters (Vietnamese, etc.) to ASCII equivalents."""
    text = text.replace("đ", "d").replace("Đ", "D")
    nfd = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")


def extract_emojis(text: str) -> list[str]:
    """Extract emoji/symbol characters that often differentiate spam and ham."""
    emojis: list[str] = []
    for ch in text:
        cp = ord(ch)
        if (
            0x1F300 <= cp <= 0x1FAFF
            or 0x2600 <= cp <= 0x27BF
            or cp in (0x203C, 0x2049, 0x2764)
        ):
            emojis.append(ch)
    return emojis


def normalize_for_exact_match(text: str) -> str:
    """Canonical form used to detect exact matches (e.g., user-corrected emails)."""
    lowered = strip_accents(text.strip().lower())
    return re.sub(r"\s+", " ", lowered)


def normalize_token(raw_token: str) -> str:
    """Normalize stretched letters and mixed leet-speak tokens like nh4n, mi3n, ng4y."""
    token = REPEAT_CHAR_RE.sub(r"\1", raw_token)
    has_alpha = any("a" <= c <= "z" for c in token)
    has_leet = any(c in "@4310" for c in token)
    if has_alpha and has_leet:
        if not re.fullmatch(r"\d+(?:k|tr\d*|h|p|km|kg|d|s|st|nd|rd|th|am|pm|mins?|hrs?|wks?|mths?|gb|mb)", token):
            token = token.translate(LEET_TRANS)
    return token


def extract_features(text: str) -> list[str]:
    """Extract lexical, bigram, and structural features for both Vietnamese and English emails."""
    features: list[str] = []
    original = text.strip()
    if not original:
        return features

    # Inspect prefix for structural cues (keeps huge emails fast)
    sample = original[:6000]

    # 1. Structural / signal features
    urls = URL_RE.findall(sample)
    if urls:
        features.append("[CO_LINK_URL]")
        seen_domains: set[str] = set()
        for url in urls[:10]:
            u = url.lower()
            if u.startswith("www."):
                u = "http://" + u
            try:
                domain = urlparse(u).netloc.lstrip("www.")
                if domain and domain not in seen_domains:
                    seen_domains.add(domain)
                    features.append(f"[DOMAIN:{domain}]")
            except ValueError:
                pass

    if EMAIL_RE.search(sample):
        features.append("[CO_EMAIL_LIEN_HE]")
    if PHONE_RE.search(sample):
        features.append("[CO_SO_DIEN_THOAI]")
    if MONEY_RE.search(sample):
        features.append("[CO_SO_TIEN]")
    if PERCENT_RE.search(sample):
        features.append("[CO_PHAN_TRAM]")
    if "!!" in sample:
        features.append("[NHIEU_DAU_CHAM_THAN]")

    alpha_chars = [ch for ch in sample[:1500] if ch.isalpha()]
    if len(alpha_chars) >= 12:
        upper_ratio = sum(1 for ch in alpha_chars if ch.isupper()) / len(alpha_chars)
        if upper_ratio >= 0.55:
            features.append("[VIET_HOA_NHIEU]")

    for emo in set(extract_emojis(sample[:1000])):
        features.append(f"[EMOJI:{emo}]")

    # 2. Clean text for lexical extraction
    cleaned = html.unescape(sample)
    cleaned = HTML_TAG_RE.sub(" ", cleaned)
    cleaned = URL_RE.sub(" ", cleaned)
    cleaned = EMAIL_RE.sub(" ", cleaned)
    cleaned = OBFUSCATED_WORD_RE.sub(
        lambda m: re.sub(r"[._\-]", "", m.group(0)), cleaned
    )
    cleaned = SPACED_WORD_RE.sub(lambda m: m.group(0).replace(" ", ""), cleaned)
    cleaned = strip_accents(cleaned.lower())

    raw_tokens = WORD_RE.findall(cleaned)
    tokens: list[str] = []
    for tok in raw_tokens:
        if len(tok) > 24:
            continue  # Skip base64 / hex / random hash noise
        norm = normalize_token(tok)
        if norm.isdigit():
            if len(norm) == 6:
                features.append("[MA_6_SO_OTP]")
            continue
        if len(norm) >= 2:
            tokens.append(norm)
            if len(tokens) >= MAX_TOKENS_PER_DOC:
                break

    # Binary presence of unigrams per email (robust across mixed short SMS & long emails)
    seen_unigrams: set[str] = set()
    for tok in tokens:
        if tok not in seen_unigrams:
            seen_unigrams.add(tok)
            features.append(tok)

    # Binary presence of bigrams (cap bigrams on long emails to keep vocab compact)
    seen_bigrams: set[str] = set()
    for i in range(min(len(tokens) - 1, 160)):
        bg = f"{tokens[i]} {tokens[i + 1]}"
        if bg not in seen_bigrams:
            seen_bigrams.add(bg)
            features.append(bg)

    return features


@dataclass
class SimilarEmail:
    email_id: int
    category: str
    message: str
    similarity: float
    source: str
    dataset_name: str = "dataset"


@dataclass
class FeatureContribution:
    feature: str
    score: float  # Positive => pushes toward spam, Negative => pushes toward ham


@dataclass
class PredictionResult:
    category: str
    confidence: float
    spam_prob: float
    ham_prob: float
    top_spam_features: list[FeatureContribution]
    top_ham_features: list[FeatureContribution]
    similar_emails: list[SimilarEmail]
    matched_feedback_override: bool = False


class SpamClassifier:
    """Multinomial Naive Bayes spam classifier with fast inverted-index TF-IDF similarity."""

    def __init__(self, alpha: float = 0.5, feedback_weight: float = 4.0) -> None:
        self.alpha = alpha
        self.feedback_weight = feedback_weight

        self.class_doc_weights: dict[str, float] = {"spam": 0.0, "ham": 0.0}
        self.class_feature_weights: dict[str, defaultdict[str, float]] = {
            "spam": defaultdict(float),
            "ham": defaultdict(float),
        }
        self.class_total_features: dict[str, float] = {"spam": 0.0, "ham": 0.0}
        self.vocab: set[str] = set()

        # Inverted index for fast TF-IDF cosine similarity over 10k+ records
        self._records: list[dict[str, Any]] = []
        self._doc_freq: Counter[str] = Counter()
        self._idf: dict[str, float] = {}
        self._doc_norms: list[float] = []
        self._inverted_index: dict[str, list[tuple[int, float]]] = {}
        self._feedback_exact_map: dict[str, str] = {}

    def train(self, emails: list[dict[str, Any]], build_similarity_index: bool = True) -> None:
        """Train classifier and optionally build inverted TF-IDF index from SQLite records."""
        self.class_doc_weights = {"spam": 0.0, "ham": 0.0}
        self.class_feature_weights = {
            "spam": defaultdict(float),
            "ham": defaultdict(float),
        }
        self.class_total_features = {"spam": 0.0, "ham": 0.0}
        self.vocab = set()
        self._records = []
        self._doc_freq = Counter()
        self._idf = {}
        self._doc_norms = []
        self._inverted_index = {}
        self._feedback_exact_map = {}

        doc_features_list: list[list[str]] = []

        for row in emails:
            category = row["category"].strip().lower()
            if category not in ("spam", "ham"):
                continue
            message = row["message"]
            source = row.get("source", "dataset")
            weight = self.feedback_weight if source == "user_feedback" else 1.0

            feats = extract_features(message)
            self._records.append(row)
            if build_similarity_index:
                doc_features_list.append(feats)

            if source == "user_feedback":
                self._feedback_exact_map[normalize_for_exact_match(message)] = category

            self.class_doc_weights[category] += weight
            for feat in feats:
                self.vocab.add(feat)
                self.class_feature_weights[category][feat] += weight
                self.class_total_features[category] += weight

            if build_similarity_index:
                for feat in set(feats):
                    self._doc_freq[feat] += 1

        if not build_similarity_index:
            return

        total_docs = max(len(self._records), 1)
        max_df = max(int(total_docs * 0.25), 50)
        self._idf = {
            feat: math.log((total_docs + 1) / (df + 1)) + 1.0
            for feat, df in self._doc_freq.items()
        }

        inv: defaultdict[str, list[tuple[int, float]]] = defaultdict(list)
        norms: list[float] = []
        for doc_idx, feats in enumerate(doc_features_list):
            sq_sum = 0.0
            for feat in set(feats):
                if feat in STOPWORDS:
                    continue
                if self._doc_freq[feat] > max_df and not feat.startswith("["):
                    continue
                w = self._idf.get(feat, 1.0)
                inv[feat].append((doc_idx, w))
                sq_sum += w * w
            norms.append(math.sqrt(sq_sum))

        self._inverted_index = dict(inv)
        self._doc_norms = norms

    def learn_incremental(self, record: dict[str, Any]) -> None:
        """Incrementally update Naive Bayes weights and similarity index in O(len(message))."""
        category = record["category"].strip().lower()
        if category not in ("spam", "ham"):
            return
        message = record["message"]
        source = record.get("source", "user_feedback")
        weight = self.feedback_weight if source == "user_feedback" else 1.0

        feats = extract_features(message)
        doc_idx = len(self._records)
        self._records.append(record)

        if source == "user_feedback":
            self._feedback_exact_map[normalize_for_exact_match(message)] = category

        self.class_doc_weights[category] += weight
        for feat in feats:
            self.vocab.add(feat)
            self.class_feature_weights[category][feat] += weight
            self.class_total_features[category] += weight

        total_docs = max(len(self._records), 1)
        sq_sum = 0.0
        for feat in set(feats):
            self._doc_freq[feat] += 1
            idf = math.log((total_docs + 1) / (self._doc_freq[feat] + 1)) + 1.0
            self._idf[feat] = idf
            if feat in STOPWORDS:
                continue
            self._inverted_index.setdefault(feat, []).append((doc_idx, idf))
            sq_sum += idf * idf
        self._doc_norms.append(math.sqrt(sq_sum))

    def _feature_log_prob(self, feat: str, category: str) -> float:
        vocab_size = max(len(self.vocab), 1)
        count = self.class_feature_weights[category].get(feat, 0.0)
        denom = self.class_total_features[category] + self.alpha * vocab_size
        return math.log((count + self.alpha) / denom)

    def find_similar(self, message: str, top_k: int = 3) -> list[SimilarEmail]:
        """Find top-K most similar labeled emails from SQLite using the inverted index."""
        if top_k <= 0 or not self._records:
            return []
        feats = extract_features(message)
        if not feats:
            return []

        q_weights: dict[str, float] = {}
        q_sq = 0.0
        for feat in set(feats):
            if feat in STOPWORDS:
                continue
            if feat not in self._inverted_index:
                continue
            w = self._idf.get(feat, 1.0)
            q_weights[feat] = w
            q_sq += w * w

        q_norm = math.sqrt(q_sq)
        if q_norm == 0.0:
            return []

        dots: defaultdict[int, float] = defaultdict(float)
        for feat, q_w in q_weights.items():
            for doc_idx, d_w in self._inverted_index[feat]:
                dots[doc_idx] += q_w * d_w

        scored: list[tuple[float, int]] = []
        for doc_idx, dot in dots.items():
            d_norm = self._doc_norms[doc_idx]
            if d_norm > 0.0:
                scored.append((dot / (q_norm * d_norm), doc_idx))

        scored.sort(key=lambda item: item[0], reverse=True)

        results: list[SimilarEmail] = []
        seen_msgs: set[str] = set()
        for sim, doc_idx in scored:
            row = self._records[doc_idx]
            msg_key = row["message"][:160].strip().lower()
            if msg_key in seen_msgs:
                continue
            seen_msgs.add(msg_key)
            results.append(
                SimilarEmail(
                    email_id=int(row.get("id", 0)),
                    category=row["category"],
                    message=row["message"],
                    similarity=min(sim, 1.0),
                    source=row.get("source", "dataset"),
                    dataset_name=row.get("dataset_name", "dataset"),
                )
            )
            if len(results) >= top_k:
                break
        return results

    def predict(self, message: str, top_k_similar: int = 3) -> PredictionResult:
        """Analyze an email message against the trained SQLite dataset."""
        total_weight = self.class_doc_weights["spam"] + self.class_doc_weights["ham"]
        if total_weight == 0:
            raise RuntimeError("Mô hình chưa được huấn luyện (database trống).")

        feats = extract_features(message)

        log_prior_spam = math.log(self.class_doc_weights["spam"] / total_weight)
        log_prior_ham = math.log(self.class_doc_weights["ham"] / total_weight)

        log_spam = log_prior_spam
        log_ham = log_prior_ham

        contributions: list[FeatureContribution] = []
        for feat in feats:
            if feat not in self.vocab:
                continue
            lp_spam = self._feature_log_prob(feat, "spam")
            lp_ham = self._feature_log_prob(feat, "ham")
            log_spam += lp_spam
            log_ham += lp_ham

            if feat not in STOPWORDS:
                contributions.append(
                    FeatureContribution(feature=feat, score=lp_spam - lp_ham)
                )

        max_log = max(log_spam, log_ham)
        exp_spam = math.exp(log_spam - max_log)
        exp_ham = math.exp(log_ham - max_log)
        spam_prob = exp_spam / (exp_spam + exp_ham)
        ham_prob = exp_ham / (exp_spam + exp_ham)

        predicted = "spam" if spam_prob >= ham_prob else "ham"
        confidence = max(spam_prob, ham_prob)
        matched_feedback_override = False

        exact_key = normalize_for_exact_match(message)
        if exact_key in self._feedback_exact_map:
            fb_label = self._feedback_exact_map[exact_key]
            if fb_label != predicted:
                predicted = fb_label
                matched_feedback_override = True
                if fb_label == "spam":
                    spam_prob = max(spam_prob, 0.85)
                    ham_prob = 1.0 - spam_prob
                else:
                    ham_prob = max(ham_prob, 0.85)
                    spam_prob = 1.0 - ham_prob
                confidence = max(spam_prob, ham_prob)

        unique_contribs: dict[str, float] = {}
        for item in contributions:
            if item.feature not in unique_contribs:
                unique_contribs[item.feature] = item.score

        spam_signals = sorted(
            [FeatureContribution(f, s) for f, s in unique_contribs.items() if s > 0.25],
            key=lambda x: x.score,
            reverse=True,
        )[:5]
        ham_signals = sorted(
            [FeatureContribution(f, s) for f, s in unique_contribs.items() if s < -0.25],
            key=lambda x: x.score,
        )[:5]

        similar = self.find_similar(message, top_k=top_k_similar)

        return PredictionResult(
            category=predicted,
            confidence=confidence,
            spam_prob=spam_prob,
            ham_prob=ham_prob,
            top_spam_features=spam_signals,
            top_ham_features=ham_signals,
            similar_emails=similar,
            matched_feedback_override=matched_feedback_override,
        )


def evaluate_cross_validation(
    emails: list[dict[str, Any]], k: int = 5, seed: int = 42
) -> dict[str, Any]:
    """Run stratified k-fold cross-validation on the current SQLite dataset (fast feature cache)."""
    # Pre-extract features once so 5-fold CV over 11,000+ emails finishes in ~2 seconds
    cached: list[tuple[str, list[str], str, str]] = []
    for row in emails:
        cat = row["category"].strip().lower()
        if cat not in ("spam", "ham"):
            continue
        cached.append(
            (
                cat,
                extract_features(row["message"]),
                row.get("source", "dataset"),
                row.get("dataset_name", "dataset"),
            )
        )

    spam_rows = [r for r in cached if r[0] == "spam"]
    ham_rows = [r for r in cached if r[0] == "ham"]

    rng = random.Random(seed)
    rng.shuffle(spam_rows)
    rng.shuffle(ham_rows)

    folds: list[list[tuple[str, list[str], str, str]]] = [[] for _ in range(k)]
    for idx, row in enumerate(spam_rows):
        folds[idx % k].append(row)
    for idx, row in enumerate(ham_rows):
        folds[idx % k].append(row)

    alpha = 0.5
    tp = fp = tn = fn = 0
    per_ds: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # [correct, total]

    for fold_idx in range(k):
        test_set = folds[fold_idx]
        doc_w = {"spam": 0.0, "ham": 0.0}
        feat_w: dict[str, defaultdict[str, float]] = {
            "spam": defaultdict(float),
            "ham": defaultdict(float),
        }
        tot_f = {"spam": 0.0, "ham": 0.0}
        vocab: set[str] = set()

        for i, fold in enumerate(folds):
            if i == fold_idx:
                continue
            for cat, feats, src, _ in fold:
                w = 4.0 if src == "user_feedback" else 1.0
                doc_w[cat] += w
                for f in feats:
                    vocab.add(f)
                    feat_w[cat][f] += w
                    tot_f[cat] += w

        v_size = max(len(vocab), 1)
        denom_spam = tot_f["spam"] + alpha * v_size
        denom_ham = tot_f["ham"] + alpha * v_size
        lp_prior_spam = math.log(doc_w["spam"] / (doc_w["spam"] + doc_w["ham"]))
        lp_prior_ham = math.log(doc_w["ham"] / (doc_w["spam"] + doc_w["ham"]))

        for actual, feats, _, ds_name in test_set:
            ls = lp_prior_spam
            lh = lp_prior_ham
            for f in feats:
                if f not in vocab:
                    continue
                ls += math.log((feat_w["spam"].get(f, 0.0) + alpha) / denom_spam)
                lh += math.log((feat_w["ham"].get(f, 0.0) + alpha) / denom_ham)
            pred = "spam" if ls >= lh else "ham"

            per_ds[ds_name][1] += 1
            if pred == actual:
                per_ds[ds_name][0] += 1

            if actual == "spam" and pred == "spam":
                tp += 1
            elif actual == "ham" and pred == "spam":
                fp += 1
            elif actual == "ham" and pred == "ham":
                tn += 1
            else:
                fn += 1

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        (2 * precision * recall) / (precision + recall)
        if (precision + recall)
        else 0.0
    )

    return {
        "folds": k,
        "total": total,
        "accuracy": accuracy * 100.0,
        "precision": precision * 100.0,
        "recall": recall * 100.0,
        "f1": f1 * 100.0,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "per_dataset": {
            ds: {
                "correct": corr,
                "total": tot,
                "accuracy": (corr / tot) * 100.0 if tot else 0.0,
            }
            for ds, (corr, tot) in sorted(per_ds.items())
        },
    }
