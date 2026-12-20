"""Core SPAM classification & blacklist engine."""

from core.blacklist import BlacklistEntry, BlacklistManager
from core.classifier import ClassificationResult, PurePythonLinearModel, SpamClassifier
from core.constants import (
    BLACKLIST_JSON,
    BLACKLIST_TXT,
    CACHE_DIR,
    DATA_DIR,
    DEMO_SAMPLES,
    LITE_MODEL_PATH,
    MODEL_PATH,
    SHARED_PUBLIC_PROVIDERS,
    SPAM_AI_DB_PATH,
    SPAM_AI_DIR,
    SPAM_AI_LITE_MODEL_PATH,
    SPAM_AI_META_PATH,
    SPAM_AI_MODEL_PATH,
)
from core.spam_ai_engine import PurePythonCalibratedSVM, SpamAIEngine, SpamAIPrediction
from core.datasets import (
    DatasetLoader,
    LoadedDatasets,
    extract_domain,
    extract_email,
    normalize_domain,
)
from core.eml_parser import (
    ParsedEmail,
    parse_email_files,
    parse_email_payload,
    parse_eml_bytes,
)
from core.file_extractor import (
    SUPPORTED_FILE_EXTENSIONS,
    extract_messages_from_file,
    extract_messages_from_paths,
)
from core.forward_parser import ForwardedOrigin, extract_forwarded_email

__all__ = [
    "BLACKLIST_JSON",
    "BLACKLIST_TXT",
    "BlacklistEntry",
    "BlacklistManager",
    "CACHE_DIR",
    "ClassificationResult",
    "DATA_DIR",
    "DEMO_SAMPLES",
    "DatasetLoader",
    "ForwardedOrigin",
    "LITE_MODEL_PATH",
    "LoadedDatasets",
    "MODEL_PATH",
    "ParsedEmail",
    "PurePythonCalibratedSVM",
    "PurePythonLinearModel",
    "SHARED_PUBLIC_PROVIDERS",
    "SPAM_AI_DB_PATH",
    "SPAM_AI_DIR",
    "SPAM_AI_LITE_MODEL_PATH",
    "SPAM_AI_META_PATH",
    "SPAM_AI_MODEL_PATH",
    "SUPPORTED_FILE_EXTENSIONS",
    "SpamAIEngine",
    "SpamAIPrediction",
    "SpamClassifier",
    "extract_domain",
    "extract_email",
    "extract_forwarded_email",
    "extract_messages_from_file",
    "extract_messages_from_paths",
    "normalize_domain",
    "parse_email_files",
    "parse_email_payload",
    "parse_eml_bytes",
]
