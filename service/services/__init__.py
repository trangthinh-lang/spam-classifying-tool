"""Application service orchestrating ML classification and blacklist storage."""

from service.services.spam_service import SpamGuardService, get_spam_service

__all__ = ["SpamGuardService", "get_spam_service"]
