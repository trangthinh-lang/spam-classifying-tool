"""Application services orchestrating ML classification, blacklist, and TMail inbox."""

from service.services.spam_service import SpamGuardService, get_spam_service
from service.services.tmail_service import (
    ForwardedInboxService,
    TMailClient,
    TMailError,
    get_inbox_service,
)

__all__ = [
    "ForwardedInboxService",
    "SpamGuardService",
    "TMailClient",
    "TMailError",
    "get_inbox_service",
    "get_spam_service",
]
