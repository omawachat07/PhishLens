"""Core data models, configuration loader, and pipeline orchestrator contracts."""

from phishlens.core.exceptions import (
    EmailTooLargeError,
    EmptyEmailError,
    HeaderLimitExceededError,
    IngestionError,
    MIMELimitExceededError,
    MIMEParsingError,
    PhishLensError,
)
from phishlens.core.ingestion_service import IngestionService
from phishlens.core.models import (
    HeaderCollection,
    HeaderField,
    MessageMetadata,
    MIMEPart,
    ParsedEmail,
    ParsingIssue,
    SafetyLimits,
)

__all__ = [
    "PhishLensError",
    "IngestionError",
    "EmptyEmailError",
    "EmailTooLargeError",
    "HeaderLimitExceededError",
    "MIMELimitExceededError",
    "MIMEParsingError",
    "SafetyLimits",
    "ParsingIssue",
    "HeaderField",
    "HeaderCollection",
    "MIMEPart",
    "MessageMetadata",
    "ParsedEmail",
    "IngestionService",
]
