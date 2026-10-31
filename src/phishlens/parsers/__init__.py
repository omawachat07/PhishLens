"""Email parsing subsystem: safe RFC 5322 header ingestion and MIME part traversal."""

from phishlens.parsers.auth_results import AuthResultsParser
from phishlens.parsers.email_parser import EmailParser
from phishlens.parsers.header_forensics import HeaderForensicsAnalyzer
from phishlens.parsers.header_parser import HeaderParser
from phishlens.parsers.hops import IPClassifier, ReceivedHeaderParser, RouteReconstructor
from phishlens.parsers.identity import SenderIdentityAnalyzer
from phishlens.parsers.mime_parser import MIMEParser

__all__ = [
    "EmailParser",
    "HeaderParser",
    "MIMEParser",
    "ReceivedHeaderParser",
    "RouteReconstructor",
    "IPClassifier",
    "SenderIdentityAnalyzer",
    "AuthResultsParser",
    "HeaderForensicsAnalyzer",
]
