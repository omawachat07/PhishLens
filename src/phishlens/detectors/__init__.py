"""Defensive detection subsystem: lookalike domains, header anomalies, URLs, attachments."""

from phishlens.detectors.archive_inspector import SafeArchiveInspector
from phishlens.detectors.attachment_analyzer import AttachmentAnalyzer
from phishlens.detectors.attachment_sniffing import (
    check_double_extension,
    check_rtlo_spoofing,
    sanitize_filename,
    sniff_file_type,
)
from phishlens.detectors.domain_intelligence import DomainIntelligenceEngine
from phishlens.detectors.header_rules import HeaderForensicsRulesEngine
from phishlens.detectors.lookalike_detector import LookalikeDetector, damerau_levenshtein_distance
from phishlens.detectors.scoring_engine import DeterministicScoringEngine
from phishlens.detectors.url_analyzer import URLAnalyzer

__all__ = [
    "AttachmentAnalyzer",
    "DeterministicScoringEngine",
    "DomainIntelligenceEngine",
    "HeaderForensicsRulesEngine",
    "LookalikeDetector",
    "SafeArchiveInspector",
    "URLAnalyzer",
    "check_double_extension",
    "check_rtlo_spoofing",
    "damerau_levenshtein_distance",
    "sanitize_filename",
    "sniff_file_type",
]
