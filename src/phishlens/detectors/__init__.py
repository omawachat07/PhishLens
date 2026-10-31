"""Defensive detection subsystem: lookalike domains, header anomalies, URLs, attachments."""

from phishlens.detectors.domain_intelligence import DomainIntelligenceEngine
from phishlens.detectors.header_rules import HeaderForensicsRulesEngine
from phishlens.detectors.lookalike_detector import LookalikeDetector, damerau_levenshtein_distance
from phishlens.detectors.url_analyzer import URLAnalyzer

__all__ = [
    "HeaderForensicsRulesEngine",
    "DomainIntelligenceEngine",
    "LookalikeDetector",
    "URLAnalyzer",
    "damerau_levenshtein_distance",
]
