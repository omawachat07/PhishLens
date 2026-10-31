"""Defensive detection subsystem: lookalike domains, header anomalies, URLs, attachments."""

from phishlens.detectors.header_rules import HeaderForensicsRulesEngine

__all__ = [
    "HeaderForensicsRulesEngine",
]
