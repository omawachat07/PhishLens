"""
PhishLens Email Detection Engineering Lab Package (Milestone M3).
"""

from phishlens.detection_lab.catalog import get_default_rule_catalog
from phishlens.detection_lab.models import (
    AttackFamily,
    ConfusionMatrix,
    DatasetSampleRecord,
    DetectionRule,
    LabEvaluationResult,
    RuleEvaluationStats,
    RuleLifecycleStatus,
    RuleSeverity,
)
from phishlens.detection_lab.runner import DetectionLabRunner

__all__ = [
    "AttackFamily",
    "ConfusionMatrix",
    "DatasetSampleRecord",
    "DetectionLabRunner",
    "DetectionRule",
    "LabEvaluationResult",
    "RuleEvaluationStats",
    "RuleLifecycleStatus",
    "RuleSeverity",
    "get_default_rule_catalog",
]
