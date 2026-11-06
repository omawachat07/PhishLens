"""
Email Detection Engineering Lab Data Models (Milestone M3).

Provides standardized, email-specific data structures for:
- Versioned email detection rules and lifecycle states.
- 10 distinct email attack families.
- Regression and independent evaluation datasets.
- Honest performance metrics reporting real measured denominators.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class RuleLifecycleStatus(str, Enum):
    """Lifecycle status of an email detection rule."""

    DRAFT = "DRAFT"
    TESTING = "TESTING"
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"


class AttackFamily(str, Enum):
    """Specific email attack vector taxonomy (strictly email-focused)."""

    DISPLAY_NAME_SPOOFING = "Display-Name Impersonation"
    REPLY_TO_DIVERSION = "Reply-To / From Mismatch"
    RETURN_PATH_MISALIGNMENT = "Return-Path Alignment Failure"
    AUTHENTICATION_FAILURE = "SPF / DKIM / DMARC Failure"
    LOOKALIKE_DOMAIN = "Lookalike Sender / Target Domain"
    DECEPTIVE_ANCHOR = "HTML Anchor Text vs Destination Mismatch"
    CREDENTIAL_LURE = "Credential Harvesting Lure & Forms"
    ATTACHMENT_DECEPTION = "Suspicious Attachment Naming & Type"
    TRANSIT_ROUTING_ANOMALY = "Suspicious Transit Routing Anomalies"
    BUSINESS_EMAIL_COMPROMISE = "Business Email Compromise (BEC)"


class RuleSeverity(str, Enum):
    """Detection rule severity ratings."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class DetectionRule:
    """
    Versioned, explainable email threat detection rule.
    """

    rule_id: str
    name: str
    version: str
    status: RuleLifecycleStatus
    attack_family: AttackFamily
    description: str
    attack_behavior: str
    required_signals: List[str]
    detection_logic_summary: str
    severity: RuleSeverity
    confidence_weight: float
    score_impact: float
    evidence_schema: List[str]
    false_positive_considerations: str
    known_limitations: str
    mitre_attack_id: Optional[str] = None
    mitre_attack_name: Optional[str] = None
    test_fixtures: List[str] = field(default_factory=list)
    changelog: List[Dict[str, str]] = field(default_factory=list)
    author: str = "PhishLens Detection Engineering Team"

    def to_dict(self) -> Dict[str, Any]:
        """Convert rule definition to dictionary."""
        d = asdict(self)
        d["status"] = self.status.value
        d["attack_family"] = self.attack_family.value
        d["severity"] = self.severity.value
        return d


@dataclass
class RuleEvaluationStats:
    """Empirical performance metrics for a single detection rule."""

    rule_id: str
    rule_name: str
    attack_family: str
    status: str
    triggers_on_phish: int = 0
    triggers_on_benign: int = 0
    total_evaluated: int = 0
    trigger_rate_phish: float = 0.0
    trigger_rate_benign: float = 0.0


@dataclass
class DatasetSampleRecord:
    """Metadata describing a labeled validation or regression sample."""

    sample_id: str
    filename: str
    category: str
    ground_truth: str  # 'PHISHING' or 'BENIGN'
    description: str
    provenance: str
    limitations: str
    dataset_type: str  # 'synthetic_regression' or 'independent_evaluation'
    file_path: Optional[str] = None


@dataclass
class ConfusionMatrix:
    """Forensic confusion matrix tracking decided and conservative inconclusive states."""

    true_positives: int = 0
    true_negatives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    inconclusive_phish: int = 0
    inconclusive_benign: int = 0

    @property
    def total_samples(self) -> int:
        return (
            self.true_positives
            + self.true_negatives
            + self.false_positives
            + self.false_negatives
            + self.inconclusive_phish
            + self.inconclusive_benign
        )

    @property
    def decided_samples(self) -> int:
        return (
            self.true_positives + self.true_negatives + self.false_positives + self.false_negatives
        )


@dataclass
class LabEvaluationResult:
    """Complete evaluation report with real measured denominators and sample size disclosures."""

    dataset_name: str
    dataset_type: str
    total_samples: int
    phishing_samples: int
    benign_samples: int
    confusion_matrix: ConfusionMatrix
    precision: float
    recall: float
    f1_score: float
    specificity: float
    false_positive_rate: float
    decision_coverage: float
    sample_size_disclosure: str
    per_rule_stats: List[RuleEvaluationStats] = field(default_factory=list)
    per_family_stats: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    false_positives: List[Dict[str, Any]] = field(default_factory=list)
    false_negatives: List[Dict[str, Any]] = field(default_factory=list)
    inconclusive_cases: List[Dict[str, Any]] = field(default_factory=list)
    sample_results: List[Dict[str, Any]] = field(default_factory=list)
    evaluation_timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize evaluation result to dictionary."""
        return {
            "dataset_name": self.dataset_name,
            "dataset_type": self.dataset_type,
            "total_samples": self.total_samples,
            "phishing_samples": self.phishing_samples,
            "benign_samples": self.benign_samples,
            "confusion_matrix": asdict(self.confusion_matrix),
            "performance_metrics": {
                "precision": self.precision,
                "recall": self.recall,
                "f1_score": self.f1_score,
                "specificity": self.specificity,
                "false_positive_rate": self.false_positive_rate,
                "decision_coverage": self.decision_coverage,
            },
            "sample_size_disclosure": self.sample_size_disclosure,
            "per_rule_stats": [asdict(r) for r in self.per_rule_stats],
            "per_family_stats": self.per_family_stats,
            "false_positives_count": len(self.false_positives),
            "false_negatives_count": len(self.false_negatives),
            "inconclusive_count": len(self.inconclusive_cases),
            "sample_results_count": len(self.sample_results),
            "evaluation_timestamp": self.evaluation_timestamp.isoformat(),
        }
