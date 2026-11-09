"""
Unified finding and assessment data models (Milestone M7).

Defines standardized schema across all forensic subsystems (M2-M6),
enforcing deterministic scoring, explainability, and explicit limitations.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class SeverityLevel(str, Enum):
    """Forensic severity classification."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ConfidenceLevel(str, Enum):
    """Analytic confidence rating."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class EvidenceSufficiency(str, Enum):
    """Forensic evidence completeness rating."""

    HIGH = "HIGH"
    MODERATE = "MODERATE"
    LIMITED = "LIMITED"
    INSUFFICIENT = "INSUFFICIENT"


class FindingCategory(str, Enum):
    """Subsystem domain category producing the finding."""

    HEADER = "HEADER"
    AUTHENTICATION = "AUTHENTICATION"
    URL = "URL"
    DOMAIN = "DOMAIN"
    ATTACHMENT = "ATTACHMENT"
    REPUTATION = "REPUTATION"
    STRUCTURAL = "STRUCTURAL"


class AssessmentVerdict(str, Enum):
    """
    Standard SOC assessment verdicts.

    Note: "SAFE" is deliberately prohibited in defensive email analysis.
    """

    LIKELY_PHISHING = "LIKELY_PHISHING"
    SUSPICIOUS = "SUSPICIOUS"
    INCONCLUSIVE = "INCONCLUSIVE"
    LIKELY_LEGITIMATE = "LIKELY_LEGITIMATE"


@dataclass
class UnifiedFinding:
    """
    Cross-subsystem normalized finding record.
    """

    finding_id: str
    category: FindingCategory
    severity: SeverityLevel
    confidence: ConfidenceLevel
    title: str
    description: str
    limitations: str
    score_impact: float
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    subsystem_source: Optional[str] = None
    observable_id: Optional[str] = None
    correlation_key: Optional[str] = None
    raw_score_impact: float = 0.0
    corroboration_note: Optional[str] = None
    occurrence_count: int = 1
    source_locations: List[str] = field(default_factory=list)


@dataclass
class ScoreBreakdown:
    """Categorical contribution to total risk score."""

    header_score: float = 0.0
    auth_score: float = 0.0
    url_score: float = 0.0
    attachment_score: float = 0.0
    reputation_score: float = 0.0
    total_score: float = 0.0  # Clamped to [0.0, 100.0]


@dataclass
class AssessmentSummary:
    """
    Synthesized verdict and quantitative justification.
    """

    verdict: AssessmentVerdict
    risk_score: float
    confidence: ConfidenceLevel
    justification: str
    score_breakdown: ScoreBreakdown
    critical_findings_count: int = 0
    high_findings_count: int = 0
    medium_findings_count: int = 0
    low_findings_count: int = 0
    info_findings_count: int = 0
    findings_count: int = 0
    evidence_sufficiency: EvidenceSufficiency = EvidenceSufficiency.MODERATE
    subsystem_status: Dict[str, str] = field(default_factory=dict)
    triggered_rules: List[str] = field(default_factory=list)
    supporting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    missing_evidence: List[str] = field(default_factory=list)
    contradictory_evidence: List[str] = field(default_factory=list)
    confidence_limitations: List[str] = field(default_factory=list)
    response_recommendations: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        """Convert assessment summary to dictionary."""

        def _serialize(obj: Any) -> Any:
            if isinstance(obj, datetime):
                return obj.isoformat()
            if isinstance(obj, Enum):
                return obj.value
            if isinstance(obj, list):
                return [_serialize(item) for item in obj]
            if isinstance(obj, dict):
                return {k: _serialize(v) for k, v in obj.items()}
            if hasattr(obj, "__dataclass_fields__"):
                return _serialize(asdict(obj))
            return obj

        return _serialize(asdict(self))  # type: ignore[no-any-return]
