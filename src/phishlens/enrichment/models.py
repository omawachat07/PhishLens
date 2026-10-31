"""
Data models for consent-gated reputation enrichment (Milestone M6).

Strictly enforces analyst consent, zero payload leakage, and structured findings.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class ReputationQueryType(str, Enum):
    """Categorization of observables queried against reputation providers."""

    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"


@dataclass(frozen=True)
class ConsentRecord:
    """
    Analyst authorization record required before any external lookup occurs.
    """

    granted: bool
    analyst_id: str = "analyst"
    timestamp: datetime = field(default_factory=datetime.now)
    scope: str = "observables_only"  # hashes and domains only, never raw content
    notes: Optional[str] = None


@dataclass
class ReputationResult:
    """
    Structured outcome of a reputation query against an external provider.
    """

    target: str
    query_type: ReputationQueryType
    provider_name: str
    is_malicious: bool = False
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    total_engines: int = 0
    reputation_score: Optional[float] = None
    cached: bool = False
    error: Optional[str] = None
    raw_details: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class ReputationFinding:
    """
    Forensic finding derived from external reputation intelligence.
    """

    finding_id: str
    category: str  # 'REPUTATION'
    severity: str  # 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    confidence: str  # 'LOW', 'MEDIUM', 'HIGH'
    title: str
    explanation: str
    limitations: str
    target: str
    query_type: str
    evidence: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class ReputationReport:
    """
    Aggregated report of all reputation queries performed for an investigation.
    """

    consent_granted: bool
    analyst_id: Optional[str] = None
    total_queries: int = 0
    results: List[ReputationResult] = field(default_factory=list)
    findings: List[ReputationFinding] = field(default_factory=list)
    provider_statuses: Dict[str, str] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        """Convert report to serializable dictionary."""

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
