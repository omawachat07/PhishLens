"""Enrichment subsystem: consent-controlled reputation intelligence lookups (Milestone M6)."""

from phishlens.enrichment.base import BaseReputationProvider
from phishlens.enrichment.mock_provider import MockReputationProvider
from phishlens.enrichment.models import (
    ConsentRecord,
    ReputationFinding,
    ReputationQueryType,
    ReputationReport,
    ReputationResult,
)
from phishlens.enrichment.service import EnrichmentService
from phishlens.enrichment.virustotal import VirusTotalProvider

__all__ = [
    "BaseReputationProvider",
    "ConsentRecord",
    "EnrichmentService",
    "MockReputationProvider",
    "ReputationFinding",
    "ReputationQueryType",
    "ReputationReport",
    "ReputationResult",
    "VirusTotalProvider",
]
