"""
Mock reputation provider for deterministic offline testing and synthetic datasets (Milestone M6).
"""

from typing import Dict, Optional

from phishlens.enrichment.base import BaseReputationProvider
from phishlens.enrichment.models import ReputationQueryType, ReputationResult


class MockReputationProvider(BaseReputationProvider):
    """
    In-memory mock provider for reproducible testing without internet access.
    """

    def __init__(self, provider_name: str = "MockThreatIntel", enabled: bool = True):
        self._provider_name = provider_name
        self._enabled = enabled
        self.preconfigured_results: Dict[str, ReputationResult] = {}
        self.query_log: list[tuple[str, ReputationQueryType]] = []

    @property
    def provider_name(self) -> str:
        return self._provider_name

    @property
    def is_configured(self) -> bool:
        return self._enabled

    def add_result(
        self,
        target: str,
        query_type: ReputationQueryType,
        is_malicious: bool,
        malicious_count: int = 15,
        suspicious_count: int = 2,
        total_engines: int = 70,
        reputation_score: float = -50.0,
        error: Optional[str] = None,
    ) -> None:
        """Preconfigure a mock reputation outcome for a specific target."""
        self.preconfigured_results[target.lower()] = ReputationResult(
            target=target,
            query_type=query_type,
            provider_name=self.provider_name,
            is_malicious=is_malicious,
            malicious_count=malicious_count,
            suspicious_count=suspicious_count,
            harmless_count=max(0, total_engines - malicious_count - suspicious_count),
            total_engines=total_engines,
            reputation_score=reputation_score,
            error=error,
        )

    def lookup_ip(self, ip_address: str) -> ReputationResult:
        self.query_log.append((ip_address, ReputationQueryType.IP))
        return self._lookup(ip_address, ReputationQueryType.IP)

    def lookup_domain(self, domain: str) -> ReputationResult:
        self.query_log.append((domain, ReputationQueryType.DOMAIN))
        return self._lookup(domain, ReputationQueryType.DOMAIN)

    def lookup_hash(self, sha256_hash: str) -> ReputationResult:
        self.query_log.append((sha256_hash, ReputationQueryType.HASH))
        return self._lookup(sha256_hash, ReputationQueryType.HASH)

    def _lookup(self, target: str, query_type: ReputationQueryType) -> ReputationResult:
        if not self._enabled:
            return ReputationResult(
                target=target,
                query_type=query_type,
                provider_name=self.provider_name,
                error="Mock provider disabled",
            )

        key = target.lower()
        if key in self.preconfigured_results:
            return self.preconfigured_results[key]

        # Default clean result
        return ReputationResult(
            target=target,
            query_type=query_type,
            provider_name=self.provider_name,
            is_malicious=False,
            malicious_count=0,
            suspicious_count=0,
            harmless_count=70,
            total_engines=70,
            reputation_score=100.0,
        )
