"""
Base reputation provider interface (Milestone M6).

Defines the contract for external threat intelligence integrations.
Enforces that queries receive only sanitized observables (hashes, domains, public IPs).
"""

from abc import ABC, abstractmethod

from phishlens.enrichment.models import ReputationQueryType, ReputationResult


class BaseReputationProvider(ABC):
    """
    Abstract base class for external reputation sources.
    """

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable provider identifier."""
        pass

    @property
    @abstractmethod
    def is_configured(self) -> bool:
        """Returns True if the provider has necessary API credentials and is enabled."""
        pass

    @abstractmethod
    def lookup_ip(self, ip_address: str) -> ReputationResult:
        """Query reputation for a public IP address."""
        pass

    @abstractmethod
    def lookup_domain(self, domain: str) -> ReputationResult:
        """Query reputation for a domain hostname."""
        pass

    @abstractmethod
    def lookup_hash(self, sha256_hash: str) -> ReputationResult:
        """Query reputation for a cryptographic attachment hash."""
        pass

    def query(self, target: str, query_type: ReputationQueryType) -> ReputationResult:
        """Dispatch query to appropriate lookup method."""
        if query_type == ReputationQueryType.IP:
            return self.lookup_ip(target)
        elif query_type == ReputationQueryType.DOMAIN:
            return self.lookup_domain(target)
        elif query_type == ReputationQueryType.HASH:
            return self.lookup_hash(target)
        else:
            return ReputationResult(
                target=target,
                query_type=query_type,
                provider_name=self.provider_name,
                error=f"Unsupported query type: {query_type}",
            )
