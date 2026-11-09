"""Authentication subsystem: independent SPF, DKIM, DMARC, and ARC verification."""

from phishlens.auth.arc import ARCAnalyzer
from phishlens.auth.dkim import DKIMVerifier
from phishlens.auth.dmarc import DMARCEvaluator
from phishlens.auth.dns_resolver import (
    BaseDNSResolver,
    LiveDNSResolver,
    MockDNSResolver,
    ZeroNetworkDNSResolver,
)
from phishlens.auth.engine import AuthenticationEngine
from phishlens.auth.rules import AuthenticationRulesEngine
from phishlens.auth.spf import SPFEvaluator

__all__ = [
    "BaseDNSResolver",
    "LiveDNSResolver",
    "MockDNSResolver",
    "ZeroNetworkDNSResolver",
    "SPFEvaluator",
    "DKIMVerifier",
    "DMARCEvaluator",
    "ARCAnalyzer",
    "AuthenticationRulesEngine",
    "AuthenticationEngine",
]
