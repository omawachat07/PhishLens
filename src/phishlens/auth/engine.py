"""
Email authentication investigation engine coordinator.

Orchestrates independent evaluation of SPF, DKIM, DMARC, and ARC, preserves
upstream reported headers, and compiles evidence-linked AuthenticationReports.
"""

from typing import Optional, Sequence

from phishlens.auth.arc import ARCAnalyzer
from phishlens.auth.dkim import DKIMVerifier
from phishlens.auth.dmarc import DMARCEvaluator
from phishlens.auth.dns_resolver import BaseDNSResolver, LiveDNSResolver
from phishlens.auth.rules import AuthenticationRulesEngine
from phishlens.auth.spf import SPFEvaluator
from phishlens.core.models import (
    AuthenticationReport,
    ParsedEmail,
)
from phishlens.parsers.auth_results import AuthResultsParser


class AuthenticationEngine:
    """
    Forensic email authentication engine.

    Coordinates independent verification of:
    - RFC 7208 Sender Policy Framework (SPF)
    - RFC 6376 DomainKeys Identified Mail (DKIM)
    - RFC 7489 DMARC Policy and Alignment
    - RFC 8617 Authenticated Received Chain (ARC)

    Preserves upstream Authentication-Results telemetry while maintaining strict
    separation from independently verified verdicts.
    """

    def __init__(
        self,
        resolver: Optional[BaseDNSResolver] = None,
        trusted_gateways: Optional[Sequence[str]] = None,
        offline_mode: bool = False,
    ):
        self.resolver = resolver or LiveDNSResolver()
        self.trusted_gateways = list(trusted_gateways or [])
        self.offline_mode = offline_mode
        self.spf_evaluator = SPFEvaluator(self.resolver, offline_mode=offline_mode)
        self.dkim_verifier = DKIMVerifier(self.resolver, offline_mode=offline_mode)
        self.dmarc_evaluator = DMARCEvaluator(self.resolver, offline_mode=offline_mode)
        self.arc_analyzer = ARCAnalyzer(self.resolver)
        self.auth_results_parser = AuthResultsParser(trusted_gateways=self.trusted_gateways)
        self.rules_engine = AuthenticationRulesEngine()

    def verify(
        self,
        email: ParsedEmail,
        client_ip: Optional[str] = None,
        helo_domain: Optional[str] = None,
    ) -> AuthenticationReport:
        """
        Execute independent authentication verification.

        Args:
            email: ParsedEmail model.
            client_ip: Explicitly supplied connecting SMTP IP from a trusted boundary gateway.
            helo_domain: Optional SMTP HELO domain for SPF fallback.
        """
        envelope_sender = email.metadata.return_path or email.metadata.from_header

        # 1. Evaluate SPF independently
        spf_result = self.spf_evaluator.evaluate(
            client_ip=client_ip,
            sender=envelope_sender,
            helo_domain=helo_domain,
        )

        # 2. Verify DKIM signatures independently
        dkim_results = self.dkim_verifier.verify(
            raw_bytes=email.raw_bytes,
            headers=email.headers,
        )

        # 3. Evaluate DMARC alignment and policy independently
        dmarc_result = self.dmarc_evaluator.evaluate(
            from_address_or_domain=email.metadata.from_header,
            spf_result=spf_result,
            dkim_results=dkim_results,
        )

        # 4. Assess ARC chain
        arc_result = self.arc_analyzer.analyze(
            raw_bytes=email.raw_bytes,
            headers=email.headers,
        )

        # 5. Preserve upstream reported Authentication-Results
        reported_headers = self.auth_results_parser.parse_all(email.headers)

        # 6. Evaluate authentication rules
        findings = self.rules_engine.evaluate(
            spf=spf_result,
            dkim_sigs=dkim_results,
            dmarc=dmarc_result,
            arc=arc_result,
        )

        # 7. Collect DNS audit observations
        dns_obs = self.resolver.get_observations()

        return AuthenticationReport(
            spf=spf_result,
            dkim_signatures=dkim_results,
            dmarc=dmarc_result,
            arc=arc_result,
            reported_auth_headers=reported_headers,
            dns_observations=dns_obs,
            findings=findings,
        )
