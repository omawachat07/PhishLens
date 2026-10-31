"""
Header forensics coordinator subsystem.

Orchestrates routing hop reconstruction, sender identity investigation,
upstream Authentication-Results trust evaluation, and deterministic header findings.
"""

from typing import List, Optional, Sequence, Union

from phishlens.core.models import (
    HeaderCollection,
    HeaderForensicsReport,
    IPAddressEvidence,
    ParsedEmail,
)
from phishlens.detectors.header_rules import HeaderForensicsRulesEngine
from phishlens.parsers.auth_results import AuthResultsParser
from phishlens.parsers.hops import IPClassifier, RouteReconstructor
from phishlens.parsers.identity import SenderIdentityAnalyzer


class HeaderForensicsAnalyzer:
    """
    Forensic investigation engine for RFC 5322 email headers.

    Coordinates:
    - Chronological routing hop reconstruction and latency analysis.
    - Sender identity (From, Sender, Reply-To, Return-Path) alignment.
    - Upstream Authentication-Results verification against trusted gateway allowlists.
    - Rule-based finding generation with explicit limitations.
    """

    def __init__(self, trusted_gateways: Optional[Sequence[str]] = None):
        self.trusted_gateways = list(trusted_gateways or [])
        self.route_reconstructor = RouteReconstructor()
        self.identity_analyzer = SenderIdentityAnalyzer()
        self.auth_parser = AuthResultsParser(trusted_gateways=self.trusted_gateways)
        self.rules_engine = HeaderForensicsRulesEngine()

    def analyze(
        self, target: Union[ParsedEmail, HeaderCollection]
    ) -> HeaderForensicsReport:
        """
        Execute full header forensics analysis on a ParsedEmail or HeaderCollection.
        """
        if isinstance(target, ParsedEmail):
            headers = target.headers
        else:
            headers = target

        # 1. Received header route reconstruction
        received_lines = headers.get_raw_values("Received")
        route_analysis = self.route_reconstructor.analyze_route(received_lines)

        # 2. Sender identity analysis
        identity_analysis = self.identity_analyzer.analyze(headers)

        # 3. Authentication-Results analysis and trust assessment
        auth_analysis = self.auth_parser.parse_all(headers)

        # 4. Extract any additional originating IPs from X-headers
        extra_ips = self._extract_additional_originating_ips(headers)
        all_ips = list(route_analysis.all_extracted_ips) + extra_ips

        # 5. Deterministic rule evaluation
        findings = self.rules_engine.evaluate(
            route=route_analysis,
            identity=identity_analysis,
            auth_headers=auth_analysis,
        )

        return HeaderForensicsReport(
            route_analysis=route_analysis,
            sender_identity=identity_analysis,
            auth_headers=auth_analysis,
            findings=findings,
            all_ips=all_ips,
        )

    def _extract_additional_originating_ips(
        self, headers: HeaderCollection
    ) -> List[IPAddressEvidence]:
        """Scan additional headers known to hold client IPs (e.g., X-Originating-IP)."""
        extra: List[IPAddressEvidence] = []
        for hdr_name in ("X-Originating-IP", "X-Sender-IP", "X-Real-IP"):
            for h in headers.get_all(hdr_name):
                val = h.display_value.strip("[] ()")
                version, classification, warning = IPClassifier.classify(val)
                if version is not None:
                    warn_list = [warning] if warning else []
                    extra.append(
                        IPAddressEvidence(
                            ip=val,
                            version=version,
                            classification=classification,
                            header_source=hdr_name,
                            evidence_position=h.index,
                            warnings=warn_list,
                        )
                    )
        return extra
