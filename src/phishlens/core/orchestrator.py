"""
End-to-end investigation pipeline orchestrator (Milestone M8).

Integrates all defensive subsystems:
Ingestion (M0/M1) -> Headers (M2) -> Authentication (M3) -> URLs (M4) ->
Attachments (M5) -> Consent-Gated Reputation (M6) -> Detection & Scoring (M7) ->
SQLite Persistence (M8).
"""

from typing import List, Optional, Sequence, Union

from phishlens.auth.dns_resolver import (
    BaseDNSResolver,
    MockDNSResolver,
    ZeroNetworkDNSResolver,
)
from phishlens.auth.engine import AuthenticationEngine
from phishlens.core.ingestion_service import IngestionService
from phishlens.core.url_models import URLIntelligenceConfig
from phishlens.detectors.attachment_analyzer import AttachmentAnalyzer
from phishlens.detectors.scoring_engine import DeterministicScoringEngine
from phishlens.detectors.url_analyzer import URLAnalysisReport, URLAnalyzer
from phishlens.enrichment.base import BaseReputationProvider
from phishlens.enrichment.models import ConsentRecord, ReputationReport
from phishlens.enrichment.service import EnrichmentService
from phishlens.parsers.header_forensics import HeaderForensicsAnalyzer
from phishlens.parsers.hops import IPClassifier
from phishlens.reporting.finding_model import AssessmentSummary, UnifiedFinding
from phishlens.reporting.report_generator import InvestigationReport
from phishlens.storage.database import InvestigationDatabase


class PhishLensEngine:
    """
    Unified defensive email analysis engine.
    """

    def __init__(
        self,
        trusted_gateways: Optional[Sequence[str]] = None,
        dns_resolver: Optional[BaseDNSResolver] = None,
        reputation_providers: Optional[List[BaseReputationProvider]] = None,
        database: Optional[InvestigationDatabase] = None,
        offline_mode: bool = False,
        url_config: Optional[URLIntelligenceConfig] = None,
    ):
        self._offline_mode = offline_mode
        self.trusted_gateways = list(trusted_gateways or [])

        # Ingestion
        self.ingestion_service = IngestionService()

        # Header forensics (M2)
        self.header_analyzer = HeaderForensicsAnalyzer(trusted_gateways=self.trusted_gateways)

        # Authentication (M3)
        if self._offline_mode and dns_resolver is None:
            self.dns_resolver: BaseDNSResolver = ZeroNetworkDNSResolver()
        else:
            self.dns_resolver = dns_resolver or (
                ZeroNetworkDNSResolver() if self._offline_mode else None
            )  # type: ignore[assignment]
        self.auth_engine = AuthenticationEngine(
            resolver=self.dns_resolver,
            trusted_gateways=self.trusted_gateways,
            offline_mode=self._offline_mode,
        )

        # URL and Domain intelligence (M4)
        self.url_analyzer = URLAnalyzer(config=url_config)

        # Attachment inspection (M5)
        self.attachment_analyzer = AttachmentAnalyzer()

        # Reputation enrichment (M6)
        self.enrichment_service = EnrichmentService(
            providers=reputation_providers or [],
            enabled=not self._offline_mode,
        )

        # Detection, scoring and verdict synthesis (M7)
        self.scoring_engine = DeterministicScoringEngine()

        # Persistence (M8)
        self.database = database or InvestigationDatabase()

    @property
    def offline_mode(self) -> bool:
        return self._offline_mode

    @offline_mode.setter
    def offline_mode(self, value: bool) -> None:
        self._offline_mode = bool(value)
        if hasattr(self, "auth_engine"):
            self.auth_engine.offline_mode = self._offline_mode
            self.auth_engine.spf_evaluator.offline_mode = self._offline_mode
            self.auth_engine.dkim_verifier.offline_mode = self._offline_mode
            self.auth_engine.dmarc_evaluator.offline_mode = self._offline_mode
            if self._offline_mode and not isinstance(self.dns_resolver, MockDNSResolver):
                self.dns_resolver = ZeroNetworkDNSResolver()
                self.auth_engine.resolver = self.dns_resolver
                self.auth_engine.spf_evaluator.resolver = self.dns_resolver
                self.auth_engine.dkim_verifier.resolver = self.dns_resolver
                self.auth_engine.dmarc_evaluator.resolver = self.dns_resolver
        if hasattr(self, "enrichment_service"):
            self.enrichment_service.enabled = not self._offline_mode

    def analyze(
        self,
        raw_email: Union[str, bytes],
        consent: Optional[ConsentRecord] = None,
        save: bool = True,
        case_id: Optional[str] = None,
        source_type: str = "pasted_rfc5322",
    ) -> InvestigationReport:
        """
        Execute full end-to-end investigation pipeline on an email.
        """
        # Step 1: Safe Ingestion (M0/M1)
        raw_bytes = raw_email.encode("utf-8") if isinstance(raw_email, str) else raw_email
        parsed_email = self.ingestion_service.ingest_bytes(raw_bytes)

        # Step 2: Header Forensics and Routing (M2)
        header_report = self.header_analyzer.analyze(parsed_email)

        # Determine apparent connecting IP for SPF evaluation
        connecting_ip = None
        entry_hop = header_report.route_analysis.apparent_entry_gateway_hop
        if entry_hop:
            connecting_ip = entry_hop.from_tcp_peer_ip or entry_hop.from_claimed_ip

        # Step 3: Independent Authentication Verification (M3)
        auth_report = self.auth_engine.verify(parsed_email, client_ip=connecting_ip)

        # Step 4: URL & Domain Intelligence (M4)
        url_report = self.url_analyzer.analyze_email(parsed_email)

        # Step 5: Safe Attachment Inspection (M5)
        attachment_report = self.attachment_analyzer.analyze(parsed_email)

        # Step 6: Consent-Gated Reputation Enrichment (M6)
        reputation_report: Optional[ReputationReport] = None
        if not self.offline_mode and consent and consent.granted:
            # Collect observables
            domains = [d.domain for d in url_report.domains_analyzed if d.domain]
            hashes = [a.sha256 for a in attachment_report.inspected_attachments]
            public_ips = [
                ip.ip for ip in header_report.all_ips if IPClassifier.is_public_eligible(ip.ip)
            ]
            for d in url_report.domains_analyzed:
                if d.is_ip_literal and IPClassifier.is_public_eligible(d.raw_hostname):
                    public_ips.append(d.raw_hostname)

            reputation_report = self.enrichment_service.enrich(
                consent=consent,
                domains=domains,
                file_hashes=hashes,
                ip_addresses=public_ips,
            )

        # Step 7: Deterministic Scoring & Assessment (M7)
        unified_findings, summary = self.scoring_engine.synthesize(
            header_report=header_report,
            auth_report=auth_report,
            url_report=url_report,
            attachment_report=attachment_report,
            reputation_report=reputation_report,
        )

        # Step 8: Assemble Deliverable Report (M7)
        report = InvestigationReport(
            email=parsed_email,
            summary=summary,
            findings=unified_findings,
            header_report=header_report,
            auth_report=auth_report,
            url_report=url_report,
            attachment_report=attachment_report,
            reputation_report=reputation_report,
            case_id=case_id,
            source_type=source_type,
        )

        # Step 9: Database Persistence (M8)
        if save and self.database:
            self.database.save_investigation(report)

        return report

    def analyze_urls(
        self, raw_urls: List[str]
    ) -> tuple[URLAnalysisReport, List[UnifiedFinding], AssessmentSummary]:
        """
        Execute standalone URL & domain investigation pipeline without email envelope.
        Safe static analysis only: no network detonations or outbound HTTP requests.
        """
        url_report = self.url_analyzer.analyze_urls(raw_urls)
        unified_findings, summary = self.scoring_engine.synthesize(url_report=url_report)
        return url_report, unified_findings, summary
