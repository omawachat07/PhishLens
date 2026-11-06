"""
Unit tests for Milestone M7: Explainable Detection Engine, Assessment and Reports.

Verifies:
- Cross-milestone finding normalization (UnifiedFinding).
- Bounded explainable scoring [0.0, 100.0] and categorical breakdown.
- Verdict synthesis: LIKELY_PHISHING, SUSPICIOUS, INCONCLUSIVE, LIKELY_LEGITIMATE.
- Strict prohibition of "SAFE" verdict.
- Report exports: JSON, Markdown, and safe sanitized HTML (zero scripts).
"""

import json

from phishlens.core.attachment_models import AttachmentFinding, AttachmentInspectionReport
from phishlens.core.models import (
    AuthenticationReport,
    DMARCResult,
    HeaderCollection,
    HeaderEvidence,
    HeaderFinding,
    HeaderForensicsReport,
    IdentityAddress,
    MessageMetadata,
    ParsedEmail,
    RouteAnalysis,
    SenderIdentityAnalysis,
    SPFResult,
)
from phishlens.core.url_models import URLAnalysisReport, URLFinding
from phishlens.detectors.scoring_engine import DeterministicScoringEngine
from phishlens.reporting.finding_model import (
    AssessmentVerdict,
    ConfidenceLevel,
)
from phishlens.reporting.report_generator import InvestigationReport


def _make_dummy_email() -> ParsedEmail:
    return ParsedEmail(
        raw_bytes=b"From: test@sender.com\r\nSubject: Test\r\n\r\nHello",
        sha256="abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
        size_bytes=52,
        headers=HeaderCollection(),
        metadata=MessageMetadata(
            subject="Urgent Security Alert",
            from_header="Security Team <security@bank.com>",
            date="Sat, 31 Oct 2026 10:00:00 +0000",
        ),
        parts=[],
        is_multipart=False,
    )


def test_scoring_clean_email():
    """Verify clean email with positive auth produces LIKELY_LEGITIMATE (and NEVER 'SAFE')."""
    engine = DeterministicScoringEngine()
    from_addr = IdentityAddress(address="user@example.com", domain="example.com")
    header_report = HeaderForensicsReport(
        route_analysis=RouteAnalysis(),
        sender_identity=SenderIdentityAnalysis(from_addresses=[from_addr]),
        auth_headers=[],
        all_ips=[],
        findings=[],
    )
    auth_report = AuthenticationReport(
        spf=SPFResult(status="pass", relevant_domain="example.com"),
        dmarc=DMARCResult(status="pass", policy="reject"),
    )
    unified, summary = engine.synthesize(
        header_report=header_report,
        auth_report=auth_report,
    )

    assert len(unified) == 0
    assert summary.risk_score == 0.0
    assert summary.verdict == AssessmentVerdict.LIKELY_LEGITIMATE
    # Explicitly verify the word "SAFE" is not used as verdict
    assert "SAFE" not in summary.verdict.value


def test_scoring_zero_findings_unauthenticated_inconclusive():
    """Verify zero findings without positive cryptographic authentication yields INCONCLUSIVE."""
    engine = DeterministicScoringEngine()
    unified, summary = engine.synthesize()

    assert len(unified) == 0
    assert summary.risk_score == 0.0
    assert summary.verdict == AssessmentVerdict.INCONCLUSIVE


def test_scoring_critical_phishing_email():
    """Verify critical findings immediately drive LIKELY_PHISHING verdict."""
    engine = DeterministicScoringEngine()

    att_report = AttachmentInspectionReport(
        total_attachments=1,
        findings=[
            AttachmentFinding(
                finding_id="ATT-RTLO-001",
                category="ATTACHMENT_ANOMALY",
                severity="CRITICAL",
                confidence="HIGH",
                title="RTLO Spoofing",
                explanation="Filename contains RTLO character",
                limitations="Static scan",
                attachment_filename="evil.exe",
                attachment_sha256="1234",
            )
        ],
    )

    unified, summary = engine.synthesize(attachment_report=att_report)
    assert len(unified) == 1
    assert summary.critical_findings_count == 1
    assert summary.verdict == AssessmentVerdict.LIKELY_PHISHING
    assert summary.confidence == ConfidenceLevel.HIGH


def test_scoring_suspicious_verdict():
    """Verify combination of multiple high severity findings triggers SUSPICIOUS."""
    engine = DeterministicScoringEngine()

    header_report = HeaderForensicsReport(
        route_analysis=RouteAnalysis(),
        sender_identity=SenderIdentityAnalysis(),
        auth_headers=[],
        all_ips=[],
        findings=[
            HeaderFinding(
                finding_id="HDR-ID-001",
                category="IDENTITY",
                severity="HIGH",
                confidence="HIGH",
                title="From header mismatch",
                explanation="From domain does not match envelope",
                limitations="Header comparison",
                evidence=[HeaderEvidence(header_name="From", header_value="test@phish.com")],
            )
        ],
    )

    url_report = URLAnalysisReport(
        total_urls_extracted=1,
        unique_urls_count=1,
        findings=[
            URLFinding(
                finding_id="URL-LOOK-001",
                category="LOOKALIKE",
                severity="HIGH",
                confidence="HIGH",
                title="Lookalike domain impersonation",
                explanation="Target impersonates bank.com",
                limitations="Levenshtein distance heuristic",
                defanged_url="https://bannk[.]com",
            )
        ],
    )

    unified, summary = engine.synthesize(header_report=header_report, url_report=url_report)
    assert len(unified) == 2
    assert summary.high_findings_count == 2
    assert summary.verdict in (AssessmentVerdict.SUSPICIOUS, AssessmentVerdict.LIKELY_PHISHING)


def test_scoring_score_bounded_to_100():
    """Ensure cumulative score never exceeds 100.0 even under excessive findings."""
    engine = DeterministicScoringEngine()

    # Stack many findings
    att_findings = [
        AttachmentFinding(
            finding_id=f"ATT-TEST-{i}",
            category="ACTIVE_CONTENT",
            severity="CRITICAL",
            confidence="HIGH",
            title=f"Critical Payload {i}",
            explanation="Malicious content",
            limitations="None",
            attachment_filename=f"file_{i}.exe",
            attachment_sha256=f"hash_{i}",
        )
        for i in range(5)
    ]
    att_report = AttachmentInspectionReport(total_attachments=5, findings=att_findings)

    unified, summary = engine.synthesize(attachment_report=att_report)
    assert summary.risk_score == 100.0
    assert summary.score_breakdown.total_score == 100.0


def test_investigation_report_exports():
    """Verify JSON, Markdown, and HTML export generation."""
    email = _make_dummy_email()
    engine = DeterministicScoringEngine()

    auth_report = AuthenticationReport(
        dmarc=DMARCResult(
            status="fail",
            from_domain="bank.com",
            policy="reject",
            effective_policy="reject",
        ),
        spf=SPFResult(status="fail", client_ip="198.51.100.1", relevant_domain="bank.com"),
    )

    unified, summary = engine.synthesize(auth_report=auth_report)
    report = InvestigationReport(
        email=email,
        summary=summary,
        findings=unified,
        auth_report=auth_report,
    )

    # 1. JSON Export
    json_str = report.to_json()
    assert json_str.startswith("{")
    parsed_json = json.loads(json_str)
    assert parsed_json["case_id"] == report.case_id
    assert parsed_json["assessment"]["verdict"] in [v.value for v in AssessmentVerdict]

    # 2. Markdown Export
    md_str = report.to_markdown()
    assert "# PhishLens Forensic Case Report" in md_str
    assert "DMARC Verification Failed" in md_str
    assert "Executive Summary" in md_str

    # 3. HTML Export
    html_str = report.to_html()
    assert "<!DOCTYPE html>" in html_str
    assert report.case_id in html_str
    # Critical security assertion: HTML report must NOT have script tags
    assert "<script" not in html_str.lower()
