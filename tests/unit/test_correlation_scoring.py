"""
Tests for correlation-aware finding aggregation and score derivation (Phase 3).

Verifies that:
1. Exact duplicate findings are suppressed to 0.0 points.
2. Repeated observations of the same domain in multiple URLs receive discounted weight.
3. Cross-subsystem corroboration of the same domain (e.g. Header From + URL body)
   is bounded to prevent double-counting.
4. Independent indicators across different observables (e.g. sender domain + attachment)
   retain full independent additive weight.
5. Findings remain individually visible in the deliverable report with corroboration notes.
6. Scoring is deterministic and reproducible.
"""

from phishlens.core.attachment_models import AttachmentFinding, AttachmentInspectionReport
from phishlens.core.models import (
    AuthenticationReport,
    DMARCResult,
    HeaderEvidence,
    HeaderFinding,
    HeaderForensicsReport,
    RouteAnalysis,
    SenderIdentityAnalysis,
    SPFResult,
)
from phishlens.core.url_models import URLAnalysisReport, URLFinding
from phishlens.detectors.scoring_engine import DeterministicScoringEngine
from phishlens.reporting.finding_model import AssessmentVerdict


def _make_dummy_header_report(findings):
    return HeaderForensicsReport(
        route_analysis=RouteAnalysis(),
        sender_identity=SenderIdentityAnalysis(),
        auth_headers=[],
        all_ips=[],
        findings=findings,
    )


def _make_dummy_url_report(findings):
    return URLAnalysisReport(
        total_urls_extracted=len(findings),
        unique_urls_count=len(findings),
        findings=findings,
    )


def test_paypal_cross_source_corroboration():
    """
    Verify the PayPal sample scenario:
    - URL-LOOKALIKE-004 (Combosquatting on paypal-security-update.com, HIGH, 25.0 raw).
    - HDR-BRAND-001 (Sender lookalike on paypal-security-update.com, HIGH, 20.0 raw).
    Cross-subsystem corroboration bounds secondary at 50% (+10.0), totaling 35.0 (SUSPICIOUS).
    """
    engine = DeterministicScoringEngine()

    header_report = _make_dummy_header_report(
        findings=[
            HeaderFinding(
                finding_id="HDR-BRAND-001",
                category="IDENTITY",
                severity="HIGH",
                confidence="HIGH",
                title="Sender Domain Impersonates Brand 'PayPal'",
                explanation="From address uses domain paypal-security-update.com",
                limitations="Watchlist heuristic",
                evidence=[
                    HeaderEvidence("From", "support@paypal-security-update.com"),
                    HeaderEvidence("domain", "paypal-security-update.com"),
                ],
            )
        ]
    )

    url_report = _make_dummy_url_report(
        findings=[
            URLFinding(
                finding_id="URL-LOOKALIKE-004",
                category="LOOKALIKE_IMPERSONATION",
                severity="HIGH",
                confidence="HIGH",
                title="Combosquatting Brand Impersonation Domain",
                explanation="Domain paypal-security-update.com is combosquatted",
                limitations="Registrable domain heuristic",
                evidence=[{"domain": "paypal-security-update.com"}],
            )
        ]
    )

    unified, summary = engine.synthesize(
        header_report=header_report,
        url_report=url_report,
    )

    # 1. Both findings must remain individually visible in report
    assert len(unified) == 2
    rule_ids = [f.finding_id for f in unified]
    assert "URL-LOOKALIKE-004" in rule_ids
    assert "HDR-BRAND-001" in rule_ids

    # 2. Primary finding gets full weight (25.0)
    url_f = next(f for f in unified if f.finding_id == "URL-LOOKALIKE-004")
    assert url_f.score_impact == 25.0
    assert "primary" in (url_f.correlation_key or "")

    # 3. Secondary finding receives bounded corroboration (50% of 20.0 = 10.0)
    hdr_f = next(f for f in unified if f.finding_id == "HDR-BRAND-001")
    assert hdr_f.score_impact == 10.0
    assert "cross_subsystem" in (hdr_f.correlation_key or "")
    assert hdr_f.corroboration_note is not None
    assert "bounded at 50%" in hdr_f.corroboration_note

    # 4. Total score must be exactly 35.0 (not inflated 45.0)
    assert summary.risk_score == 35.0
    assert summary.score_breakdown.url_score == 25.0
    assert summary.score_breakdown.header_score == 10.0
    assert summary.score_breakdown.total_score == 35.0

    # 5. Verdict is SUSPICIOUS (2 HIGH indicators, score >= 35.0)
    assert summary.verdict == AssessmentVerdict.SUSPICIOUS


def test_exact_duplicate_rule_suppression():
    """Verify that multiple occurrences of identical rule on same observable contribute 0.0."""
    engine = DeterministicScoringEngine()

    url_report = _make_dummy_url_report(
        findings=[
            URLFinding(
                finding_id="URL-IP-001",
                category="SUSPICIOUS_STRUCTURE",
                severity="HIGH",
                confidence="HIGH",
                title="Direct IP Literal",
                explanation="Link uses direct IP",
                limitations="Static URL",
                evidence=[{"domain": "198.51.100.42"}],
            ),
            # Identical finding for second link to same host
            URLFinding(
                finding_id="URL-IP-001",
                category="SUSPICIOUS_STRUCTURE",
                severity="HIGH",
                confidence="HIGH",
                title="Direct IP Literal",
                explanation="Second link uses direct IP",
                limitations="Static URL",
                evidence=[{"domain": "198.51.100.42"}],
            ),
        ]
    )

    unified, summary = engine.synthesize(url_report=url_report)

    assert len(unified) == 2
    # First contributes full raw 25.0
    assert unified[0].score_impact == 25.0
    # Duplicate contributes 0.0
    assert unified[1].score_impact == 0.0
    assert "duplicate" in (unified[1].correlation_key or "")
    assert summary.risk_score == 25.0


def test_repeated_domain_in_multiple_urls():
    """Verify multiple different rules on the same domain are discounted."""
    engine = DeterministicScoringEngine()

    url_report = _make_dummy_url_report(
        findings=[
            URLFinding(
                finding_id="URL-LOOKALIKE-004",
                category="LOOKALIKE_IMPERSONATION",
                severity="HIGH",
                confidence="HIGH",
                title="Combosquatting Domain",
                explanation="Domain evil-bank.com is combosquatted",
                limitations="Static",
                evidence=[{"domain": "evil-bank.com"}],
            ),
            URLFinding(
                finding_id="URL-PORT-001",
                category="SUSPICIOUS_STRUCTURE",
                severity="MEDIUM",
                confidence="HIGH",
                title="Non-standard port",
                explanation="URL uses non-standard port 8080",
                limitations="Static",
                evidence=[{"domain": "evil-bank.com"}],
            ),
        ]
    )

    unified, summary = engine.synthesize(url_report=url_report)

    assert len(unified) == 2
    # Primary (25.0)
    assert unified[0].score_impact == 25.0
    # Secondary intrasystem (15.0 discounted by 75% = 3.8)
    assert unified[1].score_impact == 3.8
    assert summary.risk_score == 28.8


def test_independent_indicators_retain_full_additive_weights():
    """Verify independent observables (domain vs attachment) retain full independent scores."""
    engine = DeterministicScoringEngine()

    # Sender identity finding
    header_report = _make_dummy_header_report(
        findings=[
            HeaderFinding(
                finding_id="HDR-BRAND-001",
                category="IDENTITY",
                severity="HIGH",
                confidence="HIGH",
                title="Sender Domain Impersonates Brand",
                explanation="Domain fake-corp.com",
                limitations="Static",
                evidence=[HeaderEvidence("domain", "fake-corp.com")],
            )
        ]
    )

    # Malicious executable attachment
    attachment_report = AttachmentInspectionReport(
        total_attachments=1,
        findings=[
            AttachmentFinding(
                finding_id="ATT-EXEC-001",
                category="DANGEROUS_TYPE",
                severity="HIGH",
                confidence="HIGH",
                title="Executable Binary Attachment",
                explanation="File Invoice.exe contains PE header",
                limitations="Static",
                attachment_filename="Invoice.exe",
                attachment_sha256="abcdef1234567890",
                evidence=[{"sha256": "abcdef1234567890", "filename": "Invoice.exe"}],
            )
        ],
    )

    unified, summary = engine.synthesize(
        header_report=header_report,
        attachment_report=attachment_report,
    )

    # Both findings target different observables (domain:fake-corp.com vs file:abcdef1234567890)
    assert len(unified) == 2
    for f in unified:
        assert f.score_impact == f.raw_score_impact

    # Total score is fully additive: 20.0 (Header) + 25.0 (Attachment) = 45.0
    assert summary.score_breakdown.header_score == 20.0
    assert summary.score_breakdown.attachment_score == 25.0
    assert summary.risk_score == 45.0
    assert summary.verdict == AssessmentVerdict.SUSPICIOUS


def test_independent_url_and_authentication_indicators():
    """Verify URL and Authentication failures on different scopes retain independent scores."""
    engine = DeterministicScoringEngine()

    url_report = _make_dummy_url_report(
        findings=[
            URLFinding(
                finding_id="URL-PORT-001",
                category="SUSPICIOUS_STRUCTURE",
                severity="MEDIUM",
                confidence="HIGH",
                title="Non-standard port",
                explanation="URL uses port 8080",
                limitations="Static",
                evidence=[{"url": "http://198.51.100.42:8080/doc"}],
            )
        ]
    )

    auth_report = AuthenticationReport(
        dmarc=DMARCResult(
            status="fail",
            policy="none",
            from_domain="other-domain.example",
        ),
        spf=SPFResult(
            status="fail",
            client_ip="192.0.2.1",
            sender="user@other-domain.example",
        ),
    )

    unified, summary = engine.synthesize(url_report=url_report, auth_report=auth_report)

    # DMARC fail (20.0) + SPF fail (15.0) + URL port (15.0) = 50.0
    assert summary.score_breakdown.auth_score == 35.0
    assert summary.score_breakdown.url_score == 15.0
    assert summary.risk_score == 50.0


def test_scoring_determinism_and_reproducibility():
    """Verify synthesize is strictly deterministic across repeated executions."""
    engine = DeterministicScoringEngine()

    header_report = _make_dummy_header_report(
        findings=[
            HeaderFinding(
                finding_id="HDR-BRAND-001",
                category="IDENTITY",
                severity="HIGH",
                confidence="HIGH",
                title="Sender Domain Impersonates Brand",
                explanation="Lookalike sender",
                limitations="None",
                evidence=[HeaderEvidence("domain", "paypal-security-update.com")],
            )
        ]
    )

    # Run twice
    u1, s1 = engine.synthesize(header_report=header_report)
    u2, s2 = engine.synthesize(header_report=header_report)

    assert s1.risk_score == s2.risk_score
    assert s1.verdict == s2.verdict
    assert len(u1) == len(u2)
    assert [f.score_impact for f in u1] == [f.score_impact for f in u2]
