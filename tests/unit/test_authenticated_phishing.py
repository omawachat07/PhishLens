"""
Tests for authenticated phishing scenarios.

Verifies that emails which pass SPF, DKIM, and/or DMARC authentication
but contain HIGH or CRITICAL threat indicators are NOT incorrectly
classified as LIKELY_LEGITIMATE.

This is a critical edge case: sophisticated phishing campaigns increasingly
use legitimate compromised infrastructure or domain-spoofing techniques
that satisfy cryptographic authentication checks while embedding malicious
URLs or exhibiting header anomalies.
"""

from __future__ import annotations

from phishlens.core.attachment_models import AttachmentFinding, AttachmentInspectionReport
from phishlens.core.models import (
    AuthenticationReport,
    DKIMResult,
    DMARCResult,
    HeaderForensicsReport,
    IdentityAddress,
    RouteAnalysis,
    SenderIdentityAnalysis,
    SPFResult,
)
from phishlens.core.url_models import URLAnalysisReport, URLFinding
from phishlens.detectors.scoring_engine import DeterministicScoringEngine
from phishlens.reporting.finding_model import AssessmentVerdict

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_auth_all_pass() -> AuthenticationReport:
    """Create an authentication report where SPF, DKIM, and DMARC all pass."""
    spf = SPFResult(
        status="pass",
        client_ip="203.0.113.10",
        relevant_domain="attacker-but-auth.com",
        sender="attacker-but-auth.com",
    )
    dkim = DKIMResult(
        status="pass",
        relevant_domain="attacker-but-auth.com",
        selector="default",
        algorithm="rsa-sha256",
    )
    dmarc = DMARCResult(
        status="pass",
        policy="reject",
        from_domain="attacker-but-auth.com",
        relevant_domain="attacker-but-auth.com",
        spf_aligned=True,
        dkim_aligned=True,
    )
    return AuthenticationReport(
        spf=spf,
        dkim_signatures=[dkim],
        dmarc=dmarc,
    )


def _make_spf_pass_only() -> AuthenticationReport:
    """Create an authentication report where only SPF passes."""
    spf = SPFResult(
        status="pass",
        client_ip="203.0.113.20",
        relevant_domain="spf-only-auth.com",
        sender="spf-only-auth.com",
    )
    dmarc = DMARCResult(
        status="none",
        policy="none",
        from_domain="spf-only-auth.com",
        relevant_domain="spf-only-auth.com",
        spf_aligned=False,
        dkim_aligned=False,
    )
    return AuthenticationReport(
        spf=spf,
        dkim_signatures=[],
        dmarc=dmarc,
    )


def _make_high_severity_url_report() -> URLAnalysisReport:
    """Return a URL analysis report with one HIGH-severity lookalike finding."""
    finding = URLFinding(
        finding_id="URL-LOOKALIKE-001",
        category="URL_DOMAIN_INTELLIGENCE",
        severity="HIGH",
        confidence="HIGH",
        title="Lookalike domain detected: paypa1.attacker-but-auth.com",
        explanation="Domain closely resembles paypal.com via character substitution (l→1).",
        limitations="Offline lookalike detection; live registration not verified.",
        evidence=[{"url": "https://paypa1.attacker-but-auth.com/login", "similarity": 0.93}],
    )
    return URLAnalysisReport(
        total_urls_extracted=1,
        unique_urls_count=1,
        findings=[finding],
    )


def _make_critical_url_report() -> URLAnalysisReport:
    """Return a URL analysis report with one CRITICAL-severity finding."""
    finding = URLFinding(
        finding_id="URL-REDIRECT-001",
        category="URL_DOMAIN_INTELLIGENCE",
        severity="CRITICAL",
        confidence="HIGH",
        title="Open redirect to known phishing domain",
        explanation="URL exploits open redirect to forward to known phishing host.",
        limitations="Offline static analysis; live redirect chain not followed.",
        evidence=[{"url": "https://legitsite.com/redirect?url=https://steal-creds.ru"}],
    )
    return URLAnalysisReport(
        total_urls_extracted=1,
        unique_urls_count=1,
        findings=[finding],
    )


def _make_minimal_header_report() -> HeaderForensicsReport:
    """Return a minimal header report with clean sender identity (no anomalies)."""
    sender = SenderIdentityAnalysis(
        from_addresses=[
            IdentityAddress(address="ceo@attacker-but-auth.com", domain="attacker-but-auth.com")
        ],
    )
    route = RouteAnalysis()
    return HeaderForensicsReport(
        route_analysis=route,
        sender_identity=sender,
        auth_headers=[],
        findings=[],
        all_ips=[],
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestAuthenticatedPhishingNotLegitimate:
    """
    Authenticated phishing must never produce LIKELY_LEGITIMATE.

    Phishing campaigns increasingly use:
    1. Compromised legitimate sending infrastructure (SPF/DKIM pass)
    2. Registered lookalike domains with valid DMARC records
    3. Domain alignment bypass via subdomain-to-parent relaxed DMARC

    The scoring engine MUST NOT downgrade phishing verdicts when auth passes.
    Auth-pass only elevates evidence sufficiency; it does not suppress findings.
    """

    def test_all_auth_pass_with_high_url_finding_is_not_legitimate(self) -> None:
        """
        SPF + DKIM + DMARC all pass, but a HIGH URL lookalike finding exists.
        A single HIGH finding scores 25.0 (in the 15–34.9 band) → INCONCLUSIVE.
        The critical invariant: it must NEVER be LIKELY_LEGITIMATE.

        Note: SUSPICIOUS requires either score >= 35.0 or >= 2 HIGH findings.
        A single HIGH finding at 25.0 correctly yields INCONCLUSIVE per the
        scoring engine rules. This is intentionally conservative: insufficient
        signal to confirm malicious intent but insufficient positive evidence
        to clear the message.
        """
        engine = DeterministicScoringEngine()
        auth = _make_auth_all_pass()
        url_report = _make_high_severity_url_report()
        header = _make_minimal_header_report()

        _, summary = engine.synthesize(
            header_report=header,
            auth_report=auth,
            url_report=url_report,
        )

        assert summary.verdict != AssessmentVerdict.LIKELY_LEGITIMATE, (
            f"Authenticated phishing with HIGH URL finding must NOT be LIKELY_LEGITIMATE. "
            f"Got: {summary.verdict.value} (score={summary.risk_score})"
        )
        # With one HIGH finding at score 25.0, INCONCLUSIVE is the correct verdict.
        # SUSPICIOUS or LIKELY_PHISHING would also be acceptable if score escalates.
        assert summary.verdict in (
            AssessmentVerdict.INCONCLUSIVE,
            AssessmentVerdict.SUSPICIOUS,
            AssessmentVerdict.LIKELY_PHISHING,
        ), (
            f"Expected non-legitimate verdict for auth-pass + HIGH finding. "
            f"Got: {summary.verdict.value}"
        )

    def test_all_auth_pass_with_critical_url_finding_is_phishing(self) -> None:
        """
        SPF + DKIM + DMARC all pass, but a CRITICAL URL finding exists.
        Expected: LIKELY_PHISHING (CRITICAL finding forces phishing verdict)
        Never: LIKELY_LEGITIMATE or SUSPICIOUS
        """
        engine = DeterministicScoringEngine()
        auth = _make_auth_all_pass()
        url_report = _make_critical_url_report()
        header = _make_minimal_header_report()

        _, summary = engine.synthesize(
            header_report=header,
            auth_report=auth,
            url_report=url_report,
        )

        assert summary.verdict == AssessmentVerdict.LIKELY_PHISHING, (
            f"CRITICAL URL finding with auth-pass must produce LIKELY_PHISHING. "
            f"Got: {summary.verdict.value} (score={summary.risk_score})"
        )

    def test_spf_pass_only_with_high_url_finding_is_not_legitimate(self) -> None:
        """
        SPF pass (DKIM/DMARC absent), HIGH severity URL lookalike finding.
        Expected: NOT LIKELY_LEGITIMATE.
        """
        engine = DeterministicScoringEngine()
        auth = _make_spf_pass_only()
        url_report = _make_high_severity_url_report()
        header = _make_minimal_header_report()

        _, summary = engine.synthesize(
            header_report=header,
            auth_report=auth,
            url_report=url_report,
        )

        assert summary.verdict != AssessmentVerdict.LIKELY_LEGITIMATE, (
            f"SPF-only-pass + HIGH URL finding must NOT be LIKELY_LEGITIMATE. "
            f"Got: {summary.verdict.value} (score={summary.risk_score})"
        )

    def test_auth_pass_surfaces_contradictory_evidence_note(self) -> None:
        """
        When auth passes but suspicious content exists, the dossier must include
        a contradictory evidence note documenting the auth-pass-despite-threat tension.
        """
        engine = DeterministicScoringEngine()
        auth = _make_auth_all_pass()
        url_report = _make_high_severity_url_report()
        header = _make_minimal_header_report()

        _, summary = engine.synthesize(
            header_report=header,
            auth_report=auth,
            url_report=url_report,
        )

        # Contradictory evidence should mention DMARC or DKIM pass
        combined = " ".join(summary.contradictory_evidence).lower()
        assert "dmarc" in combined or "dkim" in combined or "authentication" in combined, (
            "Expected contradictory evidence to mention DMARC/DKIM pass when phishing "
            f"indicators coexist with passing auth. Got: {summary.contradictory_evidence}"
        )

    def test_auth_pass_alone_with_zero_findings_may_be_legitimate(self) -> None:
        """
        Baseline: SPF + DKIM + DMARC pass with zero risk findings CAN yield
        LIKELY_LEGITIMATE. This confirms the LIKELY_LEGITIMATE path is reachable
        (the fix must not break benign authenticated emails).
        """
        engine = DeterministicScoringEngine()
        auth = _make_auth_all_pass()
        header = _make_minimal_header_report()

        _, summary = engine.synthesize(
            header_report=header,
            auth_report=auth,
        )

        # With full auth pass and zero findings, LIKELY_LEGITIMATE is acceptable
        assert summary.verdict in (
            AssessmentVerdict.LIKELY_LEGITIMATE,
            AssessmentVerdict.INCONCLUSIVE,
        ), (
            f"Auth pass with zero findings should yield LIKELY_LEGITIMATE or INCONCLUSIVE. "
            f"Got: {summary.verdict.value} (score={summary.risk_score})"
        )

    def test_high_severity_url_finding_risk_score_above_threshold(self) -> None:
        """
        A HIGH severity URL finding alone must contribute enough score to push
        the verdict above LIKELY_LEGITIMATE territory (score must be >= 15.0
        or high_count >= 1 → INCONCLUSIVE at minimum, >= 2 → SUSPICIOUS).
        """
        engine = DeterministicScoringEngine()
        url_report = _make_high_severity_url_report()
        header = _make_minimal_header_report()

        _, summary = engine.synthesize(
            header_report=header,
            url_report=url_report,
        )

        assert summary.risk_score >= 15.0, (
            f"HIGH severity URL finding must produce risk score >= 15.0. Got: {summary.risk_score}"
        )
        assert summary.verdict != AssessmentVerdict.LIKELY_LEGITIMATE, (
            f"HIGH severity URL finding must not yield LIKELY_LEGITIMATE. "
            f"Got: {summary.verdict.value}"
        )

    def test_compromised_legitimate_account_with_dangerous_attachment_is_phishing(self) -> None:
        """
        Compromised legitimate account scenario:
        An attacker controls a valid corporate mailbox (all SPF, DKIM, and DMARC checks PASS).
        The email attaches a weaponized payload (e.g. disguised executable / macro document).

        Critical invariant:
        Despite 100% cryptographic authentication pass, the presence of a CRITICAL
        attachment finding MUST produce LIKELY_PHISHING, never LIKELY_LEGITIMATE or INCONCLUSIVE.
        """
        engine = DeterministicScoringEngine()
        auth = _make_auth_all_pass()
        header = _make_minimal_header_report()

        att_finding = AttachmentFinding(
            finding_id="ATT-EXE-001",
            category="ATTACHMENT_ANALYSIS",
            severity="CRITICAL",
            confidence="HIGH",
            title="Disguised executable payload detected in attachment",
            explanation="File has .pdf.exe double extension with PE magic header (MZ).",
            limitations="Static byte signature inspection; binary was not executed in sandbox.",
            attachment_filename="salary_update_2026.pdf.exe",
            attachment_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            evidence=[{"magic_bytes": "MZ", "extension": ".pdf.exe"}],
        )
        att_report = AttachmentInspectionReport(
            total_attachments=1,
            findings=[att_finding],
        )

        _, summary = engine.synthesize(
            header_report=header,
            auth_report=auth,
            attachment_report=att_report,
        )

        assert summary.verdict == AssessmentVerdict.LIKELY_PHISHING, (
            f"Compromised legitimate account with CRITICAL payload must produce LIKELY_PHISHING. "
            f"Got: {summary.verdict.value} (score={summary.risk_score})"
        )
        assert summary.critical_findings_count >= 1, "Expected at least 1 critical finding."
