"""
Unit tests for Milestone M1 — Detection Engine Correctness & Defensible Verdicts.

Validates:
1. Standardized 7-state AuthenticationStatus taxonomy and analyst implications.
2. Explicit distinction between missing records, failed checks, timeouts, and unsupplied data.
3. Verdict dossier completeness:
   - triggered_rules
   - supporting_evidence
   - missing_evidence
   - contradictory_evidence
   - confidence_limitations
   - response_recommendations
4. URL extraction resilience against HTML newline/tab whitespace evasion.
5. Inconclusive verdict preservation when evidence sufficiency is limited.
"""

from phishlens.auth.rules import AuthenticationRulesEngine
from phishlens.core.models import (
    AuthenticationStatus,
    DMARCResult,
    SPFResult,
)
from phishlens.core.url_models import URLIntelligenceConfig
from phishlens.detectors.scoring_engine import DeterministicScoringEngine
from phishlens.parsers.url_extractor import URLExtractor
from phishlens.reporting.finding_model import AssessmentVerdict


def test_authentication_status_enum_and_implications():
    """Verify that all 7 explicit authentication states are recognized and explained."""
    test_cases = [
        ("pass", AuthenticationStatus.PASS),
        ("fail", AuthenticationStatus.FAIL),
        ("hardfail", AuthenticationStatus.FAIL),
        ("softfail", AuthenticationStatus.FAIL),
        ("none", AuthenticationStatus.NONE),
        ("nxdomain", AuthenticationStatus.NONE),
        ("temperror", AuthenticationStatus.TEMPORARY_ERROR),
        ("timeout", AuthenticationStatus.TEMPORARY_ERROR),
        ("unavailable", AuthenticationStatus.UNAVAILABLE),
        ("unverifiable", AuthenticationStatus.UNAVAILABLE),
        ("not_evaluated", AuthenticationStatus.NOT_EVALUATED),
        ("offline", AuthenticationStatus.NOT_EVALUATED),
        ("unrecognized_xyz", AuthenticationStatus.UNKNOWN),
        (None, AuthenticationStatus.NONE),
    ]

    for raw, expected in test_cases:
        res = AuthenticationStatus.from_protocol_result(raw)
        assert res == expected, f"Expected {expected} for raw '{raw}', got {res}"
        assert len(res.analyst_implication) > 20, f"Implication should be informative for {res}"


def test_spf_result_normalized_status_property():
    """Verify SPFResult provides access to standardized AuthenticationStatus."""
    spf_pass = SPFResult(status="pass", client_ip="198.51.100.1")
    assert spf_pass.normalized_status == AuthenticationStatus.PASS

    spf_unavail = SPFResult(status="unavailable")
    assert spf_unavail.normalized_status == AuthenticationStatus.UNAVAILABLE

    spf_temp = SPFResult(status="temperror", error_or_limitation="DNS query timed out")
    assert spf_temp.normalized_status == AuthenticationStatus.TEMPORARY_ERROR


def test_auth_rules_spf_none_and_dmarc_temperror():
    """Verify rules engine generates explicit findings for unconfigured SPF and DMARC timeouts."""
    engine = AuthenticationRulesEngine()

    # SPF None
    spf_none = SPFResult(status="none", relevant_domain="example.org")
    findings = engine.evaluate(spf=spf_none)
    assert any(f.finding_id == "AUTH-SPF-007" for f in findings)
    spf_f = next(f for f in findings if f.finding_id == "AUTH-SPF-007")
    assert "No Published SPF Record" in spf_f.title
    assert spf_f.severity == "LOW"

    # DMARC TempError
    dmarc_temp = DMARCResult(
        status="temperror",
        from_domain="example.org",
        error_or_limitation="Resolver timeout after 5.0s",
    )
    findings_dmarc = engine.evaluate(dmarc=dmarc_temp)
    assert any(f.finding_id == "AUTH-DMARC-004" for f in findings_dmarc)
    dmarc_f = next(f for f in findings_dmarc if f.finding_id == "AUTH-DMARC-004")
    assert "DMARC Temporary DNS Error" in dmarc_f.title


def test_url_extractor_strips_html_whitespace_evasion():
    """Verify that URL extractor strips newline and tab obfuscations in HTML href attributes."""
    extractor = URLExtractor(URLIntelligenceConfig())

    obfuscated_html = """
    <html><body>
    <a href="https://secure-login.micros0ft-verify.com\n/auth\t/login.php">Click here to verify</a>
    </body></html>
    """

    urls = extractor.extract_from_html(obfuscated_html)
    assert len(urls) >= 1
    extracted = urls[0]
    assert "\n" not in extracted.normalized_url
    assert "\t" not in extracted.normalized_url
    assert "https://secure-login.micros0ft-verify.com/auth/login.php" in extracted.normalized_url


def test_verdict_dossier_exposes_all_six_decision_elements():
    """Verify AssessmentSummary exposes the 6 mandatory verdict explanation components."""
    scorer = DeterministicScoringEngine()

    # Synthetic run without positive authentication
    unified, summary = scorer.synthesize(
        header_report=None,
        auth_report=None,
        url_report=None,
        attachment_report=None,
        reputation_report=None,
    )

    # 1. Triggered rules (empty for 0 findings)
    assert isinstance(summary.triggered_rules, list)

    # 2. Supporting evidence
    assert isinstance(summary.supporting_evidence, list)

    # 3. Missing evidence (must flag missing headers and absent auth)
    assert isinstance(summary.missing_evidence, list)
    assert any("RFC 5322 header structure is missing" in m for m in summary.missing_evidence)

    # 4. Contradictory evidence
    assert isinstance(summary.contradictory_evidence, list)

    # 5. Confidence limitations
    assert isinstance(summary.confidence_limitations, list)
    assert any("Evidence completeness is limited" in c for c in summary.confidence_limitations)

    # 6. Response recommendations
    assert isinstance(summary.response_recommendations, list)
    assert len(summary.response_recommendations) >= 2


def test_insufficient_evidence_never_yields_likely_legitimate():
    """Verify that an email with 0 risk score but missing positive auth yields INCONCLUSIVE."""
    scorer = DeterministicScoringEngine()

    # Empty run has 0.0 risk score, but missing headers and auth
    _, summary = scorer.synthesize()

    assert summary.risk_score == 0.0
    assert summary.verdict == AssessmentVerdict.INCONCLUSIVE
    assert summary.verdict != AssessmentVerdict.LIKELY_LEGITIMATE
    assert "Cannot certify message as legitimate" in summary.justification
