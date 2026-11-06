"""
Unit tests for standalone URL scanner workflow and detection calibration.
"""

from phishlens.core.models import (
    HeaderCollection,
    HeaderField,
)
from phishlens.core.orchestrator import PhishLensEngine
from phishlens.detectors.header_rules import HeaderForensicsRulesEngine
from phishlens.parsers.identity import SenderIdentityAnalyzer
from phishlens.reporting.finding_model import AssessmentVerdict, EvidenceSufficiency


def test_standalone_url_scan_batch():
    """Verify engine.analyze_urls handles defanged lookalikes and HTTP credential URLs."""
    engine = PhishLensEngine(offline_mode=True)

    urls = [
        "hxxps://secure-paypal-login[.]com/verify",
        "http://192.168.1.1:8080/login/auth",
    ]

    url_report, findings, summary = engine.analyze_urls(urls)

    # Both URLs must be extracted and normalized
    assert len(url_report.extracted_urls) == 2
    assert url_report.extracted_urls[0].normalized_url.startswith("https://secure-paypal-login.com")

    # Combosquatting detection for paypal
    lookalike_findings = [f for f in findings if f.finding_id == "URL-LOOKALIKE-004"]
    assert len(lookalike_findings) == 1

    # HTTP cleartext credential path detection
    cred_findings = [f for f in findings if f.finding_id == "URL-CRED-PATH-001"]
    assert len(cred_findings) == 1

    # IP literal host detection
    ip_findings = [f for f in findings if f.finding_id == "URL-IP-001"]
    assert len(ip_findings) == 1

    # Overall batch verdict must reflect elevated risk
    assert summary.verdict == AssessmentVerdict.LIKELY_PHISHING
    assert summary.risk_score >= 60.0


def test_mailing_list_reply_to_calibration():
    """Verify mailing list headers downgrade HDR-ID-002 from MEDIUM to LOW."""
    analyzer = SenderIdentityAnalyzer()
    rules_engine = HeaderForensicsRulesEngine()

    headers = HeaderCollection(
        fields=[
            HeaderField(
                name="From",
                raw_name="From",
                raw_value="security-discuss@lists.example.org",
                display_value="security-discuss@lists.example.org",
                index=0,
            ),
            HeaderField(
                name="Reply-To",
                raw_name="Reply-To",
                raw_value="analyst@external-partner.com",
                display_value="analyst@external-partner.com",
                index=1,
            ),
            HeaderField(
                name="List-Id",
                raw_name="List-Id",
                raw_value="<security-discuss.lists.example.org>",
                display_value="<security-discuss.lists.example.org>",
                index=2,
            ),
            HeaderField(
                name="List-Unsubscribe",
                raw_name="List-Unsubscribe",
                raw_value="<mailto:security-discuss-unsubscribe@lists.example.org>",
                display_value="<mailto:security-discuss-unsubscribe@lists.example.org>",
                index=3,
            ),
        ]
    )

    identity = analyzer.analyze(headers)
    assert identity.is_mailing_list is True
    assert identity.is_from_reply_to_mismatch is True

    findings = rules_engine._evaluate_identity_rules(identity)
    reply_to_finding = next(f for f in findings if f.finding_id == "HDR-ID-002")

    # Severity must be LOW (calibrated) rather than MEDIUM
    assert reply_to_finding.severity == "LOW"
    assert "Mailing List" in reply_to_finding.title


def test_evidence_sufficiency_calibration():
    """Verify zero score without positive auth yields INCONCLUSIVE, not LIKELY_LEGITIMATE."""
    engine = PhishLensEngine(offline_mode=True)

    # Email with no SPF/DKIM authentication pass
    unauth_email = (
        b"From: unauthenticated-sender@random-domain.com\r\n"
        b"To: recipient@company.com\r\n"
        b"Subject: Clean Looking Body\r\n\r\n"
        b"Hello team, please see the notes attached below."
    )

    report = engine.analyze(unauth_email, save=False)

    # Risk score is low, but verdict is INCONCLUSIVE because evidence is LIMITED/INSUFFICIENT
    assert report.summary.risk_score < 15.0
    assert report.summary.verdict == AssessmentVerdict.INCONCLUSIVE
    assert report.summary.evidence_sufficiency in (
        EvidenceSufficiency.LIMITED,
        EvidenceSufficiency.INSUFFICIENT,
    )
    assert "insufficient positive cryptographic authentication" in report.summary.justification
