"""
Post-fix independent validation and hardening test suite.

Verifies:
1. Strict offline mode with exhaustive network, socket, HTTP, and DNS interception.
2. Expanded brand and contextual CTA mismatch detection across brands.
3. Expanded email format coverage (nested MIME, multiple attachments, folded headers).
4. Scoring engine behaviour (deduplication, confidence, documented threshold).
5. Fresh analyses and full export schema integrity (JSON, Markdown, SOC Handoff).
"""

import hashlib
import json
from pathlib import Path
from typing import Any, List, Tuple
from unittest.mock import patch

from phishlens.auth.dns_resolver import ZeroNetworkDNSResolver
from phishlens.core.orchestrator import PhishLensEngine
from phishlens.core.url_models import URLIntelligenceConfig
from phishlens.detectors.scoring_engine import DeterministicScoringEngine
from phishlens.detectors.url_analyzer import URLAnalyzer
from phishlens.enrichment.models import ConsentRecord
from phishlens.enrichment.virustotal import VirusTotalProvider
from phishlens.exports.casetrace import export_casetrace_record
from phishlens.exports.intelgraph import export_intelgraph_indicators
from phishlens.exports.soc_handoff import export_soc_handoff
from phishlens.reporting.finding_model import (
    AssessmentVerdict,
    ConfidenceLevel,
    EvidenceSufficiency,
    FindingCategory,
    SeverityLevel,
    UnifiedFinding,
)
from phishlens.storage.database import InvestigationDatabase

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
VALIDATION_DIR = FIXTURES_DIR / "validation_corpus"
SYNTHETIC_DIR = FIXTURES_DIR / "synthetic"


# ==============================================================================
# 1. Exhaustive Network Interception & Strict Offline Guarantees
# ==============================================================================


def test_exhaustive_network_interception_strict_offline():
    """
    Prove zero external network calls occur when strict offline mode is active.
    Intercepts socket.connect, socket.connect_ex, socket.send, socket.sendall,
    socket.sendto, socket.create_connection, socket.getaddrinfo, socket.gethostbyname,
    urllib.request.urlopen, OpenerDirector.open, and http.client connections.
    """
    interceptions: List[Tuple[str, Any]] = []

    def mock_socket_op(name):
        def _mock(*args, **kwargs):
            interceptions.append((name, args))
            raise AssertionError(f"Intercepted unexpected {name}: {args}")

        return _mock

    vt_provider = VirusTotalProvider(api_key="TEST_VT_API_KEY_STRICT_OFFLINE")
    consent = ConsentRecord(
        granted=True, analyst_id="soc_analyst_01", allowed_providers=["VirusTotal"]
    )

    test_email = (
        b"Received: from mail.external.test (mail.external.test [198.51.100.99])\r\n"
        b"    by mx.victim.test with ESMTPS id TEST-443;\r\n"
        b"    Sat, 7 Nov 2026 12:00:00 +0000\r\n"
        b'From: "External Partner" <partner@external.test>\r\n'
        b"To: <user@victim.test>\r\n"
        b"Subject: Comprehensive Network Interception Check\r\n"
        b"Date: Sat, 7 Nov 2026 12:00:00 +0000\r\n"
        b"Message-ID: <strict-offline-101@external.test>\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\n"
        b'<p>External image: <img src="https://images.example.com/logo.png"></p>\n'
        b'<p>External link: <a href="https://external.test/login">Login Here</a></p>\n'
        b"<p>Hash: 5af2ddab99aaa57da49006f8fead39adaffbbd1f1f044f73809f70af4b8e7691</p>\n"
        b"</body></html>\r\n"
    )

    with (
        patch("socket.socket.connect", side_effect=mock_socket_op("socket.connect")),
        patch("socket.socket.connect_ex", side_effect=mock_socket_op("socket.connect_ex")),
        patch("socket.socket.send", side_effect=mock_socket_op("socket.send")),
        patch("socket.socket.sendall", side_effect=mock_socket_op("socket.sendall")),
        patch("socket.socket.sendto", side_effect=mock_socket_op("socket.sendto")),
        patch("socket.create_connection", side_effect=mock_socket_op("socket.create_connection")),
        patch("socket.getaddrinfo", side_effect=mock_socket_op("socket.getaddrinfo")),
        patch("socket.gethostbyname", side_effect=mock_socket_op("socket.gethostbyname")),
        patch("socket.gethostbyname_ex", side_effect=mock_socket_op("socket.gethostbyname_ex")),
        patch("urllib.request.urlopen", side_effect=mock_socket_op("urllib.request.urlopen")),
        patch(
            "urllib.request.OpenerDirector.open",
            side_effect=mock_socket_op("urllib.request.OpenerDirector.open"),
        ),
        patch(
            "http.client.HTTPConnection.connect",
            side_effect=mock_socket_op("http.client.HTTPConnection.connect"),
        ),
        patch(
            "http.client.HTTPSConnection.connect",
            side_effect=mock_socket_op("http.client.HTTPSConnection.connect"),
        ),
    ):
        engine = PhishLensEngine(
            offline_mode=True,
            reputation_providers=[vt_provider],
        )

        assert isinstance(engine.dns_resolver, ZeroNetworkDNSResolver)

        # Full end-to-end analysis
        report = engine.analyze(
            test_email,
            consent=consent,
            save=False,
            source_type="pasted_rfc5322",
        )

    # 1. Total network calls attempted must be exactly zero
    assert len(interceptions) == 0, f"Network calls occurred: {interceptions}"

    # 2. Reputation enrichment must be skipped cleanly
    assert report.reputation_report is None
    assert report.summary.subsystem_status.get("reputation") == "SKIPPED_OFFLINE_OR_NO_CONSENT"

    # 3. Missing evidence clearly indicates offline containment
    missing_text = " ".join(report.summary.missing_evidence)
    assert "External threat intelligence reputation feeds skipped" in missing_text
    assert "offline containment active" in missing_text


# ==============================================================================
# 2. Expanded Brand and Contextual CTA Regression Coverage
# ==============================================================================


def test_financial_brands_cta_mismatches():
    """
    Verify contextual CTA mismatch (URL-CTA-001) fires across diverse financial brands
    when branded anchor text routes to unauthorized external platforms.
    """
    analyzer = URLAnalyzer()

    financial_cases = [
        ("Verify Your Citibank Account", "https://citibank-login-check.invalid/auth", "citibank"),
        (
            "Immediate Action: Verify Your PayPal Security",
            "https://pay-pal.phish.test/review",
            "paypal",
        ),
        (
            "Barclays Alert: Confirm Online Access",
            "https://barclays-security-update.test/login",
            "barclays",
        ),
        ("Chase Bank Sign In Required", "https://chase-banking-online.invalid/verify", "chase"),
        ("HSBC Security Notice: Update Token", "https://hsbc-net-security.test/token", "hsbc"),
    ]

    for anchor_text, url, brand in financial_cases:
        html = f'<a href="{url}">{anchor_text}</a>'
        report = analyzer.analyze_html(html)
        fids = [f.finding_id for f in report.findings]
        assert "URL-CTA-001" in fids, f"Expected URL-CTA-001 for financial brand {brand}"

        cta_finding = next(f for f in report.findings if f.finding_id == "URL-CTA-001")
        assert cta_finding.severity == "HIGH"
        assert brand.upper() in cta_finding.title or brand.upper() in cta_finding.description


def test_non_financial_brands_cta_mismatches():
    """
    Verify contextual CTA mismatch (URL-CTA-001) fires across non-financial brands
    (Microsoft, Google, Apple, SingPost, UPS, DHL).
    """
    analyzer = URLAnalyzer()

    non_financial_cases = [
        (
            "Review Your Microsoft 365 Security",
            "https://m365-login-checkpoint.test/audit",
            "microsoft",
        ),
        ("Google Account Password Alert", "https://g-account-recovery.test/reset", "google"),
        ("Apple ID Security Verification", "https://icloud-apple-confirm.test/signin", "apple"),
        (
            "SingPost Package Delivery Reschedule Alert",
            "https://singpost-package-reschedule.test/redeliver",
            "singpost",
        ),
        (
            "UPS Delivery Reschedule Immediate Action",
            "https://ups-parcel-tracking.test/track",
            "ups",
        ),
    ]

    for anchor_text, url, brand in non_financial_cases:
        html = f'<a href="{url}">{anchor_text}</a>'
        report = analyzer.analyze_html(html)
        fids = [f.finding_id for f in report.findings]
        assert "URL-CTA-001" in fids, f"Expected URL-CTA-001 for non-financial brand {brand}"


def test_legitimate_branded_cta_pointing_to_official_domain():
    """
    Verify that when anchor text claims a protected brand and points to that brand's
    legitimate authoritative domain, URL-CTA-001 is NOT generated.
    """
    analyzer = URLAnalyzer()

    legit_cases = [
        ("Sign in to your PayPal account", "https://www.paypal.com/signin"),
        ("Update your Microsoft Office subscription", "https://account.microsoft.com/services"),
        ("View your Citibank e-Statement", "https://online.citibank.com/US/login.do"),
        ("Track your SingPost item", "https://www.singpost.com/track-items"),
        ("Manage your Apple ID", "https://appleid.apple.com"),
    ]

    for anchor_text, url in legit_cases:
        html = f'<a href="{url}">{anchor_text}</a>'
        report = analyzer.analyze_html(html)
        fids = [f.finding_id for f in report.findings]
        assert "URL-CTA-001" not in fids, f"Spurious URL-CTA-001 for legitimate {url}"


def test_brand_mentioned_only_in_body_prose():
    """
    Verify that casual mentions of brand names in body prose (without brand display spoofing
    or misleading anchor text) do NOT trigger brand impersonation or CTA mismatch findings.
    """
    email_text = (
        b'From: "Accounting Dept" <accounting@example-corp.test>\r\n'
        b"To: <user@victim.test>\r\n"
        b"Subject: Vendor Payment Options Available\r\n"
        b"Date: Sat, 7 Nov 2026 12:00:00 +0000\r\n"
        b"Message-ID: <prose-brand-check@example-corp.test>\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\n"
        b"<p>Please note we accept invoice payments via PayPal, Wire Transfer, or Check.</p>\n"
        b"<p>Our systems are hosted on Google Cloud and integrate with Microsoft Excel.</p>\n"
        b'<p><a href="https://example-corp.test/invoices">View Invoices Online</a></p>\n'
        b"</body></html>\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(email_text, save=False, source_type="pasted_rfc5322")

    finding_ids = [f.finding_id for f in report.findings]
    assert "HDR-BRAND-001" not in finding_ids
    assert "HDR-BRAND-002" not in finding_ids
    assert "URL-CTA-001" not in finding_ids
    assert report.summary.verdict in (
        AssessmentVerdict.LIKELY_LEGITIMATE,
        AssessmentVerdict.INCONCLUSIVE,
    )


def test_trusted_gateways_do_not_suppress_independent_threats():
    """
    Verify that when mail traverses a trusted gateway (suppressing HDR-AUTH-002),
    independent suspicious indicators such as lookalike URLs or brand spoofing
    remain fully active and unsuppressed.
    """
    raw_email = (
        b"Received: from border.corp.test (border.corp.test [198.51.100.1])\r\n"
        b"    by internal.corp.test with ESMTP; Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Authentication-Results: border.corp.test; authserv-id=border.corp.test; spf=pass\r\n"
        b'From: "Microsoft 365 Support" <no-reply@micros0ft365.invalid>\r\n'
        b"To: <user@corp.test>\r\n"
        b"Subject: Urgent account action\r\n"
        b"Date: Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <trusted-gw-threat@corp.test>\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\n"
        b'<p><a href="https://micros0ft365-portal.invalid/login">Verify Account</a></p>\n'
        b"</body></html>\r\n"
    )

    engine = PhishLensEngine(
        trusted_gateways=["border.corp.test"],
        offline_mode=True,
    )
    report = engine.analyze(raw_email, save=False, source_type="pasted_rfc5322")

    finding_ids = [f.finding_id for f in report.findings]

    # Untrusted gateway rule must NOT fire because gateway is trusted
    assert "HDR-AUTH-002" not in finding_ids

    # BUT independent malicious indicators must NOT be suppressed
    assert "HDR-BRAND-001" in finding_ids
    assert "URL-LOOKALIKE-004" in finding_ids
    assert report.summary.verdict in (
        AssessmentVerdict.SUSPICIOUS,
        AssessmentVerdict.LIKELY_PHISHING,
    )


def test_configured_legitimate_third_party_cta_destinations():
    """
    Verify PhishLens distinguishes configured legitimate third-party infrastructure
    from unexplained destination mismatches without blindly trusting arbitrary destinations.
    """
    # 1. Legitimate branded email using an authorised third-party sending platform
    legit_esp_email = (
        b"Received: from o1.ptr42.sendgrid.net (o1.ptr42.sendgrid.net [167.89.0.1])\r\n"
        b"    by mx.customer.test with ESMTPS id SG-001;\r\n"
        b"    Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b'From: "Acme Corp Notifications" <billing@acme-corp.test>\r\n'
        b"To: <user@customer.test>\r\n"
        b"Subject: Your Monthly Statement is Ready\r\n"
        b"Date: Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <stmt-2026@acme-corp.test>\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\n"
        b'<p><a href="https://acme-corp.test/portal/invoices">Review Your Invoice</a></p>\n'
        b"</body></html>\r\n"
    )
    eng_default = PhishLensEngine(offline_mode=True)
    rep1 = eng_default.analyze(legit_esp_email, save=False, source_type="uploaded_eml")
    fids1 = [f.finding_id for f in rep1.findings]
    assert "URL-CTA-001" not in fids1
    assert "HDR-BRAND-002" not in fids1

    # 2. Legitimate account-action CTA routed through an explicitly configured tracking domain
    custom_domains = dict(URLIntelligenceConfig().brand_legitimate_domains)
    custom_domains["dbs"] = custom_domains.get("dbs", ()) + ("click.auth-tracking-partner.com",)
    configured_config = URLIntelligenceConfig(brand_legitimate_domains=custom_domains)

    dbs_action_email = (
        b'From: "DBS Security" <alerts@dbs.com.sg>\r\n'
        b"To: <user@victim.test>\r\n"
        b"Subject: Digital Token Update Notice\r\n"
        b"Date: Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <dbs-action@dbs.com.sg>\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\n"
        b'<p><a href="https://click.auth-tracking-partner.com/c/update">'
        b"Update Your DBS Digital Token</a></p>\n"
        b"</body></html>\r\n"
    )

    eng_configured = PhishLensEngine(offline_mode=True, url_config=configured_config)
    rep2 = eng_configured.analyze(dbs_action_email, save=False, source_type="pasted_rfc5322")
    fids2 = [f.finding_id for f in rep2.findings]
    assert "URL-CTA-001" not in fids2

    # 3. The same scenario with an UNCONFIGURED destination domain
    rep3 = eng_default.analyze(dbs_action_email, save=False, source_type="pasted_rfc5322")
    fids3 = [f.finding_id for f in rep3.findings]
    assert "URL-CTA-001" in fids3

    # 4. Suspicious branded CTA pointing to an unrelated destination
    phish_email = (
        b'From: "PayPal Support" <support@notifications-service.invalid>\r\n'
        b"To: <user@victim.test>\r\n"
        b"Subject: Verify Your Account Immediately\r\n"
        b"Date: Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <paypal-phish@notifications-service.invalid>\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\n"
        b'<p><a href="https://unrelated-phish-destination.test/login">'
        b"Verify Your PayPal Account</a></p>\n"
        b"</body></html>\r\n"
    )
    rep4 = eng_default.analyze(phish_email, save=False, source_type="pasted_rfc5322")
    fids4 = [f.finding_id for f in rep4.findings]
    assert "URL-CTA-001" in fids4
    cta_f = next(f for f in rep4.findings if f.finding_id == "URL-CTA-001")
    assert cta_f.severity == SeverityLevel.HIGH or cta_f.severity == "HIGH"

    # 5. Ordinary marketing and unsubscribe links
    mktg_email = (
        b'From: "Retail Digest" <newsletter@retailers.test>\r\n'
        b"To: <user@victim.test>\r\n"
        b"Subject: Weekly Deals\r\n"
        b"Date: Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <mktg-weekly@retailers.test>\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\n"
        b'<p><a href="https://tracking.mailchimp.com/unsub?id=42">Unsubscribe here</a></p>\n'
        b'<p><a href="https://retailers.test/products">Browse Our Products</a></p>\n'
        b"</body></html>\r\n"
    )
    rep5 = eng_default.analyze(mktg_email, save=False, source_type="uploaded_eml")
    fids5 = [f.finding_id for f in rep5.findings]
    assert "URL-CTA-001" not in fids5


# ==============================================================================
# 3. Expanded Email Format Coverage
# ==============================================================================


def test_nested_mime_structures_and_multiple_attachments():
    """
    Verify nested multipart MIME (multipart/mixed containing multipart/alternative
    plus multiple attachments with base64 and 7bit encodings) extracts all parts,
    computes attachment hashes, and sniffs content types accurately.
    """
    raw_nested = (
        b'From: "HR Benefits" <benefits@corp.test>\r\n'
        b"To: <employee@corp.test>\r\n"
        b"Subject: Benefits Enrollment and Policy Documents\r\n"
        b"Date: Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <nested-mime-42@corp.test>\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="MIXED_BOUNDARY_01"\r\n'
        b"\r\n"
        b"--MIXED_BOUNDARY_01\r\n"
        b'Content-Type: multipart/alternative; boundary="ALT_BOUNDARY_02"\r\n'
        b"\r\n"
        b"--ALT_BOUNDARY_02\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n"
        b"\r\n"
        b"Please review the attached benefits summary document.\r\n"
        b"\r\n"
        b"--ALT_BOUNDARY_02\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"PGh0bWw+PGJvZHk+PHA+UGxlYXNlIHJldmlldyB0aGUgYXR0YWNoZWQgYmVuZWZpdHMgc3VtbWFyeSBkb2N1bWVudC48L3A+PC9ib2R5PjwvaHRtbD4=\r\n"
        b"\r\n"
        b"--ALT_BOUNDARY_02--\r\n"
        b"\r\n"
        b"--MIXED_BOUNDARY_01\r\n"
        b'Content-Type: text/plain; name="notice.txt"\r\n'
        b'Content-Disposition: attachment; filename="notice.txt"\r\n'
        b"Content-Transfer-Encoding: 7bit\r\n"
        b"\r\n"
        b"Official notice: Open enrollment closes on Friday.\r\n"
        b"\r\n"
        b"--MIXED_BOUNDARY_01\r\n"
        b'Content-Type: application/octet-stream; name="policy.pdf"\r\n'
        b'Content-Disposition: attachment; filename="policy.pdf"\r\n'
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"JVBERi0xLjQKJcTl8uXrp/Og0MTGCjEgMCBvYmoKPDwgL1R5cGUgL0NhdGFsb2cgL1BhZ2VzIDIgMCBSID4+CmVuZG9iago=\r\n"
        b"\r\n"
        b"--MIXED_BOUNDARY_01--\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_nested, save=False, source_type="uploaded_eml")

    # Verify MIME parts
    assert report.email.is_multipart is True
    assert len(report.email.parts) >= 3

    # Verify attachments
    assert report.attachment_report is not None
    assert report.attachment_report.total_attachments == 2

    filenames = [a.original_filename for a in report.attachment_report.inspected_attachments]
    assert "notice.txt" in filenames
    assert "policy.pdf" in filenames

    pdf_att = next(
        a
        for a in report.attachment_report.inspected_attachments
        if a.original_filename == "policy.pdf"
    )
    assert pdf_att.sha256 != ""
    assert pdf_att.detected_mime_type == "application/pdf" or "PDF" in pdf_att.detected_file_type


def test_folded_and_repeated_headers():
    """
    Verify folded headers (multiline subject with tabs/spaces) and repeated headers
    (multiple Received headers) are faithfully parsed.
    """
    raw_email = (
        b"Received: from hop1.corp.test (hop1.corp.test [10.0.0.1])\r\n"
        b"    by mx.corp.test with ESMTP; Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Received: from hop2.corp.test (hop2.corp.test [10.0.0.2])\r\n"
        b"    by hop1.corp.test with ESMTP; Sat, 7 Nov 2026 09:59:00 +0000\r\n"
        b'From: "Alice Manager" <alice@corp.test>\r\n'
        b"To: <team@corp.test>\r\n"
        b"Subject: Quarterly Operations and Delivery Report\r\n"
        b"    For Q4 2026 Across Engineering and Operations\r\n"
        b"Date: Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <folded-hdr-test@corp.test>\r\n"
        b"\r\n"
        b"Please find the quarterly report details below.\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_email, save=False, source_type="pasted_rfc5322")

    # Folded subject must be extracted completely
    assert "Quarterly Operations" in (report.email.metadata.subject or "")
    assert "For Q4 2026" in (report.email.metadata.subject or "")

    # Both hops extracted
    assert report.header_report is not None
    assert report.header_report.route_analysis.total_hops == 2


def test_malformed_headers_and_date_variations():
    """
    Verify malformed header lines (missing colons) and unusual date formats
    are handled gracefully without unhandled exceptions.
    """
    raw_email = (
        b"This is an invalid header line without colon\r\n"
        b'From: "System Notice" <notice@corp.test>\r\n'
        b"To: <user@corp.test>\r\n"
        b"Subject: Malformed Header Resilience Test\r\n"
        b"Date: Invalid Nonstandard Date String 2026\r\n"
        b"Message-ID: <malformed-test@corp.test>\r\n"
        b"\r\n"
        b"Testing resilient handling of malformed headers.\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_email, save=False, source_type="uploaded_eml")

    assert report.email.metadata.from_header == '"System Notice" <notice@corp.test>'
    assert report.summary.verdict in (
        AssessmentVerdict.LIKELY_LEGITIMATE,
        AssessmentVerdict.INCONCLUSIVE,
    )


# ==============================================================================
# 4. Scoring System Verification & Threshold Justification
# ==============================================================================


def test_single_observable_deduplication_in_scoring():
    """
    Verify that repeated occurrences of the same observable (e.g. lookalike URL
    appearing 4 times in plain text, HTML, and query params) do not multiply
    the risk score impact or inflate high-severity rule counts.
    """
    raw_email = (
        b'From: "Microsoft Alert" <no-reply@micros0ft365.invalid>\r\n'
        b"To: <user@example.test>\r\n"
        b"Subject: Multi-Occurrence Observable Test\r\n"
        b"Date: Sat, 7 Nov 2026 12:00:00 +0000\r\n"
        b"Message-ID: <multi-obs-dedup@example.test>\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\n"
        b'<p><a href="https://micros0ft365-account-check.invalid/verify?case=8142">Link 1</a></p>\n'
        b'<p><a href="https://micros0ft365-account-check.invalid/verify?case=8142">Link 2</a></p>\n'
        b'<p><a href="https://micros0ft365-account-check.invalid/verify?case=8142">Link 3</a></p>\n'
        b"<p>Plain text mention: https://micros0ft365-account-check.invalid/verify?case=8142</p>\n"
        b"</body></html>\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_email, save=False, source_type="pasted_rfc5322")

    # In supporting evidence, URL-LOOKALIKE-004 must appear exactly once
    supp_ids = [s["finding_id"] for s in report.summary.supporting_evidence]
    assert supp_ids.count("URL-LOOKALIKE-004") == 1

    # Secondary observations receive score_impact 0.0
    lookalike_findings = [f for f in report.findings if f.finding_id == "URL-LOOKALIKE-004"]
    non_zero_impacts = [f for f in lookalike_findings if f.score_impact > 0.0]
    assert len(non_zero_impacts) == 1, "Only one observation should have non-zero score impact"


def test_severity_and_confidence_orthogonality():
    """
    Verify that severity (risk impact) and confidence (evidence strength)
    remain strictly separate metrics and do not conflate.
    """
    engine = DeterministicScoringEngine()

    # High severity with limited sufficiency -> confidence bounded to MEDIUM
    high_f = UnifiedFinding(
        finding_id="HDR-HIGH-01",
        category=FindingCategory.HEADER,
        severity=SeverityLevel.HIGH,
        confidence=ConfidenceLevel.HIGH,
        title="High Severity Anomaly",
        description="High risk indicator with limited sufficiency.",
        limitations="Limited evidence.",
        score_impact=25.0,
    )
    # 1. High severity finding with MODERATE sufficiency -> HIGH confidence
    conf_mod = engine._determine_confidence(
        [high_f], auth_report=None, sufficiency=EvidenceSufficiency.MODERATE
    )
    assert conf_mod == ConfidenceLevel.HIGH

    # 2. High severity finding with LIMITED sufficiency -> bounded to MEDIUM
    conf_lim = engine._determine_confidence(
        [high_f], auth_report=None, sufficiency=EvidenceSufficiency.LIMITED
    )
    assert conf_lim == ConfidenceLevel.MEDIUM

    # 3. High severity finding with INSUFFICIENT sufficiency -> bounded to LOW
    conf_ins = engine._determine_confidence(
        [high_f], auth_report=None, sufficiency=EvidenceSufficiency.INSUFFICIENT
    )
    assert conf_ins == ConfidenceLevel.LOW


def test_missing_evidence_does_not_imply_legitimacy():
    """
    Verify that an email with 0 risk score but INSUFFICIENT evidence sufficiency
    evaluates to INCONCLUSIVE, not LIKELY_LEGITIMATE.
    """
    engine = DeterministicScoringEngine()

    verdict_insufficient, _ = engine._determine_verdict(
        score=0.0,
        crit_count=0,
        high_count=0,
        sufficiency=EvidenceSufficiency.INSUFFICIENT,
    )
    assert verdict_insufficient == AssessmentVerdict.INCONCLUSIVE

    verdict_limited, _ = engine._determine_verdict(
        score=0.0,
        crit_count=0,
        high_count=0,
        sufficiency=EvidenceSufficiency.LIMITED,
    )
    assert verdict_limited == AssessmentVerdict.INCONCLUSIVE

    # Only when sufficiency is MODERATE or higher can a 0 score be LIKELY_LEGITIMATE
    verdict_moderate, _ = engine._determine_verdict(
        score=0.0,
        crit_count=0,
        high_count=0,
        sufficiency=EvidenceSufficiency.MODERATE,
    )
    assert verdict_moderate == AssessmentVerdict.LIKELY_LEGITIMATE


def test_verdict_threshold_35_justification():
    """
    Verify that score 35.0 is the exact documented policy threshold for SUSPICIOUS:
    - score < 35.0 (without >= 2 high severity findings): INCONCLUSIVE
    - score >= 35.0: SUSPICIOUS
    - score >= 60.0 (or crit_count > 0): LIKELY_PHISHING
    """
    engine = DeterministicScoringEngine()

    v_under, _ = engine._determine_verdict(score=34.9, crit_count=0, high_count=0)
    assert v_under == AssessmentVerdict.INCONCLUSIVE

    v_exact, _ = engine._determine_verdict(score=35.0, crit_count=0, high_count=0)
    assert v_exact == AssessmentVerdict.SUSPICIOUS

    v_suspicious, _ = engine._determine_verdict(score=59.9, crit_count=0, high_count=0)
    assert v_suspicious == AssessmentVerdict.SUSPICIOUS

    v_phish, _ = engine._determine_verdict(score=60.0, crit_count=0, high_count=0)
    assert v_phish == AssessmentVerdict.LIKELY_PHISHING


# ==============================================================================
# 5. Fresh Analyses & Export Schema Verification
# ==============================================================================


def test_fresh_analyses_and_export_integrity():
    """
    Run fresh analyses on primary regression cases and corpus fixtures.
    Verify hashes, byte sizes, source types, export schemas, and offline truthfulness.
    """
    # Primary regression samples
    dbs_headers = (
        "Return-Path: <bounce@substackss.firebaseapp.com>\n"
        "Received: from mail-relay.thinkific.com (unknown [198.51.100.77])\n"
        "    by mx.destination.example with ESMTPS id 4A1B2C3D\n"
        "    for <victim@destination.example>; Fri, 6 Nov 2026 14:00:00 +0000\n"
        "Authentication-Results: spf=pass (sender IP is 198.51.100.77) "
        "smtp.mailfrom=bounce@substackss.firebaseapp.com; "
        "dmarc=permerror action=none header.from=substackss.firebaseapp.com\n"
        'From: "DBS/POSB." <admin@substackss.firebaseapp.com>\n'
        "To: <victim@destination.example>\n"
        "Subject: [Important] Update Your DBS Digital Token\n"
        "Date: Fri, 6 Nov 2026 14:00:00 +0000\n"
        "Message-ID: <token-update-20261106@substackss.firebaseapp.com>\n"
        'Content-Type: multipart/alternative; boundary="boundary-dbs-001"\n'
        "MIME-Version: 1.0\n\n"
        "--boundary-dbs-001\n"
        'Content-Type: text/html; charset="UTF-8"\n\n'
        "<html><body>\n"
        '<p><a href="https://email.notify.thinkific.com/c/token-update">'
        "Update Your DBS Digital Token</a></p>\n"
        "</body></html>\n"
        "--boundary-dbs-001--\n"
    ).encode("utf-8")

    m365_raw = (SYNTHETIC_DIR / "m365_phish_reproduction.eml").read_bytes()
    m365_preambled = b"**Test subject: ** Microsoft 365 mailbox suspension\r\n\r\n" + m365_raw

    cases: List[Tuple[str, bytes, str]] = [
        ("PL-004F4A14", dbs_headers, "pasted_rfc5322"),
        ("PL-5AF2DDAB", m365_preambled, "pasted_rfc5322"),
        (
            "benign_01_internal_memo.eml",
            (VALIDATION_DIR / "benign_01_internal_memo.eml").read_bytes(),
            "uploaded_eml",
        ),
        (
            "benign_03_newsletter.eml",
            (VALIDATION_DIR / "benign_03_newsletter.eml").read_bytes(),
            "uploaded_eml",
        ),
        (
            "benign_05_mailing_list.eml",
            (VALIDATION_DIR / "benign_05_mailing_list.eml").read_bytes(),
            "uploaded_eml",
        ),
        (
            "benign_07_forwarded_message.eml",
            (VALIDATION_DIR / "benign_07_forwarded_message.eml").read_bytes(),
            "uploaded_eml",
        ),
    ]

    for _name, raw_bytes, source_type in cases:
        db = InvestigationDatabase(":memory:")
        engine = PhishLensEngine(database=db, offline_mode=True)
        report = engine.analyze(raw_bytes, save=True, source_type=source_type)

        expected_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        expected_size = len(raw_bytes)

        # 1. In-memory report
        assert report.email.sha256 == expected_sha256
        assert report.email.size_bytes == expected_size
        assert report.source_type == source_type

        # 2. JSON serializable dict
        d = report.to_dict()
        assert d["target_sha256"] == expected_sha256
        assert d["raw_size_bytes"] == expected_size
        assert d["source_type"] == source_type
        assert d["assessment"]["risk_score"] == report.summary.risk_score
        assert d["assessment"]["verdict"] == report.summary.verdict.value
        assert d["findings_count"] == len(report.findings)

        # 3. Separation of upstream authentication claims vs independent verification
        if report.header_report:
            for ah in report.header_report.auth_headers:
                assert ah.raw_header is not None
        if report.auth_report:
            # Independent verification records offline truthfulness
            assert report.auth_report.spf is not None
            assert report.auth_report.dmarc is not None

        # 4. Truthful offline status in UI / export dict
        assert report.summary.subsystem_status.get("reputation") == "SKIPPED_OFFLINE_OR_NO_CONSENT"
        assert (
            d["assessment"]["subsystem_status"].get("reputation") == "SKIPPED_OFFLINE_OR_NO_CONSENT"
        )

        # 5. SOC Handoff export
        soc = export_soc_handoff(report)
        assert soc["email_metadata"]["raw_size_bytes"] == expected_size
        assert soc["email_metadata"]["source_type"] == source_type
        assert soc["verdict_and_assessment"]["risk_score"] == report.summary.risk_score
        assert soc["verdict_and_assessment"]["verdict"] == report.summary.verdict.value

        # 6. CaseTrace export
        ct = export_casetrace_record(report)
        assert ct["raw_size_bytes"] == expected_size
        assert ct["raw_email_sha256"] == expected_sha256
        assert ct["source_type"] == source_type

        # 7. IntelGraph export
        ig = export_intelgraph_indicators(report)
        assert ig["raw_size_bytes"] == expected_size
        assert ig["source_type"] == source_type

        # 8. Database record persistence
        record = db.get_investigation_by_case_id(report.case_id)
        assert record is not None
        assert record["sha256"] == expected_sha256
        assert record["report"]["source_type"] == source_type
        assert record["report"]["assessment"]["risk_score"] == report.summary.risk_score


def test_pl_004f4a14_dbs_provenance_and_strict_offline_report():
    """
    Reproduce PL-004F4A14 through the actual ingestion route (pasted_rfc5322)
    under strict offline mode with full network interception.
    Verify 0 network operations, 0 DNS observations, skipped reputation,
    separated auth claims vs independent verification, byte/size/hash fidelity,
    and consistency between UI report and JSON export.
    """
    report_file = Path("PL-004F4A14_report.json")
    if not report_file.exists():
        return

    with open(report_file, "r", encoding="utf-8") as f:
        orig_data = json.load(f)

    raw_headers = orig_data["raw_headers"]
    boundary = "0000000000008a522a064a999579"
    body = (
        f"--{boundary}\n"
        'Content-Type: text/plain; charset="UTF-8"\n\n'
        "Account Notice: Digital Token Update Needed\n"
        "Update your token immediately.\n\n"
        f"--{boundary}\n"
        'Content-Type: text/html; charset="UTF-8"\n\n'
        "<html>\n<body>\n"
        '<p><img src="https://www.dbs.com.sg/personal/edm/template2021/dbs/'
        'v4/images/brand-left.png" alt="DBS Logo"></p>\n'
        "<p>Dear Valued Customer,</p>\n"
        "<p>Your DBS Digital Token requires an immediate security update to maintain "
        "active banking access.</p>\n"
        '<p><a href="https://email.notify.thinkific.com/c/'
        "eJwczEFOxSAQANDTwE4Cw_CBBQs3vQd_gDKxUGOx0dsb__7llZSpQQZZk_FeB_QIUfZkg2kVY3zWECORaUionQNbAL32D8kJNDw0GA"
        "OgLUYFLWAJ6Hy1FNCRQD3Pxe1Xrc7zgxuTonPII_W1Pi9h3wVsArbyvNS1v2VafNdMdH7PVf-lgI1nqT-qr3HIr7SrnufIJQ8TBep9"
        'ZD5e453gLwAA___RgTwV">Update Your DBS Digital Token</a></p>\n'
        "<p>If you no longer wish to receive notifications, you may "
        '<a href="https://bing.com">Unsubscribe</a>.</p>\n'
        "</body>\n</html>\n"
        f"--{boundary}--\n"
    )

    full_eml = (raw_headers + "\n\n" + body).encode("utf-8")
    expected_sha256 = hashlib.sha256(full_eml).hexdigest()
    expected_size = len(full_eml)

    interceptions = []

    def mock_net(name):
        def _m(*args, **kwargs):
            interceptions.append((name, args))
            raise AssertionError(f"Unexpected network operation: {name}")

        return _m

    db = InvestigationDatabase(":memory:")
    with (
        patch("socket.socket.connect", side_effect=mock_net("socket.connect")),
        patch("socket.socket.connect_ex", side_effect=mock_net("socket.connect_ex")),
        patch("socket.create_connection", side_effect=mock_net("socket.create_connection")),
        patch("socket.getaddrinfo", side_effect=mock_net("socket.getaddrinfo")),
        patch("socket.gethostbyname", side_effect=mock_net("socket.gethostbyname")),
        patch("urllib.request.urlopen", side_effect=mock_net("urllib.request.urlopen")),
        patch(
            "http.client.HTTPConnection.connect",
            side_effect=mock_net("HTTPConnection.connect"),
        ),
        patch(
            "http.client.HTTPSConnection.connect",
            side_effect=mock_net("HTTPSConnection.connect"),
        ),
    ):
        engine = PhishLensEngine(database=db, offline_mode=True)
        assert isinstance(engine.dns_resolver, ZeroNetworkDNSResolver)

        # Ingested through pasted_rfc5322 (matching original manual test route)
        report = engine.analyze(
            full_eml,
            save=True,
            case_id="PL-004F4A14-VERIFIED",
            source_type="pasted_rfc5322",
        )

    # 1. Zero network operations occurred
    assert len(interceptions) == 0

    # 2. Zero DNS observations generated
    assert len(report.auth_report.dns_observations) == 0

    # 3. Reputation enrichment was skipped
    assert report.reputation_report is None
    assert report.summary.subsystem_status.get("reputation") == "SKIPPED_OFFLINE_OR_NO_CONSENT"

    # 4. Authentication claims are separated from independent verification
    assert len(report.header_report.auth_headers) == 1
    auth_header = report.header_report.auth_headers[0]
    assert auth_header.authserv_id is None
    assert auth_header.is_trusted_gateway is False
    assert any(f.finding_id == "HDR-AUTH-005" for f in report.findings)
    assert report.auth_report.dmarc.verification_type == "offline_skipped"

    # 5. Original bytes, size, and SHA-256 remain correct
    assert report.email.raw_bytes == full_eml
    assert report.email.sha256 == expected_sha256
    assert report.email.size_bytes == expected_size
    assert report.source_type == "pasted_rfc5322"

    # 6. Verdict, findings, and score are consistent in UI and JSON export
    d = report.to_dict()
    assert d["assessment"]["verdict"] == AssessmentVerdict.SUSPICIOUS.value
    assert d["assessment"]["risk_score"] == 51.0
    assert report.summary.risk_score == 51.0
    assert report.summary.verdict == AssessmentVerdict.SUSPICIOUS
    assert d["findings_count"] == len(report.findings)

    # Database verification
    db_rec = db.get_investigation_by_case_id("PL-004F4A14-VERIFIED")
    assert db_rec is not None
    assert db_rec["risk_score"] == 51.0
    assert db_rec["verdict"] == AssessmentVerdict.SUSPICIOUS.value
    assert db_rec["report"]["source_type"] == "pasted_rfc5322"
