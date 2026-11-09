"""
Application-wide email analysis reliability regression test suite.

Validates end-to-end fixes across PhishLens for:
1. Legitimate email scenarios (internal memo, newsletter with unsubscribe,
   forwarded email, mailing list).
2. Suspicious / malicious regressions (PL-004F4A14 financial phishing,
   PL-5AF2DDAB M365 preamble & deduplication).
3. Incomplete / unusual messages (missing From header, missing Received headers,
   post-transmission expired DKIM, multiple Authentication-Results).
4. Strict execution controls, zero-network enforcement, byte preservation,
   and provenance tracking across ingestion modes.
"""

import hashlib
from pathlib import Path

from phishlens.auth.dkim import DKIMVerifier
from phishlens.auth.dns_resolver import MockDNSResolver, ZeroNetworkDNSResolver
from phishlens.auth.rules import AuthenticationRulesEngine
from phishlens.core.orchestrator import PhishLensEngine
from phishlens.exports.casetrace import export_casetrace_record
from phishlens.exports.intelgraph import export_intelgraph_indicators
from phishlens.exports.soc_handoff import export_soc_handoff
from phishlens.reporting.finding_model import AssessmentVerdict
from phishlens.storage.database import InvestigationDatabase

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
VALIDATION_DIR = FIXTURES_DIR / "validation_corpus"
SYNTHETIC_DIR = FIXTURES_DIR / "synthetic"


# ==============================================================================
# 1. Legitimate Email Scenarios
# ==============================================================================


def test_legitimate_internal_memo():
    """
    Verify benign corporate memo parses cleanly, produces low risk score,
    and triggers no false positive brand or spoofing findings.
    """
    memo_path = VALIDATION_DIR / "benign_01_internal_memo.eml"
    with open(memo_path, "rb") as f:
        raw_eml = f.read()

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_eml, save=False, source_type="uploaded_eml")

    assert report.summary.verdict in (
        AssessmentVerdict.LIKELY_LEGITIMATE,
        AssessmentVerdict.INCONCLUSIVE,
    )
    assert report.summary.risk_score <= 15.0
    assert report.email.metadata.from_header == '"HR Department" <hr@victim-corp.com>'
    assert report.email.metadata.subject == "Upcoming Office Holiday Schedule - Winter 2026"
    assert report.email.metadata.message_id == "<hr.holiday.2026@victim-corp.com>"

    # Ensure no brand impersonation or malicious findings
    finding_ids = [f.finding_id for f in report.findings]
    assert "HDR-BRAND-001" not in finding_ids
    assert "HDR-BRAND-002" not in finding_ids
    assert "URL-CTA-001" not in finding_ids
    assert "HDR-ID-001" not in finding_ids


def test_legitimate_newsletter_with_unsubscribe():
    """
    Verify newsletter with standard unsubscribe links does not trigger
    the branded Call-to-Action (URL-CTA-001) destination mismatch detector.
    """
    newsletter_path = VALIDATION_DIR / "benign_03_newsletter.eml"
    with open(newsletter_path, "rb") as f:
        raw_eml = f.read()

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_eml, save=False, source_type="uploaded_eml")

    assert report.summary.verdict in (
        AssessmentVerdict.LIKELY_LEGITIMATE,
        AssessmentVerdict.INCONCLUSIVE,
    )
    assert report.summary.risk_score <= 15.0

    finding_ids = [f.finding_id for f in report.findings]
    assert "URL-CTA-001" not in finding_ids
    assert "HDR-BRAND-002" not in finding_ids


def test_legitimate_forwarded_message():
    """
    Verify forwarded message structure extracts author identity without
    spurious spoofing or lookup errors.
    """
    forward_path = VALIDATION_DIR / "benign_07_forwarded_message.eml"
    with open(forward_path, "rb") as f:
        raw_eml = f.read()

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_eml, save=False, source_type="uploaded_eml")

    assert report.summary.verdict in (
        AssessmentVerdict.LIKELY_LEGITIMATE,
        AssessmentVerdict.INCONCLUSIVE,
    )
    assert report.summary.risk_score <= 15.0
    assert "Dean of Engineering" in (report.email.metadata.from_header or "")
    assert report.email.metadata.message_id == "<symposium.2026@university.example>"

    finding_ids = [f.finding_id for f in report.findings]
    assert "URL-CTA-001" not in finding_ids
    assert "HDR-BRAND-002" not in finding_ids


def test_legitimate_mailing_list():
    """
    Verify mailing list with standard List-Id and different Reply-To domain
    is correctly handled and not marked as malicious.
    """
    ml_path = VALIDATION_DIR / "benign_05_mailing_list.eml"
    with open(ml_path, "rb") as f:
        raw_eml = f.read()

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_eml, save=False, source_type="uploaded_eml")

    assert report.summary.verdict in (
        AssessmentVerdict.LIKELY_LEGITIMATE,
        AssessmentVerdict.INCONCLUSIVE,
    )
    assert report.summary.risk_score <= 20.0
    finding_ids = [f.finding_id for f in report.findings]
    assert "HDR-BRAND-002" not in finding_ids
    assert "URL-CTA-001" not in finding_ids


# ==============================================================================
# 2. Suspicious & Malicious Regressions (PL-004F4A14 and PL-5AF2DDAB)
# ==============================================================================


def test_pl_004f4a14_financial_phishing_regression():
    """
    Primary regression test for PL-004F4A14:
    - Display name 'DBS/POSB.' on domain 'substackss.firebaseapp.com'
    - Branded CTA 'Update Your DBS Digital Token' routing to 'email.notify.thinkific.com'
    - Untrusted Authentication-Results starting directly with 'spf=pass'
    - Reported upstream DMARC failure
    - Must evaluate to SUSPICIOUS (or LIKELY_PHISHING) with risk_score >= 35.0,
      triggering URL-CTA-001, HDR-BRAND-002, HDR-AUTH-002, and HDR-AUTH-005.
    """
    raw_headers = (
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
        "MIME-Version: 1.0"
    )

    boundary = "boundary-dbs-001"
    body = (
        f"--{boundary}\n"
        'Content-Type: text/plain; charset="UTF-8"\n\n'
        "Account Notice: Digital Token Update Needed\n"
        "Update your token immediately.\n\n"
        f"--{boundary}\n"
        'Content-Type: text/html; charset="UTF-8"\n\n'
        "<html>\n<body>\n"
        '<p><img src="https://www.dbs.com.sg/personal/edm/template/logo.png" alt="DBS Logo"></p>\n'
        "<p>Dear Valued Customer,</p>\n"
        "<p>Your DBS Digital Token requires an immediate security update.</p>\n"
        '<p><a href="https://email.notify.thinkific.com/c/token-endpoint">'
        "Update Your DBS Digital Token</a></p>\n"
        '<p>If you no longer wish to receive notices: <a href="https://example.com/unsub">Unsubscribe</a></p>\n'
        "</body>\n</html>\n"
        f"--{boundary}--\n"
    )

    full_eml = (raw_headers + "\n\n" + body).encode("utf-8")

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(full_eml, save=False, source_type="pasted_rfc5322")

    # Risk score must be elevated (previously failed at 6.0 / INCONCLUSIVE)
    assert report.summary.verdict in (
        AssessmentVerdict.SUSPICIOUS,
        AssessmentVerdict.LIKELY_PHISHING,
    )
    assert report.summary.risk_score >= 35.0

    finding_ids = [f.finding_id for f in report.findings]
    assert "URL-CTA-001" in finding_ids
    assert "HDR-BRAND-002" in finding_ids
    assert "HDR-AUTH-002" in finding_ids
    assert "HDR-AUTH-005" in finding_ids

    # Unsubscribe link must not trigger a false second CTA finding
    cta_findings = [f for f in report.findings if f.finding_id == "URL-CTA-001"]
    assert len(cta_findings) == 1
    assert "DBS" in cta_findings[0].title or "DBS" in cta_findings[0].description


def test_pl_5af2ddab_m365_preamble_and_deduplication_regression():
    """
    Secondary reproduction test for PL-5AF2DDAB:
    - Markdown / text preamble preceding the RFC 5322 header block
    - Lookalike brand domain 'micros0ft365.invalid'
    - Must locate header block without treating preamble as body
    - Must NOT trigger HDR-ID-001 (Missing Mandatory From Header)
    - Must extract Subject, Date, and Message-ID correctly
    - Duplicate URL-LOOKALIKE-004 observations must be deduplicated in score
      and appear only once in supporting evidence
    - DMARC on reserved .invalid domain must report reserved-domain explanation,
      NOT false claim of 'no DMARC record published'.
    """
    m365_path = SYNTHETIC_DIR / "m365_phish_reproduction.eml"
    with open(m365_path, "rb") as f:
        base_eml = f.read()

    preamble = b"**Test subject: ** Microsoft 365 mailbox suspension\r\n\r\n"
    full_sample = preamble + base_eml

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(full_sample, save=False, source_type="pasted_rfc5322")

    # Verdict and score
    assert report.summary.verdict == AssessmentVerdict.LIKELY_PHISHING
    assert report.summary.risk_score >= 60.0

    # Header preservation
    assert (
        report.email.metadata.from_header
        == '"Microsoft 365 Security" <no-reply@micros0ft365.invalid>'
    )
    assert (
        report.email.metadata.subject
        == "[Action Required] Your mailbox will be suspended in 24 hours"
    )
    assert report.email.metadata.date == "Sat, 7 Nov 2026 09:12:00 +0000"
    assert report.email.metadata.message_id == "<20261107091200.8142.alert@micros0ft365.invalid>"

    finding_ids = [f.finding_id for f in report.findings]
    # From header was found, so HDR-ID-001 must NOT fire
    assert "HDR-ID-001" not in finding_ids

    # Brand lookalike must fire
    assert "URL-LOOKALIKE-004" in finding_ids
    assert "HDR-BRAND-001" in finding_ids

    # Supporting evidence deduplication check
    supp_rules = [s["finding_id"] for s in report.summary.supporting_evidence]
    assert supp_rules.count("URL-LOOKALIKE-004") == 1, (
        f"URL-LOOKALIKE-004 appears more than once in supporting_evidence: {supp_rules}"
    )

    # Missing evidence check for reserved domain DMARC
    missing_text = " ".join(report.summary.missing_evidence)
    assert "reserved test domain" in missing_text
    assert "independent DMARC evaluation is not applicable" in missing_text
    assert "No DMARC Record Published" not in [f.title for f in report.findings]


# ==============================================================================
# 3. Incomplete & Unusual Scenarios
# ==============================================================================


def test_missing_from_header_semantics():
    """
    Verify that an email truly lacking a From header triggers HDR-ID-001
    and emits appropriate missing-evidence indicators without unhandled exceptions.
    """
    raw_sample = (
        b"To: <user@example.test>\r\n"
        b"Subject: Missing From Header Sample\r\n"
        b"Date: Sat, 7 Nov 2026 12:00:00 +0000\r\n"
        b"Message-ID: <no-from-2026@example.test>\r\n"
        b"\r\n"
        b"Content without From header.\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_sample, save=False, source_type="pasted_rfc5322")

    finding_ids = [f.finding_id for f in report.findings]
    assert "HDR-ID-001" in finding_ids

    missing_text = " ".join(report.summary.missing_evidence)
    assert "No author domain available to evaluate DMARC" in missing_text


def test_missing_received_headers_handling():
    """
    Verify email lacking Received headers parses safely without routing crashes.
    """
    raw_sample = (
        b'From: "Sender" <sender@example.test>\r\n'
        b"To: <user@example.test>\r\n"
        b"Subject: Direct Draft No Received\r\n"
        b"Date: Sat, 7 Nov 2026 12:00:00 +0000\r\n"
        b"Message-ID: <draft-2026@example.test>\r\n"
        b"\r\n"
        b"This is an unrouted draft message.\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_sample, save=False, source_type="uploaded_eml")

    assert report.email.metadata.from_header == '"Sender" <sender@example.test>'
    if report.header_report and report.header_report.route_analysis:
        assert report.header_report.route_analysis.total_hops == 0
    assert report.summary.verdict in (
        AssessmentVerdict.LIKELY_LEGITIMATE,
        AssessmentVerdict.INCONCLUSIVE,
    )


def test_dkim_post_transmission_expiration_semantics():
    """
    Verify DKIM signature with elapsed expiration (x=) timestamp emits
    informational AUTH-DKIM-008 finding rather than marking the historical
    signature as a delivery failure or cryptographic forgery.
    """
    verifier = DKIMVerifier(resolver=MockDNSResolver())
    # x=1600000001 is Sep 2020, well in the past
    msg = (
        b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=sel1; "
        b"t=1600000000; x=1600000001; bh=deadbeef; b=signature;\r\n"
        b"From: sender@example.org\r\n"
        b"Subject: Expired DKIM Test\r\n"
        b"\r\n"
        b"Body content\r\n"
    )

    sigs = verifier.verify(msg, offline_mode=True)
    assert len(sigs) == 1
    assert any(e.key == "expiration_status" for e in sigs[0].evidence)

    rules_engine = AuthenticationRulesEngine()
    findings = rules_engine.evaluate(dkim_sigs=sigs)
    finding_ids = [f.finding_id for f in findings]

    assert "AUTH-DKIM-008" in finding_ids
    dkim_finding = next(f for f in findings if f.finding_id == "AUTH-DKIM-008")
    assert dkim_finding.severity == "INFO"
    assert "Expired Post-Transmission" in dkim_finding.title


def test_multiple_authentication_results_headers():
    """
    Verify that multiple Authentication-Results headers (e.g., from upstream edge
    and internal hops) are evaluated independently for gateway trust.
    """
    raw_sample = (
        b"Received: from edge.corp.test (edge.corp.test [198.51.100.1])\r\n"
        b"    by internal.corp.test with ESMTP; Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Authentication-Results: internal.corp.test; authserv-id=internal.corp.test; spf=pass\r\n"
        b"Authentication-Results: spf=fail (untrusted border edge); dkim=none\r\n"
        b'From: "Legit Staff" <staff@example.test>\r\n'
        b"To: <user@example.test>\r\n"
        b"Subject: Multi Auth-Results Test\r\n"
        b"Date: Sat, 7 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <multi-auth@example.test>\r\n"
        b"\r\n"
        b"Testing multiple auth results headers.\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_sample, save=False, source_type="pasted_rfc5322")

    finding_ids = [f.finding_id for f in report.findings]
    # Header 2 lacks an authserv-id, which triggers HDR-AUTH-002
    assert "HDR-AUTH-002" in finding_ids


# ==============================================================================
# 4. Execution Controls, Zero-Network Proof, Byte Preservation, and Provenance
# ==============================================================================


def test_strict_offline_zero_network_enforcement():
    """
    Verify that in strict offline mode:
    1. The DNS resolver is ZeroNetworkDNSResolver.
    2. Any attempt to query DNS would immediately raise an AssertionError.
    3. The engine successfully completes full analysis without triggering any DNS method.
    """
    engine = PhishLensEngine(offline_mode=True)
    assert isinstance(engine.dns_resolver, ZeroNetworkDNSResolver)

    memo_path = VALIDATION_DIR / "benign_01_internal_memo.eml"
    with open(memo_path, "rb") as f:
        raw_eml = f.read()

    # If any DNS method were called, this would raise AssertionError and fail the test
    report = engine.analyze(raw_eml, save=False, source_type="uploaded_eml")
    assert report is not None
    assert report.summary.verdict is not None


def test_exact_original_byte_and_hash_preservation():
    """
    Verify that raw_bytes, raw_size_bytes, and SHA-256 hash are strictly preserved
    over the exact submitted bytes, even when non-header preambles or blank lines exist.
    """
    raw_input = (
        b"\r\n\r\n# Analyst Note: Forwarded suspicious submission\r\n"
        b'From: "Test" <test@example.invalid>\r\n'
        b"Subject: Byte Preservation Check\r\n"
        b"Date: Sat, 7 Nov 2026 12:00:00 +0000\r\n"
        b"Message-ID: <preserve-2026@example.invalid>\r\n"
        b"\r\n"
        b"Message body content here.\r\n"
    )

    expected_sha256 = hashlib.sha256(raw_input).hexdigest()
    expected_size = len(raw_input)

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_input, save=False, source_type="pasted_rfc5322")

    assert report.email.raw_bytes == raw_input
    assert report.email.sha256 == expected_sha256
    assert report.email.size_bytes == expected_size

    d = report.to_dict()
    assert d["raw_size_bytes"] == expected_size
    assert d["target_sha256"] == expected_sha256
    assert d["provenance"]["sha256"] == expected_sha256
    assert d["provenance"]["raw_size_bytes"] == expected_size
    assert d["provenance"]["line_endings_preserved"] is True


def test_source_type_preservation_across_all_ingestion_modes():
    """
    Verify source_type ('uploaded_eml', 'pasted_rfc5322', 'synthetic_demo') is
    faithfully preserved in memory, in SQLite database records, and in all export formats.
    """
    memo_path = VALIDATION_DIR / "benign_01_internal_memo.eml"
    with open(memo_path, "rb") as f:
        raw_eml = f.read()

    modes = ["uploaded_eml", "pasted_rfc5322", "synthetic_demo"]

    for mode in modes:
        db = InvestigationDatabase(":memory:")
        engine = PhishLensEngine(database=db, offline_mode=True)
        report = engine.analyze(raw_eml, save=True, source_type=mode)

        # 1. In-memory object
        assert report.source_type == mode

        # 2. Serialized report dictionary
        d = report.to_dict()
        assert d["source_type"] == mode
        assert d["provenance"]["source_type"] == mode
        assert d["raw_size_bytes"] == len(raw_eml)

        # 3. Markdown report
        md = report.to_markdown()
        assert f"({mode})" in md

        # 4. SQLite persistence
        record = db.get_investigation_by_case_id(report.case_id)
        assert record is not None
        assert record["report"]["source_type"] == mode

        # 5. SOC Handoff export
        soc = export_soc_handoff(report)
        assert soc["email_metadata"]["source_type"] == mode
        assert soc["email_metadata"]["raw_size_bytes"] == len(raw_eml)

        # 6. CaseTrace export
        ct = export_casetrace_record(report)
        assert ct["source_type"] == mode
        assert ct["raw_size_bytes"] == len(raw_eml)

        # 7. IntelGraph export
        ig = export_intelgraph_indicators(report)
        assert ig["source_type"] == mode
        assert ig["raw_size_bytes"] == len(raw_eml)
