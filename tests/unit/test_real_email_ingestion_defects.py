"""
Unit tests validating defect resolution for realistic email ingestion,
RFC 5322 header extraction, plain text attachment sniffing, confidence bounding,
and authentication reporting.
"""

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.detectors.attachment_sniffing import sniff_file_type
from phishlens.detectors.scoring_engine import DeterministicScoringEngine
from phishlens.parsers.header_parser import HeaderParser
from phishlens.reporting.finding_model import (
    ConfidenceLevel,
    EvidenceSufficiency,
    FindingCategory,
    SeverityLevel,
    UnifiedFinding,
)
from phishlens.storage.database import InvestigationDatabase

M365_SAMPLE = b"""Return-Path: <bounce@mailer.external-mail.invalid>
Received: from relay-17.external-mail.invalid
 (relay-17.external-mail.invalid [198.51.100.42])
 by mx.example.test with ESMTPS id test-7Q91 for <analyst@example.test>;
 Sat, 7 Nov 2026 09:12:14 +0000
Received: from submitter.external-mail.invalid (unknown [203.0.113.24])
 by relay-17.external-mail.invalid with ESMTP;
 Sat, 7 Nov 2026 09:12:10 +0000
Authentication-Results: mx.example.test;
 spf=fail smtp.mailfrom=mailer.external-mail.invalid;
 dkim=none;
 dmarc=fail header.from=micros0ft365.invalid
From: "Microsoft 365 Security" <no-reply@micros0ft365.invalid>
Reply-To: <mailbox-recovery@external-mail.invalid>
To: <analyst@example.test>
Subject: [Action Required] Your mailbox will be suspended in 24 hours
Date: Sat, 7 Nov 2026 09:12:00 +0000
Message-ID: <20261107091200.8142.alert@micros0ft365.invalid>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="----=_NextPart_Mixed_001"

------=_NextPart_Mixed_001
Content-Type: multipart/alternative; boundary="----=_NextPart_Alt_002"

------=_NextPart_Alt_002
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit

Your Microsoft 365 mailbox has exceeded storage and will be suspended within 24 hours.
Please review your mailbox immediately:
https://micros0ft365-account-check.invalid/verify?case=8142

------=_NextPart_Alt_002
Content-Type: text/html; charset="utf-8"
Content-Transfer-Encoding: 7bit

<html>
<body>
<p>Your Microsoft 365 mailbox has exceeded storage and will be suspended within 24 hours.</p>
<p><a href="https://micros0ft365-account-check.invalid/verify?case=8142">Review your mailbox</a></p>
</body>
</html>
------=_NextPart_Alt_002--

------=_NextPart_Mixed_001
Content-Type: text/plain; name="mailbox-audit.txt"
Content-Disposition: attachment; filename="mailbox-audit.txt"
Content-Transfer-Encoding: 7bit

Mailbox Audit Log: Verification required for analyst@example.test.
------=_NextPart_Mixed_001--
"""


def test_rfc5322_header_extraction_completeness():
    """Verify Date, Message-ID, Return-Path, and Reply-To are correctly extracted."""
    headers, meta, _, _ = HeaderParser().parse_header_block(M365_SAMPLE)

    assert meta.date == "Sat, 7 Nov 2026 09:12:00 +0000"
    assert meta.message_id == "<20261107091200.8142.alert@micros0ft365.invalid>"
    assert meta.return_path == "<bounce@mailer.external-mail.invalid>"
    assert meta.reply_to == "<mailbox-recovery@external-mail.invalid>"
    assert meta.subject == "[Action Required] Your mailbox will be suspended in 24 hours"
    assert meta.from_header == '"Microsoft 365 Security" <no-reply@micros0ft365.invalid>'


def test_rfc5322_case_insensitive_header_lookup():
    """Verify headers can be retrieved with arbitrary casing."""
    headers, _, _, _ = HeaderParser().parse_header_block(M365_SAMPLE)
    assert headers.get("date") == "Sat, 7 Nov 2026 09:12:00 +0000"
    assert headers.get("DATE") == "Sat, 7 Nov 2026 09:12:00 +0000"
    assert headers.get("message-id") == "<20261107091200.8142.alert@micros0ft365.invalid>"
    assert headers.get("MESSAGE-ID") == "<20261107091200.8142.alert@micros0ft365.invalid>"
    assert headers.get("reply-to") == "<mailbox-recovery@external-mail.invalid>"
    assert headers.get("REPLY-TO") == "<mailbox-recovery@external-mail.invalid>"
    assert headers.get("return-path") == "<bounce@mailer.external-mail.invalid>"


def test_plain_text_attachment_sniffing():
    """Verify small plain text documents are identified as text/plain, not raw binary."""
    text_content = b"Mailbox Audit Log: Verification required for analyst@example.test.\n"
    file_type, mime, is_active = sniff_file_type(text_content, "mailbox-audit.txt")

    assert file_type == "Plain Text Document"
    assert mime == "text/plain"
    assert is_active is False


def test_end_to_end_pipeline_deliverable_metadata():
    """Verify end-to-end report serialization preserves raw_size_bytes and header fields."""
    engine = PhishLensEngine(database=InvestigationDatabase(":memory:"), offline_mode=True)
    report = engine.analyze(M365_SAMPLE, save=True)

    # Ingested size
    assert report.email.size_bytes == len(M365_SAMPLE)
    assert report.email.size_bytes > 0

    d = report.to_dict()
    assert d["raw_size_bytes"] == len(M365_SAMPLE)
    assert d["date"] == "Sat, 7 Nov 2026 09:12:00 +0000"
    assert d["message_id"] == "<20261107091200.8142.alert@micros0ft365.invalid>"
    assert d["return_path"] == "<bounce@mailer.external-mail.invalid>"
    assert d["reply_to"] == "<mailbox-recovery@external-mail.invalid>"
    assert d["subject"] == "[Action Required] Your mailbox will be suspended in 24 hours"
    assert "raw_headers" in d
    assert "Return-Path:" in d["raw_headers"]

    # Deduplicated rules
    triggered = d["assessment"]["triggered_rules"]
    assert len(triggered) == len(set(triggered)), f"Rules are duplicated: {triggered}"

    # Supporting evidence completeness
    for se in d["assessment"]["supporting_evidence"]:
        assert se.get("signal"), f"Empty signal in supporting evidence: {se}"
        assert se.get("detail"), f"Empty detail in supporting evidence: {se}"


def test_confidence_strictly_bounded_by_limited_sufficiency():
    """
    Verify that when evidence sufficiency is LIMITED, high-severity findings
    cannot escalate confidence to HIGH.
    """
    engine = DeterministicScoringEngine()
    findings = [
        UnifiedFinding(
            finding_id="HDR-HIGH-001",
            category=FindingCategory.HEADER,
            severity=SeverityLevel.HIGH,
            confidence=ConfidenceLevel.HIGH,
            title="High Header Anomaly",
            description="High severity finding with high intrinsic confidence.",
            limitations="None",
            score_impact=35.0,
        )
    ]

    conf_limited = engine._determine_confidence(
        findings, auth_report=None, sufficiency=EvidenceSufficiency.LIMITED
    )
    assert conf_limited == ConfidenceLevel.MEDIUM

    conf_insufficient = engine._determine_confidence(
        findings, auth_report=None, sufficiency=EvidenceSufficiency.INSUFFICIENT
    )
    assert conf_insufficient == ConfidenceLevel.LOW

    conf_moderate = engine._determine_confidence(
        findings, auth_report=None, sufficiency=EvidenceSufficiency.MODERATE
    )
    assert conf_moderate == ConfidenceLevel.HIGH


def test_dmarc_evaluator_handles_display_name_and_invalid_tld():
    """
    Verify DMARC evaluator extracts clean domain from complex From headers
    without trailing angle brackets.
    """
    from phishlens.auth.dmarc import DMARCEvaluator
    from phishlens.auth.dns_resolver import MockDNSResolver

    evaluator = DMARCEvaluator(resolver=MockDNSResolver())
    result = evaluator.evaluate(
        from_address_or_domain='"Microsoft 365 Security" <no-reply@micros0ft365.invalid>'
    )
    assert result.from_domain == "micros0ft365.invalid"
    assert not result.from_domain.endswith(">")
    assert result.verification_type == "reserved_test_domain"


def test_auth_results_parser_edge_cases():
    """
    Test RFC 8601 Authentication-Results parsing with varied token boundaries:
    - standard token syntax: header.from=example.com
    - quoted values: header.from="example.com"
    - trailing delimiters: header.from=micros0ft365.invalid>
    - folded header lines
    - whitespace around semicolons
    - multiple results in single and distinct headers
    """
    from phishlens.parsers.auth_results import AuthResultsParser

    parser = AuthResultsParser()

    # 1. Trailing delimiter
    h1 = (
        "mx.example.test; "
        "spf=fail smtp.mailfrom=mailer.external-mail.invalid; "
        "dmarc=fail header.from=micros0ft365.invalid>"
    )
    res1 = parser.parse_single_header(h1, header_index=0)
    dmarc1 = next(r for r in res1.results if r.protocol == "dmarc")
    assert dmarc1.identity == "micros0ft365.invalid"
    assert not dmarc1.identity.endswith(">")
    assert dmarc1.properties.get("header.from") == "micros0ft365.invalid"

    # 2. Quoted property values
    h2 = (
        "mx.example.com; "
        'spf=pass (originating) smtp.mailfrom="bounce@sub.example.com"; '
        'dkim=pass (2048-bit key) header.d="example.com" header.i="@example.com"; '
        'dmarc=pass action=none header.from="example.com"'
    )
    res2 = parser.parse_single_header(h2, header_index=1)
    assert len(res2.results) == 3
    spf2 = next(r for r in res2.results if r.protocol == "spf")
    assert spf2.properties.get("smtp.mailfrom") == "bounce@sub.example.com"
    dkim2 = next(r for r in res2.results if r.protocol == "dkim")
    assert dkim2.properties.get("header.d") == "example.com"
    dmarc2 = next(r for r in res2.results if r.protocol == "dmarc")
    assert dmarc2.identity == "example.com"

    # 3. Folded header with irregular spacing and comments containing semicolons
    h3 = (
        "mx.border.test;\r\n"
        "  spf=permerror (multiple; spf; records) smtp.mailfrom=bad.example.org  ;\r\n"
        "  dkim=fail (bad signature) header.d=corp.example.org;\r\n"
        "  dmarc=fail header.from=test.example.org; arc=pass"
    )
    res3 = parser.parse_single_header(h3, header_index=2)
    assert len(res3.results) == 4
    protocols = [r.protocol for r in res3.results]
    assert protocols == ["spf", "dkim", "dmarc", "arc"]
    assert next(r for r in res3.results if r.protocol == "spf").identity == "bad.example.org"
    assert next(r for r in res3.results if r.protocol == "dmarc").identity == "test.example.org"


def test_reserved_test_domain_semantics():
    """
    Verify RFC 2606 / RFC 6761 special-use domains (.invalid, .test, .example, localhost)
    suppress live external DNS queries and emit informational reserved-domain findings.
    """
    from phishlens.auth.dmarc import DMARCEvaluator
    from phishlens.auth.dns_resolver import MockDNSResolver
    from phishlens.auth.rules import AuthenticationRulesEngine
    from phishlens.auth.spf import SPFEvaluator

    resolver = MockDNSResolver()
    spf_eval = SPFEvaluator(resolver=resolver)
    dmarc_eval = DMARCEvaluator(resolver=resolver)

    # SPF on .invalid domain
    spf_res = spf_eval.evaluate(
        client_ip="198.51.100.42",
        sender="bounce@mailer.external-mail.invalid",
    )
    assert spf_res.status == "unavailable"
    assert spf_res.verification_type == "reserved_test_domain"
    # Verify no DNS lookups were executed
    assert len(resolver.observations) == 0

    # DMARC on .invalid domain
    dmarc_res = dmarc_eval.evaluate(from_address_or_domain="micros0ft365.invalid")
    assert dmarc_res.status == "unavailable"
    assert dmarc_res.verification_type == "reserved_test_domain"
    assert len(resolver.observations) == 0

    # Evaluate rules engine
    rules_engine = AuthenticationRulesEngine()
    findings = rules_engine.evaluate(spf=spf_res, dkim_sigs=[], dmarc=dmarc_res)
    finding_ids = [f.finding_id for f in findings]

    # Must emit AUTH-SPF-004 and AUTH-DMARC-005 (reserved domain)
    assert "AUTH-SPF-004" in finding_ids
    assert "AUTH-DMARC-005" in finding_ids
    # Must NEVER claim production domains failed to publish records
    assert "AUTH-SPF-007" not in finding_ids
    assert "AUTH-DMARC-003" not in finding_ids


def test_unique_finding_ids_for_reported_auth_failures():
    """
    Verify reported failures in Authentication-Results receive unique finding IDs
    (HDR-AUTH-003 for SPF, HDR-AUTH-004 for DKIM, HDR-AUTH-005 for DMARC, HDR-AUTH-006 for ARC)
    preventing finding ID collisions.
    """
    from phishlens.detectors.header_rules import HeaderForensicsRulesEngine
    from phishlens.parsers.auth_results import AuthResultsParser

    raw_header = (
        "mx.example.test; "
        "spf=fail smtp.mailfrom=mailer.external-mail.invalid; "
        "dkim=fail header.d=external-mail.invalid; "
        "dmarc=fail header.from=micros0ft365.invalid; "
        "arc=fail"
    )
    auth_header = AuthResultsParser().parse_single_header(raw_header, header_index=0)
    engine = HeaderForensicsRulesEngine()
    findings = engine._evaluate_auth_rules([auth_header])

    finding_map = {f.finding_id: f for f in findings}
    assert "HDR-AUTH-003" in finding_map  # SPF
    assert "HDR-AUTH-004" in finding_map  # DKIM
    assert "HDR-AUTH-005" in finding_map  # DMARC
    assert "HDR-AUTH-006" in finding_map  # ARC

    assert "SPF" in finding_map["HDR-AUTH-003"].title
    assert "DKIM" in finding_map["HDR-AUTH-004"].title
    assert "DMARC" in finding_map["HDR-AUTH-005"].title
    assert "ARC" in finding_map["HDR-AUTH-006"].title


def test_ascii_lookalike_and_url_combosquatting():
    """
    Verify LookalikeDetector and URLAnalyzer identify digit substitutions (0->o)
    and combosquatting on reserved .invalid domains without missing brand indicators.
    """
    from phishlens.detectors.domain_intelligence import DomainIntelligenceEngine
    from phishlens.detectors.lookalike_detector import LookalikeDetector
    from phishlens.detectors.url_analyzer import URLAnalyzer

    dom_engine = DomainIntelligenceEngine()
    lookalike_engine = LookalikeDetector()
    url_analyzer = URLAnalyzer()

    # 1. Sender domain lookalike
    d_intel1 = dom_engine.analyze("micros0ft365.invalid")
    assert d_intel1.domain == "micros0ft365"
    assert d_intel1.suffix == "invalid"
    matches1 = lookalike_engine.evaluate(d_intel1)
    assert len(matches1) >= 1
    assert matches1[0].matched_brand == "microsoft"
    assert matches1[0].match_type == "ascii_lookalike_combosquatting"

    # 2. URL combosquatting
    url = "https://micros0ft365-account-check.invalid/verify?case=8142"
    url_report = url_analyzer.analyze_urls([url])
    assert url_report.summary.get("unique_urls") == 1
    url_finding_ids = [f.finding_id for f in url_report.findings]
    assert "URL-LOOKALIKE-004" in url_finding_ids

    finding = next(f for f in url_report.findings if f.finding_id == "URL-LOOKALIKE-004")
    assert finding.evidence[0]["brand"] == "microsoft"
    assert finding.evidence[0]["candidate_label"] == "micros0ft365-account-check"


def test_export_provenance_and_interoperability():
    """
    Verify complete export schemas (JSON, Markdown, SOC Handoff, CaseTrace, IntelGraph)
    contain Date, Message-ID, raw_size_bytes, and source_type.
    """
    from phishlens.exports.casetrace import export_casetrace_record
    from phishlens.exports.intelgraph import export_intelgraph_indicators
    from phishlens.exports.soc_handoff import export_soc_handoff

    engine = PhishLensEngine(database=InvestigationDatabase(":memory:"), offline_mode=True)
    report = engine.analyze(M365_SAMPLE, source_type="pasted_rfc5322", save=False)

    # 1. JSON Report
    d = report.to_dict()
    assert d["date"] == "Sat, 7 Nov 2026 09:12:00 +0000"
    assert d["message_id"] == "<20261107091200.8142.alert@micros0ft365.invalid>"
    assert d["source_type"] == "pasted_rfc5322"
    assert d["raw_size_bytes"] == len(M365_SAMPLE)
    assert d["provenance"]["line_endings_preserved"] is True
    assert d["provenance"]["sha256"] == report.email.sha256

    # 2. Markdown Report
    md = report.to_markdown()
    assert "**Date:** Sat, 7 Nov 2026 09:12:00 +0000" in md
    assert "**Message-ID:** `<20261107091200.8142.alert@micros0ft365.invalid>`" in md
    assert f"**Raw Ingestion Size:** {len(M365_SAMPLE)} bytes (pasted_rfc5322)" in md

    # 3. SOC Handoff Export
    soc = export_soc_handoff(report)
    meta = soc["email_metadata"]
    assert meta["date"] == "Sat, 7 Nov 2026 09:12:00 +0000"
    assert meta["message_id"] == "<20261107091200.8142.alert@micros0ft365.invalid>"
    assert meta["source_type"] == "pasted_rfc5322"
    assert meta["raw_size_bytes"] == len(M365_SAMPLE)

    # 4. CaseTrace Export
    ct = export_casetrace_record(report)
    assert ct["date"] == "Sat, 7 Nov 2026 09:12:00 +0000"
    assert ct["message_id"] == "<20261107091200.8142.alert@micros0ft365.invalid>"
    assert ct["source_type"] == "pasted_rfc5322"
    assert ct["raw_size_bytes"] == len(M365_SAMPLE)
    assert ct["raw_email_sha256"] == report.email.sha256

    # 5. IntelGraph Export
    ig = export_intelgraph_indicators(report)
    assert ig["date"] == "Sat, 7 Nov 2026 09:12:00 +0000"
    assert ig["message_id"] == "<20261107091200.8142.alert@micros0ft365.invalid>"
    assert ig["source_type"] == "pasted_rfc5322"
    assert ig["raw_size_bytes"] == len(M365_SAMPLE)
    obs_types = [o["type"] for o in ig["observables"]]
    assert "message_id" in obs_types
