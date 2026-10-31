"""
Unit tests for sender identity analysis, Authentication-Results trust, and header findings.
"""

import json
import pathlib

from phishlens.parsers.auth_results import AuthResultsParser
from phishlens.parsers.email_parser import EmailParser
from phishlens.parsers.header_forensics import HeaderForensicsAnalyzer
from phishlens.parsers.identity import SenderIdentityAnalyzer


def test_sender_identity_mismatches(fixtures_dir: pathlib.Path):
    """Verify detection of From vs Reply-To, Sender, and Return-Path discrepancies."""
    sample = fixtures_dir / "identity_mismatches.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    analyzer = SenderIdentityAnalyzer()
    identity = analyzer.analyze(parsed_email.headers)

    assert identity.is_from_reply_to_mismatch
    assert identity.is_from_sender_mismatch
    assert identity.is_from_return_path_mismatch

    # Check extracted domains
    assert identity.from_addresses[0].domain == "brand.example.com"
    assert identity.reply_to_addresses[0].domain == "suspicious.example.net"
    assert identity.sender_address is not None
    assert identity.sender_address.domain == "marketing.example.org"
    assert identity.return_path_address is not None
    assert identity.return_path_address.domain == "bounces.service.example.net"


def test_display_name_spoofing(fixtures_dir: pathlib.Path):
    """Verify detection of embedded address deception in From display name."""
    sample = fixtures_dir / "identity_display_spoof.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    analyzer = SenderIdentityAnalyzer()
    identity = analyzer.analyze(parsed_email.headers)

    assert identity.is_display_name_spoofed
    from_addr = identity.from_addresses[0]
    assert "security@trusted-bank.example" in (from_addr.display_name or "")
    assert from_addr.address == "attacker@external.example.net"


def test_multiple_from_addresses():
    """Verify multiple From addresses are parsed and flagged."""
    from phishlens.parsers.header_parser import HeaderParser

    raw = (
        b"From: User One <user1@example.com>, User Two <user2@example.com>\r\n"
        b"Subject: Multiple Senders Test\r\n\r\nBody"
    )
    headers, _, _, _ = HeaderParser().parse_header_block(raw)

    analyzer = SenderIdentityAnalyzer()
    identity = analyzer.analyze(headers)

    assert identity.has_multiple_from
    assert len(identity.from_addresses) == 2


def test_authentication_results_trusted_and_untrusted(fixtures_dir: pathlib.Path):
    """Verify Authentication-Results gateway allowlist classification and method extraction."""
    sample = fixtures_dir / "auth_results_scenarios.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    # Configure trusted gateway allowlist containing only mx.internal.example.com
    trusted_gateways = ["mx.internal.example.com"]
    auth_parser = AuthResultsParser(trusted_gateways=trusted_gateways)
    results = auth_parser.parse_all(parsed_email.headers)

    assert len(results) == 3

    # Header 0: from mx.internal.example.com -> TRUSTED
    assert results[0].authserv_id == "mx.internal.example.com"
    assert results[0].is_trusted_gateway is True
    assert "matches a configured trusted border gateway" in results[0].trust_decision_reason

    # Verify extracted protocol verdicts
    protocols = {item.protocol: item.verdict for item in results[0].results}
    assert protocols.get("spf") == "pass"
    assert protocols.get("dkim") == "pass"
    assert protocols.get("dmarc") == "pass"

    # Header 1: from untrusted-relay.attacker.example.org -> UNTRUSTED
    assert results[1].authserv_id == "untrusted-relay.attacker.example.org"
    assert results[1].is_trusted_gateway is False
    assert "UNTRUSTED" in results[1].trust_decision_reason

    # Header 2: malformed line without semicolon
    assert results[2].is_malformed is True
    assert results[2].is_trusted_gateway is False


def test_header_forensics_report_and_json_serialization(fixtures_dir: pathlib.Path):
    """Verify complete header forensics report generation and JSON serialization."""
    sample = fixtures_dir / "route_multi_hop.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    analyzer = HeaderForensicsAnalyzer(trusted_gateways=["border-gw.example.com"])
    report = analyzer.analyze(parsed_email)

    assert report.route_analysis.total_hops == 4
    assert len(report.all_ips) > 0

    # Test serialization to dictionary and JSON
    report_dict = report.to_dict()
    assert isinstance(report_dict, dict)
    assert "route_analysis" in report_dict
    assert "sender_identity" in report_dict
    assert "findings" in report_dict

    # Test serialization to JSON string
    json_str = report.to_json(indent=2)
    assert isinstance(json_str, str)
    # Confirm it parses cleanly with standard json
    parsed_json = json.loads(json_str)
    assert parsed_json["route_analysis"]["total_hops"] == 4
    # Ensure datetimes are ISO strings
    first_hop = parsed_json["route_analysis"]["hops_physical"][0]
    if first_hop["timestamp_parsed"]:
        assert "T" in first_hop["timestamp_parsed"]


def test_header_findings_with_explanation_and_limitations(fixtures_dir: pathlib.Path):
    """Verify that findings contain explainable fields, confidence, and limitations."""
    sample = fixtures_dir / "identity_mismatches.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    analyzer = HeaderForensicsAnalyzer()
    report = analyzer.analyze(parsed_email)

    assert len(report.findings) > 0
    reply_to_finding = next(f for f in report.findings if f.finding_id == "HDR-ID-002")
    assert reply_to_finding.category == "IDENTITY"
    assert reply_to_finding.severity == "MEDIUM"
    assert reply_to_finding.confidence == "HIGH"
    assert len(reply_to_finding.explanation) > 20
    assert len(reply_to_finding.limitations) > 20
    assert len(reply_to_finding.evidence) == 2


def test_header_findings_auth_failures_and_malformed(fixtures_dir: pathlib.Path):
    """Verify HDR-AUTH-001, HDR-AUTH-002, and HDR-AUTH-003 findings."""
    sample = fixtures_dir / "auth_results_scenarios.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    analyzer = HeaderForensicsAnalyzer(trusted_gateways=["mx.internal.example.com"])
    report = analyzer.analyze(parsed_email)

    finding_ids = [f.finding_id for f in report.findings]
    assert "HDR-AUTH-001" in finding_ids  # Malformed header
    assert "HDR-AUTH-002" in finding_ids  # Untrusted gateway
    assert "HDR-AUTH-003" in finding_ids  # Reported SPF/DKIM failure


def test_missing_from_rule_finding(fixtures_dir: pathlib.Path):
    """Verify HDR-ID-001 triggers when From header is missing."""
    sample = fixtures_dir / "missing_headers.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    analyzer = HeaderForensicsAnalyzer()
    report = analyzer.analyze(parsed_email)

    finding_ids = [f.finding_id for f in report.findings]
    assert "HDR-ID-001" in finding_ids


def test_x_originating_ip_extraction():
    """Verify client IP extraction from X-Originating-IP and X-Sender-IP headers."""
    from phishlens.parsers.header_parser import HeaderParser

    raw = (
        b"From: test@example.com\r\n"
        b"X-Originating-IP: [198.51.100.99]\r\n"
        b"X-Sender-IP: 10.5.5.5\r\n\r\n"
        b"Body"
    )
    headers, _, _, _ = HeaderParser().parse_header_block(raw)

    analyzer = HeaderForensicsAnalyzer()
    report = analyzer.analyze(headers)

    orig_ips = [ip.ip for ip in report.all_ips]
    assert "198.51.100.99" in orig_ips
    assert "10.5.5.5" in orig_ips


def test_sender_domain_brand_impersonation():
    """Verify sender domain lookalike/combosquatting triggers HDR-BRAND-001."""
    from phishlens.parsers.header_parser import HeaderParser

    analyzer = HeaderForensicsAnalyzer()

    # 1. Malicious combosquatting sender domain
    raw_bad = (
        b"From: PayPal Security <support@paypal-security-update.com>\r\nSubject: Alert\r\n\r\nBody"
    )
    headers_bad, _, _, _ = HeaderParser().parse_header_block(raw_bad)
    report_bad = analyzer.analyze(headers_bad)
    brand_findings = [f for f in report_bad.findings if f.finding_id == "HDR-BRAND-001"]
    assert len(brand_findings) == 1
    assert "paypal" in brand_findings[0].title.lower()

    # 2. Legitimate exact brand domain (paypal.com)
    raw_good = b"From: PayPal Support <support@paypal.com>\r\nSubject: Receipt\r\n\r\nBody"
    headers_good, _, _, _ = HeaderParser().parse_header_block(raw_good)
    report_good = analyzer.analyze(headers_good)
    assert not any(f.finding_id == "HDR-BRAND-001" for f in report_good.findings)

    # 3. Benign natural word containing brand substring (pineapple.com)
    raw_pine = b"From: Fruit Co <orders@pineapple.com>\r\nSubject: Invoice\r\n\r\nBody"
    headers_pine, _, _, _ = HeaderParser().parse_header_block(raw_pine)
    report_pine = analyzer.analyze(headers_pine)
    assert not any(f.finding_id == "HDR-BRAND-001" for f in report_pine.findings)
