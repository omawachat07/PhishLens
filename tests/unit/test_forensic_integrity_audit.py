"""
Forensic Integrity and Regression Audit test suite (Milestone M8 Verification).

Validates:
1. Strict offline mode zero network resolution guarantees with ZeroNetworkDNSResolver.
2. Authentication finding identity and preservation (distinct SPF vs DMARC rule IDs).
3. Brand impersonation consistency and display name spoofing semantics.
4. ASCII lookalike combosquatting and RFC 2606 reserved test domain classification.
5. Attachment typing robustness across text, binary, and MIME spoofing.
"""

from pathlib import Path

from phishlens.auth.dns_resolver import ZeroNetworkDNSResolver
from phishlens.core.models import (
    RESERVED_TEST_TLDS,
    is_reserved_test_domain,
)
from phishlens.core.orchestrator import PhishLensEngine
from phishlens.detectors.attachment_sniffing import sniff_file_type
from phishlens.detectors.domain_intelligence import DomainIntelligenceEngine
from phishlens.detectors.lookalike_detector import LookalikeDetector
from phishlens.parsers.email_parser import EmailParser
from phishlens.parsers.header_forensics import HeaderForensicsAnalyzer


def test_strict_offline_mode_zero_network_resolution(fixtures_dir: Path):
    """
    Assert that strict offline mode guarantees zero network resolution.

    Using ZeroNetworkDNSResolver, any attempt to resolve DNS will immediately
    raise an AssertionError. The full end-to-end analysis must succeed with
    zero DNS calls made.
    """
    sample_path = fixtures_dir / "m365_phish_reproduction.eml"
    raw_eml = sample_path.read_bytes()

    # Instantiate PhishLensEngine in strict offline mode with ZeroNetworkDNSResolver
    zero_resolver = ZeroNetworkDNSResolver()
    engine = PhishLensEngine(
        dns_resolver=zero_resolver,
        offline_mode=True,
    )

    # Full end-to-end analysis must execute cleanly without calling any resolver method
    report = engine.analyze(raw_eml, save=False)

    # Assert report was generated
    assert report is not None
    assert report.auth_report is not None

    # Assert SPF and DMARC were handled without DNS queries
    spf = report.auth_report.spf
    dmarc = report.auth_report.dmarc

    # Both SPF and DMARC must be marked as reserved_test_domain or unavailable/not_evaluated
    assert spf.status == "unavailable"
    assert spf.verification_type == "reserved_test_domain"
    assert dmarc.status == "unavailable"
    assert dmarc.verification_type == "reserved_test_domain"

    # Assert zero DNS observations recorded
    assert len(report.auth_report.dns_observations) == 0
    assert len(zero_resolver.get_observations()) == 0


def test_authentication_finding_identity_and_preservation(fixtures_dir: Path):
    """
    Verify that reported SPF and DMARC failures produce distinct findings with
    stable, unique identifiers (HDR-AUTH-003 and HDR-AUTH-005) and are both
    preserved in findings, triggered_rules, and exported JSON.
    """
    sample_path = fixtures_dir / "m365_phish_reproduction.eml"
    raw_eml = sample_path.read_bytes()

    engine = PhishLensEngine(
        dns_resolver=ZeroNetworkDNSResolver(),
        offline_mode=True,
    )
    report = engine.analyze(raw_eml, save=False)

    # 1. Findings array inspection
    finding_ids = [f.finding_id for f in report.findings]
    assert "HDR-AUTH-003" in finding_ids, "Reported SPF failure must be HDR-AUTH-003"
    assert "HDR-AUTH-005" in finding_ids, "Reported DMARC failure must be HDR-AUTH-005"

    # Ensure they are distinct findings
    spf_finding = next(f for f in report.findings if f.finding_id == "HDR-AUTH-003")
    dmarc_finding = next(f for f in report.findings if f.finding_id == "HDR-AUTH-005")

    assert "SPF" in spf_finding.title
    assert "DMARC" in dmarc_finding.title
    assert spf_finding.category.value == "AUTHENTICATION"
    assert dmarc_finding.category.value == "AUTHENTICATION"

    # 2. Triggered rules summary deduplication must contain both distinct rules
    assert "HDR-AUTH-003" in report.summary.triggered_rules
    assert "HDR-AUTH-005" in report.summary.triggered_rules

    # 3. Serialized JSON export validation
    exported_dict = report.to_dict()
    exported_finding_ids = [f["finding_id"] for f in exported_dict["findings"]]
    assert "HDR-AUTH-003" in exported_finding_ids
    assert "HDR-AUTH-005" in exported_finding_ids

    # Verify evidence references in exported finding
    exported_spf = next(f for f in exported_dict["findings"] if f["finding_id"] == "HDR-AUTH-003")
    assert any("spf" in str(ev).lower() for ev in exported_spf["evidence"])

    exported_dmarc = next(f for f in exported_dict["findings"] if f["finding_id"] == "HDR-AUTH-005")
    assert any("dmarc" in str(ev).lower() for ev in exported_dmarc["evidence"])


def test_brand_impersonation_and_display_name_spoofing():
    """
    Test brand impersonation consistency and is_display_name_spoofed semantics:
    - Exact brand domain (microsoft.com) -> no impersonation finding.
    - Unrelated domain (evil.com with display 'Microsoft Support') -> HDR-BRAND-002.
    - ASCII lookalike domain (micros0ft365.invalid with 'Microsoft 365') -> HDR-BRAND-001/002.
    """
    parser = EmailParser()
    hf_analyzer = HeaderForensicsAnalyzer()

    # Case A: Exact brand domain
    raw_exact = (
        b'From: "Microsoft 365 Security" <no-reply@microsoft.com>\r\n'
        b"To: <user@example.test>\r\n"
        b"Subject: Test Legitimate\r\n\r\nBody"
    )
    email_exact = parser.parse(raw_exact)
    hr_exact = hf_analyzer.analyze(email_exact)
    exact_fids = [f.finding_id for f in hr_exact.findings]
    assert "HDR-BRAND-001" not in exact_fids
    assert "HDR-BRAND-002" not in exact_fids
    assert not hr_exact.sender_identity.is_display_name_spoofed

    # Case B: Unrelated domain claiming brand in display name
    raw_unrelated = (
        b'From: "Microsoft Support" <attacker@unrelated-domain.test>\r\n'
        b"To: <user@example.test>\r\n"
        b"Subject: Password Expiry\r\n\r\nBody"
    )
    email_unrelated = parser.parse(raw_unrelated)
    hr_unrelated = hf_analyzer.analyze(email_unrelated)
    unrelated_fids = [f.finding_id for f in hr_unrelated.findings]
    assert "HDR-BRAND-002" in unrelated_fids
    assert hr_unrelated.sender_identity.is_display_name_spoofed

    # Case C: ASCII lookalike domain with brand display name
    raw_lookalike = (
        b'From: "Microsoft 365 Security" <no-reply@micros0ft365.invalid>\r\n'
        b"To: <user@example.test>\r\n"
        b"Subject: Action Required\r\n\r\nBody"
    )
    email_lookalike = parser.parse(raw_lookalike)
    hr_lookalike = hf_analyzer.analyze(email_lookalike)
    lookalike_fids = [f.finding_id for f in hr_lookalike.findings]
    assert "HDR-BRAND-001" in lookalike_fids
    assert "HDR-BRAND-002" in lookalike_fids
    assert hr_lookalike.sender_identity.is_display_name_spoofed


def test_ascii_lookalike_and_special_use_domain_classification():
    """
    Verify that micros0ft365.invalid is correctly evaluated for ASCII confusable
    similarity and classified as an RFC 2606 special-use domain.
    """
    domain_engine = DomainIntelligenceEngine()
    lk_detector = LookalikeDetector()

    # Analyze domain
    intel = domain_engine.analyze("micros0ft365.invalid")

    # Assert special-use TLD metadata
    assert intel.suffix == "invalid"
    assert intel.domain == "micros0ft365"
    assert intel.registrable_domain == "micros0ft365.invalid"
    assert intel.is_special_use_tld is True
    assert intel.special_use_designation is not None
    assert "RFC 2606" in intel.special_use_designation

    # Assert RFC 2606 reserved TLD helper
    assert is_reserved_test_domain("micros0ft365.invalid")
    assert "invalid" in RESERVED_TEST_TLDS

    # Evaluate brand lookalike matching
    matches = lk_detector.evaluate(intel)
    assert len(matches) > 0

    # Ensure match indicates combosquatting/lookalike
    match = matches[0]
    assert match.matched_brand in ("microsoft365", "microsoft")
    assert match.is_impersonation_suspect is True
    assert "0" in match.explanation or "lookalike" in match.explanation.lower()


def test_attachment_typing_regression_and_mime_spoofing():
    """
    Verify static attachment file typing robustness against:
    - Plain ASCII text
    - UTF-8 text with multi-byte characters
    - Empty files (b"")
    - Binary files with mostly printable bytes + null bytes
    - Malformed UTF-8 bytes
    - Declared text/plain but containing PE (MZ) binary executable
    """
    # 1. Plain ASCII text
    ascii_payload = b"Mailbox Audit Log: Verification required."
    desc, mime, active = sniff_file_type(ascii_payload, "audit.txt")
    assert desc == "Plain Text Document"
    assert mime == "text/plain"
    assert active is False

    # 2. UTF-8 text with unicode characters
    utf8_payload = "Rapport d'audit de sécurité: vérification réussie. 🔒".encode("utf-8")
    desc, mime, active = sniff_file_type(utf8_payload, "audit.txt")
    assert desc == "Plain Text Document"
    assert mime == "text/plain"
    assert active is False

    # 3. Empty file
    desc, mime, active = sniff_file_type(b"", "empty.txt")
    assert desc == "Empty File"
    assert mime == "application/x-empty"
    assert active is False

    # 4. Binary with mostly printable bytes and null bytes
    binary_payload = b"Hello\x00World\x01\x02\x03\x04"
    desc, mime, active = sniff_file_type(binary_payload, "data.bin")
    assert desc == "Unknown / Raw Binary"
    assert mime == "application/octet-stream"

    # 5. Malformed UTF-8
    malformed_utf8 = b"Invalid\xff\xfeUnicode\x80\x81Bytes"
    desc, mime, active = sniff_file_type(malformed_utf8, "bad.txt")
    assert desc == "Unknown / Raw Binary"
    assert mime == "application/octet-stream"

    # 6. MIME-type spoofing: PE Executable declared as text/plain
    pe_header = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
    desc, mime, active = sniff_file_type(pe_header, "invoice.txt")
    assert "Windows Executable" in desc
    assert mime == "application/x-dosexec"
    assert active is True
