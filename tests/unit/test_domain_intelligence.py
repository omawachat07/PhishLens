"""
Unit tests for static domain intelligence, IDN/Punycode analysis, and homoglyphs.

Validates:
- Standard ASCII hostnames.
- Unicode IDN and Punycode conversion/validation.
- Invalid IDNA input handling without unhandled exceptions.
- Mixed-script detection (e.g., Latin mixed with Cyrillic or Greek).
- Confusable homoglyphs mapping to Latin characters.
- Unusual hostname labels and formatting anomalies.
- IP-literal hosts (IPv4, IPv6, private, public, loopback).
- Offline Public Suffix List snapshot extraction.
- Excessive subdomain depth and suspicious TLDs.
"""

from unittest.mock import patch

from phishlens.core.url_models import URLIntelligenceConfig
from phishlens.detectors.domain_intelligence import DomainIntelligenceEngine


def test_standard_ascii_domain():
    """Verify standard ASCII domain analysis and registrable domain extraction."""
    engine = DomainIntelligenceEngine()
    intel = engine.analyze("mail.services.example.com")

    assert intel.raw_hostname == "mail.services.example.com"
    assert intel.is_ip_literal is False
    assert intel.is_idn is False
    assert intel.is_punycode is False
    assert intel.is_mixed_script is False
    assert intel.has_confusables is False
    assert intel.subdomain == "mail.services"
    assert intel.domain == "example"
    assert intel.suffix == "com"
    assert intel.registrable_domain == "example.com"
    assert intel.label_count == 4
    assert intel.has_excessive_subdomains is False
    assert intel.has_trailing_dot is False


def test_trailing_dot_hostname():
    """Verify trailing-dot hostnames are normalized while recording the trailing-dot evidence."""
    engine = DomainIntelligenceEngine()
    intel = engine.analyze("portal.corp.com.")

    assert intel.has_trailing_dot is True
    assert intel.domain == "corp"
    assert intel.suffix == "com"
    assert intel.registrable_domain == "corp.com"


def test_ip_literal_hosts():
    """Verify IPv4 and IPv6 literal identification and classification."""
    engine = DomainIntelligenceEngine()

    # Public IPv4
    intel_pub = engine.analyze("8.8.8.8")
    assert intel_pub.is_ip_literal is True
    assert intel_pub.ip_version == 4
    assert intel_pub.ip_classification == "public"

    # Private IPv4 (RFC 1918)
    intel_priv = engine.analyze("192.168.1.50")
    assert intel_priv.is_ip_literal is True
    assert intel_priv.ip_classification == "private"

    # Loopback IPv4
    intel_loop = engine.analyze("127.0.0.1")
    assert intel_loop.is_ip_literal is True
    assert intel_loop.ip_classification == "loopback"

    # IPv6 literal
    intel_ipv6 = engine.analyze("[2001:db8::1]")
    assert intel_ipv6.is_ip_literal is True
    assert intel_ipv6.ip_version == 6


def test_idn_and_punycode_conversion():
    """Verify IDNA Unicode to Punycode encoding and decoding."""
    engine = DomainIntelligenceEngine()

    # Unicode German domain with umlaut: münchen.de
    intel_umlaut = engine.analyze("münchen.de")
    assert intel_umlaut.is_idn is True
    assert intel_umlaut.ascii_punycode == "xn--mnchen-3ya.de"
    assert intel_umlaut.unicode_domain == "münchen.de"

    # Punycode input: xn--mnchen-3ya.de
    intel_puny = engine.analyze("xn--mnchen-3ya.de")
    assert intel_puny.is_punycode is True
    assert intel_puny.unicode_domain == "münchen.de"


def test_mixed_script_and_confusables():
    """Verify detection of mixed scripts and confusable homoglyphs."""
    engine = DomainIntelligenceEngine()

    # Cyrillic small letter a (U+0430) disguised in "paypal.com"
    cyrillic_a = "\u0430"
    spoofed_domain = f"p{cyrillic_a}ypal.com"

    intel = engine.analyze(spoofed_domain)
    assert intel.is_idn is True
    assert intel.is_mixed_script is True
    assert "LATIN" in intel.scripts_detected
    assert "CYRILLIC" in intel.scripts_detected
    assert intel.has_confusables is True
    assert len(intel.confusable_details) == 1
    assert intel.confusable_details[0]["char"] == cyrillic_a
    assert intel.confusable_details[0]["confusable_with"] == "a"
    assert intel.confusable_details[0]["code_point"] == "U+0430"


def test_invalid_idna_input_handled_gracefully():
    """Verify malformed or invalid IDNA strings do not crash analysis."""
    engine = DomainIntelligenceEngine()
    # Invalid Punycode sequence
    invalid_puny = "xn--invalid-punycode-%%%.com"
    intel = engine.analyze(invalid_puny)
    assert intel.is_punycode is True
    assert len(intel.warnings) > 0


def test_unusual_labels_and_structure():
    """Verify detection of excessive subdomains, long labels, and hyphen anomalies."""
    config = URLIntelligenceConfig(max_subdomain_labels=4, max_label_length=20)
    engine = DomainIntelligenceEngine(config)

    # 1. Excessive subdomain depth (6 labels > threshold 4)
    deep_domain = "a.b.c.d.e.example.com"
    intel_deep = engine.analyze(deep_domain)
    assert intel_deep.has_excessive_subdomains is True
    assert intel_deep.label_count == 7

    # 2. Oversized label (> 20 chars in custom config)
    long_label_domain = "thislabelisextremelylongandviolateslimits.example.com"
    intel_long = engine.analyze(long_label_domain)
    assert intel_long.has_unusual_labels is True

    # 3. Leading and trailing hyphens
    hyphen_domain = "-leading-hyphen.example-.com"
    intel_hyphen = engine.analyze(hyphen_domain)
    assert intel_hyphen.has_unusual_labels is True


def test_suspicious_tld_flagging():
    """Verify configured high-abuse TLDs are flagged."""
    engine = DomainIntelligenceEngine()

    intel_zip = engine.analyze("document-invoice.zip")
    assert intel_zip.is_suspicious_tld is True
    assert intel_zip.suffix == "zip"

    intel_mov = engine.analyze("video-presentation.mov")
    assert intel_mov.is_suspicious_tld is True

    intel_com = engine.analyze("legitimate.com")
    assert intel_com.is_suspicious_tld is False


def test_offline_suffix_extraction_makes_no_network_calls():
    """Verify domain intelligence never makes DNS or HTTP calls."""
    engine = DomainIntelligenceEngine()

    with patch("socket.socket") as mock_socket, patch("socket.getaddrinfo") as mock_dns:
        intel = engine.analyze("deep.nested.subdomain.example.co.uk")
        assert not mock_socket.called
        assert not mock_dns.called
        assert intel.registrable_domain == "example.co.uk"
        assert intel.subdomain == "deep.nested.subdomain"
