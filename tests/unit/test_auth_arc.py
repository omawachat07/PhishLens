"""
Unit tests for RFC 8617 Authenticated Received Chain (ARC) verification.
"""

from phishlens.auth.arc import ARCAnalyzer
from phishlens.auth.dns_resolver import MockDNSResolver


def test_arc_no_headers():
    """Verify handling when no ARC headers exist."""
    resolver = MockDNSResolver()
    analyzer = ARCAnalyzer(resolver)

    raw_msg = b"From: user@example.com\r\nSubject: Test\r\n\r\nHello"
    result = analyzer.analyze(raw_msg)

    assert result.status == "none"
    assert "No ARC headers" in (result.error_or_limitation or "")


def test_arc_non_contiguous_instance_numbering():
    """Verify invalid_chain when ARC instance numbers are non-contiguous."""
    resolver = MockDNSResolver()
    analyzer = ARCAnalyzer(resolver)

    # Missing instance i=2 (has i=1 and i=3)
    raw_msg = (
        b"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=relay1.example; s=s1; b=abc;\r\n"
        b"ARC-Message-Signature: i=1; a=rsa-sha256; d=relay1.example; s=s1; bh=123; b=xyz;\r\n"
        b"ARC-Authentication-Results: i=1; relay1.example; spf=pass;\r\n"
        b"ARC-Seal: i=3; a=rsa-sha256; cv=pass; d=relay3.example; s=s1; b=abc;\r\n"
        b"ARC-Message-Signature: i=3; a=rsa-sha256; d=relay3.example; s=s1; bh=123; b=xyz;\r\n"
        b"ARC-Authentication-Results: i=3; relay3.example; spf=pass;\r\n"
        b"From: user@example.com\r\n\r\nBody\r\n"
    )
    result = analyzer.analyze(raw_msg)

    assert result.status == "invalid_chain"
    assert "Malformed ARC instance numbering" in (result.error_or_limitation or "")


def test_arc_incomplete_triplet():
    """Verify invalid_chain when an instance lacks one of the required three headers."""
    resolver = MockDNSResolver()
    analyzer = ARCAnalyzer(resolver)

    # Instance 1 lacks ARC-Authentication-Results
    raw_msg = (
        b"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=relay.example; s=s1; b=abc;\r\n"
        b"ARC-Message-Signature: i=1; a=rsa-sha256; d=relay.example; s=s1; bh=123; b=xyz;\r\n"
        b"From: user@example.com\r\n\r\nBody\r\n"
    )
    result = analyzer.analyze(raw_msg)

    assert result.status == "invalid_chain"
    assert "Incomplete ARC instance triplet" in (result.error_or_limitation or "")


def test_arc_invalid_cv_on_first_instance():
    """Verify invalid_chain when instance 1 has cv=pass instead of cv=none."""
    resolver = MockDNSResolver()
    analyzer = ARCAnalyzer(resolver)

    raw_msg = (
        b"ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=relay.example; s=s1; b=abc;\r\n"
        b"ARC-Message-Signature: i=1; a=rsa-sha256; d=relay.example; s=s1; bh=123; b=xyz;\r\n"
        b"ARC-Authentication-Results: i=1; relay.example; spf=pass;\r\n"
        b"From: user@example.com\r\n\r\nBody\r\n"
    )
    result = analyzer.analyze(raw_msg)

    assert result.status == "invalid_chain"
    assert "must be cv=none" in (result.error_or_limitation or "")
