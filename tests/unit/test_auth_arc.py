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


def test_arc_genuine_cryptographic_verification():
    """Verify genuine end-to-end cryptographic ARC validation using dkim.arc_sign and arc_verify."""
    import base64

    import dkim
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    # 1. Generate 2048-bit RSA key pair
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_der = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(pub_der).decode("ascii")
    dns_txt = f"v=DKIM1; k=rsa; p={pub_b64}"

    selector = "arc1"
    domain = "forwarder.example.com"
    msg = (
        b"From: author@original.com\r\n"
        b"To: recipient@dest.com\r\n"
        b"Authentication-Results: srv1; dkim=pass\r\n"
        b"Subject: ARC Genuine Crypto Test\r\n\r\n"
        b"Authentic message body content.\r\n"
    )

    # 2. Cryptographically seal message with ARC
    arc_headers = dkim.arc_sign(msg, selector.encode(), domain.encode(), priv_pem, b"srv1")
    signed_msg = b"".join(arc_headers) + msg

    # 3. Configure mock DNS with public key
    resolver = MockDNSResolver({(f"{selector}._domainkey.{domain}", "TXT"): [dns_txt]})
    analyzer = ARCAnalyzer(resolver)

    # 4. Analyze and cryptographically verify
    result = analyzer.analyze(signed_msg)

    assert result.status == "pass"
    assert result.is_chain_complete is True
    assert result.chain_length == 1
    assert result.instances_found == [1]
    assert result.error_or_limitation is None
    assert result.details.get("raw_cv") in ("b'pass'", "pass")


def test_arc_tampered_body_cryptographic_failure():
    """Verify cryptographic ARC failure when message body is altered after forwarder sealing."""
    import base64

    import dkim
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_der = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(pub_der).decode("ascii")
    dns_txt = f"v=DKIM1; k=rsa; p={pub_b64}"

    selector = "arc1"
    domain = "forwarder.example.com"
    msg = (
        b"From: author@original.com\r\n"
        b"Authentication-Results: srv1; dkim=pass\r\n"
        b"Subject: Test\r\n\r\n"
        b"Original body\r\n"
    )

    arc_headers = dkim.arc_sign(msg, selector.encode(), domain.encode(), priv_pem, b"srv1")
    # Tamper with the body
    tampered_msg = (
        b"".join(arc_headers)
        + b"From: author@original.com\r\n"
        + b"Authentication-Results: srv1; dkim=pass\r\n"
        + b"Subject: Test\r\n\r\n"
        + b"TAMPERED body\r\n"
    )

    resolver = MockDNSResolver({(f"{selector}._domainkey.{domain}", "TXT"): [dns_txt]})
    analyzer = ARCAnalyzer(resolver)

    result = analyzer.analyze(tampered_msg)
    assert result.status == "fail"
    assert "verification failed" in (result.error_or_limitation or "").lower()


def test_arc_dns_timeout_temperror():
    """Verify ARC returns temperror when public key DNS lookup times out."""
    import dkim
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    selector = "arc1"
    domain = "forwarder.example.com"
    msg = (
        b"From: author@original.com\r\n"
        b"Authentication-Results: srv1; dkim=pass\r\n"
        b"Subject: Test\r\n\r\n"
        b"Original body\r\n"
    )
    arc_headers = dkim.arc_sign(msg, selector.encode(), domain.encode(), priv_pem, b"srv1")
    signed_msg = b"".join(arc_headers) + msg

    resolver = MockDNSResolver()
    resolver.set_timeout(f"{selector}._domainkey.{domain}", "TXT")
    analyzer = ARCAnalyzer(resolver)

    result = analyzer.analyze(signed_msg)
    assert result.status == "temperror"
    assert "timed out" in (result.error_or_limitation or "").lower()
