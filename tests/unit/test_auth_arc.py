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


def test_arc_dns_timeout_reports_fail_status():
    """Verify RFC 8617 §5.2.1: DNS timeout during key resolution results in chain status 'fail'."""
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
    # Per RFC 8617 §5.2.1, status MUST be 'fail' (not 'temperror')
    assert result.status == "fail"
    assert "timeout" in (result.error_or_limitation or "").lower()
    assert any(e.key == "dns_status" and e.value == "TIMEOUT" for e in result.evidence)


def test_arc_max_50_sets_enforcement():
    """Verify RFC 8617 §4.1: ARC chain exceeding 50 sets is rejected."""
    resolver = MockDNSResolver()
    analyzer = ARCAnalyzer(resolver)

    # Construct 51 synthetic sets
    lines = []
    for i in range(1, 52):
        cv = "none" if i == 1 else "pass"
        lines.append(f"ARC-Seal: i={i}; a=rsa-sha256; cv={cv}; d=r{i}.com; s=s; b=x;".encode())
        lines.append(
            f"ARC-Message-Signature: i={i}; a=rsa-sha256; d=r{i}.com; s=s; bh=b; b=x;".encode()
        )
        lines.append(f"ARC-Authentication-Results: i={i}; r{i}.com; dkim=pass;".encode())
    raw_51 = b"\r\n".join(lines) + b"\r\nFrom: a@b.com\r\n\r\nBody\r\n"

    res_51 = analyzer.analyze(raw_51)
    assert res_51.status == "invalid_chain"
    assert "exceeds maximum allowed 50 sets" in (res_51.error_or_limitation or "")


def test_arc_duplicate_headers_in_instance():
    """Verify RFC 8617 rejection when duplicate headers exist for the same instance."""
    resolver = MockDNSResolver()
    analyzer = ARCAnalyzer(resolver)

    # Two ARC-Seal headers for i=1
    raw_dup = (
        b"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=relay.example; s=s1; b=abc;\r\n"
        b"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=relay.example; s=s1; b=xyz;\r\n"
        b"ARC-Message-Signature: i=1; a=rsa-sha256; d=relay.example; s=s1; bh=123; b=xyz;\r\n"
        b"ARC-Authentication-Results: i=1; relay.example; spf=pass;\r\n"
        b"From: user@example.com\r\n\r\nBody\r\n"
    )
    res_dup = analyzer.analyze(raw_dup)
    assert res_dup.status == "invalid_chain"
    assert "Duplicate ARC header detected" in (res_dup.error_or_limitation or "")


def test_arc_cv_fail_rejection():
    """Verify rejection when an instance has cv=fail."""
    resolver = MockDNSResolver()
    analyzer = ARCAnalyzer(resolver)

    raw_fail_cv = (
        b"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=r1.com; s=s; b=x;\r\n"
        b"ARC-Message-Signature: i=1; a=rsa-sha256; d=r1.com; s=s; bh=b; b=x;\r\n"
        b"ARC-Authentication-Results: i=1; r1.com; dkim=pass;\r\n"
        b"ARC-Seal: i=2; a=rsa-sha256; cv=fail; d=r2.com; s=s; b=x;\r\n"
        b"ARC-Message-Signature: i=2; a=rsa-sha256; d=r2.com; s=s; bh=b; b=x;\r\n"
        b"ARC-Authentication-Results: i=2; r2.com; dkim=pass;\r\n"
        b"From: a@b.com\r\n\r\nBody\r\n"
    )
    res_cv_fail = analyzer.analyze(raw_fail_cv)
    assert res_cv_fail.status == "invalid_chain"
    assert "must be cv=pass" in (res_cv_fail.error_or_limitation or "")
