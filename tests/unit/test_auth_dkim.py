"""
Unit tests for RFC 6376 DKIM verification engine with controlled DNS resolution.
"""

import base64

import dkim
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from phishlens.auth.dkim import DKIMVerifier
from phishlens.auth.dns_resolver import MockDNSResolver


@pytest.fixture(scope="module")
def rsa_key_pair():
    """Generate in-memory 2048-bit RSA key pair for synthetic DKIM tests."""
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
    dns_record = f"v=DKIM1; k=rsa; p={pub_b64}"
    return priv_pem, dns_record


def test_dkim_no_signatures():
    """Verify handling when an email has no DKIM-Signature header."""
    resolver = MockDNSResolver()
    verifier = DKIMVerifier(resolver)

    raw_msg = b"From: user@example.com\r\nSubject: Test\r\n\r\nHello"
    results = verifier.verify(raw_msg)

    assert len(results) == 1
    assert results[0].status == "none"
    assert "No DKIM-Signature headers" in (results[0].error_or_limitation or "")


def test_dkim_valid_signature(rsa_key_pair):
    """Verify valid cryptographic DKIM signature verification."""
    priv_pem, dns_txt = rsa_key_pair
    selector = "s2026"
    domain = "example.com"

    msg = (
        b"From: author@example.com\r\n"
        b"To: recipient@example.com\r\n"
        b"Subject: DKIM Test\r\n\r\nValid body.\r\n"
    )
    sig_header = dkim.sign(msg, selector.encode(), domain.encode(), priv_pem)
    signed_msg = sig_header + msg

    resolver = MockDNSResolver({(f"{selector}._domainkey.{domain}", "TXT"): [dns_txt]})
    verifier = DKIMVerifier(resolver)

    results = verifier.verify(signed_msg)
    assert len(results) == 1
    res = results[0]
    assert res.status == "pass"
    assert res.signature_valid is True
    assert res.body_hash_valid is True
    assert res.relevant_domain == domain
    assert res.selector == selector
    assert res.algorithm == "rsa-sha256"


def test_dkim_tampered_body(rsa_key_pair):
    """Verify DKIM verification failure when message body is modified after signing."""
    priv_pem, dns_txt = rsa_key_pair
    selector = "s2026"
    domain = "example.com"

    msg = (
        b"From: author@example.com\r\n"
        b"To: recipient@example.com\r\n"
        b"Subject: DKIM Test\r\n\r\nOriginal body.\r\n"
    )
    sig_header = dkim.sign(msg, selector.encode(), domain.encode(), priv_pem)
    # Alter the body
    tampered_msg = (
        sig_header
        + b"From: author@example.com\r\n"
        + b"To: recipient@example.com\r\n"
        + b"Subject: DKIM Test\r\n\r\nTAMPERED body.\r\n"
    )

    resolver = MockDNSResolver({(f"{selector}._domainkey.{domain}", "TXT"): [dns_txt]})
    verifier = DKIMVerifier(resolver)

    results = verifier.verify(tampered_msg)
    assert len(results) == 1
    res = results[0]
    assert res.status == "fail"
    assert res.signature_valid is False


def test_dkim_missing_public_key(rsa_key_pair):
    """Verify DKIM permerror when selector._domainkey record does not exist in DNS."""
    priv_pem, _ = rsa_key_pair
    selector = "s2026"
    domain = "example.com"

    msg = b"From: author@example.com\r\nSubject: DKIM Test\r\n\r\nBody text.\r\n"
    sig_header = dkim.sign(msg, selector.encode(), domain.encode(), priv_pem)
    signed_msg = sig_header + msg

    # Empty DNS resolver
    resolver = MockDNSResolver()
    verifier = DKIMVerifier(resolver)

    results = verifier.verify(signed_msg)
    assert len(results) == 1
    assert results[0].status == "permerror"
    assert "public key not found" in (results[0].error_or_limitation or "").lower()


def test_dkim_dns_timeout(rsa_key_pair):
    """Verify DKIM temperror when DNS query times out."""
    priv_pem, _ = rsa_key_pair
    selector = "s2026"
    domain = "example.com"

    msg = b"From: author@example.com\r\nSubject: DKIM Test\r\n\r\nBody text.\r\n"
    sig_header = dkim.sign(msg, selector.encode(), domain.encode(), priv_pem)
    signed_msg = sig_header + msg

    resolver = MockDNSResolver()
    resolver.set_timeout(f"{selector}._domainkey.{domain}", "TXT")
    verifier = DKIMVerifier(resolver)

    results = verifier.verify(signed_msg)
    assert len(results) == 1
    assert results[0].status == "temperror"
    assert "timed out" in (results[0].error_or_limitation or "").lower()


def test_dkim_malformed_signature_header():
    """Verify handling of malformed DKIM-Signature header lacking mandatory tags."""
    raw_msg = (
        b"DKIM-Signature: v=1; a=rsa-sha256; b=abc; bh=xyz;\r\n"  # missing d= and s=
        b"From: author@example.com\r\n"
        b"Subject: Bad Sig\r\n\r\n"
        b"Body text\r\n"
    )
    resolver = MockDNSResolver()
    verifier = DKIMVerifier(resolver)

    results = verifier.verify(raw_msg)
    assert len(results) == 1
    assert results[0].status == "permerror"
    assert "missing mandatory" in (results[0].error_or_limitation or "").lower()


def test_dkim_multiple_signatures(rsa_key_pair):
    """Verify verification of multiple DKIM signatures on a single message."""
    priv_pem, dns_txt = rsa_key_pair

    msg = b"From: author@example.com\r\nSubject: Dual Sig\r\n\r\nBody text\r\n"
    sig1 = dkim.sign(msg, b"s1", b"example.com", priv_pem)
    sig2 = dkim.sign(msg, b"s2", b"example.com", priv_pem)
    dual_signed_msg = sig1 + sig2 + msg

    resolver = MockDNSResolver(
        {
            ("s1._domainkey.example.com", "TXT"): [dns_txt],
            ("s2._domainkey.example.com", "TXT"): [dns_txt],
        }
    )
    verifier = DKIMVerifier(resolver)

    results = verifier.verify(dual_signed_msg)
    assert len(results) == 2
    assert results[0].status == "pass"
    assert results[1].status == "pass"
