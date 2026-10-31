"""
Unit tests for the integrated AuthenticationEngine coordinator.
"""

import base64
import json
import pathlib

import dkim
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from phishlens.auth.dns_resolver import MockDNSResolver
from phishlens.auth.engine import AuthenticationEngine
from phishlens.parsers.email_parser import EmailParser


def test_authentication_engine_full_pipeline(fixtures_dir: pathlib.Path):
    """Verify AuthenticationEngine evaluates SPF, DKIM, DMARC, ARC, and reported headers."""
    # Generate RSA key for signed sample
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

    # Build signed message
    base_msg = (
        b"From: sender@example.com\r\n"
        b"To: recipient@example.com\r\n"
        b"Subject: Full Auth Test\r\n"
        b"Return-Path: <sender@example.com>\r\n"
        b"Authentication-Results: mx.internal.example.com; spf=pass;\r\n\r\n"
        b"Verified body content.\r\n"
    )
    sig_hdr = dkim.sign(base_msg, b"s2026", b"example.com", priv_pem)
    signed_raw = sig_hdr + base_msg

    # Setup mock DNS with SPF, DKIM, and DMARC records
    mock_resolver = MockDNSResolver(
        {
            ("example.com", "TXT"): ["v=spf1 ip4:198.51.100.0/24 -all"],
            ("s2026._domainkey.example.com", "TXT"): [f"v=DKIM1; k=rsa; p={pub_b64}"],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; aspf=r; adkim=r;"],
        }
    )

    parsed_email = EmailParser().parse(signed_raw)
    engine = AuthenticationEngine(
        resolver=mock_resolver,
        trusted_gateways=["mx.internal.example.com"],
    )

    report = engine.verify(
        email=parsed_email,
        client_ip="198.51.100.15",
    )

    # 1. Independent SPF evaluation
    assert report.spf.status == "pass"
    assert report.spf.client_ip == "198.51.100.15"

    # 2. Independent DKIM evaluation
    assert len(report.dkim_signatures) == 1
    assert report.dkim_signatures[0].status == "pass"
    assert report.dkim_signatures[0].signature_valid is True

    # 3. Independent DMARC evaluation
    assert report.dmarc.status == "pass"
    assert report.dmarc.spf_aligned is True
    assert report.dmarc.dkim_aligned is True
    assert report.dmarc.disposition == "none"

    # 4. Upstream reported headers preserved
    assert len(report.reported_auth_headers) == 1
    assert report.reported_auth_headers[0].is_trusted_gateway is True

    # 5. Versioned authentication findings generated
    finding_ids = [f.finding_id for f in report.findings]
    assert "AUTH-SPF-001" in finding_ids
    assert "AUTH-DKIM-002" in finding_ids
    assert "AUTH-DMARC-001" in finding_ids

    # 6. JSON serialization check
    json_str = report.to_json(indent=2)
    assert isinstance(json_str, str)
    parsed_json = json.loads(json_str)
    assert parsed_json["spf"]["status"] == "pass"
    assert parsed_json["dmarc"]["status"] == "pass"
    assert len(parsed_json["dns_observations"]) > 0
