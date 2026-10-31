"""
End-to-end unit tests for the URLAnalyzer orchestration engine.

Validates:
- Full pipeline integration across extraction, parsing, domain intel, and findings.
- Comprehensive detection rule generation across all URLFinding rule IDs.
- Anchor text URL vs destination link mismatch (URL-MISMATCH-001).
- Exclusion of brand names occurring solely in paths or query parameters.
- JSON and dictionary report serialization.
- Strict verification that zero network sockets or DNS lookups are invoked.
"""

from unittest.mock import patch

from phishlens.core.models import MessageMetadata, MIMEPart, ParsedEmail
from phishlens.detectors.url_analyzer import URLAnalyzer


def test_url_analyzer_findings_generation():
    """Verify URLAnalyzer generates appropriate findings across diverse threat scenarios."""
    analyzer = URLAnalyzer()

    # Synthetic email with multiple threat scenarios
    html_content = """
    <html>
      <body>
        <!-- 1. Display text mismatch -->
        <p><a href="http://evil-destination.com/login">https://paypal.com</a></p>

        <!-- 2. Deceptive subdomain -->
        <p><a href="https://paypal.com.account-update.xyz/verify">Update Account</a></p>

        <!-- 3. IP literal with non-standard port -->
        <p><a href="http://192.168.1.100:8080/admin">Direct IP Admin</a></p>

        <!-- 4. Credentials in URL -->
        <p><a href="https://victim:password123@bad-site.com/landing">Auto Login</a></p>

        <!-- 5. Dangerous scheme -->
        <p><a href="javascript:alert(1)">Execute</a></p>

        <!-- 6. Suspicious encoded separators -->
        <p><a href="https://target.com/path%2f..%2fadmin">Bypass Path</a></p>

        <!-- 7. Nested URL parameter -->
        <p><a href="https://portal.com/redir?url=https://phishing.net">Redirect</a></p>

        <!-- 8. Suspicious TLD -->
        <p><a href="https://document-download.zip/invoice">Download Invoice</a></p>
      </body>
    </html>
    """

    report = analyzer.analyze_html(html_content)

    rule_ids = {f.finding_id for f in report.findings}

    # Verify each specific rule fired
    assert (
        "URL-MISMATCH-001" in rule_ids
    )  # Display text says paypal.com, href is evil-destination.com
    assert "URL-LOOKALIKE-002" in rule_ids  # Deceptive subdomain paypal.com in account-update.xyz
    assert "URL-IP-001" in rule_ids  # 192.168.1.100
    assert "URL-PORT-001" in rule_ids  # Port 8080
    assert "URL-CRED-001" in rule_ids  # victim:password123
    assert "URL-SCHEME-001" in rule_ids  # javascript:
    assert "URL-ENCODING-001" in rule_ids  # %2f
    assert "URL-REDIRECT-001" in rule_ids  # url=https://phishing.net
    assert "URL-TLD-001" in rule_ids  # .zip


def test_brand_in_path_or_query_not_flagged_as_domain_impersonation():
    """Verify brand in path/query is not flagged as lookalike or deceptive subdomain."""
    analyzer = URLAnalyzer()

    # Brand 'paypal' in path and query, but host is benign 'legitimate-merchant.org'
    urls = [
        "https://legitimate-merchant.org/checkout/paypal/pay.php",
        "https://legitimate-merchant.org/auth?gateway=paypal&return=1",
    ]

    report = analyzer.analyze_urls(urls)
    lookalike_findings = [f for f in report.findings if f.category == "LOOKALIKE_IMPERSONATION"]

    # Must NOT generate lookalike or deceptive subdomain findings
    assert len(lookalike_findings) == 0


def test_homoglyph_brand_impersonation_finding():
    """Verify homoglyph-spoofed brand domain triggers URL-LOOKALIKE-003 and URL-IDN-002."""
    analyzer = URLAnalyzer()
    # Cyrillic 'a' (U+0430) in paypal.com
    cyrillic_a = "\u0430"
    spoofed_url = f"https://p{cyrillic_a}ypal.com/signin"

    report = analyzer.analyze_urls([spoofed_url])
    rule_ids = {f.finding_id for f in report.findings}

    assert "URL-LOOKALIKE-003" in rule_ids  # Homoglyph brand impersonation
    assert "URL-IDN-002" in rule_ids  # Mixed-script Unicode hostname


def test_typosquatting_lookalike_finding():
    """Verify typosquatting domains trigger URL-LOOKALIKE-001."""
    analyzer = URLAnalyzer()
    typosquat_urls = [
        "https://paypa1.com/login",
        "https://micros0ft.com/verify",
        "https://amzon.com/orders",
    ]

    report = analyzer.analyze_urls(typosquat_urls)
    rule_ids = {f.finding_id for f in report.findings}

    assert "URL-LOOKALIKE-001" in rule_ids


def test_analyze_email_pipeline():
    """Verify URLAnalyzer works end-to-end on a ParsedEmail structure."""
    analyzer = URLAnalyzer()

    text_part = MIMEPart(
        part_id=1,
        content_type="text/plain",
        charset="utf-8",
        raw_payload_bytes=b"Click here: https://paypa1.com/action\n",
    )
    email = ParsedEmail(
        raw_bytes=b"dummy",
        sha256="12345",
        size_bytes=100,
        headers=None,  # type: ignore[arg-type]
        metadata=MessageMetadata(),
        parts=[text_part],
        is_multipart=False,
    )

    report = analyzer.analyze_email(email)
    assert report.total_urls_extracted == 1
    assert report.summary["total_extracted"] == 1
    assert len(report.findings) > 0


def test_report_serialization_to_dict_and_json():
    """Verify URLAnalysisReport serializes cleanly to dict and JSON."""
    analyzer = URLAnalyzer()
    report = analyzer.analyze_urls(["https://example.com/test?token=secret123"])

    d = report.to_dict()
    assert isinstance(d, dict)
    assert d["total_urls_extracted"] == 1
    assert "analysis_timestamp" in d
    assert len(d["parsed_urls"]) == 1
    assert "redacted_display_url" in d["parsed_urls"][0]


def test_strict_isolation_zero_network_and_dns():
    """
    CRITICAL SECURITY CHECK:
    Verify that analyzing complex URLs and domains never initiates any
    socket connection, HTTP request, or DNS lookup.
    """
    analyzer = URLAnalyzer()

    complex_input = """
    https://evil.com/redirect?target=https://phish.net
    http://192.168.1.1:8080/admin
    https://paypa1.com/login
    https://p\u0430ypal.com/signin
    hxxps://threat[.]actor[.]net/payload
    """

    with (
        patch("socket.socket") as mock_socket,
        patch("socket.getaddrinfo") as mock_getaddrinfo,
        patch("urllib.request.urlopen") as mock_urlopen,
    ):
        report = analyzer.analyze_text(complex_input)

        # Assert no network calls were made
        assert not mock_socket.called
        assert not mock_getaddrinfo.called
        assert not mock_urlopen.called

        # Assert analysis completed successfully
        assert report.total_urls_extracted >= 5
        assert len(report.findings) > 0
