"""
Unit tests for safe URL parsing, scheme classification, and privacy redaction.

Validates:
- HTTP, HTTPS, and unsupported schemes.
- Dangerous schemes (javascript:, data:, file:, vbscript:).
- Embedded userinfo / credentials in URL authority.
- Standard vs non-standard port handling.
- IPv4 and IPv6 literals.
- Suspicious percent-encoding and encoded path separators (%2f, %5c).
- Nested URLs in query parameters.
- Defanging (hxxp, [.], [:]).
- Privacy redaction of credentials, session tokens, and fragments.
- Absolute preservation of raw URL strings as original evidence.
"""

from phishlens.core.url_models import ExtractedURL, URLIntelligenceConfig
from phishlens.parsers.url_parser import SafeURLParser, defang_url, redact_url


def test_defang_url_transformation():
    """Verify defang_url creates safe display representations across diverse URL structures."""
    # 1. Standard https URL
    assert defang_url("https://example.com/login") == "hxxps://example[.]com/login"

    # 2. Standard http URL with port
    assert defang_url("http://bank.com:8080/portal") == "hxxp://bank[.]com[:]8080/portal"

    # 3. FTP URL
    assert defang_url("ftp://files.org/repo") == "fxp://files[.]org/repo"

    # 4. Userinfo credentials
    assert (
        defang_url("https://admin:secret@host.com/admin") == "hxxps://admin:secret@host[.]com/admin"
    )

    # 5. IPv4 literal with port
    assert defang_url("http://192.168.1.1:8000/api") == "hxxp://192[.]168[.]1[.]1[:]8000/api"

    # 6. IPv6 literal
    assert defang_url("http://[2001:db8::1]:80/index") == "hxxp://[2001:db8::1][:]80/index"


def test_redact_url_privacy():
    """Verify redact_url scrubs user credentials, sensitive query parameters, and fragments."""
    sensitive_params = URLIntelligenceConfig().sensitive_query_params

    # 1. Redact username and password in netloc
    url_creds = "https://user:SuperSecretPassword123@portal.com/dashboard"
    redacted_creds = redact_url(url_creds, sensitive_params)
    assert "SuperSecretPassword123" not in redacted_creds
    assert "***:***@portal.com" in redacted_creds

    # 2. Redact sensitive query parameters (token, auth, key, session_id)
    url_tokens = (
        "https://api.service.com/v1/auth"
        "?client_id=myApp&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        "&session_id=sess_987654321&page=2"
    )
    redacted_tokens = redact_url(url_tokens, sensitive_params)
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in redacted_tokens
    assert "sess_987654321" not in redacted_tokens
    assert "token=%5BREDACTED%5D" in redacted_tokens or "token=[REDACTED]" in redacted_tokens
    assert (
        "session_id=%5BREDACTED%5D" in redacted_tokens or "session_id=[REDACTED]" in redacted_tokens
    )
    assert "client_id=myApp" in redacted_tokens
    assert "page=2" in redacted_tokens

    # 3. Redact token in fragment
    url_frag = "https://oauth.provider.com/callback#access_token=ya29.secret_token_value&state=xyz"
    redacted_frag = redact_url(url_frag, sensitive_params)
    assert "ya29.secret_token_value" not in redacted_frag
    assert "[REDACTED]" in redacted_frag


def test_safe_url_parser_schemes():
    """Verify scheme classification for standard, unsupported, and dangerous schemes."""
    parser = SafeURLParser()

    # 1. Standard schemes
    p_https = parser.parse(ExtractedURL(raw_url="https://secure.com/page", source_location="test"))
    assert p_https.scheme == "https"
    assert p_https.is_scheme_supported is True
    assert p_https.is_scheme_dangerous is False

    # 2. Dangerous schemes
    p_js = parser.parse(
        ExtractedURL(raw_url="javascript:alert(document.cookie)", source_location="test")
    )
    assert p_js.scheme == "javascript"
    assert p_js.is_scheme_supported is False
    assert p_js.is_scheme_dangerous is True

    p_data = parser.parse(
        ExtractedURL(
            raw_url="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
            source_location="test",
        )
    )
    assert p_data.scheme == "data"
    assert p_data.is_scheme_dangerous is True

    p_file = parser.parse(ExtractedURL(raw_url="file:///etc/passwd", source_location="test"))
    assert p_file.scheme == "file"
    assert p_file.is_scheme_dangerous is True

    # 3. Unsupported / Unusual scheme
    p_gopher = parser.parse(ExtractedURL(raw_url="gopher://floodgap.com/1", source_location="test"))
    assert p_gopher.scheme == "gopher"
    assert p_gopher.is_scheme_supported is False
    assert p_gopher.is_scheme_dangerous is False


def test_safe_url_parser_ports_and_hosts():
    """Verify port extraction, non-standard port detection, and IPv6 literals."""
    parser = SafeURLParser()

    # Standard port (https:443 -> not non-standard)
    p_std = parser.parse(ExtractedURL(raw_url="https://bank.com:443/login", source_location="test"))
    assert p_std.hostname == "bank.com"
    assert p_std.port == 443
    assert p_std.is_non_standard_port is False

    # Non-standard port (https:8443)
    p_alt = parser.parse(
        ExtractedURL(raw_url="https://bank.com:8443/login", source_location="test")
    )
    assert p_alt.port == 8443
    assert p_alt.is_non_standard_port is True

    # Non-standard port for http (http:8080)
    p_http_alt = parser.parse(
        ExtractedURL(raw_url="http://site.org:8080/test", source_location="test")
    )
    assert p_http_alt.port == 8080
    assert p_http_alt.is_non_standard_port is True

    # IPv6 literal with port
    p_ipv6 = parser.parse(
        ExtractedURL(raw_url="http://[2001:db8::1]:9000/resource", source_location="test")
    )
    assert p_ipv6.hostname == "2001:db8::1"
    assert p_ipv6.port == 9000
    assert p_ipv6.is_non_standard_port is True


def test_safe_url_parser_percent_encoding_and_separators():
    """Verify percent encoding analysis and suspicious encoded separators."""
    parser = SafeURLParser()

    # Normal percent encoding
    p_normal = parser.parse(
        ExtractedURL(raw_url="https://search.com/q?query=hello%20world", source_location="test")
    )
    assert p_normal.has_percent_encoding is True
    assert p_normal.has_suspicious_encoded_separators is False

    # Suspicious encoded separator (%2f for /, %5c for \)
    p_suspicious = parser.parse(
        ExtractedURL(raw_url="https://target.com/path%2f..%2fadmin", source_location="test")
    )
    assert p_suspicious.has_percent_encoding is True
    assert p_suspicious.has_suspicious_encoded_separators is True

    p_encoded_at = parser.parse(
        ExtractedURL(raw_url="https://victim.com%40attacker.com/page", source_location="test")
    )
    assert p_encoded_at.has_suspicious_encoded_separators is True


def test_safe_url_parser_nested_urls():
    """Verify detection of secondary nested URLs in redirector/tracker parameters."""
    parser = SafeURLParser()

    # Direct nested URL
    p_nested = parser.parse(
        ExtractedURL(
            raw_url="https://tracker.com/click?url=https%3A%2F%2Fdestination.com%2Flanding&user=42",
            source_location="test",
        )
    )
    assert p_nested.has_nested_urls is True
    assert any("destination.com" in n for n in p_nested.nested_urls)

    # Redirect parameter with target
    p_redir = parser.parse(
        ExtractedURL(
            raw_url="https://sso.portal.com/login?redirect=https://app.corp.internal/home",
            source_location="test",
        )
    )
    assert p_redir.has_nested_urls is True
    assert "https://app.corp.internal/home" in p_redir.nested_urls


def test_original_evidence_unmutated():
    """Verify original raw URL string is preserved verbatim without alteration."""
    parser = SafeURLParser()
    raw = "HXXPS://USER:PASS@EVIL[.]COM[:]8080/PATH%2F..%2FADMIN?TOKEN=SECRET123#ACCESS_TOKEN=XYZ"
    extracted = ExtractedURL(
        raw_url=raw,
        source_location="test",
        normalized_url="https://user:pass@evil.com:8080/PATH%2F..%2FADMIN?TOKEN=SECRET123#ACCESS_TOKEN=XYZ",
    )

    parsed = parser.parse(extracted)

    # Original evidence is preserved unchanged
    assert parsed.raw_url == raw
    assert extracted.raw_url == raw

    # Separate defanged display
    assert "hxxps" in parsed.defanged_display_url.lower()
    assert "[.]" in parsed.defanged_display_url

    # Separate redacted display
    assert "SECRET123" not in parsed.redacted_display_url
    assert "XYZ" not in parsed.redacted_display_url
    assert "***:***" in parsed.redacted_display_url
