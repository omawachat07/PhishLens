"""
Unit tests for safe, static URL extraction from email content.

Validates:
- Safe extraction from plain-text and HTML MIME parts.
- Preservation of original raw URL strings as immutable evidence.
- Detection of defanged URL representations (hxxp, [.], (:)).
- HTML anchor text extraction without resource rendering or fetching.
- Safe handling of malformed markup, unusual encodings, and oversized input.
- Enforcement of max URLs and max URL length limits.
"""

from unittest.mock import patch

from phishlens.core.models import MessageMetadata, MIMEPart, ParsedEmail
from phishlens.core.url_models import URLIntelligenceConfig
from phishlens.parsers.url_extractor import URLExtractor, normalize_defanged_url


def test_defanged_url_normalization_helpers():
    """Verify normalize_defanged_url recognizes defanging patterns without mutating raw text."""
    # hxxps and [.]
    norm, is_def = normalize_defanged_url("hxxps://evil[.]com/login")
    assert is_def is True
    assert norm == "https://evil.com/login"

    # hxxp and (.)
    norm, is_def = normalize_defanged_url("hxxp://malware(.)org/payload")
    assert is_def is True
    assert norm == "http://malware.org/payload"

    # fxp and {.}
    norm, is_def = normalize_defanged_url("fxp://ftp{.}drop[.]site/file")
    assert is_def is True
    assert norm == "ftp://ftp.drop.site/file"

    # Bare domain with bracket dot
    norm, is_def = normalize_defanged_url("phish-target[.]net/verify")
    assert is_def is True
    assert norm == "http://phish-target.net/verify"

    # Bracketed colon [:]
    norm, is_def = normalize_defanged_url("hxxp://evil[.]com[:]8080/path")
    assert is_def is True
    assert norm == "http://evil.com:8080/path"

    # Standard clean URL
    norm, is_def = normalize_defanged_url("https://clean.example.com/index.html")
    assert is_def is False
    assert norm == "https://clean.example.com/index.html"


def test_extract_from_plain_text():
    """Verify URL extraction from raw plain text blocks with diverse formatting."""
    extractor = URLExtractor()
    text = (
        "Hello,\n"
        "Please visit https://portal.example.com/auth?u=123 for details.\n"
        "Also see http://insecure.test/path, and (https://parenthesized.com/page).\n"
        "Check this defanged link: hxxps://threat[.]actor[.]net/payload.\n"
        "And another one: example[.]org/download.\n"
        "Contact: admin@example.com (email should not be treated as URL scheme).\n"
    )

    extracted = extractor.extract_from_text(text)
    raw_urls = [u.raw_url for u in extracted]

    assert "https://portal.example.com/auth?u=123" in raw_urls
    assert "http://insecure.test/path" in raw_urls
    assert "https://parenthesized.com/page" in raw_urls
    assert "hxxps://threat[.]actor[.]net/payload" in raw_urls
    assert "example[.]org/download" in raw_urls

    # Check source location and defanged flags
    defanged_entry = next(u for u in extracted if "threat" in u.raw_url)
    assert defanged_entry.is_defanged is True
    assert defanged_entry.normalized_url == "https://threat.actor.net/payload"
    assert defanged_entry.source_location == "plain_text"


def test_extract_from_html_attributes():
    """Verify static extraction from HTML anchor, form, iframe, embed, object, and img tags."""
    extractor = URLExtractor()
    html = """
    <html>
      <body>
        <p>Click <a href="https://legit.com/login">here</a> to sign in.</p>
        <form action="http://phish-harvest.com/post.php" method="POST">
          <input type="text" name="pw">
        </form>
        <iframe src="https://embedded.cdn.com/frame"></iframe>
        <embed src="https://media.test/video.mp4">
        <object data="http://object.test/doc.pdf"></object>
        <img src="https://tracker.pixel.com/beacon.png" alt="logo">
        <a href="hxxp://defanged-anchor[.]net">Defanged Link</a>
      </body>
    </html>
    """

    extracted = extractor.extract_from_html(html)
    by_loc = {u.source_location: u for u in extracted}

    assert "html_anchor_href" in by_loc
    anchor = next(
        u for u in extracted if u.source_location == "html_anchor_href" and "legit.com" in u.raw_url
    )
    assert anchor.raw_url == "https://legit.com/login"
    assert anchor.anchor_text == "here"

    assert "html_form_action" in by_loc
    assert by_loc["html_form_action"].raw_url == "http://phish-harvest.com/post.php"

    assert "html_iframe_src" in by_loc
    assert by_loc["html_iframe_src"].raw_url == "https://embedded.cdn.com/frame"

    assert "html_embed_src" in by_loc
    assert by_loc["html_embed_src"].raw_url == "https://media.test/video.mp4"

    assert "html_object_data" in by_loc
    assert by_loc["html_object_data"].raw_url == "http://object.test/doc.pdf"

    assert "html_img_src" in by_loc
    assert by_loc["html_img_src"].raw_url == "https://tracker.pixel.com/beacon.png"

    # Defanged anchor
    defanged_a = next(u for u in extracted if "defanged-anchor" in u.raw_url)
    assert defanged_a.is_defanged is True
    assert defanged_a.normalized_url == "http://defanged-anchor.net"


def test_extract_from_html_malformed_markup():
    """Verify HTML parser tolerates unclosed tags, unquoted attributes, and nested anchors."""
    extractor = URLExtractor()
    malformed_html = """
    <a href=http://unquoted.com/path>Click Me
    <div><p>Unclosed paragraph
    <a href="https://second.com" some attribute without quote
    <form action='http://singlequoted.com/submit'
    <a href="http://nested.com/a">Outer <a href="http://nested.com/b">Inner</a> End
    """

    extracted = extractor.extract_from_html(malformed_html)
    raw_urls = [u.raw_url for u in extracted]

    assert "http://unquoted.com/path" in raw_urls
    assert "https://second.com" in raw_urls
    assert "http://singlequoted.com/submit" in raw_urls
    assert "http://nested.com/a" in raw_urls or "http://nested.com/b" in raw_urls


def test_extract_from_email_multipart():
    """Verify URL extraction across multiple MIME parts of a ParsedEmail."""
    extractor = URLExtractor()

    part_text = MIMEPart(
        part_id=1,
        content_type="text/plain",
        charset="utf-8",
        raw_payload_bytes=b"Plain body: https://plain-text-link.com/info\n",
    )
    part_html = MIMEPart(
        part_id=2,
        content_type="text/html",
        charset="utf-8",
        raw_payload_bytes=b'<html><a href="https://html-link.com/action">Click</a></html>',
    )

    parsed_email = ParsedEmail(
        raw_bytes=b"",
        sha256="abc",
        size_bytes=100,
        headers=None,  # type: ignore[arg-type]
        metadata=MessageMetadata(),
        parts=[part_text, part_html],
        is_multipart=True,
    )

    extracted = extractor.extract_from_email(parsed_email)
    assert len(extracted) == 2

    text_url = next(u for u in extracted if u.mime_part_id == 1)
    assert text_url.raw_url == "https://plain-text-link.com/info"
    assert text_url.source_location == "plain_text"

    html_url = next(u for u in extracted if u.mime_part_id == 2)
    assert html_url.raw_url == "https://html-link.com/action"
    assert html_url.source_location == "html_anchor_href"
    assert html_url.anchor_text == "Click"


def test_safety_limits_enforced():
    """Verify maximum URLs per message and maximum URL length are enforced."""
    config = URLIntelligenceConfig(max_urls_per_message=3, max_url_length=30)
    extractor = URLExtractor(config)

    # 1. Length truncation
    long_url = "https://example.com/very/long/path/that/exceeds/the/thirty/character/limit"
    extracted = extractor.extract_from_text(f"Visit {long_url}")
    assert len(extracted) == 1
    assert len(extracted[0].raw_url) <= 30

    # 2. Count limit
    many_urls_text = "https://u1.com https://u2.com https://u3.com https://u4.com https://u5.com"
    extracted_many = extractor.extract_from_text(many_urls_text)
    assert len(extracted_many) == 3


def test_no_remote_network_calls_during_extraction():
    """Verify HTML parsing never triggers network socket connections or HTTP requests."""
    extractor = URLExtractor()
    html_with_remote_resources = """
    <html>
      <head>
        <link rel="stylesheet" href="http://evil.com/style.css">
        <script src="http://evil.com/exploit.js"></script>
      </head>
      <body>
        <img src="http://evil.com/tracker.png">
        <iframe src="http://evil.com/page.html"></iframe>
      </body>
    </html>
    """

    with patch("socket.socket") as mock_socket, patch("urllib.request.urlopen") as mock_urlopen:
        extracted = extractor.extract_from_html(html_with_remote_resources)
        # Verify network mocks were never called
        assert not mock_socket.called
        assert not mock_urlopen.called
        assert len(extracted) >= 3


def test_bare_www_url_extraction_plain_and_html():
    """Verify bare www. URLs without scheme are extracted and normalized."""
    extractor = URLExtractor()

    # Plain text extraction
    plain_text = "Please verify your account at www.paypal-update.com/login today."
    plain_extracted = extractor.extract_from_text(plain_text)
    assert len(plain_extracted) == 1
    assert "www.paypal-update.com/login" in plain_extracted[0].raw_url
    assert plain_extracted[0].normalized_url.startswith("http://www.paypal-update.com/login")

    # HTML text node extraction
    html_content = "<p>Visit www.security-alert.org/auth now to resolve.</p>"
    html_extracted = extractor.extract_from_html(html_content)
    assert len(html_extracted) >= 1
    raw_urls = [u.raw_url for u in html_extracted]
    assert any("www.security-alert.org/auth" in u for u in raw_urls)
