"""
Unit tests for Milestone M1: Raw Email Ingestion and Safe Header Parsing.
"""

import hashlib
import pathlib

import pytest

from phishlens.core.exceptions import (
    EmailTooLargeError,
    EmptyEmailError,
    HeaderLimitExceededError,
    MIMELimitExceededError,
)
from phishlens.core.models import SafetyLimits
from phishlens.parsers.email_parser import EmailParser
from phishlens.parsers.header_parser import HeaderParser
from phishlens.parsers.mime_parser import MIMEParser


def test_valid_plaintext_email(fixtures_dir: pathlib.Path):
    """Verify parsing of standard RFC 5322 plaintext email."""
    file_path = fixtures_dir / "valid_plaintext.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    # 1. Byte and hash integrity
    assert parsed.raw_bytes == raw_bytes
    assert parsed.size_bytes == len(raw_bytes)
    expected_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    assert parsed.sha256 == expected_sha256

    # 2. Metadata extraction
    assert parsed.metadata.from_header == "sender@example.com"
    assert parsed.metadata.to_headers == ["recipient@example.com"]
    assert parsed.metadata.subject == "Standard Clean Plaintext Message"
    assert parsed.metadata.message_id == "<clean-plain-001@example.com>"
    assert parsed.metadata.date_parsed is not None
    assert parsed.metadata.date_parsed.year == 2026

    # 3. MIME parts
    assert not parsed.is_multipart
    assert len(parsed.parts) == 1
    assert parsed.parts[0].content_type == "text/plain"
    assert parsed.parts[0].charset == "utf-8"
    assert not parsed.parts[0].is_attachment
    assert b"harmless synthetic plain text" in parsed.parts[0].raw_payload_bytes


def test_valid_html_email(fixtures_dir: pathlib.Path):
    """Verify parsing of single-part HTML email."""
    file_path = fixtures_dir / "valid_html.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    assert parsed.sha256 == hashlib.sha256(raw_bytes).hexdigest()
    assert parsed.metadata.from_header == "newsletter@example.org"
    assert parsed.metadata.subject == "Monthly Newsletter HTML"
    assert len(parsed.parts) == 1
    assert parsed.parts[0].content_type == "text/html"
    assert b"<h1>Harmless Synthetic HTML</h1>" in parsed.parts[0].raw_payload_bytes


def test_valid_multipart_email(fixtures_dir: pathlib.Path):
    """Verify parsing of multipart/mixed email with an attachment."""
    file_path = fixtures_dir / "valid_multipart.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    assert parsed.is_multipart
    # Top multipart + text part + pdf part
    assert len(parsed.parts) >= 3

    # Find the PDF attachment part
    pdf_parts = [p for p in parsed.parts if p.is_attachment]
    assert len(pdf_parts) == 1
    pdf_part = pdf_parts[0]
    assert pdf_part.filename == "report.pdf"
    assert pdf_part.content_type == "application/pdf"
    assert pdf_part.content_disposition == "attachment"
    assert pdf_part.transfer_encoding == "base64"
    assert pdf_part.size_bytes > 0
    # Confirm decoded bytes start with %PDF header
    assert pdf_part.raw_payload_bytes.startswith(b"%PDF-1.4")
    # Verify payload hash matches decoded payload
    assert pdf_part.sha256 == hashlib.sha256(pdf_part.raw_payload_bytes).hexdigest()


def test_duplicate_headers_order_and_preservation(fixtures_dir: pathlib.Path):
    """Verify duplicate headers retain their original appearance order and raw values."""
    file_path = fixtures_dir / "duplicate_headers.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    # Check Received headers order
    received_list = parsed.metadata.received_headers
    assert len(received_list) == 2
    assert "mail-relay1.example.com" in received_list[0]
    assert "internal-app.example.com" in received_list[1]

    # Check Authentication-Results order
    auth_results = parsed.metadata.auth_results_headers
    assert len(auth_results) == 2
    assert "spf=pass" in auth_results[0]
    assert "dkim=pass" in auth_results[1]

    # Check X-Custom-Header order and preservation
    custom_headers = parsed.headers.get_all("X-Custom-Header")
    assert len(custom_headers) == 3
    assert [h.display_value for h in custom_headers] == ["Alpha-1", "Beta-2", "Gamma-3"]
    assert [h.index for h in custom_headers] == sorted(h.index for h in custom_headers)

    # Check multiple To headers
    to_headers = parsed.headers.get_all("To")
    assert len(to_headers) == 2
    assert to_headers[0].display_value == "primary-recipient@example.com"
    assert to_headers[1].display_value == "secondary-recipient@example.com"


def test_missing_mandatory_headers_warning(fixtures_dir: pathlib.Path):
    """Verify that missing standard headers produce structured warnings without failing."""
    file_path = fixtures_dir / "missing_headers.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    assert parsed.metadata.from_header is None
    assert parsed.metadata.date is None
    assert parsed.metadata.message_id is None
    assert parsed.metadata.subject == "Anomaly Notification Without Standard Headers"

    warning_fields = [w.field_name for w in parsed.warnings]
    assert "From" in warning_fields
    assert "Date" in warning_fields
    assert "Message-ID" in warning_fields


def test_malformed_headers_preserved(fixtures_dir: pathlib.Path):
    """Verify malformed headers are not discarded and generate warnings."""
    file_path = fixtures_dir / "malformed_headers.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    # Check that the malformed header without a colon is retained
    malformed_fields = [h for h in parsed.headers if h.is_malformed]
    assert len(malformed_fields) >= 1
    assert "CorruptedHeaderLineWithoutColonHere" in malformed_fields[0].raw_value

    # Check warning was raised for header with invalid space in name
    warnings_text = [w.message for w in parsed.warnings]
    assert any("whitespace" in w.lower() for w in warnings_text)
    assert any("colon" in w.lower() for w in warnings_text)


def test_invalid_date_header_handled_gracefully(fixtures_dir: pathlib.Path):
    """Verify unparseable RFC 2822 dates do not crash the engine and are recorded."""
    file_path = fixtures_dir / "invalid_date.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    assert parsed.metadata.date == "NonexistentDay, 45 InvalidMonth 2099 99:99:99 +9999"
    assert parsed.metadata.date_parsed is None
    assert any(w.field_name == "Date" for w in parsed.warnings)


def test_empty_message_raises_exception(fixtures_dir: pathlib.Path):
    """Verify that empty inputs raise EmptyEmailError."""
    file_path = fixtures_dir / "empty_message.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    with pytest.raises(EmptyEmailError):
        parser.parse(raw_bytes)

    with pytest.raises(EmptyEmailError):
        parser.parse(b"")


def test_oversized_input_raises_exception():
    """Verify that inputs exceeding max_email_size_bytes are rejected."""
    limits = SafetyLimits(max_email_size_bytes=500)
    parser = EmailParser(limits=limits)
    oversized_bytes = b"From: a@example.com\r\nSubject: Test\r\n\r\n" + b"X" * 600

    with pytest.raises(EmailTooLargeError) as exc_info:
        parser.parse(oversized_bytes)

    assert exc_info.value.size_bytes > 500
    assert exc_info.value.max_bytes == 500


def test_header_line_limit_exceeded():
    """Verify that emails with excessive header lines trigger HeaderLimitExceededError."""
    limits = SafetyLimits(max_header_lines=15)
    header_parser = HeaderParser(limits=limits)

    # Create 20 header lines
    lines = [f"X-Header-{i}: value{i}" for i in range(20)]
    raw_bytes = ("\r\n".join(lines) + "\r\n\r\nBody").encode("utf-8")

    with pytest.raises(HeaderLimitExceededError) as exc_info:
        header_parser.parse_header_block(raw_bytes)

    assert exc_info.value.line_count == 20
    assert exc_info.value.max_lines == 15


def test_mime_part_limit_exceeded(fixtures_dir: pathlib.Path):
    """Verify that MIME bomb recursion is halted by max_mime_parts."""
    file_path = fixtures_dir / "multiple_mime_parts.eml"
    raw_bytes = file_path.read_bytes()

    limits = SafetyLimits(max_mime_parts=2)
    mime_parser = MIMEParser(limits=limits)

    with pytest.raises(MIMELimitExceededError) as exc_info:
        mime_parser.parse_mime_tree(raw_bytes)

    assert exc_info.value.part_count > 2
    assert exc_info.value.max_parts == 2


def test_malformed_mime_boundaries_handled(fixtures_dir: pathlib.Path):
    """Verify parser captures boundary defects without unhandled crashes."""
    file_path = fixtures_dir / "malformed_mime_boundaries.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    assert parsed.is_multipart
    # Parser should note defect warnings from stdlib email policy
    assert len(parsed.warnings) > 0
    defect_warnings = [w for w in parsed.warnings if "defect" in w.message.lower()]
    assert len(defect_warnings) > 0


def test_multiple_mime_parts_and_attachments(fixtures_dir: pathlib.Path):
    """Verify identification of multiple parts and distinct attachments."""
    file_path = fixtures_dir / "multiple_mime_parts.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    assert parsed.is_multipart
    # Should identify metrics.csv and notes.txt
    attachments = [p for p in parsed.parts if p.is_attachment]
    assert len(attachments) == 2

    attachment_filenames = [a.filename for a in attachments]
    assert "metrics.csv" in attachment_filenames
    assert "notes.txt" in attachment_filenames

    csv_part = next(a for a in attachments if a.filename == "metrics.csv")
    assert csv_part.content_type == "text/csv"
    assert b"queries,5420" in csv_part.raw_payload_bytes
    assert csv_part.sha256 == hashlib.sha256(csv_part.raw_payload_bytes).hexdigest()


def test_unusual_encodings_rfc2047(fixtures_dir: pathlib.Path):
    """Verify RFC 2047 encoded words with mixed charsets and Windows-1252 body."""
    file_path = fixtures_dir / "unusual_encodings.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    # 1. From header with UTF-8 base64 encoded symbols
    # John Doe «💰
    assert "John Doe" in parsed.metadata.from_header
    assert "«💰" in parsed.metadata.from_header

    # 2. Subject with mixed ISO-8859-1 (Café) and UTF-8 (€)
    assert "Café Update" in parsed.metadata.subject
    assert "€ Pricing" in parsed.metadata.subject

    # 3. Raw values preserved with exact encoded tokens
    raw_subject = parsed.headers.get_raw("Subject")
    assert "=?ISO-8859-1?Q?Caf=E9_Update?=" in raw_subject
    assert "=?UTF-8?B?IOKCrCBQcmljaW5n?=" in raw_subject

    # 4. Body content
    assert len(parsed.parts) == 1
    assert parsed.parts[0].charset == "windows-1252"


def test_header_collection_helpers(fixtures_dir: pathlib.Path):
    """Verify HeaderCollection helper methods (has, get_raw, raw_pairs, indexing)."""
    file_path = fixtures_dir / "valid_plaintext.eml"
    raw_bytes = file_path.read_bytes()

    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    assert parsed.headers.has("Subject")
    assert not parsed.headers.has("Nonexistent-Header")
    assert parsed.headers.get_raw("From") is not None
    assert len(parsed.headers.get_raw_values("To")) == 1
    assert len(parsed.headers.raw_pairs()) == len(parsed.headers)
    assert parsed.headers[0].name != ""


def test_orphan_continuation_line():
    """Verify handling of orphan continuation whitespace at start of header block."""
    raw_bytes = b"   Orphan continuation without parent\r\nSubject: Test\r\n\r\nBody"
    parser = EmailParser()
    parsed = parser.parse(raw_bytes)

    assert len(parsed.warnings) > 0
    assert any("continuation whitespace" in w.message.lower() for w in parsed.warnings)

