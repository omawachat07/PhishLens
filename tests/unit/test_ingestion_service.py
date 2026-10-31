"""
Unit tests for IngestionService application entry points and security requirements.
"""

import logging
import pathlib

import pytest

from phishlens.core.exceptions import IngestionError
from phishlens.core.ingestion_service import IngestionService
from phishlens.core.models import SafetyLimits


def test_ingest_file(fixtures_dir: pathlib.Path, project_root: pathlib.Path):
    """Verify IngestionService reads file from path and applies default yaml config."""
    config_file = project_root / "config" / "phishlens.default.yaml"
    service = IngestionService(config_path=config_file)

    sample_file = fixtures_dir / "valid_plaintext.eml"
    parsed = service.ingest_file(sample_file)

    assert parsed.size_bytes > 0
    assert parsed.metadata.from_header == "sender@example.com"
    assert parsed.sha256 != ""


def test_ingest_file_not_found():
    """Verify missing file raises IngestionError."""
    service = IngestionService()
    with pytest.raises(IngestionError) as exc_info:
        service.ingest_file("nonexistent_path_to_email.eml")

    assert "not found" in str(exc_info.value).lower()


def test_ingest_bytes_with_custom_limits():
    """Verify IngestionService passes custom limits through to parser."""
    custom_limits = SafetyLimits(max_email_size_bytes=100)
    service = IngestionService(safety_limits=custom_limits)

    oversized = b"From: a@example.com\r\nSubject: Hi\r\n\r\n" + b"A" * 200
    with pytest.raises(IngestionError):
        service.ingest_bytes(oversized)


def test_logging_does_not_leak_body_content(
    fixtures_dir: pathlib.Path, caplog: pytest.LogCaptureFixture
):
    """Verify that sensitive body contents are never written to logger."""
    service = IngestionService()
    sample_file = fixtures_dir / "valid_plaintext.eml"

    probe_text_marker = "This is a harmless synthetic plain text email"

    with caplog.at_level(logging.DEBUG, logger="phishlens.ingestion"):
        parsed = service.ingest_file(sample_file)

    assert parsed.size_bytes > 0
    # Ensure secret body content is not present in logged records
    logged_text = caplog.text
    assert probe_text_marker not in logged_text
    assert "sender@example.com" not in logged_text


def test_invalid_config_file_falls_back(tmp_path: pathlib.Path):
    """Verify invalid YAML configuration falls back gracefully to defaults."""
    bad_config = tmp_path / "bad_config.yaml"
    bad_config.write_text(
        "safety_limits: [this is invalid yaml: syntax error: : :", encoding="utf-8"
    )

    service = IngestionService(config_path=bad_config)
    assert service.safety_limits.max_email_size_bytes == 26_214_400


def test_file_read_os_error(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch):
    """Verify OSError on reading file raises IngestionError."""
    dummy_file = tmp_path / "test.eml"
    dummy_file.write_bytes(b"From: test@example.com\r\n\r\n")

    def mock_open(*args, **kwargs):
        raise OSError("Permission denied / disk error")

    monkeypatch.setattr("builtins.open", mock_open)
    service = IngestionService()
    with pytest.raises(IngestionError) as exc_info:
        service.ingest_file(dummy_file)

    assert "Failed to read email file" in str(exc_info.value)

