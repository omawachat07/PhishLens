"""
Ingestion service: high-level application boundary for safe email ingestion.
"""

import logging
import pathlib
from typing import Optional, Union

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:
    yaml = None  # type: ignore

from phishlens.core.exceptions import IngestionError
from phishlens.core.models import ParsedEmail, SafetyLimits
from phishlens.parsers.email_parser import EmailParser

logger = logging.getLogger("phishlens.ingestion")


class IngestionService:
    """
    Ingestion service providing high-level entry points for email processing.

    Adheres strictly to the privacy and security policies:
    - Never logs email message content, subjects, or PII.
    - Preserves byte streams verbatim.
    - Applies safety bounds from configuration.
    """

    def __init__(
        self,
        config_path: Optional[Union[str, pathlib.Path]] = None,
        safety_limits: Optional[SafetyLimits] = None,
    ):
        self.safety_limits = safety_limits or self._load_safety_limits(config_path)
        self.parser = EmailParser(limits=self.safety_limits)

    def _load_safety_limits(
        self, config_path: Optional[Union[str, pathlib.Path]]
    ) -> SafetyLimits:
        """Load safety limits from YAML configuration or fallback to defaults."""
        if config_path and pathlib.Path(config_path).exists() and yaml is not None:
            try:
                with open(config_path, "r", encoding="utf-8") as f:
                    cfg = yaml.safe_load(f) or {}
                limits_cfg = cfg.get("safety_limits", {})
                auth_cfg = cfg.get("authentication", {})
                trusted_gw = tuple(auth_cfg.get("trusted_gateways", []))
                return SafetyLimits(
                    max_email_size_bytes=limits_cfg.get("max_email_size_bytes", 26_214_400),
                    max_header_lines=limits_cfg.get("max_header_lines", 500),
                    max_mime_parts=limits_cfg.get("max_mime_parts", 100),
                    max_attachment_size_bytes=limits_cfg.get(
                        "max_attachment_size_bytes", 20_971_520
                    ),
                    max_total_attachment_bytes=limits_cfg.get(
                        "max_total_attachment_bytes", 52_428_800
                    ),
                    processing_timeout_seconds=limits_cfg.get("processing_timeout_seconds", 30),
                    trusted_gateways=trusted_gw,
                )
            except Exception as exc:
                logger.warning(
                    "Failed to parse configuration file %s; using default limits. Error: %s",
                    config_path,
                    exc,
                )

        return SafetyLimits()

    def ingest_bytes(self, raw_bytes: bytes) -> ParsedEmail:
        """
        Ingest and parse raw email bytes.

        Args:
            raw_bytes: Raw RFC 5322 email bytes.

        Returns:
            ParsedEmail model.
        """
        logger.info(
            "Ingesting email payload (%d bytes, limits enforced)",
            len(raw_bytes) if raw_bytes else 0,
        )
        parsed = self.parser.parse(raw_bytes)
        logger.info(
            "Email successfully parsed [SHA-256: %s..., Parts: %d, Warnings: %d, Errors: %d]",
            parsed.sha256[:12],
            len(parsed.parts),
            len(parsed.warnings),
            len(parsed.errors),
        )
        return parsed

    def ingest_file(self, file_path: Union[str, pathlib.Path]) -> ParsedEmail:
        """
        Read an .eml file from disk and parse safely.

        Args:
            file_path: Path to the .eml file.

        Returns:
            ParsedEmail model.
        """
        path = pathlib.Path(file_path)
        if not path.is_file():
            raise IngestionError(f"Email file not found: {file_path}")

        try:
            with open(path, "rb") as f:
                raw_bytes = f.read()
        except OSError as exc:
            raise IngestionError(f"Failed to read email file {file_path}: {exc}") from exc

        return self.ingest_bytes(raw_bytes)
