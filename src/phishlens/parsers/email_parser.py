"""
Email parser: unified coordinator for RFC 5322 header and MIME body parsing.
"""

import hashlib
import re
from typing import Optional

from phishlens.core.exceptions import EmailTooLargeError, EmptyEmailError
from phishlens.core.models import ParsedEmail, SafetyLimits
from phishlens.parsers.header_parser import HeaderParser
from phishlens.parsers.mime_parser import MIMEParser


class EmailParser:
    """
    Forensic email parsing engine.

    Accepts raw RFC 5322 bytes, enforces resource limits, computes forensic SHA-256 digests,
    and returns an immutable ParsedEmail model.
    """

    def __init__(self, limits: Optional[SafetyLimits] = None):
        self.limits = limits or SafetyLimits()
        self.header_parser = HeaderParser(limits=self.limits)
        self.mime_parser = MIMEParser(limits=self.limits)

    def parse(self, raw_bytes: bytes) -> ParsedEmail:
        """
        Parse raw email bytes into structured ParsedEmail.

        Args:
            raw_bytes: Raw, unmodified RFC 5322 email bytes.

        Returns:
            ParsedEmail containing headers, metadata, MIME parts, and diagnostics.

        Raises:
            EmptyEmailError: If raw_bytes is empty.
            EmailTooLargeError: If size exceeds configured maximum limit.
            HeaderLimitExceededError: If header lines exceed safety limit.
            MIMELimitExceededError: If MIME parts exceed recursion limit.
        """
        if not raw_bytes:
            raise EmptyEmailError("Email byte stream is empty")

        size_bytes = len(raw_bytes)
        if size_bytes > self.limits.max_email_size_bytes:
            raise EmailTooLargeError(size_bytes, self.limits.max_email_size_bytes)

        # Calculate forensic SHA-256 of original raw bytes
        digest = hashlib.sha256(raw_bytes).hexdigest()

        # Parse headers and basic metadata
        headers, metadata, header_warnings, header_errors = self.header_parser.parse_header_block(
            raw_bytes
        )

        # Locate start of RFC 5322 headers for MIME tree parsing (resilient to preambles)
        if raw_bytes.startswith(b" ") or raw_bytes.startswith(b"\t"):
            header_start = 0
        else:
            header_start = 0
            first_line_match = re.match(rb"^[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+:", raw_bytes)
            if not first_line_match:
                match = re.search(rb"^[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+:", raw_bytes, re.MULTILINE)
                if match:
                    header_start = match.start()

        mime_parse_bytes = raw_bytes[header_start:] if header_start > 0 else raw_bytes

        # Parse MIME structure and attachment parts
        parts, is_multipart, mime_warnings, mime_errors = self.mime_parser.parse_mime_tree(
            mime_parse_bytes
        )

        all_warnings = header_warnings + mime_warnings
        all_errors = header_errors + mime_errors

        return ParsedEmail(
            raw_bytes=raw_bytes,
            sha256=digest,
            size_bytes=size_bytes,
            headers=headers,
            metadata=metadata,
            parts=parts,
            is_multipart=is_multipart,
            warnings=all_warnings,
            errors=all_errors,
        )
