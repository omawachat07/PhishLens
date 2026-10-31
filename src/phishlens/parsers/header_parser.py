"""
Header parser subsystem: RFC 5322 header extraction, RFC 2047 decoding,
and duplicate/malformed header preservation.
"""

import email.header
import email.utils
import re
from datetime import datetime
from typing import List, Optional, Tuple

from phishlens.core.exceptions import HeaderLimitExceededError
from phishlens.core.models import (
    HeaderCollection,
    HeaderField,
    MessageMetadata,
    ParsingIssue,
    SafetyLimits,
)


class HeaderParser:
    """
    Forensic parser for RFC 5322 email headers.

    Guarantees:
    - Preserves duplicate headers and their exact relative order.
    - Preserves raw casing and raw string values alongside decoded display values.
    - Captures malformed header lines without silently dropping them.
    - Enforces configured header line ceilings.
    """

    def __init__(self, limits: Optional[SafetyLimits] = None):
        self.limits = limits or SafetyLimits()

    def parse_header_block(
        self, raw_bytes: bytes
    ) -> Tuple[HeaderCollection, MessageMetadata, List[ParsingIssue], List[ParsingIssue]]:
        """
        Extract and parse the header section from raw message bytes.

        Returns:
            Tuple of (HeaderCollection, MessageMetadata, warnings, errors)
        """
        warnings: List[ParsingIssue] = []
        errors: List[ParsingIssue] = []
        headers = HeaderCollection()

        # Locate boundary between headers and body
        # Standard: \r\n\r\n or \n\n or \r\r
        header_bytes, _ = self._split_headers_body(raw_bytes)

        # Decode raw bytes safely into text lines preserving bytes via surrogateescape
        raw_text = header_bytes.decode("utf-8", errors="surrogateescape")
        physical_lines = raw_text.splitlines()

        if len(physical_lines) > self.limits.max_header_lines:
            raise HeaderLimitExceededError(len(physical_lines), self.limits.max_header_lines)

        # Unfold lines according to RFC 5322 section 2.2.3
        logical_headers = self._unfold_headers(physical_lines, warnings)

        for index, (raw_line, line_num) in enumerate(logical_headers):
            field = self._parse_single_header(raw_line, index, line_num, warnings)
            headers.add(field)

        # Extract standard message metadata
        metadata = self._extract_metadata(headers, warnings)

        return headers, metadata, warnings, errors

    def _split_headers_body(self, raw_bytes: bytes) -> Tuple[bytes, bytes]:
        """Split message into header block and body bytes."""
        for sep in (b"\r\n\r\n", b"\n\n", b"\r\r"):
            pos = raw_bytes.find(sep)
            if pos != -1:
                return raw_bytes[:pos], raw_bytes[pos + len(sep):]
        # If no delimiter found, entire byte stream is treated as headers
        return raw_bytes, b""

    def _unfold_headers(
        self, physical_lines: List[str], warnings: List[ParsingIssue]
    ) -> List[Tuple[str, int]]:
        """
        Merge folded continuation lines (starting with space or tab) into logical headers.
        """
        logical_headers: List[Tuple[str, int]] = []
        current_header: Optional[str] = None
        current_line_num: int = 1

        for line_idx, line in enumerate(physical_lines, start=1):
            if line_idx == 1 and (line.startswith(" ") or line.startswith("\t")):
                # First line starts with whitespace: malformed orphan continuation
                warnings.append(
                    ParsingIssue(
                        level="WARNING",
                        message=(
                            "Header block begins with continuation whitespace "
                            "without a parent header"
                        ),
                        line_number=line_idx,
                    )
                )
                logical_headers.append((line, line_idx))
                continue

            if line.startswith(" ") or line.startswith("\t"):
                if current_header is not None:
                    # Unfold continuation with CRLF retained or single space
                    current_header += "\n" + line
                else:
                    logical_headers.append((line, line_idx))
            else:
                if current_header is not None:
                    logical_headers.append((current_header, current_line_num))
                current_header = line
                current_line_num = line_idx

        if current_header is not None:
            logical_headers.append((current_header, current_line_num))

        return logical_headers

    def _parse_single_header(
        self, logical_line: str, index: int, line_num: int, warnings: List[ParsingIssue]
    ) -> HeaderField:
        """Parse a single unfolded header line into HeaderField."""
        colon_pos = logical_line.find(":")

        if colon_pos == -1:
            # Malformed line missing colon delimiter
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=f"Malformed header without colon delimiter: {logical_line[:50]!r}",
                    line_number=line_num,
                )
            )
            return HeaderField(
                name="X-Malformed-Header",
                raw_name="X-Malformed-Header",
                raw_value=logical_line,
                display_value=logical_line.strip(),
                index=index,
                is_malformed=True,
                error_message="Missing colon delimiter in header line",
            )

        raw_name = logical_line[:colon_pos]
        raw_val = logical_line[colon_pos + 1:]

        # Validate header name token (RFC 5322: printable ASCII except colon and control chars)
        # Check for invalid characters like spaces inside header name
        if " " in raw_name or "\t" in raw_name:
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=f"Header name contains invalid whitespace: {raw_name!r}",
                    field_name=raw_name,
                    line_number=line_num,
                )
            )

        name = raw_name.strip()
        display_val = self._decode_rfc2047(raw_val, warnings, name)

        return HeaderField(
            name=name,
            raw_name=raw_name,
            raw_value=raw_val,
            display_value=display_val,
            index=index,
            is_malformed=False,
        )

    def _decode_rfc2047(
        self, raw_val: str, warnings: List[ParsingIssue], field_name: str
    ) -> str:
        """
        Safely decode RFC 2047 encoded words (=?charset?b/q?...?=) to Unicode.
        Normalize unfolded whitespace into clean display string.
        """
        try:
            decoded_chunks = email.header.decode_header(raw_val)
            text_parts: List[str] = []

            for chunk, encoding in decoded_chunks:
                if isinstance(chunk, bytes):
                    enc = encoding or "utf-8"
                    try:
                        text_parts.append(chunk.decode(enc, errors="replace"))
                    except (LookupError, UnicodeDecodeError):
                        text_parts.append(chunk.decode("latin-1", errors="replace"))
                else:
                    text_parts.append(str(chunk))

            full_text = "".join(text_parts)
            # Collapse multiple consecutive whitespace and folding line breaks to single space
            display = re.sub(r"[\r\n\t ]+", " ", full_text).strip()
            return display
        except Exception as exc:
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=f"Failed to decode RFC 2047 value in header {field_name!r}: {exc}",
                    field_name=field_name,
                )
            )
            # Fallback to unfolded raw string
            return re.sub(r"[\r\n\t ]+", " ", raw_val).strip()

    def _extract_metadata(
        self, headers: HeaderCollection, warnings: List[ParsingIssue]
    ) -> MessageMetadata:
        """Extract standard message metadata while recording any anomalies."""
        from_raw = headers.get_raw("From")
        from_display = headers.get("From")

        to_raw = headers.get_raw_values("To")
        to_display = headers.get_display_values("To")

        cc_raw = headers.get_raw_values("Cc")
        cc_display = headers.get_display_values("Cc")

        subject_raw = headers.get_raw("Subject")
        subject_display = headers.get("Subject")

        date_raw = headers.get_raw("Date")
        date_display = headers.get("Date")
        date_parsed: Optional[datetime] = None

        if date_display:
            try:
                date_parsed = email.utils.parsedate_to_datetime(date_display)
            except Exception as exc:
                warnings.append(
                    ParsingIssue(
                        level="WARNING",
                        message=(
                            f"Invalid or unparseable RFC 2822 Date header "
                            f"value {date_display!r}: {exc}"
                        ),
                        field_name="Date",
                    )
                )

        message_id = headers.get("Message-ID")
        return_path = headers.get("Return-Path")

        received_headers = headers.get_raw_values("Received")
        auth_results_headers = headers.get_raw_values("Authentication-Results")

        # Check for missing critical headers
        if not from_display:
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message="Missing mandatory RFC 5322 'From' header",
                    field_name="From",
                )
            )
        if not date_display:
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message="Missing mandatory RFC 5322 'Date' header",
                    field_name="Date",
                )
            )
        if not message_id:
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message="Missing RFC 5322 'Message-ID' header",
                    field_name="Message-ID",
                )
            )

        return MessageMetadata(
            from_header=from_display,
            from_raw=from_raw,
            to_headers=to_display,
            to_raw=to_raw,
            cc_headers=cc_display,
            cc_raw=cc_raw,
            subject=subject_display,
            subject_raw=subject_raw,
            date=date_display,
            date_raw=date_raw,
            date_parsed=date_parsed,
            message_id=message_id,
            return_path=return_path,
            received_headers=received_headers,
            auth_results_headers=auth_results_headers,
        )
