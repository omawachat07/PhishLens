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
        # Standard: \r\n\r\n or \n\n or \r\r, resilient to leading blank lines and preambles
        header_bytes, _, header_start = self._split_headers_body_with_offset(
            raw_bytes, warnings=warnings
        )
        if header_start > 0:
            preamble_bytes = raw_bytes[:header_start]
            headers.unparsed_preamble = preamble_bytes.decode("utf-8", errors="replace")
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=(
                        f"Non-RFC-5322 preamble text ({header_start} bytes) detected before "
                        "the first header field. Header parsing commenced at first valid header."
                    ),
                    byte_offset=0,
                )
            )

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

    def _split_headers_body_with_offset(
        self, raw_bytes: bytes, warnings: Optional[List[ParsingIssue]] = None
    ) -> Tuple[bytes, bytes, int]:
        """Split message into header block and body bytes, resilient to preambles."""
        # Locate where the RFC 5322 header section begins
        if raw_bytes.startswith(b" ") or raw_bytes.startswith(b"\t"):
            # Begins with orphan continuation whitespace; keep at index 0 for defect tracking
            header_start = 0
        else:
            header_start = 0
            first_line_match = re.match(rb"^[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+:", raw_bytes)
            if not first_line_match:
                # Line 0 is a blank line or non-header preamble; find where headers start
                match = re.search(rb"^[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+:", raw_bytes, re.MULTILINE)
                if match:
                    header_start = match.start()

        # Search for header-body delimiter following the start of headers
        candidate_bytes = raw_bytes[header_start:]
        earliest_pos = -1
        best_sep = None

        for sep in (b"\r\n\r\n", b"\n\n", b"\r\r"):
            pos = candidate_bytes.find(sep)
            if pos != -1:
                if earliest_pos == -1 or pos < earliest_pos:
                    earliest_pos = pos
                    best_sep = sep

        if earliest_pos != -1 and best_sep is not None:
            header_bytes = candidate_bytes[:earliest_pos]
            body_bytes = candidate_bytes[earliest_pos + len(best_sep) :]
            return header_bytes, body_bytes, header_start

        # If no delimiter found after headers, treat candidate as headers and remainder empty
        if warnings is not None and candidate_bytes:
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=(
                        "No RFC 5322 header/body delimiter found; "
                        "entire input treated as header block."
                    ),
                    byte_offset=header_start,
                )
            )
        return candidate_bytes, b"", header_start

    def _split_headers_body(self, raw_bytes: bytes) -> Tuple[bytes, bytes]:
        """Split message into header block and body bytes."""
        hdr, body, _ = self._split_headers_body_with_offset(raw_bytes)
        return hdr, body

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
        raw_val = logical_line[colon_pos + 1 :]

        # Validate header name token (RFC 5322: printable ASCII except colon/controls)
        is_invalid_name = False
        name_stripped = raw_name.strip()
        if " " in raw_name or "\t" in raw_name:
            is_invalid_name = True
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=f"Header name contains invalid whitespace: {raw_name!r}",
                    field_name=raw_name,
                    line_number=line_num,
                )
            )
        elif not name_stripped or any(ord(c) < 33 or ord(c) > 126 for c in name_stripped):
            is_invalid_name = True
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=f"Header name contains invalid characters: {raw_name!r}",
                    field_name=raw_name,
                    line_number=line_num,
                )
            )

        name = name_stripped
        display_val = self._decode_rfc2047(raw_val, warnings, name)

        return HeaderField(
            name=name,
            raw_name=raw_name,
            raw_value=raw_val,
            display_value=display_val,
            index=index,
            is_malformed=is_invalid_name,
        )

    def _decode_rfc2047(self, raw_val: str, warnings: List[ParsingIssue], field_name: str) -> str:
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
        reply_to = headers.get("Reply-To")
        reply_to_raw = headers.get_raw("Reply-To")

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

        # Check for duplicate singleton headers violating RFC 5322 section 3.6
        singleton_headers = ("From", "Date", "Subject", "Message-ID", "Sender", "Reply-To")
        for hdr_name in singleton_headers:
            matching = headers.get_all(hdr_name)
            if len(matching) > 1:
                warnings.append(
                    ParsingIssue(
                        level="WARNING",
                        message=(
                            f"Duplicate RFC 5322 '{hdr_name}' header detected "
                            f"({len(matching)} occurrences). "
                            "RFC 5322 section 3.6 limits this header to at most one occurrence."
                        ),
                        field_name=hdr_name,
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
            reply_to=reply_to,
            reply_to_raw=reply_to_raw,
            received_headers=received_headers,
            auth_results_headers=auth_results_headers,
        )
