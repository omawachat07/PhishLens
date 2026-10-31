"""
MIME parser subsystem: safe traversal of MIME entities, attachment identification,
boundary defect detection, and payload hashing.
"""

import email
import email.policy
import hashlib
from typing import List, Optional, Tuple

from phishlens.core.exceptions import MIMELimitExceededError
from phishlens.core.models import MIMEPart, ParsingIssue, SafetyLimits


class MIMEParser:
    """
    Forensic parser for MIME message trees.

    Guarantees:
    - Never executes attachments or invokes shell handlers.
    - Computes SHA-256 digests over all decoded payloads.
    - Enforces configured maximum part counts to prevent multipart bomb recursion.
    - Captures MIME boundary and decoding defects without crashing.
    """

    def __init__(self, limits: Optional[SafetyLimits] = None):
        self.limits = limits or SafetyLimits()

    def parse_mime_tree(
        self, raw_bytes: bytes
    ) -> Tuple[List[MIMEPart], bool, List[ParsingIssue], List[ParsingIssue]]:
        """
        Parse raw bytes into a collection of MIMEPart entities.

        Returns:
            Tuple of (parts_list, is_multipart, warnings, errors)
        """
        warnings: List[ParsingIssue] = []
        errors: List[ParsingIssue] = []
        parts: List[MIMEPart] = []

        try:
            # Use default modern email policy with defect tracking
            msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
        except Exception as exc:
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=f"Standard email parser encountered exception: {exc}",
                )
            )
            # Fallback to compat32 policy if default policy fails on corrupted bytes
            msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)  # type: ignore[arg-type]

        # Collect top-level defects if any
        self._collect_defects(msg, warnings, part_id=0)

        is_multipart = msg.is_multipart()

        # Traverse all parts with count safety enforcement
        part_counter = 0
        for part in msg.walk():
            part_counter += 1
            if part_counter > self.limits.max_mime_parts:
                raise MIMELimitExceededError(part_counter, self.limits.max_mime_parts)

            parsed_part = self._parse_single_part(part, part_counter - 1, warnings)
            parts.append(parsed_part)

        return parts, is_multipart, warnings, errors

    def _parse_single_part(
        self, part: email.message.EmailMessage, part_id: int, warnings: List[ParsingIssue]
    ) -> MIMEPart:
        """Extract metadata and payload safely from a single MIME part."""
        self._collect_defects(part, warnings, part_id=part_id)

        content_type = (part.get_content_type() or "application/octet-stream").lower()
        charset = part.get_content_charset()
        content_disposition = part.get_content_disposition()
        filename = part.get_filename()
        transfer_encoding = part.get("Content-Transfer-Encoding", "").strip().lower() or None
        is_multipart = part.is_multipart()

        is_attachment = (
            content_disposition == "attachment"
            or (filename is not None and len(filename.strip()) > 0)
        )

        raw_payload_bytes = b""
        payload_sha256 = ""
        part_errors: List[str] = []

        if not is_multipart:
            try:
                # get_payload(decode=True) decodes base64, quoted-printable, etc. safely
                decoded = part.get_payload(decode=True)
                if isinstance(decoded, bytes):
                    raw_payload_bytes = decoded
                elif isinstance(decoded, str):
                    raw_payload_bytes = decoded.encode("utf-8", errors="replace")
                else:
                    raw_payload_bytes = b""
            except Exception as exc:
                err_msg = f"Failed to decode MIME payload for part {part_id}: {exc}"
                part_errors.append(err_msg)
                warnings.append(
                    ParsingIssue(level="WARNING", message=err_msg, byte_offset=part_id)
                )
                raw_payload_bytes = b""

            # Compute payload SHA-256
            payload_sha256 = hashlib.sha256(raw_payload_bytes).hexdigest()

        return MIMEPart(
            part_id=part_id,
            content_type=content_type,
            charset=charset,
            content_disposition=content_disposition,
            filename=filename,
            size_bytes=len(raw_payload_bytes),
            sha256=payload_sha256,
            transfer_encoding=transfer_encoding,
            is_attachment=is_attachment,
            is_multipart=is_multipart,
            raw_payload_bytes=raw_payload_bytes,
            errors=part_errors,
        )

    def _collect_defects(
        self, part: email.message.EmailMessage, warnings: List[ParsingIssue], part_id: int
    ) -> None:
        """Inspect and record any RFC compliance defects identified by the parser."""
        defects = getattr(part, "defects", [])
        for defect in defects:
            defect_name = type(defect).__name__
            defect_desc = str(defect) or defect_name
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=f"MIME defect in part {part_id} [{defect_name}]: {defect_desc}",
                    byte_offset=part_id,
                )
            )
