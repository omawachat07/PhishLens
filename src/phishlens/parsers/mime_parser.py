"""
MIME parser subsystem: safe traversal of MIME entities, attachment identification,
boundary defect detection, and payload hashing.
"""

import contextlib
import email
import email.policy
import hashlib
from typing import Any, List, Optional, Tuple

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

        # Traverse all parts hierarchically with count safety enforcement
        part_counter = 0

        def _traverse(msg_part: Any, parent_id: Optional[int]) -> None:
            nonlocal part_counter
            part_counter += 1
            if part_counter > self.limits.max_mime_parts:
                raise MIMELimitExceededError(part_counter, self.limits.max_mime_parts)

            current_id = part_counter - 1
            parsed_part = self._parse_single_part(
                msg_part, current_id, warnings, parent_part_id=parent_id
            )
            parts.append(parsed_part)

            if msg_part.is_multipart():
                try:
                    for subpart in msg_part.iter_parts():
                        _traverse(subpart, current_id)
                except MIMELimitExceededError:
                    raise
                except Exception as exc:
                    warnings.append(
                        ParsingIssue(
                            level="WARNING",
                            message=(
                                f"Failed to iterate multipart children in part {current_id}: {exc}"
                            ),
                            byte_offset=current_id,
                        )
                    )

        _traverse(msg, None)

        # Resilient recovery for malformed multipart with missing/unseparated boundaries
        if len(parts) == 1 and parts[0].content_type.startswith("multipart/"):
            container_payload = parts[0].raw_payload_bytes
            if not container_payload:
                with contextlib.suppress(Exception):
                    payload = msg.get_payload(decode=True)
                    if isinstance(payload, bytes):
                        container_payload = payload
                    elif isinstance(payload, str):
                        container_payload = payload.encode("utf-8", errors="replace")

            if container_payload and container_payload.strip():
                warnings.append(
                    ParsingIssue(
                        level="WARNING",
                        message=(
                            f"Declared multipart message ({parts[0].content_type}) lacked "
                            "valid boundary delimiters; recovered unseparated body payload."
                        ),
                        byte_offset=0,
                    )
                )
                sample = container_payload[:2048].lower()
                is_html_payload = bool(
                    b"<html" in sample
                    or b"<!doctype" in sample
                    or b"<body" in sample
                    or b"<p" in sample
                    or b"<div" in sample
                    or b"<table" in sample
                )
                recovered_ct = "text/html" if is_html_payload else "text/plain"
                payload_sha = hashlib.sha256(container_payload).hexdigest()
                parts.append(
                    MIMEPart(
                        part_id=1,
                        content_type=recovered_ct,
                        charset=parts[0].charset or "utf-8",
                        content_disposition="inline",
                        filename=None,
                        size_bytes=len(container_payload),
                        sha256=payload_sha,
                        transfer_encoding=parts[0].transfer_encoding,
                        is_attachment=False,
                        is_multipart=False,
                        raw_payload_bytes=container_payload,
                        errors=[],
                        is_recovered=True,
                        recovery_source="unseparated_multipart_payload",
                        recovery_note=(
                            f"Synthesized {recovered_ct} inline part recovered from malformed "
                            f"{parts[0].content_type} payload lacking boundary delimiters."
                        ),
                        parent_part_id=0,
                        is_inline=True,
                    )
                )

        return parts, is_multipart, warnings, errors

    def _parse_single_part(
        self,
        part: Any,
        part_id: int,
        warnings: List[ParsingIssue],
        parent_part_id: Optional[int] = None,
    ) -> MIMEPart:
        """Extract metadata and payload safely from a single MIME part."""
        self._collect_defects(part, warnings, part_id=part_id)

        content_type = (part.get_content_type() or "application/octet-stream").lower()
        charset = part.get_content_charset()
        content_disposition = part.get_content_disposition()
        filename = part.get_filename()
        transfer_encoding = part.get("Content-Transfer-Encoding", "").strip().lower() or None
        is_multipart = part.is_multipart()

        raw_cid = part.get("Content-ID")
        content_id = raw_cid.strip("<> \t\r\n") if raw_cid else None
        is_inline = (content_disposition == "inline") or (content_id is not None)

        valid_encodings = {"7bit", "8bit", "binary", "quoted-printable", "base64"}
        if transfer_encoding and transfer_encoding not in valid_encodings:
            warnings.append(
                ParsingIssue(
                    level="WARNING",
                    message=(
                        f"Non-standard or unrecognized Content-Transfer-Encoding "
                        f"'{transfer_encoding}' declared in part {part_id}."
                    ),
                    byte_offset=part_id,
                )
            )

        is_attachment = content_disposition == "attachment" or (
            filename is not None and len(filename.strip()) > 0 and not is_inline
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
                warnings.append(ParsingIssue(level="WARNING", message=err_msg, byte_offset=part_id))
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
            parent_part_id=parent_part_id,
            content_id=content_id,
            is_inline=is_inline,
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
