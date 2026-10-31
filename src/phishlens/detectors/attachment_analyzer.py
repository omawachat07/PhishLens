"""
Safe, static attachment analysis and forensic inspection coordinator (Milestone M5).

Processes email MIME parts, inspects binary signatures, enforces defensive archive
resource limits, detects disguised extensions and active content, and yields
evidence-grounded findings with explicit limitations.
"""

import hashlib
import os
from typing import Dict, List, Optional

from phishlens.core.attachment_models import (
    ArchiveEntryInfo,
    ArchiveSafetyLimits,
    AttachmentFinding,
    AttachmentInspectionReport,
    InspectedAttachment,
)
from phishlens.core.models import MIMEPart, ParsedEmail
from phishlens.detectors.archive_inspector import SafeArchiveInspector
from phishlens.detectors.attachment_sniffing import (
    DANGEROUS_EXTENSIONS,
    MACRO_OFFICE_EXTENSIONS,
    check_double_extension,
    check_rtlo_spoofing,
    sanitize_filename,
    sniff_file_type,
)


class AttachmentAnalyzer:
    """
    Deterministic static attachment forensics engine.

    Guarantees:
    - Never executes or interprets attachment payloads.
    - Operates entirely in memory without writing files to disk.
    - Defensive boundaries on archive depth, entries, and compression ratio.
    - Explicitly separates observation severity from confidence.
    """

    def __init__(self, limits: Optional[ArchiveSafetyLimits] = None):
        self.limits = limits or ArchiveSafetyLimits()
        self.archive_inspector = SafeArchiveInspector(self.limits)

    def analyze(self, email: ParsedEmail) -> AttachmentInspectionReport:
        """Analyze all attachments within a ParsedEmail instance."""
        attachment_parts = [
            p
            for p in email.parts
            if p.is_attachment
            or (p.filename and not p.is_multipart and p.content_type != "text/plain")
        ]

        return self.analyze_parts(attachment_parts)

    def analyze_parts(self, parts: List[MIMEPart]) -> AttachmentInspectionReport:
        """Analyze a list of MIME parts representing attachments."""
        inspected_list: List[InspectedAttachment] = []
        all_findings: List[AttachmentFinding] = []
        hash_to_indices: Dict[str, List[int]] = {}

        for idx, part in enumerate(parts):
            payload = part.raw_payload_bytes or b""
            raw_filename = part.filename or f"unnamed_attachment_{idx + 1}"
            sanitized = sanitize_filename(raw_filename)
            declared_mime = (
                (part.content_type or "application/octet-stream").lower().split(";")[0].strip()
            )

            # Hash calculation
            sha256 = part.sha256 or hashlib.sha256(payload).hexdigest()
            file_size = len(payload) if payload else part.size_bytes

            # 1. RTLO Spoofing Check
            has_rtlo = check_rtlo_spoofing(raw_filename)
            if has_rtlo:
                all_findings.append(
                    AttachmentFinding(
                        finding_id="ATT-RTLO-001",
                        category="ATTACHMENT_ANOMALY",
                        severity="CRITICAL",
                        confidence="HIGH",
                        title="Right-to-Left Override (RTLO) Unicode Spoofing Detected",
                        explanation=(
                            f"Attachment '{raw_filename}' contains bidirectional override "
                            "characters (e.g., U+202E) designed to reverse displayed extension text"
                            " and conceal executable code."
                        ),
                        limitations=(
                            "Static character scan; does not verify if user's client renders RTLO."
                        ),
                        attachment_filename=raw_filename,
                        attachment_sha256=sha256,
                        evidence=[{"raw_filename": raw_filename, "sanitized_filename": sanitized}],
                    )
                )

            # 2. Double Extension Check
            has_double_ext, double_exts = check_double_extension(sanitized)
            if has_double_ext:
                all_findings.append(
                    AttachmentFinding(
                        finding_id="ATT-EXT-002",
                        category="ATTACHMENT_ANOMALY",
                        severity="HIGH",
                        confidence="HIGH",
                        title="Double File Extension Masquerading Detected",
                        explanation=(
                            f"Attachment '{sanitized}' uses multiple extensions "
                            f"({', '.join(double_exts)}) frequently employed to masquerade "
                            "executable payloads as innocent documents."
                        ),
                        limitations="Heuristic based on known document vs executable extensions.",
                        attachment_filename=raw_filename,
                        attachment_sha256=sha256,
                        evidence=[{"filename": sanitized, "extensions": double_exts}],
                    )
                )

            # 3. Dangerous Extension Check
            file_ext = os.path.splitext(sanitized)[1].lower()
            is_dangerous_ext = file_ext in DANGEROUS_EXTENSIONS
            if is_dangerous_ext:
                all_findings.append(
                    AttachmentFinding(
                        finding_id="ATT-EXT-001",
                        category="DANGEROUS_FILE",
                        severity="HIGH",
                        confidence="HIGH",
                        title="Dangerous Executable or Script Extension Detected",
                        explanation=(
                            f"Attachment '{sanitized}' has a dangerous extension '{file_ext}' "
                            "capable of direct host code execution."
                        ),
                        limitations="Identified solely by extension; signature verifies payload.",
                        attachment_filename=raw_filename,
                        attachment_sha256=sha256,
                        evidence=[{"extension": file_ext, "filename": sanitized}],
                    )
                )

            # 4. Static Magic Byte Sniffing & Active Content
            detected_desc, detected_mime, has_active = sniff_file_type(payload, sanitized)

            # Office macro extension check
            if file_ext in MACRO_OFFICE_EXTENSIONS:
                has_active = True

            # MIME type mismatch check
            has_mime_mismatch = False
            if (
                declared_mime != "application/octet-stream"
                and detected_mime != "application/octet-stream"
            ):
                if declared_mime != detected_mime:
                    is_exec = detected_mime in (
                        "application/x-dosexec",
                        "application/x-executable",
                        "application/x-mach-binary",
                    )
                    is_declared_doc = declared_mime.startswith(
                        ("image/", "text/", "application/pdf")
                    )
                    mismatch_severity = "CRITICAL" if (is_exec and is_declared_doc) else "MEDIUM"

                    has_mime_mismatch = True
                    all_findings.append(
                        AttachmentFinding(
                            finding_id="ATT-MIME-001",
                            category="ATTACHMENT_ANOMALY",
                            severity=mismatch_severity,
                            confidence="HIGH",
                            title="Declared MIME Type Mismatches Sniffed File Signature",
                            explanation=(
                                f"Attachment declares MIME '{declared_mime}', but static binary "
                                f"inspection identifies it as '{detected_desc}' ({detected_mime})."
                            ),
                            limitations=(
                                "Magic byte sniffing relies on standardized binary headers."
                            ),
                            attachment_filename=raw_filename,
                            attachment_sha256=sha256,
                            evidence=[
                                {
                                    "declared_mime": declared_mime,
                                    "detected_mime": detected_mime,
                                    "detected_type": detected_desc,
                                }
                            ],
                        )
                    )

            # 5. Active Content / Macro Finding
            if has_active:
                all_findings.append(
                    AttachmentFinding(
                        finding_id="ATT-MACRO-001",
                        category="ACTIVE_CONTENT",
                        severity="HIGH",
                        confidence="HIGH",
                        title="Active Content or Macros Detected in Attachment",
                        explanation=(
                            f"Attachment '{sanitized}' ({detected_desc}) contains embedded "
                            "macros, scripts, or active execution directives."
                        ),
                        limitations="Static macro indicator scan; does not sandbox payload.",
                        attachment_filename=raw_filename,
                        attachment_sha256=sha256,
                        evidence=[{"detected_type": detected_desc, "filename": sanitized}],
                    )
                )

            # 6. Archive Inspection (if archive)
            is_archive = False
            is_encrypted_archive = False
            archive_entries_count = 0
            archive_depth = 0
            archive_entries: List[ArchiveEntryInfo] = []
            archive_warnings: List[str] = []

            archive_exts = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"}
            if (
                detected_mime in ("application/zip", "application/x-tar")
                or file_ext in archive_exts
            ):
                is_archive, is_encrypted_archive, archive_entries, archive_warnings = (
                    self.archive_inspector.inspect_archive(payload)
                )
                archive_depth = (
                    max([getattr(e, "depth", 1) for e in archive_entries], default=1)
                    if is_archive
                    else 0
                )
                archive_entries_count = len(archive_entries)

                if is_encrypted_archive:
                    all_findings.append(
                        AttachmentFinding(
                            finding_id="ATT-ENCRYPTED-001",
                            category="ARCHIVE_SECURITY",
                            severity="MEDIUM",
                            confidence="HIGH",
                            title="Encrypted / Password-Protected Archive Detected",
                            explanation=(
                                f"Archive '{sanitized}' contains encrypted entries, preventing "
                                "static inspection and inspection by security gateways."
                            ),
                            limitations="PhishLens deliberately avoids brute-forcing passwords.",
                            attachment_filename=raw_filename,
                            attachment_sha256=sha256,
                            evidence=[{"filename": sanitized, "encrypted": True}],
                        )
                    )

                for w in archive_warnings:
                    if "bomb" in w.lower() or "compression ratio" in w.lower():
                        all_findings.append(
                            AttachmentFinding(
                                finding_id="ATT-BOMB-001",
                                category="ARCHIVE_SECURITY",
                                severity="CRITICAL",
                                confidence="HIGH",
                                title="Abnormal Archive Compression Ratio (Potential ZIP Bomb)",
                                explanation=w,
                                limitations="Heuristic based on uncompressed-to-compressed ratio.",
                                attachment_filename=raw_filename,
                                attachment_sha256=sha256,
                                evidence=[{"warning": w}],
                            )
                        )

                # Check archive inner entries for traversal, symlinks, or dangerous extensions
                for entry in archive_entries:
                    if entry.is_symlink:
                        all_findings.append(
                            AttachmentFinding(
                                finding_id="ATT-SYMLINK-001",
                                category="ARCHIVE_SECURITY",
                                severity="HIGH",
                                confidence="HIGH",
                                title="Archive Contains Symbolic Link",
                                explanation=(
                                    f"Entry '{entry.filename}' inside archive '{sanitized}' is a "
                                    "symbolic link. Symbolic links inside archives may attempt to "
                                    "traverse directory boundaries upon extraction."
                                ),
                                limitations=(
                                    "Static inspection flags symlinks without resolving targets."
                                ),
                                attachment_filename=raw_filename,
                                attachment_sha256=sha256,
                                evidence=[{"entry_filename": entry.filename}],
                            )
                        )
                    if entry.path_traversal_suspect:
                        all_findings.append(
                            AttachmentFinding(
                                finding_id="ATT-TRAVERSAL-001",
                                category="ARCHIVE_SECURITY",
                                severity="HIGH",
                                confidence="HIGH",
                                title="Archive Entry Contains Path Traversal Sequence",
                                explanation=(
                                    f"Entry '{entry.filename}' inside archive '{sanitized}' uses "
                                    "'..' sequences which could overwrite files if extracted."
                                ),
                                limitations="Static path analysis.",
                                attachment_filename=raw_filename,
                                attachment_sha256=sha256,
                                evidence=[{"entry_filename": entry.filename}],
                            )
                        )
                    if entry.is_suspicious_extension:
                        all_findings.append(
                            AttachmentFinding(
                                finding_id="ATT-ARCHIVE-002",
                                category="ARCHIVE_SECURITY",
                                severity="HIGH",
                                confidence="HIGH",
                                title="Archive Contains Executable or Script File",
                                explanation=(
                                    f"Entry '{entry.sanitized_filename}' inside archive "
                                    f"'{sanitized}' has a dangerous executable or script extension."
                                ),
                                limitations="Identified by extension and static header sniffing.",
                                attachment_filename=raw_filename,
                                attachment_sha256=sha256,
                                evidence=[{"entry_filename": entry.filename}],
                            )
                        )

            # Record duplicate tracking
            hash_to_indices.setdefault(sha256, []).append(idx)

            inspected_item = InspectedAttachment(
                attachment_id=idx + 1,
                original_filename=raw_filename,
                sanitized_filename=sanitized,
                declared_mime_type=declared_mime,
                detected_mime_type=detected_mime,
                detected_file_type=detected_desc,
                file_size_bytes=file_size,
                sha256=sha256,
                content_disposition=part.content_disposition,
                transfer_encoding=part.transfer_encoding,
                has_mime_mismatch=has_mime_mismatch,
                has_extension_mismatch=False,
                has_double_extension=has_double_ext,
                is_dangerous_extension=is_dangerous_ext,
                has_active_content=has_active,
                has_rtlo=has_rtlo,
                is_archive=is_archive,
                is_encrypted_archive=is_encrypted_archive,
                archive_depth_reached=archive_depth,
                archive_entries_count=archive_entries_count,
                archive_entries=archive_entries,
                is_malformed=bool(part.errors or any("Malformed" in w for w in archive_warnings)),
                is_duplicate=False,
                warnings=archive_warnings + part.errors,
            )
            inspected_list.append(inspected_item)

        # 7. Duplicate Attachment Evaluation
        duplicate_groups: Dict[str, List[int]] = {}
        for digest, indices in hash_to_indices.items():
            if len(indices) > 1:
                duplicate_groups[digest] = [i + 1 for i in indices]
                for i in indices:
                    inspected_list[i].is_duplicate = True

                all_findings.append(
                    AttachmentFinding(
                        finding_id="ATT-DUP-001",
                        category="ATTACHMENT_ANOMALY",
                        severity="INFO",
                        confidence="HIGH",
                        title="Identical Duplicate Attachments Detected",
                        explanation=(
                            f"Multiple attachments share identical SHA-256 digest '{digest[:12]}': "
                            f"{[inspected_list[i].sanitized_filename for i in indices]}."
                        ),
                        limitations="Cryptographic SHA-256 match.",
                        attachment_filename=inspected_list[indices[0]].original_filename,
                        attachment_sha256=digest,
                        evidence=[{"attachment_ids": [i + 1 for i in indices]}],
                    )
                )

        # Summary statistics
        summary = {
            "total_attachments": len(inspected_list),
            "dangerous_attachments": sum(1 for a in inspected_list if a.is_dangerous_extension),
            "active_content_attachments": sum(1 for a in inspected_list if a.has_active_content),
            "archive_attachments": sum(1 for a in inspected_list if a.is_archive),
            "encrypted_archives": sum(1 for a in inspected_list if a.is_encrypted_archive),
            "duplicate_attachments": sum(1 for a in inspected_list if a.is_duplicate),
            "findings_count": len(all_findings),
        }

        return AttachmentInspectionReport(
            total_attachments=len(inspected_list),
            inspected_attachments=inspected_list,
            findings=all_findings,
            duplicate_groups=duplicate_groups,
            summary=summary,
        )
