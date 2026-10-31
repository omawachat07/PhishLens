"""
Data models for safe, static attachment inspection and archive analysis (Milestone M5).

Adheres strictly to the PhishLens forensic immutability principles:
- Raw payloads are analyzed strictly in-memory without shell execution.
- Magic bytes and signatures are evaluated statically.
- Archive traversal, bomb, and compression-ratio bounds are strictly enforced.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class ArchiveSafetyLimits:
    """Configurable defensive boundaries for archive inspection."""

    max_archive_depth: int = 3
    max_archive_entries: int = 100
    max_uncompressed_bytes: int = 52_428_800  # 50 MB
    max_individual_entry_bytes: int = 20_971_520  # 20 MB
    max_compression_ratio: float = 100.0  # Max uncompressed / compressed ratio to avoid zip bombs


@dataclass
class ArchiveEntryInfo:
    """Forensic metadata for an individual entry discovered inside an archive."""

    filename: str
    sanitized_filename: str
    file_size_compressed: int
    file_size_uncompressed: int
    sha256: Optional[str] = None
    is_encrypted: bool = False
    is_directory: bool = False
    is_symlink: bool = False
    is_suspicious_extension: bool = False
    has_double_extension: bool = False
    detected_type: Optional[str] = None
    path_traversal_suspect: bool = False
    warnings: List[str] = field(default_factory=list)
    depth: int = 1


@dataclass
class InspectedAttachment:
    """
    Forensic record of an inspected email attachment.

    Preserves original metadata, cryptographic digests, static type sniffing,
    macro/active-content flags, and bounded archive inspection results.
    """

    attachment_id: int
    original_filename: str
    sanitized_filename: str
    declared_mime_type: str
    detected_mime_type: str
    detected_file_type: str
    file_size_bytes: int
    sha256: str
    content_disposition: Optional[str] = None
    transfer_encoding: Optional[str] = None
    has_mime_mismatch: bool = False
    has_extension_mismatch: bool = False
    has_double_extension: bool = False
    is_dangerous_extension: bool = False
    has_active_content: bool = False  # Macros, scripts, embedded executables
    has_rtlo: bool = False  # Right-to-Left Override spoofing
    is_archive: bool = False
    is_encrypted_archive: bool = False
    archive_depth_reached: int = 0
    archive_entries_count: int = 0
    archive_entries: List[ArchiveEntryInfo] = field(default_factory=list)
    is_malformed: bool = False
    is_duplicate: bool = False
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class AttachmentFinding:
    """Deterministic forensic finding produced by attachment inspection rules."""

    finding_id: str
    category: str  # 'ATTACHMENT_ANOMALY', 'DANGEROUS_FILE', 'ACTIVE_CONTENT', 'ARCHIVE_SECURITY'
    severity: str  # 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    confidence: str  # 'LOW', 'MEDIUM', 'HIGH'
    title: str
    explanation: str
    limitations: str
    attachment_filename: str
    attachment_sha256: str
    evidence: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class AttachmentInspectionReport:
    """Comprehensive inspection report covering all attachments in a message."""

    total_attachments: int
    inspected_attachments: List[InspectedAttachment] = field(default_factory=list)
    findings: List[AttachmentFinding] = field(default_factory=list)
    duplicate_groups: Dict[str, List[int]] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        """Convert report to serializable dictionary."""

        def _serialize(obj: Any) -> Any:
            if isinstance(obj, datetime):
                return obj.isoformat()
            if isinstance(obj, list):
                return [_serialize(item) for item in obj]
            if isinstance(obj, dict):
                return {k: _serialize(v) for k, v in obj.items()}
            if hasattr(obj, "__dataclass_fields__"):
                return _serialize(asdict(obj))
            return obj

        return _serialize(asdict(self))  # type: ignore[no-any-return]
