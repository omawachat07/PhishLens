"""
Core data models representing parsed emails, forensic headers, and MIME structures.

All models adhere to forensic immutability, preserving raw bytes, duplicate headers,
and separate display values.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterator, List, Optional, Tuple


@dataclass(frozen=True)
class SafetyLimits:
    """Configurable defensive resource limits for email parsing."""
    max_email_size_bytes: int = 26_214_400       # 25 MB
    max_header_lines: int = 500                 # Prevent endless header DoS
    max_mime_parts: int = 100                   # Prevent recursive multipart bombs
    max_attachment_size_bytes: int = 20_971_520 # 20 MB per attachment
    max_total_attachment_bytes: int = 52_428_800# 50 MB total attachments
    processing_timeout_seconds: int = 30


@dataclass
class ParsingIssue:
    """Represents a warning or non-fatal anomaly encountered during parsing."""
    level: str  # "WARNING" or "ERROR"
    message: str
    field_name: Optional[str] = None
    line_number: Optional[int] = None
    byte_offset: Optional[int] = None


@dataclass
class HeaderField:
    """
    Forensic representation of an individual header field.

    Preserves exact raw casing, raw bytes representation, decoded display value,
    and ordinal appearance index.
    """
    name: str              # Normalized header name (e.g., 'From', 'Received')
    raw_name: str          # Original casing as encountered (e.g., 'FROM', 'received')
    raw_value: str         # Exact raw string value unfolded
    display_value: str     # RFC 2047 decoded, clean whitespace
    index: int             # 0-indexed position in the header section
    is_malformed: bool = False
    error_message: Optional[str] = None


@dataclass
class HeaderCollection:
    """
    An ordered collection of headers preserving duplicates and appearance sequence.
    """
    fields: List[HeaderField] = field(default_factory=list)

    def add(self, header: HeaderField) -> None:
        """Append a header field preserving sequence."""
        self.fields.append(header)

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        """Return the display value of the first matching header (case-insensitive)."""
        name_lower = name.lower()
        for h in self.fields:
            if h.name.lower() == name_lower:
                return h.display_value
        return default

    def get_raw(self, name: str, default: Optional[str] = None) -> Optional[str]:
        """Return the raw value of the first matching header (case-insensitive)."""
        name_lower = name.lower()
        for h in self.fields:
            if h.name.lower() == name_lower:
                return h.raw_value
        return default

    def get_all(self, name: str) -> List[HeaderField]:
        """Return all header field instances matching name (case-insensitive)."""
        name_lower = name.lower()
        return [h for h in self.fields if h.name.lower() == name_lower]

    def get_display_values(self, name: str) -> List[str]:
        """Return display values for all headers matching name."""
        return [h.display_value for h in self.get_all(name)]

    def get_raw_values(self, name: str) -> List[str]:
        """Return raw values for all headers matching name."""
        return [h.raw_value for h in self.get_all(name)]

    def has(self, name: str) -> bool:
        """Check if at least one header matching name exists."""
        name_lower = name.lower()
        return any(h.name.lower() == name_lower for h in self.fields)

    def raw_pairs(self) -> List[Tuple[str, str]]:
        """Return list of (raw_name, raw_value) tuples in order."""
        return [(h.raw_name, h.raw_value) for h in self.fields]

    def __len__(self) -> int:
        return len(self.fields)

    def __iter__(self) -> Iterator[HeaderField]:
        return iter(self.fields)

    def __getitem__(self, index: int) -> HeaderField:
        return self.fields[index]


@dataclass
class MIMEPart:
    """
    Static forensic representation of a parsed MIME entity.

    Holds decoded bytes safely without execution or shell association.
    """
    part_id: int
    content_type: str
    charset: Optional[str] = None
    content_disposition: Optional[str] = None
    filename: Optional[str] = None
    size_bytes: int = 0
    sha256: str = ""
    transfer_encoding: Optional[str] = None
    is_attachment: bool = False
    is_multipart: bool = False
    raw_payload_bytes: bytes = b""
    errors: List[str] = field(default_factory=list)


@dataclass
class MessageMetadata:
    """
    Basic message-level forensic metadata parsed from standard headers.
    """
    from_header: Optional[str] = None
    from_raw: Optional[str] = None
    to_headers: List[str] = field(default_factory=list)
    to_raw: List[str] = field(default_factory=list)
    cc_headers: List[str] = field(default_factory=list)
    cc_raw: List[str] = field(default_factory=list)
    subject: Optional[str] = None
    subject_raw: Optional[str] = None
    date: Optional[str] = None
    date_raw: Optional[str] = None
    date_parsed: Optional[datetime] = None
    message_id: Optional[str] = None
    return_path: Optional[str] = None
    received_headers: List[str] = field(default_factory=list)
    auth_results_headers: List[str] = field(default_factory=list)


@dataclass
class ParsedEmail:
    """
    Complete structured result of safe raw email ingestion.

    Contains original bytes, computed SHA-256, ordered headers,
    standard metadata, and parsed MIME parts.
    """
    raw_bytes: bytes
    sha256: str
    size_bytes: int
    headers: HeaderCollection
    metadata: MessageMetadata
    parts: List[MIMEPart]
    is_multipart: bool
    warnings: List[ParsingIssue] = field(default_factory=list)
    errors: List[ParsingIssue] = field(default_factory=list)
