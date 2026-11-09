"""
Core data models representing parsed emails, forensic headers, and MIME structures.

All models adhere to forensic immutability, preserving raw bytes, duplicate headers,
and separate display values.
"""

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Iterator, List, Optional, Tuple


@dataclass(frozen=True)
class SafetyLimits:
    """Configurable defensive resource limits for email parsing."""

    max_email_size_bytes: int = 26_214_400  # 25 MB
    max_header_lines: int = 500  # Prevent endless header DoS
    max_mime_parts: int = 100  # Prevent recursive multipart bombs
    max_attachment_size_bytes: int = 20_971_520  # 20 MB per attachment
    max_total_attachment_bytes: int = 52_428_800  # 50 MB total attachments
    processing_timeout_seconds: int = 30
    trusted_gateways: Tuple[str, ...] = ()  # Configured trusted authserv-ids for Auth-Results
    max_urls_per_message: int = 150  # Prevent excessive URL processing DoS
    max_url_length: int = 4096  # Max character length per extracted URL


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

    name: str  # Normalized header name (e.g., 'From', 'Received')
    raw_name: str  # Original casing as encountered (e.g., 'FROM', 'received')
    raw_value: str  # Exact raw string value unfolded
    display_value: str  # RFC 2047 decoded, clean whitespace
    index: int  # 0-indexed position in the header section
    is_malformed: bool = False
    error_message: Optional[str] = None


@dataclass
class HeaderCollection:
    """
    An ordered collection of headers preserving duplicates and appearance sequence.
    """

    fields: List[HeaderField] = field(default_factory=list)
    unparsed_preamble: Optional[str] = None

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
    is_recovered: bool = False
    recovery_source: Optional[str] = None
    recovery_note: Optional[str] = None
    parent_part_id: Optional[int] = None
    content_id: Optional[str] = None
    is_inline: bool = False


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
    reply_to: Optional[str] = None
    reply_to_raw: Optional[str] = None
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


# =============================================================================
# Milestone M2: Routing Hops, Host/IP, Identity, and Header Forensics Models
# =============================================================================


@dataclass
class IPAddressEvidence:
    """
    Forensic record of an IP address identified in email routing headers.

    Includes standard classification (public, private, loopback, link-local, reserved)
    derived deterministically via Python's ipaddress module.
    """

    ip: str
    version: int  # 4 or 6
    classification: str  # 'public', 'private', 'loopback', etc.
    header_source: str  # e.g., 'Received[0]', 'X-Originating-IP'
    associated_host: Optional[str] = None  # Hostname paired in the header if available
    evidence_position: int = 0
    warnings: List[str] = field(default_factory=list)


@dataclass
class ReceivedHop:
    """
    Forensic record of a single Received header hop in the message transit chain.
    """

    hop_index_physical: int  # Physical position (0 = topmost/final)
    hop_index_chronological: Optional[int] = None  # Chronological route (0 = earliest)
    raw_header: str = ""
    from_host: Optional[str] = None
    from_claimed_ip: Optional[str] = None
    from_tcp_peer_ip: Optional[str] = None  # Verified TCP connecting IP in brackets if present
    by_host: Optional[str] = None
    by_ip: Optional[str] = None
    with_protocol: Optional[str] = None  # e.g., 'ESMTPS', 'ESMTP'
    id_identifier: Optional[str] = None
    for_recipient: Optional[str] = None
    timestamp_raw: Optional[str] = None
    timestamp_parsed: Optional[datetime] = None
    delay_seconds: Optional[float] = None  # Transit delay relative to previous chronological hop
    extracted_ips: List[IPAddressEvidence] = field(default_factory=list)
    is_timestamp_anomaly: bool = False  # Clock skew, negative transit delay, or missing date
    parsing_warnings: List[str] = field(default_factory=list)


@dataclass
class RouteAnalysis:
    """
    Reconstructed mail routing route and hop timeline.

    Maintains strict separation between physical appearance order and
    apparent chronological transit sequence.
    """

    hops_physical: List[ReceivedHop] = field(default_factory=list)
    hops_chronological: List[ReceivedHop] = field(default_factory=list)
    total_hops: int = 0
    has_timestamp_anomalies: bool = False
    has_missing_timestamps: bool = False
    apparent_originating_hop: Optional[ReceivedHop] = None
    apparent_entry_gateway_hop: Optional[ReceivedHop] = None
    all_extracted_ips: List[IPAddressEvidence] = field(default_factory=list)
    summary_notes: List[str] = field(default_factory=list)


@dataclass
class IdentityAddress:
    """Structured identity representation of a single email address."""

    display_name: Optional[str] = None
    address: str = ""
    domain: str = ""
    local_part: str = ""
    raw: str = ""


@dataclass
class SenderIdentityAnalysis:
    """
    Comparative forensic evaluation of sender identity fields across headers.

    Note on is_display_name_spoofed:
    Indicates whether the From display name exhibits deceptive masquerading indicators:
    either (a) an embedded email address differing from the actual sender address, or
    (b) a brand claim paired with an unauthorized lookalike or unrelated transmitting domain.
    Static lexical similarity indicates suspected lookalikes; it does not constitute proven
    malicious intent or confirmed cryptographic impersonation without corroboration.
    """

    from_addresses: List[IdentityAddress] = field(default_factory=list)
    sender_address: Optional[IdentityAddress] = None
    reply_to_addresses: List[IdentityAddress] = field(default_factory=list)
    return_path_address: Optional[IdentityAddress] = None
    to_addresses: List[IdentityAddress] = field(default_factory=list)
    cc_addresses: List[IdentityAddress] = field(default_factory=list)
    is_from_reply_to_mismatch: bool = False
    is_from_sender_mismatch: bool = False
    is_from_return_path_mismatch: bool = False
    is_display_name_spoofed: bool = False
    has_multiple_from: bool = False
    is_mailing_list: bool = False
    notes: List[str] = field(default_factory=list)


@dataclass
class AuthenticationResultItem:
    """Individual protocol verdict reported inside an Authentication-Results header."""

    protocol: str  # 'spf', 'dkim', 'dmarc', 'arc'
    verdict: str  # 'pass', 'fail', 'softfail', 'neutral', etc.
    identity: Optional[str] = None
    properties: Dict[str, str] = field(default_factory=dict)
    reason: Optional[str] = None


@dataclass
class AuthenticationHeaderAnalysis:
    """
    Analysis of an individual upstream Authentication-Results header,
    including trust assessment against configured gateway allowlists.
    """

    header_index: int
    raw_header: str
    authserv_id: Optional[str] = None
    is_trusted_gateway: bool = False
    trust_decision_reason: str = ""
    is_malformed: bool = False
    results: List[AuthenticationResultItem] = field(default_factory=list)
    parsing_warnings: List[str] = field(default_factory=list)


@dataclass
class HeaderEvidence:
    """Forensic evidence pointer supporting an observation."""

    header_name: str
    header_value: str
    position: Optional[int] = None
    context: Optional[str] = None


@dataclass
class HeaderFinding:
    """
    Deterministic header investigation observation with explanation and limitations.
    """

    finding_id: str  # e.g., 'HDR-ID-001'
    category: str  # 'IDENTITY', 'ROUTING', 'AUTHENTICATION', 'ANOMALY'
    severity: str  # 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    confidence: str  # 'LOW', 'MEDIUM', 'HIGH'
    title: str
    explanation: str
    limitations: str
    evidence: List[HeaderEvidence] = field(default_factory=list)


def _serialize_forensic_obj(obj: Any) -> Any:
    """Helper serializer converting datetime instances to ISO-8601 strings."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, list):
        return [_serialize_forensic_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {k: _serialize_forensic_obj(v) for k, v in obj.items()}
    return obj


@dataclass
class HeaderForensicsReport:
    """
    Comprehensive header forensics report covering route reconstruction,
    identity analysis, upstream authentication trust, and findings.
    """

    route_analysis: RouteAnalysis
    sender_identity: SenderIdentityAnalysis
    auth_headers: List[AuthenticationHeaderAnalysis]
    findings: List[HeaderFinding]
    all_ips: List[IPAddressEvidence]

    def to_dict(self) -> Dict[str, Any]:
        """Convert report to serializable dictionary."""
        raw_dict = asdict(self)
        return _serialize_forensic_obj(raw_dict)  # type: ignore[no-any-return]

    def to_json(self, indent: int = 2) -> str:
        """Serialize report to indented JSON string."""
        return json.dumps(self.to_dict(), indent=indent)


# =============================================================================
# Milestone M3: Email Authentication Models (SPF, DKIM, DMARC, ARC, DNS)
# =============================================================================


# RFC 2606 and RFC 6761 reserved special-use test domains and TLDs
RESERVED_TEST_TLDS = frozenset({"invalid", "example", "test", "localhost"})


def is_reserved_test_domain(domain: Optional[str]) -> bool:
    """
    Determine whether a domain is an RFC 2606 or RFC 6761 reserved special-use TLD.

    Reserved test domains (.invalid, .example, .test, .localhost) cannot publish
    public DNS records; independent DNS evaluation must be marked as not applicable.
    """
    if not domain:
        return False
    d = domain.strip().rstrip(".").lower()
    tld = d.rsplit(".", 1)[-1]
    return tld in RESERVED_TEST_TLDS


class AuthenticationStatus(str, Enum):
    """
    Standardized email authentication status taxonomy for defensive SOC analysis.

    Strictly differentiates missing records (NONE) from failed evaluations (FAIL),
    transient DNS errors (TEMPORARY_ERROR), unsupplied prerequisites (UNAVAILABLE),
    and offline execution (NOT_EVALUATED).
    """

    PASS = "PASS"  # noqa: S105
    FAIL = "FAIL"
    NONE = "NONE"
    NOT_EVALUATED = "NOT_EVALUATED"
    UNAVAILABLE = "UNAVAILABLE"
    TEMPORARY_ERROR = "TEMPORARY_ERROR"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def from_protocol_result(cls, raw: Optional[str]) -> "AuthenticationStatus":
        """Normalize raw protocol status strings into standard AuthenticationStatus enum."""
        if not raw:
            return cls.NONE
        s = str(raw).strip().lower()
        if s == "pass":
            return cls.PASS
        if s in ("fail", "hardfail", "permerror", "policy_reject"):
            return cls.FAIL
        if s == "softfail":
            return cls.FAIL  # Treat softfail as failure for authentication alignment
        if s in ("none", "no_record", "nxdomain", "neutral"):
            return cls.NONE
        if s in ("temperror", "timeout", "servfail", "dns_error"):
            return cls.TEMPORARY_ERROR
        if s in (
            "unavailable",
            "unverifiable",
            "missing_ip",
            "invalid_chain",
            "not_applicable",
            "reserved_test_domain",
        ):
            return cls.UNAVAILABLE
        if s in ("not_evaluated", "skipped", "offline"):
            return cls.NOT_EVALUATED
        return cls.UNKNOWN

    @property
    def analyst_implication(self) -> str:
        """Provide human-readable SOC analyst implication for this status."""
        implications = {
            "PASS": (
                "Cryptographic signature or authorized sender IP verified successfully "
                "against authoritative DNS policy."
            ),
            "FAIL": (
                "Authentication failed against published policy or cryptographic signature "
                "calculation mismatch."
            ),
            "NONE": (
                "No published authentication record or signature found for the evaluated "
                "domain in DNS."
            ),
            "NOT_EVALUATED": (
                "Protocol was not evaluated (e.g. offline execution mode without cached records)."
            ),
            "UNAVAILABLE": (
                "Prerequisite forensic evidence (such as verified connecting IP) was absent."
            ),
            "TEMPORARY_ERROR": (
                "Transient DNS failure or query timeout occurred during verification; "
                "lookup was inconclusive."
            ),
            "UNKNOWN": (
                "Authentication outcome could not be deterministically "
                "resolved from available evidence."
            ),
        }
        return implications.get(self.value, "Authentication outcome is undetermined.")


@dataclass
class AuthenticationEvidence:
    """Forensic evidence pointer supporting an authentication verdict."""

    key: str
    value: str
    context: Optional[str] = None


@dataclass
class DNSObservation:
    """Record of a controlled DNS query executed during authentication."""

    query_name: str
    query_type: str  # 'TXT', 'A', 'AAAA', 'MX'
    status: str  # 'SUCCESS', 'NXDOMAIN', 'TIMEOUT', 'ERROR', 'NO_RECORDS'
    records: List[str] = field(default_factory=list)
    error_message: Optional[str] = None
    ttl: Optional[int] = None
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class SPFResult:
    """
    Independent RFC 7208 SPF evaluation outcome with full forensic context.
    """

    # status: 'pass', 'fail', 'softfail', 'neutral', 'none', 'temperror', 'permerror', 'unavailable'
    status: str
    evidence: List[AuthenticationEvidence] = field(default_factory=list)
    method: str = "SPF"
    timestamp: datetime = field(default_factory=datetime.now)
    relevant_domain: Optional[str] = None
    client_ip: Optional[str] = None
    sender: Optional[str] = None
    record: Optional[str] = None
    error_or_limitation: Optional[str] = None
    verification_type: str = "independently_verified"
    mechanisms_evaluated: List[str] = field(default_factory=list)
    dns_lookups_count: int = 0
    void_lookups_count: int = 0

    @property
    def normalized_status(self) -> AuthenticationStatus:
        """Standardized AuthenticationStatus enum."""
        return AuthenticationStatus.from_protocol_result(self.status)


@dataclass
class DKIMResult:
    """
    Independent RFC 6376 DKIM signature verification outcome.
    """

    status: str  # 'pass', 'fail', 'none', 'temperror', 'permerror'
    evidence: List[AuthenticationEvidence] = field(default_factory=list)
    method: str = "DKIM"
    timestamp: datetime = field(default_factory=datetime.now)
    relevant_domain: Optional[str] = None
    selector: Optional[str] = None
    algorithm: Optional[str] = None
    canonicalization: Optional[str] = None
    signed_headers: List[str] = field(default_factory=list)
    body_hash: Optional[str] = None
    body_hash_valid: Optional[bool] = None
    signature_valid: Optional[bool] = None
    public_key_record: Optional[str] = None
    raw_signature_header: Optional[str] = None
    error_or_limitation: Optional[str] = None
    verification_type: str = "independently_verified"

    @property
    def normalized_status(self) -> AuthenticationStatus:
        """Standardized AuthenticationStatus enum."""
        return AuthenticationStatus.from_protocol_result(self.status)


@dataclass
class DMARCResult:
    """
    Independent RFC 9989 (superseding RFC 7489) DMARC policy and alignment outcome.
    """

    status: str  # 'pass', 'fail', 'none', 'temperror', 'permerror'
    evidence: List[AuthenticationEvidence] = field(default_factory=list)
    method: str = "DMARC (RFC 9989)"
    timestamp: datetime = field(default_factory=datetime.now)
    relevant_domain: Optional[str] = None
    from_domain: Optional[str] = None
    organizational_domain: Optional[str] = None
    policy_domain: Optional[str] = None
    record: Optional[str] = None
    policy: Optional[str] = None  # 'none', 'quarantine', 'reject'
    subdomain_policy: Optional[str] = None
    effective_policy: Optional[str] = None  # RFC 9989 effective policy before test-mode
    np_policy: Optional[str] = None  # RFC 9989 non-existent subdomain policy
    psd_tag: Optional[str] = None  # RFC 9989 public suffix domain flag ('y', 'n', 'u')
    is_test_mode: bool = False  # RFC 9989 t=y policy test mode flag
    tree_walk_queries: List[str] = field(default_factory=list)
    percentage: int = 100  # Deprecated in RFC 9989; 100% policy enforcement mandated
    spf_alignment: Optional[str] = None  # 'relaxed', 'strict'
    spf_aligned: bool = False
    dkim_alignment: Optional[str] = None  # 'relaxed', 'strict'
    dkim_aligned: bool = False
    disposition: str = "none"  # 'none', 'quarantine', 'reject'
    error_or_limitation: Optional[str] = None
    verification_type: str = "independently_verified"

    @property
    def normalized_status(self) -> AuthenticationStatus:
        """Standardized AuthenticationStatus enum."""
        return AuthenticationStatus.from_protocol_result(self.status)


@dataclass
class ARCResult:
    """
    RFC 8617 Authenticated Received Chain (ARC) verification outcome.
    """

    status: str  # 'pass', 'fail', 'none', 'unverifiable', 'invalid_chain'
    evidence: List[AuthenticationEvidence] = field(default_factory=list)
    method: str = "ARC"
    timestamp: datetime = field(default_factory=datetime.now)
    relevant_domain: Optional[str] = None
    chain_length: int = 0
    instances_found: List[int] = field(default_factory=list)
    is_chain_complete: bool = False
    error_or_limitation: Optional[str] = None
    verification_type: str = "independently_verified"
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def normalized_status(self) -> AuthenticationStatus:
        """Standardized AuthenticationStatus enum."""
        return AuthenticationStatus.from_protocol_result(self.status)


@dataclass
class AuthenticationReport:
    """
    Complete independent authentication report aggregating SPF, DKIM, DMARC,
    ARC, reported upstream headers, and DNS audit observations.
    """

    spf: SPFResult
    dkim_signatures: List[DKIMResult] = field(default_factory=list)
    dmarc: DMARCResult = field(default_factory=lambda: DMARCResult(status="none"))
    arc: ARCResult = field(default_factory=lambda: ARCResult(status="none"))
    reported_auth_headers: List[AuthenticationHeaderAnalysis] = field(default_factory=list)
    dns_observations: List[DNSObservation] = field(default_factory=list)
    findings: List[HeaderFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert report to serializable dictionary."""
        raw_dict = asdict(self)
        return _serialize_forensic_obj(raw_dict)  # type: ignore[no-any-return]

    def to_json(self, indent: int = 2) -> str:
        """Serialize report to indented JSON string."""
        return json.dumps(self.to_dict(), indent=indent)
