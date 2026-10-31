"""
Core forensic models for URL extraction, static parsing, domain intelligence,
lookalike detection, and URL findings.

Adheres strictly to the PhishLens forensic immutability principles:
- Raw URL strings are preserved verbatim as immutable original evidence.
- Defanged and redacted representations are generated separately for safe reporting.
- Findings maintain strict separation between severity, confidence, and investigative limitations.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class URLIntelligenceConfig:
    """
    Configurable parameters and safety boundaries for URL analysis.
    """

    max_urls_per_message: int = 150
    max_url_length: int = 4096
    max_hostname_length: int = 253
    max_label_length: int = 63
    max_subdomain_labels: int = 5
    levenshtein_threshold: int = 2
    target_brands: Tuple[str, ...] = (
        "google",
        "microsoft",
        "apple",
        "amazon",
        "paypal",
        "chase",
        "bankofamerica",
        "wellsfargo",
        "dhl",
        "fedex",
        "irs",
        "netflix",
        "facebook",
        "instagram",
        "linkedin",
        "dropbox",
        "docuSign",
        "adobe",
    )
    suspicious_tlds: Tuple[str, ...] = (
        ".zip",
        ".mov",
        ".top",
        ".xyz",
        ".work",
        ".cam",
        ".country",
        ".stream",
        ".kim",
    )
    supported_schemes: Tuple[str, ...] = ("http", "https", "ftp", "ftps", "sftp")
    dangerous_schemes: Tuple[str, ...] = ("javascript", "data", "file", "vbscript", "blob")
    sensitive_query_params: Tuple[str, ...] = (
        "token",
        "auth",
        "key",
        "api_key",
        "session",
        "session_id",
        "password",
        "pass",
        "pwd",
        "access_token",
        "id_token",
        "secret",
        "ticket",
        "signature",
        "sig",
    )


@dataclass
class ExtractedURL:
    """
    Forensic record of a URL extracted from message content.

    Preserves the exact original string, source context, and anchor text.
    """

    raw_url: str
    source_location: str  # 'plain_text', 'html_anchor_href', 'html_form_action', 'html_src', etc.
    mime_part_id: Optional[int] = None
    anchor_text: Optional[str] = None
    is_defanged: bool = False
    normalized_url: str = ""
    byte_offset: Optional[int] = None


@dataclass
class ParsedURL:
    """
    Forensic breakdown of a URL into its structural components,
    along with defanged and privacy-redacted representations.
    """

    raw_url: str
    defanged_display_url: str
    redacted_display_url: str
    scheme: str
    is_scheme_supported: bool
    is_scheme_dangerous: bool
    userinfo: Optional[str] = None
    has_credentials: bool = False
    raw_host: Optional[str] = None
    hostname: Optional[str] = None
    port: Optional[int] = None
    is_non_standard_port: bool = False
    path: str = ""
    query: str = ""
    fragment: str = ""
    query_params: Dict[str, List[str]] = field(default_factory=dict)
    has_nested_urls: bool = False
    nested_urls: List[str] = field(default_factory=list)
    has_percent_encoding: bool = False
    has_suspicious_encoded_separators: bool = False
    is_malformed: bool = False
    parsing_errors: List[str] = field(default_factory=list)


@dataclass
class DomainIntelligence:
    """
    Static forensic domain intelligence for a hostname candidate.
    """

    raw_hostname: str
    is_ip_literal: bool = False
    ip_version: Optional[int] = None  # 4 or 6
    ip_classification: Optional[str] = None  # 'public', 'private', 'loopback', 'reserved'
    is_idn: bool = False
    is_punycode: bool = False
    ascii_punycode: Optional[str] = None
    unicode_domain: Optional[str] = None
    is_mixed_script: bool = False
    scripts_detected: List[str] = field(default_factory=list)
    has_confusables: bool = False
    confusable_details: List[Dict[str, str]] = field(default_factory=list)
    subdomain: Optional[str] = None
    domain: Optional[str] = None
    suffix: Optional[str] = None
    registrable_domain: Optional[str] = None
    label_count: int = 0
    has_excessive_subdomains: bool = False
    has_unusual_labels: bool = False
    has_trailing_dot: bool = False
    is_suspicious_tld: bool = False
    warnings: List[str] = field(default_factory=list)


@dataclass
class LookalikeMatch:
    """
    Evidence-backed brand lookalike or deceptive domain match.
    """

    matched_brand: str
    target_domain: str
    candidate_label: str
    # match_type: 'exact_brand_domain', 'typosquatting_substitution', 'transposition',
    # 'insertion_deletion', 'homoglyph_confusable', 'deceptive_subdomain'
    match_type: str
    similarity_distance: int
    is_impersonation_suspect: bool
    explanation: str


@dataclass
class URLFinding:
    """
    Deterministic URL forensic finding with severity, confidence, and evidence.
    """

    finding_id: str
    # category: 'URL_SCHEME', 'URL_STRUCTURE', 'DOMAIN_INTELLIGENCE',
    # 'LOOKALIKE_IMPERSONATION', 'DISPLAY_MISMATCH'
    category: str
    severity: str  # 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    confidence: str  # 'LOW', 'MEDIUM', 'HIGH'
    title: str
    explanation: str
    limitations: str
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    defanged_url: Optional[str] = None
    source_location: Optional[str] = None


@dataclass
class URLAnalysisReport:
    """
    Comprehensive result of static URL and domain intelligence analysis.
    """

    total_urls_extracted: int
    unique_urls_count: int
    extracted_urls: List[ExtractedURL] = field(default_factory=list)
    parsed_urls: List[ParsedURL] = field(default_factory=list)
    domains_analyzed: List[DomainIntelligence] = field(default_factory=list)
    lookalike_matches: List[LookalikeMatch] = field(default_factory=list)
    findings: List[URLFinding] = field(default_factory=list)
    analysis_timestamp: datetime = field(default_factory=datetime.now)
    summary: Dict[str, Any] = field(default_factory=dict)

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
