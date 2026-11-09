"""
Safe static URL parsing, defanging, and privacy redaction.

Performs deterministic structural decomposition of URLs without network calls:
- Distinguishes standard, unsupported, and dangerous schemes.
- Preserves exact raw URL evidence while providing separate defanged and redacted forms.
- Redacts sensitive userinfo, credentials, session tokens, and fragments in display output.
- Analyzes explicit ports, percent-encoding, suspicious separators, and nested URLs.
"""

import re
import urllib.parse
from typing import List, Optional, Set, Tuple

from phishlens.core.url_models import ExtractedURL, ParsedURL, URLIntelligenceConfig

# Regex for detecting percent-encoded characters
PERCENT_ENCODING_REGEX = re.compile(r"%[0-9a-fA-F]{2}")

# Suspicious percent-encoded separators that may be used for path traversal or filter bypass
SUSPICIOUS_ENCODED_SEPARATORS: Set[str] = {
    "%2f",  # /
    "%5c",  # \
    "%40",  # @
    "%23",  # #
    "%3f",  # ?
    "%2e",  # .
    "%00",  # Null byte
}

NESTED_URL_PARAM_NAMES: Set[str] = {
    "url",
    "link",
    "target",
    "dest",
    "destination",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "next",
    "return",
    "return_url",
    "r",
    "u",
    "goto",
    "continue",
}


def defang_url(url: str) -> str:
    """
    Produce a safe defanged representation of a URL for reports and logs.

    Converts:
    - http:// -> hxxp://
    - https:// -> hxxps://
    - ftp:// -> fxp://
    - . in hostname -> [.]
    - : before port -> [:]
    """
    if not url:
        return ""

    try:
        parts = urllib.parse.urlsplit(url)
    except Exception:
        # Fallback simple string substitution if urlsplit fails
        s = url.replace("https://", "hxxps://").replace("http://", "hxxp://")
        return s.replace(".", "[.]")

    scheme = parts.scheme.lower()
    if scheme == "https":
        defanged_scheme = "hxxps"
    elif scheme == "http":
        defanged_scheme = "hxxp"
    elif scheme in ("ftp", "ftps"):
        defanged_scheme = "fxp"
    else:
        defanged_scheme = scheme

    netloc = parts.netloc
    if netloc:
        # Separate userinfo if present
        userinfo = ""
        host_port = netloc
        if "@" in netloc:
            userinfo, host_port = netloc.rsplit("@", 1)
            userinfo = userinfo + "@"

        # Separate port
        if ":" in host_port and not host_port.endswith("]"):
            # Check IPv6 bracket vs port
            if host_port.startswith("[") and "]:" in host_port:
                h, p = host_port.rsplit(":", 1)
                defanged_netloc = userinfo + h + "[:]" + p
            elif not host_port.startswith("["):
                h, p = host_port.rsplit(":", 1)
                defanged_h = h.replace(".", "[.]")
                defanged_netloc = userinfo + defanged_h + "[:]" + p
            else:
                defanged_netloc = userinfo + host_port
        else:
            defanged_netloc = userinfo + host_port.replace(".", "[.]")
    else:
        defanged_netloc = ""

    # Reconstruct defanged URL
    rest = parts.path
    if parts.query:
        rest += "?" + parts.query
    if parts.fragment:
        rest += "#" + parts.fragment

    if defanged_scheme:
        return (
            f"{defanged_scheme}://{defanged_netloc}{rest}"
            if defanged_netloc
            else f"{defanged_scheme}:{rest}"
        )
    return f"{defanged_netloc}{rest}"


def redact_url(url: str, sensitive_params: Tuple[str, ...]) -> str:
    """
    Redact user credentials, sensitive query parameters, and sensitive fragments.

    Safe for general analyst presentation and ordinary logging.
    """
    if not url:
        return ""

    has_brackets = "[.]" in url or "[:]" in url
    url_to_parse = url.replace("[.]", ".").replace("[:]", ":") if has_brackets else url

    try:
        parts = urllib.parse.urlsplit(url_to_parse)
    except Exception:
        return url

    # 1. Redact credentials in netloc (user:pass@host -> ***:***@host)
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        if ":" in userinfo:
            redacted_userinfo = "***:***"
        else:
            redacted_userinfo = "***"
        netloc = f"{redacted_userinfo}@{host}"

    # 2. Redact sensitive query parameters
    query = parts.query
    if query:
        sensitive_set = {p.lower() for p in sensitive_params}
        query_pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        redacted_pairs: List[Tuple[str, str]] = []
        for k, v in query_pairs:
            if k.lower() in sensitive_set or any(
                s in k.lower() for s in ("token", "secret", "auth", "passwd")
            ):
                redacted_pairs.append((k, "[REDACTED]"))
            else:
                redacted_pairs.append((k, v))
        query = urllib.parse.urlencode(redacted_pairs)

    # 3. Redact fragment if it appears to hold tokens or key-values
    fragment = parts.fragment
    if fragment:
        frag_lower = fragment.lower()
        if any(
            s in frag_lower for s in ("token", "access_token", "id_token", "auth", "secret", "key=")
        ):
            fragment = "[REDACTED]"

    redacted = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, fragment))
    if has_brackets:
        return defang_url(redacted)
    return redacted


class SafeURLParser:
    """
    Forensic parser analyzing the structure, scheme, and properties of an ExtractedURL.
    """

    def __init__(self, config: Optional[URLIntelligenceConfig] = None):
        self.config = config or URLIntelligenceConfig()

    def parse(self, extracted: ExtractedURL) -> ParsedURL:
        """
        Parse an extracted URL into its structured components.
        """
        raw_url = extracted.raw_url
        url_to_parse = (extracted.normalized_url or extracted.raw_url).strip()
        parsing_errors: List[str] = []
        is_malformed = False

        # If URL lacks scheme, normalize with default http for structural parsing
        had_no_scheme = False
        if "://" not in url_to_parse and not any(
            url_to_parse.lower().startswith(s)
            for s in ("javascript:", "data:", "file:", "blob:", "mailto:", "vbscript:")
        ):
            had_no_scheme = True
            if url_to_parse.startswith("//"):
                url_to_parse = "http:" + url_to_parse
            else:
                url_to_parse = "http://" + url_to_parse

        try:
            parts = urllib.parse.urlsplit(url_to_parse)
        except Exception as exc:
            is_malformed = True
            parsing_errors.append(f"urllib.parse.urlsplit failed: {exc}")
            defanged = defang_url(raw_url)
            return ParsedURL(
                raw_url=raw_url,
                defanged_display_url=defanged,
                redacted_display_url=redact_url(defanged, self.config.sensitive_query_params),
                scheme="",
                is_scheme_supported=False,
                is_scheme_dangerous=False,
                is_malformed=True,
                parsing_errors=parsing_errors,
            )

        scheme = "" if had_no_scheme and not parts.scheme else parts.scheme.lower()
        is_scheme_supported = scheme in self.config.supported_schemes or (
            had_no_scheme and bool(parts.netloc)
        )
        is_scheme_dangerous = scheme in self.config.dangerous_schemes

        # Userinfo analysis
        userinfo: Optional[str] = None
        has_credentials = False
        netloc = parts.netloc
        host_str: Optional[str] = None

        if "@" in netloc:
            userinfo, host_str = netloc.rsplit("@", 1)
            has_credentials = True
        else:
            host_str = netloc

        # Hostname and port extraction
        port: Optional[int] = None
        is_non_standard_port = False
        hostname: Optional[str] = None
        raw_host: Optional[str] = host_str

        if host_str:
            # Handle IPv6 brackets: [2001:db8::1]:8080 or [2001:db8::1]
            if host_str.startswith("["):
                if "]:" in host_str:
                    bracketed, p_str = host_str.rsplit(":", 1)
                    hostname = bracketed[1:-1]
                    try:
                        port = int(p_str)
                    except ValueError:
                        is_malformed = True
                        parsing_errors.append(f"Invalid port in IPv6 netloc: {p_str}")
                elif host_str.endswith("]"):
                    hostname = host_str[1:-1]
                else:
                    is_malformed = True
                    parsing_errors.append(f"Unclosed IPv6 bracket in netloc: {host_str}")
            elif ":" in host_str:
                h_part, p_str = host_str.rsplit(":", 1)
                hostname = h_part
                try:
                    port = int(p_str)
                except ValueError:
                    is_malformed = True
                    parsing_errors.append(f"Invalid port in netloc: {p_str}")
            else:
                hostname = host_str

        if hostname:
            hostname = hostname.lower()

        # Non-standard port detection
        if port is not None:
            if scheme == "http" and port != 80:
                is_non_standard_port = True
            elif scheme == "https" and port != 443:
                is_non_standard_port = True

        # Percent-encoding analysis
        has_percent_encoding = bool(PERCENT_ENCODING_REGEX.search(url_to_parse))
        has_suspicious_encoded_separators = False
        if has_percent_encoding:
            url_lower = url_to_parse.lower()
            for sep in SUSPICIOUS_ENCODED_SEPARATORS:
                if sep in url_lower:
                    has_suspicious_encoded_separators = True
                    break

        # Query parameter parsing & nested URL detection
        query_params: dict[str, list[str]] = {}
        nested_urls: List[str] = []
        has_nested_urls = False

        if parts.query:
            try:
                query_params = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
                for param_key, val_list in query_params.items():
                    k_lower = param_key.lower()
                    for val in val_list:
                        # Check for scheme prefixes directly or URL-decoded
                        val_decoded = urllib.parse.unquote(val)
                        if re.search(r"https?://", val, re.IGNORECASE) or re.search(
                            r"https?://", val_decoded, re.IGNORECASE
                        ):
                            has_nested_urls = True
                            nested_urls.append(val_decoded)
                        elif k_lower in NESTED_URL_PARAM_NAMES and (
                            "." in val_decoded or "/" in val_decoded
                        ):
                            has_nested_urls = True
                            nested_urls.append(val_decoded)
            except Exception as exc:
                parsing_errors.append(f"Query parsing error: {exc}")

        # Compute safe display representations
        defanged_display = defang_url(raw_url)
        redacted_clean = redact_url(url_to_parse, self.config.sensitive_query_params)
        redacted_display = defang_url(redacted_clean)

        return ParsedURL(
            raw_url=raw_url,
            defanged_display_url=defanged_display,
            redacted_display_url=redacted_display,
            scheme=scheme,
            is_scheme_supported=is_scheme_supported,
            is_scheme_dangerous=is_scheme_dangerous,
            userinfo=userinfo,
            has_credentials=has_credentials,
            raw_host=raw_host,
            hostname=hostname,
            port=port,
            is_non_standard_port=is_non_standard_port,
            path=parts.path,
            query=parts.query,
            fragment=parts.fragment,
            query_params=query_params,
            has_nested_urls=has_nested_urls,
            nested_urls=nested_urls,
            has_percent_encoding=has_percent_encoding,
            has_suspicious_encoded_separators=has_suspicious_encoded_separators,
            is_malformed=is_malformed,
            parsing_errors=parsing_errors,
        )
