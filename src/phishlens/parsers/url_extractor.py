"""
Safe, static URL extraction from email content.

Extracts URLs from plain-text and HTML bodies using deterministic, offline parsers:
- Strictly never renders HTML.
- Strictly never loads remote resources (images, scripts, stylesheets).
- Preserves exact raw URL strings as original forensic evidence.
- Detects defanged URLs (hxxp, [.]), preserving original and normalized representations.
- Extracts anchor display text to enable display vs destination mismatch analysis.
- Enforces strict safety limits on message and URL length to prevent DoS.
"""

import re
from html.parser import HTMLParser
from typing import List, Optional, Set, Tuple

from phishlens.core.models import ParsedEmail
from phishlens.core.url_models import ExtractedURL, URLIntelligenceConfig

# Regex for detecting standard and defanged URL schemes
SCHEME_URL_REGEX = re.compile(
    r"""(?xi)
    \b
    (?:
        (?:https?|hxxps?|ftp|ftps|sftp|fxp)
        ://
        |
        (?:javascript|data|file|vbscript|blob)
        :
    )
    [^\s<>"'{}|\\^`]+
    """
)

# Regex for standard and bare www URLs in plain text or HTML text nodes
WWW_URL_REGEX = re.compile(
    r"""(?xi)
    \b
    www\.
    [a-z0-9](?:[a-z0-9-]*[a-z0-9])?
    (?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+
    (?:/[^\s<>"'{}|\\^`]*)?
    """
)

# Regex for bracketed dot defanging (e.g., example[.]com, 192[.]168[.]1[.]1)
BRACKET_DEFANG_REGEX = re.compile(
    r"""(?xi)
    \b
    [a-z0-9](?:[a-z0-9-]*[a-z0-9])?
    (?:\[\.\]|\(\.\)|\{\.\})
    [a-z0-9](?:[a-z0-9-]*[a-z0-9])?
    (?:(?:\[\.\]|\(\.\)|\{\.\}|[./])[^\s<>"'{}|\\^`]*)*
    """
)

TRAILING_PUNCTUATION = re.compile(r"""[.,;:!?)\]>'"]+$""")


def normalize_defanged_url(url: str) -> Tuple[str, bool]:
    """
    Check if a URL is defanged or un-schemed and return (normalized_url, is_defanged).

    Preserves the raw string separately; normalization is for parsing only.
    """
    import html as html_module

    is_defanged = False
    norm = html_module.unescape(url.strip())

    # Normalize scheme: hxxp -> http, hxxps -> https, fxp -> ftp
    if norm.lower().startswith("hxxps://"):
        norm = "https://" + norm[8:]
        is_defanged = True
    elif norm.lower().startswith("hxxp://"):
        norm = "http://" + norm[7:]
        is_defanged = True
    elif norm.lower().startswith("fxp://"):
        norm = "ftp://" + norm[6:]
        is_defanged = True

    # Normalize bracketed separators: [.], (.), {.}, [dot] -> .
    for bracket_pattern in ("[.]", "(.)", "{.}", "[dot]"):
        if bracket_pattern in norm:
            norm = norm.replace(bracket_pattern, ".")
            is_defanged = True

    # Normalize bracketed colons: [:] -> :
    if "[:]" in norm:
        norm = norm.replace("[:]", ":")
        is_defanged = True

    # Normalize bracketed slashes: [/] -> /
    if "[/]" in norm:
        norm = norm.replace("[/]", "/")
        is_defanged = True

    # Normalize protocol-relative URLs (//example.com/...)
    if norm.startswith("//"):
        norm = "http:" + norm
    # Add scheme if bare domain or www. was extracted without scheme
    elif not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", norm) and not norm.lower().startswith(
        ("javascript:", "data:", "file:", "blob:", "mailto:")
    ):
        if is_defanged or norm.lower().startswith("www.") or ("." in norm and "/" in norm):
            norm = "http://" + norm

    return norm, is_defanged


# Regex for attribute URLs in malformed HTML (unclosed tags, missing brackets)
HTML_ATTR_REGEX = re.compile(
    r"""(?xi)
    \b(?:href|action|src|data)
    \s*=\s*
    (?:
        ["']([^"']+)["']
        |
        ([^\s>'"]+)
    )
    """
)


class SafeHTMLURLExtractor(HTMLParser):
    """
    Safe static HTML parser that extracts URLs and anchor text without resource loading.
    """

    def __init__(self, config: URLIntelligenceConfig, mime_part_id: Optional[int] = None):
        super().__init__(convert_charrefs=True)
        self.config = config
        self.mime_part_id = mime_part_id
        self.extracted_urls: List[ExtractedURL] = []
        self._in_anchor = False
        self._current_anchor_href: Optional[str] = None
        self._current_anchor_text: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_lower = tag.lower()
        attr_dict: dict[str, str] = {k.lower(): v for k, v in attrs if v is not None}

        if len(self.extracted_urls) >= self.config.max_urls_per_message:
            return

        if tag_lower == "a":
            # If already inside an unclosed anchor, flush the previous one
            if self._in_anchor and self._current_anchor_href:
                self._record_url(
                    self._current_anchor_href,
                    "html_anchor_href",
                    anchor_text="".join(self._current_anchor_text).strip() or None,
                )
            href = attr_dict.get("href")
            if href:
                self._in_anchor = True
                self._current_anchor_href = href
                self._current_anchor_text = []
            else:
                self._in_anchor = False
                self._current_anchor_href = None
                self._current_anchor_text = []

        elif tag_lower == "form":
            action = attr_dict.get("action")
            if action:
                self._record_url(action, "html_form_action")

        elif tag_lower == "iframe":
            src = attr_dict.get("src")
            if src:
                self._record_url(src, "html_iframe_src")

        elif tag_lower == "embed":
            src = attr_dict.get("src")
            if src:
                self._record_url(src, "html_embed_src")

        elif tag_lower == "object":
            data = attr_dict.get("data")
            if data:
                self._record_url(data, "html_object_data")

        elif tag_lower == "area":
            href = attr_dict.get("href")
            if href:
                self._record_url(href, "html_area_href")

        elif tag_lower == "link":
            href = attr_dict.get("href")
            if href:
                self._record_url(href, "html_link_href")

        elif tag_lower == "img":
            src = attr_dict.get("src")
            if src:
                # Record URL from img src without ever loading it
                self._record_url(src, "html_img_src")

    def handle_data(self, data: str) -> None:
        if self._in_anchor:
            self._current_anchor_text.append(data)

        # Also extract bare text URLs within HTML text nodes
        if len(self.extracted_urls) < self.config.max_urls_per_message:
            self._scan_text_for_urls(data, "html_text_node")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_anchor:
            href = self._current_anchor_href
            anchor_text = "".join(self._current_anchor_text).strip() or None
            if href:
                self._record_url(href, "html_anchor_href", anchor_text=anchor_text)
            self._in_anchor = False
            self._current_anchor_href = None
            self._current_anchor_text = []

    def close(self) -> None:
        if self._in_anchor and self._current_anchor_href:
            self._record_url(
                self._current_anchor_href,
                "html_anchor_href",
                anchor_text="".join(self._current_anchor_text).strip() or None,
            )
            self._in_anchor = False
            self._current_anchor_href = None
            self._current_anchor_text = []
        super().close()

    def _record_url(self, raw_val: str, location: str, anchor_text: Optional[str] = None) -> None:
        raw_val = raw_val.strip()
        if not raw_val:
            return
        if len(raw_val) > self.config.max_url_length:
            raw_val = raw_val[: self.config.max_url_length]

        # Strip embedded CRLF and tabs in HTML attributes (HTML5 spec stripping)
        clean_target = (
            re.sub(r"[\r\n\t]+", "", raw_val).strip() if location.startswith("html_") else raw_val
        )
        norm_url, is_defanged = normalize_defanged_url(clean_target)
        self.extracted_urls.append(
            ExtractedURL(
                raw_url=raw_val,
                source_location=location,
                mime_part_id=self.mime_part_id,
                anchor_text=anchor_text,
                is_defanged=is_defanged,
                normalized_url=norm_url,
            )
        )

    def _scan_text_for_urls(self, text: str, location: str) -> None:
        """Scan raw string for scheme-based and defanged URLs."""
        found = URLExtractor.extract_text_matches(text, self.config, location, self.mime_part_id)
        for u in found:
            if len(self.extracted_urls) >= self.config.max_urls_per_message:
                break
            self.extracted_urls.append(u)


class URLExtractor:
    """
    Main URL extraction service for email content.
    """

    def __init__(self, config: Optional[URLIntelligenceConfig] = None):
        self.config = config or URLIntelligenceConfig()

    @classmethod
    def extract_text_matches(
        cls,
        text: str,
        config: URLIntelligenceConfig,
        source_location: str = "plain_text",
        mime_part_id: Optional[int] = None,
    ) -> List[ExtractedURL]:
        """Extract URLs from a plain text block using regexes."""
        results: List[ExtractedURL] = []
        seen_spans: Set[Tuple[int, int]] = set()

        # 1. Scheme-based URLs
        for match in SCHEME_URL_REGEX.finditer(text):
            if len(results) >= config.max_urls_per_message:
                break
            raw_match = match.group(0)
            cleaned = TRAILING_PUNCTUATION.sub("", raw_match)
            if not cleaned:
                continue
            if len(cleaned) > config.max_url_length:
                cleaned = cleaned[: config.max_url_length]
            span = (match.start(), match.start() + len(cleaned))
            seen_spans.add(span)
            norm_url, is_defanged = normalize_defanged_url(cleaned)
            results.append(
                ExtractedURL(
                    raw_url=cleaned,
                    source_location=source_location,
                    mime_part_id=mime_part_id,
                    anchor_text=None,
                    is_defanged=is_defanged,
                    normalized_url=norm_url,
                    byte_offset=match.start(),
                )
            )

        # 2. Bracket-defanged URLs without schemes (e.g., example[.]com/path)
        for match in BRACKET_DEFANG_REGEX.finditer(text):
            if len(results) >= config.max_urls_per_message:
                break
            start, end = match.start(), match.end()
            # Skip if already captured by scheme regex
            if any(s <= start and end <= e for s, e in seen_spans):
                continue
            raw_match = match.group(0)
            cleaned = TRAILING_PUNCTUATION.sub("", raw_match)
            if not cleaned:
                continue
            if len(cleaned) > config.max_url_length:
                cleaned = cleaned[: config.max_url_length]
            span = (match.start(), match.start() + len(cleaned))
            seen_spans.add(span)
            norm_url, is_defanged = normalize_defanged_url(cleaned)
            results.append(
                ExtractedURL(
                    raw_url=cleaned,
                    source_location=source_location,
                    mime_part_id=mime_part_id,
                    anchor_text=None,
                    is_defanged=is_defanged,
                    normalized_url=norm_url,
                    byte_offset=match.start(),
                )
            )

        # 3. Bare www. URLs in plain text or text nodes (e.g., www.example.com/login)
        for match in WWW_URL_REGEX.finditer(text):
            if len(results) >= config.max_urls_per_message:
                break
            start, end = match.start(), match.end()
            if any(s <= start and end <= e for s, e in seen_spans):
                continue
            raw_match = match.group(0)
            cleaned = TRAILING_PUNCTUATION.sub("", raw_match)
            if not cleaned:
                continue
            if len(cleaned) > config.max_url_length:
                cleaned = cleaned[: config.max_url_length]
            span = (match.start(), match.start() + len(cleaned))
            seen_spans.add(span)
            norm_url, is_defanged = normalize_defanged_url(cleaned)
            results.append(
                ExtractedURL(
                    raw_url=cleaned,
                    source_location=source_location,
                    mime_part_id=mime_part_id,
                    anchor_text=None,
                    is_defanged=is_defanged,
                    normalized_url=norm_url,
                    byte_offset=match.start(),
                )
            )

        return results

    def extract_from_text(
        self,
        text: str,
        source_location: str = "plain_text",
        mime_part_id: Optional[int] = None,
    ) -> List[ExtractedURL]:
        """Extract URLs from plain text."""
        return self.extract_text_matches(text, self.config, source_location, mime_part_id)

    def extract_from_html(
        self,
        html_str: str,
        mime_part_id: Optional[int] = None,
    ) -> List[ExtractedURL]:
        """Extract URLs from HTML content safely without resource loading."""
        parser = SafeHTMLURLExtractor(self.config, mime_part_id=mime_part_id)
        try:
            parser.feed(html_str)
            parser.close()
        except Exception:
            return self.extract_from_text(html_str, "html_fallback_text", mime_part_id)

        urls = list(parser.extracted_urls)
        seen_raw = {u.raw_url for u in urls}

        # Scan for any attributes in malformed HTML tags missed by the parser
        if len(urls) < self.config.max_urls_per_message:
            for match in HTML_ATTR_REGEX.finditer(html_str):
                if len(urls) >= self.config.max_urls_per_message:
                    break
                val = match.group(1) or match.group(2)
                if not val:
                    continue
                val = val.strip()
                if (
                    val.lower().startswith(("http://", "https://", "hxxp://", "hxxps://", "ftp://"))
                    and val not in seen_raw
                ):
                    seen_raw.add(val)
                    if len(val) > self.config.max_url_length:
                        val = val[: self.config.max_url_length]
                    norm_url, is_defanged = normalize_defanged_url(val)
                    urls.append(
                        ExtractedURL(
                            raw_url=val,
                            source_location="html_malformed_attribute",
                            mime_part_id=mime_part_id,
                            is_defanged=is_defanged,
                            normalized_url=norm_url,
                        )
                    )

        return urls

    def extract_from_email(self, parsed_email: ParsedEmail) -> List[ExtractedURL]:
        """
        Extract all URLs from text/plain and text/html MIME parts of a ParsedEmail,
        with defensive fallback to raw email payload if parts were unpopulated.
        """
        all_urls: List[ExtractedURL] = []

        for part in parsed_email.parts:
            if len(all_urls) >= self.config.max_urls_per_message:
                break

            content_type = part.content_type.lower()
            if "text/plain" in content_type:
                text = self._decode_payload(part.raw_payload_bytes, part.charset)
                extracted = self.extract_from_text(
                    text, source_location="plain_text", mime_part_id=part.part_id
                )
                all_urls.extend(extracted)
            elif "text/html" in content_type:
                html_str = self._decode_payload(part.raw_payload_bytes, part.charset)
                extracted = self.extract_from_html(html_str, mime_part_id=part.part_id)
                all_urls.extend(extracted)

        # Defensive fallback: if no URLs found in MIME parts, scan raw email body directly
        if not all_urls and parsed_email.raw_bytes:
            raw_text = self._decode_payload(parsed_email.raw_bytes, "utf-8")
            # Only scan the body portion (after double CRLF or LF)
            body_text = raw_text
            for sep in ("\r\n\r\n", "\n\n"):
                if sep in raw_text:
                    body_text = raw_text.split(sep, 1)[1]
                    break
            if body_text.strip():
                fallback_extracted = self.extract_from_text(
                    body_text, source_location="fallback_raw_body"
                )
                all_urls.extend(fallback_extracted)

        return all_urls[: self.config.max_urls_per_message]

    def _decode_payload(self, payload: bytes, charset: Optional[str]) -> str:
        """Safely decode payload bytes using declared or fallback charsets."""
        encodings_to_try = [charset] if charset else []
        encodings_to_try.extend(["utf-8", "latin-1", "windows-1252", "ascii"])

        for enc in encodings_to_try:
            if not enc:
                continue
            try:
                return payload.decode(enc, errors="replace")
            except (LookupError, UnicodeDecodeError):
                continue

        return payload.decode("latin-1", errors="replace")
