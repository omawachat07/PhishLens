"""
Comprehensive static URL and domain intelligence analyzer.

Coordinates:
- Static URL extraction from plain-text and HTML bodies.
- Structural component parsing, safe defanging, and privacy redaction.
- Domain intelligence, IDNA validation, Punycode, and mixed-script detection.
- Heuristic lookalike detection and deceptive subdomain brand embedding.
- Anchor text vs href destination mismatch detection.
- Generation of evidence-linked forensic findings.
"""

import re
import urllib.parse
from typing import Dict, List, Optional, Set

from phishlens.core.models import ParsedEmail
from phishlens.core.url_models import (
    DomainIntelligence,
    ExtractedURL,
    LookalikeMatch,
    ParsedURL,
    URLAnalysisReport,
    URLFinding,
    URLIntelligenceConfig,
)
from phishlens.detectors.domain_intelligence import DomainIntelligenceEngine
from phishlens.detectors.lookalike_detector import LookalikeDetector
from phishlens.parsers.url_extractor import URLExtractor, normalize_defanged_url
from phishlens.parsers.url_parser import SafeURLParser


class URLAnalyzer:
    """
    Main orchestration engine for static URL analysis and domain intelligence.
    """

    def __init__(self, config: Optional[URLIntelligenceConfig] = None):
        self.config = config or URLIntelligenceConfig()
        self.extractor = URLExtractor(self.config)
        self.parser = SafeURLParser(self.config)
        self.domain_engine = DomainIntelligenceEngine(self.config)
        self.lookalike_detector = LookalikeDetector(self.config)

    def analyze_email(self, parsed_email: ParsedEmail) -> URLAnalysisReport:
        """
        Extract and analyze all URLs present within a parsed email.
        """
        extracted = self.extractor.extract_from_email(parsed_email)
        return self._process_extracted_urls(extracted)

    def analyze_text(self, text: str, source_location: str = "plain_text") -> URLAnalysisReport:
        """
        Extract and analyze URLs from a plain text block.
        """
        extracted = self.extractor.extract_from_text(text, source_location=source_location)
        return self._process_extracted_urls(extracted)

    def analyze_html(self, html_str: str) -> URLAnalysisReport:
        """
        Extract and analyze URLs from an HTML document.
        """
        extracted = self.extractor.extract_from_html(html_str)
        return self._process_extracted_urls(extracted)

    def analyze_urls(self, raw_urls: List[str]) -> URLAnalysisReport:
        """
        Analyze a pre-extracted list of raw URL strings, normalizing defanged URLs.
        """
        extracted: List[ExtractedURL] = []
        for u in raw_urls:
            u_clean = u.strip()
            if not u_clean:
                continue
            norm, is_def = normalize_defanged_url(u_clean)
            extracted.append(
                ExtractedURL(
                    raw_url=u_clean,
                    source_location="direct_input",
                    is_defanged=is_def,
                    normalized_url=norm,
                )
            )
        return self._process_extracted_urls(extracted)

    def _process_extracted_urls(self, extracted_list: List[ExtractedURL]) -> URLAnalysisReport:
        parsed_urls: List[ParsedURL] = []
        domains_analyzed: List[DomainIntelligence] = []
        lookalike_matches: List[LookalikeMatch] = []
        findings: List[URLFinding] = []

        seen_raw_urls: Set[str] = set()
        seen_hosts: Dict[str, DomainIntelligence] = {}

        for extracted in extracted_list:
            seen_raw_urls.add(extracted.raw_url)
            parsed = self.parser.parse(extracted)
            parsed_urls.append(parsed)

            # Analyze domain intelligence
            domain_intel: Optional[DomainIntelligence] = None
            if parsed.hostname:
                if parsed.hostname in seen_hosts:
                    domain_intel = seen_hosts[parsed.hostname]
                else:
                    domain_intel = self.domain_engine.analyze(parsed.hostname)
                    seen_hosts[parsed.hostname] = domain_intel
                    domains_analyzed.append(domain_intel)

                    # Lookalike detection for new host
                    lk_matches = self.lookalike_detector.evaluate(domain_intel)
                    lookalike_matches.extend(lk_matches)

            # Generate findings for this URL
            url_findings = self._evaluate_url_findings(extracted, parsed, domain_intel)
            findings.extend(url_findings)

        # Generate summary statistics
        unique_rules = {f.finding_id for f in findings}
        summary = {
            "total_extracted": len(extracted_list),
            "unique_urls": len(seen_raw_urls),
            "domains_analyzed": len(domains_analyzed),
            "impersonation_suspects": sum(
                1 for m in lookalike_matches if m.is_impersonation_suspect
            ),
            "total_finding_observations": len(findings),
            "unique_findings_count": len(unique_rules),
            "findings_count": len(unique_rules),
        }

        return URLAnalysisReport(
            total_urls_extracted=len(extracted_list),
            unique_urls_count=len(seen_raw_urls),
            extracted_urls=extracted_list,
            parsed_urls=parsed_urls,
            domains_analyzed=domains_analyzed,
            lookalike_matches=lookalike_matches,
            findings=findings,
            summary=summary,
        )

    def _evaluate_url_findings(
        self,
        extracted: ExtractedURL,
        parsed: ParsedURL,
        domain_intel: Optional[DomainIntelligence],
    ) -> List[URLFinding]:
        findings: List[URLFinding] = []
        defanged = parsed.defanged_display_url
        loc = extracted.source_location

        # 1. Dangerous Scheme
        if parsed.is_scheme_dangerous:
            findings.append(
                URLFinding(
                    finding_id="URL-SCHEME-001",
                    category="URL_SCHEME",
                    severity="HIGH",
                    confidence="HIGH",
                    title="Potentially Dangerous URL Scheme",
                    explanation=(
                        f"URL uses potentially dangerous scheme '{parsed.scheme}:' "
                        f"which can execute client-side code or access local files."
                    ),
                    limitations="Static scheme check; does not execute or evaluate active payload.",
                    evidence=[{"scheme": parsed.scheme, "raw_url": extracted.raw_url}],
                    defanged_url=defanged,
                    source_location=loc,
                )
            )

        # 2. Unsupported / Unknown Scheme
        elif not parsed.is_scheme_supported and parsed.scheme:
            findings.append(
                URLFinding(
                    finding_id="URL-SCHEME-002",
                    category="URL_SCHEME",
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    title="Unsupported or Unusual URL Scheme",
                    explanation=f"URL uses non-standard or unsupported scheme '{parsed.scheme}:'.",
                    limitations="Unusual scheme; may be a custom application protocol handler.",
                    evidence=[{"scheme": parsed.scheme, "raw_url": extracted.raw_url}],
                    defanged_url=defanged,
                    source_location=loc,
                )
            )

        # 3. Credentials / Userinfo in URL
        if parsed.has_credentials:
            findings.append(
                URLFinding(
                    finding_id="URL-CRED-001",
                    category="URL_STRUCTURE",
                    severity="HIGH",
                    confidence="HIGH",
                    title="Credentials Embedded in URL",
                    explanation=(
                        "URL contains userinfo or credentials in netloc, commonly used "
                        "in phishing to obscure the destination host or capture credentials."
                    ),
                    limitations="Credential format detected statically in URL authority section.",
                    evidence=[{"userinfo_redacted": "***:***", "hostname": parsed.hostname or ""}],
                    defanged_url=defanged,
                    source_location=loc,
                )
            )

        # 4. Non-Standard Port
        if parsed.is_non_standard_port:
            findings.append(
                URLFinding(
                    finding_id="URL-PORT-001",
                    category="URL_STRUCTURE",
                    severity="LOW",
                    confidence="HIGH",
                    title="Non-Standard Web Port",
                    explanation=(
                        f"URL connects over non-standard port {parsed.port} "
                        f"for scheme '{parsed.scheme}'."
                    ),
                    limitations="Legitimate services occasionally use alternate ports.",
                    evidence=[{"port": str(parsed.port), "scheme": parsed.scheme}],
                    defanged_url=defanged,
                    source_location=loc,
                )
            )

        # 5. IP Address Literal Host
        if domain_intel and domain_intel.is_ip_literal:
            severity = "HIGH" if domain_intel.ip_classification == "public" else "MEDIUM"
            findings.append(
                URLFinding(
                    finding_id="URL-IP-001",
                    category="URL_STRUCTURE",
                    severity=severity,
                    confidence="HIGH",
                    title="IP Address Literal Host",
                    explanation=(
                        f"URL connects directly to IP literal host "
                        f"({domain_intel.ip_classification}) instead of a registered domain name."
                    ),
                    limitations="Direct IP access bypasses domain-level reputation checks.",
                    evidence=[
                        {
                            "ip": domain_intel.raw_hostname,
                            "classification": domain_intel.ip_classification or "",
                            "version": str(domain_intel.ip_version or ""),
                        }
                    ],
                    defanged_url=defanged,
                    source_location=loc,
                )
            )

        # 6. Suspicious Percent-Encoded Separators
        if parsed.has_suspicious_encoded_separators:
            findings.append(
                URLFinding(
                    finding_id="URL-ENCODING-001",
                    category="URL_STRUCTURE",
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    title="Suspicious Percent-Encoded Separators",
                    explanation=(
                        "URL contains encoded path or authority separators (%2f, %5c, %40) "
                        "often used in URL parser evasion or filter bypass."
                    ),
                    limitations="Some web frameworks legitimately encode path parameters.",
                    evidence=[{"raw_url": extracted.raw_url}],
                    defanged_url=defanged,
                    source_location=loc,
                )
            )

        # 7. Nested URLs / Redirector Patterns
        if parsed.has_nested_urls:
            findings.append(
                URLFinding(
                    finding_id="URL-REDIRECT-001",
                    category="URL_STRUCTURE",
                    severity="LOW",
                    confidence="MEDIUM",
                    title="Nested URL / Redirector Parameter Detected",
                    explanation=(
                        "URL contains nested secondary URLs in query parameters, "
                        "indicating a potential open redirector or click tracker."
                    ),
                    limitations=(
                        "Tracking and redirect parameters are common in legitimate marketing."
                    ),
                    evidence=[{"nested_urls_found": ", ".join(parsed.nested_urls[:3])}],
                    defanged_url=defanged,
                    source_location=loc,
                )
            )

        # Domain-specific findings
        if domain_intel and not domain_intel.is_ip_literal:
            # 8. Punycode / IDN Hostname Indicator
            if domain_intel.is_punycode or domain_intel.is_idn:
                findings.append(
                    URLFinding(
                        finding_id="URL-IDN-001",
                        category="DOMAIN_INTELLIGENCE",
                        severity="INFO",
                        confidence="HIGH",
                        title="Internationalized Domain Name (IDN/Punycode)",
                        explanation=(
                            f"Hostname contains IDN characters or Punycode encoding "
                            f"(Punycode: '{domain_intel.ascii_punycode}', "
                            f"Unicode: '{domain_intel.unicode_domain}')."
                        ),
                        limitations=(
                            "IDNs are widely used internationally and are not inherently malicious."
                        ),
                        evidence=[
                            {
                                "ascii_punycode": domain_intel.ascii_punycode or "",
                                "unicode_domain": domain_intel.unicode_domain or "",
                            }
                        ],
                        defanged_url=defanged,
                        source_location=loc,
                    )
                )

            # 9. Mixed-Script Unicode Hostname
            if domain_intel.is_mixed_script:
                findings.append(
                    URLFinding(
                        finding_id="URL-IDN-002",
                        category="DOMAIN_INTELLIGENCE",
                        severity="HIGH",
                        confidence="HIGH",
                        title="Mixed-Script Unicode Hostname",
                        explanation=(
                            f"Hostname mixes characters across distinct Unicode scripts: "
                            f"{', '.join(domain_intel.scripts_detected)}. Mixed-script domains are "
                            f"frequently employed in homoglyph spoofing."
                        ),
                        limitations="Rare multilingual trademarks may legitimately mix scripts.",
                        evidence=[
                            {"scripts": ", ".join(domain_intel.scripts_detected)},
                            {"unicode_domain": domain_intel.unicode_domain or ""},
                        ],
                        defanged_url=defanged,
                        source_location=loc,
                    )
                )

            # 10. Homoglyphs Detected
            if domain_intel.has_confusables:
                findings.append(
                    URLFinding(
                        finding_id="URL-HOMOGLYPH-001",
                        category="DOMAIN_INTELLIGENCE",
                        severity="HIGH",
                        confidence="HIGH",
                        title="Confusable Homoglyph Characters in Hostname",
                        explanation=(
                            f"Hostname contains {len(domain_intel.confusable_details)} confusable "
                            f"characters that visually mimic standard Latin letters."
                        ),
                        limitations=("Visual similarity evaluated against confusable tables."),
                        evidence=[
                            {
                                "confusables": ", ".join(
                                    f"{c['char']} ({c['code_point']} -> {c['confusable_with']})"
                                    for c in domain_intel.confusable_details[:4]
                                )
                            }
                        ],
                        defanged_url=defanged,
                        source_location=loc,
                    )
                )

            # 11. Excessive Subdomain Depth
            if domain_intel.has_excessive_subdomains:
                findings.append(
                    URLFinding(
                        finding_id="URL-STRUCT-001",
                        category="DOMAIN_INTELLIGENCE",
                        severity="LOW",
                        confidence="MEDIUM",
                        title="Excessive Subdomain Label Depth",
                        explanation=(
                            f"Hostname contains {domain_intel.label_count} labels, exceeding "
                            f"the standard threshold of {self.config.max_subdomain_labels}."
                        ),
                        limitations=(
                            "CDNs and cloud services may legitimately use deep subdomain chains."
                        ),
                        evidence=[{"label_count": str(domain_intel.label_count)}],
                        defanged_url=defanged,
                        source_location=loc,
                    )
                )

            # 12. Suspicious TLD
            if domain_intel.is_suspicious_tld and domain_intel.suffix:
                findings.append(
                    URLFinding(
                        finding_id="URL-TLD-001",
                        category="DOMAIN_INTELLIGENCE",
                        severity="LOW",
                        confidence="MEDIUM",
                        title="Suspicious Top-Level Domain (TLD)",
                        explanation=(
                            f"Domain uses TLD '.{domain_intel.suffix}' which is flagged "
                            f"in configuration due to elevated abuse rates."
                        ),
                        limitations=(
                            "TLD membership is a weak indicator and does not imply "
                            "malicious intent on its own."
                        ),
                        evidence=[{"tld": f".{domain_intel.suffix}"}],
                        defanged_url=defanged,
                        source_location=loc,
                    )
                )

            # Lookalike matches for this domain
            for lk in self.lookalike_detector.evaluate(domain_intel):
                if not lk.is_impersonation_suspect:
                    continue

                if lk.match_type == "deceptive_subdomain":
                    findings.append(
                        URLFinding(
                            finding_id="URL-LOOKALIKE-002",
                            category="LOOKALIKE_IMPERSONATION",
                            severity="HIGH",
                            confidence="HIGH",
                            title="Deceptive Subdomain Brand Embedding",
                            explanation=lk.explanation,
                            limitations=(
                                "Evaluates brand name placement in subdomains under an "
                                "unrelated registrable domain."
                            ),
                            evidence=[
                                {
                                    "brand": lk.matched_brand,
                                    "subdomain": lk.candidate_label,
                                    "registrable_domain": domain_intel.registrable_domain or "",
                                }
                            ],
                            defanged_url=defanged,
                            source_location=loc,
                        )
                    )
                elif lk.match_type == "homoglyph_confusable":
                    findings.append(
                        URLFinding(
                            finding_id="URL-LOOKALIKE-003",
                            category="LOOKALIKE_IMPERSONATION",
                            severity="CRITICAL",
                            confidence="HIGH",
                            title="Homoglyph Brand Impersonation",
                            explanation=lk.explanation,
                            limitations=(
                                "Visual homoglyph resolution matching a watched brand domain."
                            ),
                            evidence=[
                                {
                                    "brand": lk.matched_brand,
                                    "label": lk.candidate_label,
                                    "unicode_domain": domain_intel.unicode_domain or "",
                                }
                            ],
                            defanged_url=defanged,
                            source_location=loc,
                        )
                    )
                elif lk.match_type in ("combosquatting", "ascii_lookalike_combosquatting"):
                    findings.append(
                        URLFinding(
                            finding_id="URL-LOOKALIKE-004",
                            category="LOOKALIKE_IMPERSONATION",
                            severity="HIGH",
                            confidence="HIGH",
                            title="Combosquatting Brand Impersonation Domain",
                            explanation=lk.explanation,
                            limitations=(
                                "Brand combined with keywords or hyphens in registrable domain; "
                                "verify if domain belongs to authorized corporate affiliate."
                            ),
                            evidence=[
                                {
                                    "brand": lk.matched_brand,
                                    "candidate_label": lk.candidate_label,
                                    "target_domain": lk.target_domain,
                                    "match_type": lk.match_type,
                                }
                            ],
                            defanged_url=defanged,
                            source_location=loc,
                        )
                    )
                else:
                    findings.append(
                        URLFinding(
                            finding_id="URL-LOOKALIKE-001",
                            category="LOOKALIKE_IMPERSONATION",
                            severity="HIGH",
                            confidence="HIGH",
                            title="Typosquatting Lookalike Domain",
                            explanation=lk.explanation,
                            limitations=(
                                "Damerau-Levenshtein distance match; coincidence or "
                                "unrelated entities possible."
                            ),
                            evidence=[
                                {
                                    "brand": lk.matched_brand,
                                    "candidate_label": lk.candidate_label,
                                    "distance": str(lk.similarity_distance),
                                    "match_type": lk.match_type,
                                }
                            ],
                            defanged_url=defanged,
                            source_location=loc,
                        )
                    )

        # 13. Anchor text URL vs Href Destination Mismatch
        if extracted.anchor_text and extracted.source_location == "html_anchor_href":
            anchor_text = extracted.anchor_text.strip()
            # If anchor text looks like a URL or domain
            if re.match(r"^(?:https?://)?[a-zA-Z0-9][-a-zA-Z0-9.]+\.[a-zA-Z]{2,}", anchor_text):
                anchor_url = anchor_text if "://" in anchor_text else "http://" + anchor_text
                try:
                    anchor_parsed = urllib.parse.urlsplit(anchor_url)
                    anchor_host = (anchor_parsed.hostname or "").lower()
                    dest_host = (parsed.hostname or "").lower()
                    if anchor_host and dest_host and anchor_host != dest_host:
                        findings.append(
                            URLFinding(
                                finding_id="URL-MISMATCH-001",
                                category="DISPLAY_MISMATCH",
                                severity="HIGH",
                                confidence="HIGH",
                                title="Anchor Display Text vs Destination URL Mismatch",
                                explanation=(
                                    f"HTML anchor text displays domain '{anchor_host}', "
                                    f"but the link destination routes to '{dest_host}'."
                                ),
                                limitations=(
                                    "SSO or redirect gateways sometimes link differing domains."
                                ),
                                evidence=[
                                    {
                                        "displayed_host": anchor_host,
                                        "actual_destination_host": dest_host,
                                    }
                                ],
                                defanged_url=defanged,
                                source_location=loc,
                            )
                        )
                except (ValueError, KeyError):
                    pass

        # 13b. Branded Call-to-Action (CTA) Destination Mismatch
        if extracted.anchor_text and extracted.source_location == "html_anchor_href":
            anchor_text = extracted.anchor_text.strip()
            anchor_lower = anchor_text.lower()
            dest_host = (parsed.hostname or "").lower()

            is_unsub = (
                getattr(extracted, "context_type", "") == "unsubscribe"
                or extracted.source_location.startswith("header:list-unsubscribe")
                or any(
                    u in anchor_lower
                    for u in (
                        "unsubscribe",
                        "opt out",
                        "opt-out",
                        "email preferences",
                        "manage preferences",
                        "abmelden",
                        "désabonner",
                    )
                )
            )
            if not is_unsub and dest_host:
                cta_action_keywords = (
                    "token",
                    "digital token",
                    "update",
                    "verify",
                    "verification",
                    "security",
                    "suspend",
                    "suspended",
                    "login",
                    "log in",
                    "sign in",
                    "confirm",
                    "account",
                    "reactivate",
                    "unlock",
                    "restore",
                    "review",
                    "password",
                    "alert",
                    "validate",
                    "validation",
                    "immediate action",
                )
                has_action_kw = any(
                    re.search(rf"\b{re.escape(kw)}\b", anchor_lower) for kw in cta_action_keywords
                )

                for brand in self.config.target_brands:
                    brand_lower = brand.lower()
                    if re.search(rf"\b{re.escape(brand_lower)}\b", anchor_lower):
                        legit_domains = self.config.brand_legitimate_domains.get(
                            brand_lower, (f"{brand_lower}.com",)
                        )
                        is_dest_legit = any(
                            dest_host == d or dest_host.endswith(f".{d}") for d in legit_domains
                        )
                        if not is_dest_legit:
                            findings.append(
                                URLFinding(
                                    finding_id="URL-CTA-001",
                                    category="CONTEXTUAL_MISMATCH",
                                    severity="HIGH" if has_action_kw else "MEDIUM",
                                    confidence="HIGH",
                                    title=(
                                        f"Branded Call-to-Action ('{brand.upper()}') "
                                        "Routes to Unrelated Destination"
                                    ),
                                    explanation=(
                                        f"Anchor text '{anchor_text}' references brand "
                                        f"'{brand.upper()}'"
                                        + (
                                            " with sensitive account actions"
                                            if has_action_kw
                                            else ""
                                        )
                                        + f", but routes to destination host '{dest_host}' "
                                        f"which is not a recognized domain for {brand.upper()}."
                                    ),
                                    limitations=(
                                        "Some third-party platforms legitimately host marketing, "
                                        "training, or notification services. Verify whether this "
                                        "destination is an authorized vendor for account-level "
                                        "actions."
                                    ),
                                    evidence=[
                                        {
                                            "anchor_text": anchor_text,
                                            "claimed_brand": brand,
                                            "destination_host": dest_host,
                                            "has_action_keywords": has_action_kw,
                                        }
                                    ],
                                    defanged_url=defanged,
                                    source_location=loc,
                                )
                            )
                            break

        # 14. Unencrypted Cleartext HTTP Credential/Login Transmission Path
        path_lower = (parsed.path or "").lower()
        query_lower = (parsed.query or "").lower()
        cred_keywords = (
            "/login",
            "/signin",
            "/auth",
            "/verify",
            "/account",
            "/password",
            "/credential",
            "/banking",
            "/security",
            "/update",
            "/session",
            "login.php",
            "signin.php",
            "auth.php",
            "verify.php",
        )
        has_cred_path = any(kw in path_lower for kw in cred_keywords) or any(
            f"action={kw}" in query_lower or f"dest={kw}" in query_lower
            for kw in ("login", "signin", "auth", "verify", "password")
        )
        if parsed.scheme == "http" and has_cred_path:
            findings.append(
                URLFinding(
                    finding_id="URL-CRED-PATH-001",
                    category="CREDENTIAL_RISK",
                    severity="HIGH",
                    confidence="HIGH",
                    title="Unencrypted Cleartext HTTP Credential/Login Path",
                    explanation=(
                        f"URL routes sensitive credential/authentication keywords over unencrypted "
                        f"cleartext HTTP (path: '{parsed.path}'). Modern legitimate authentication "
                        "strictly requires TLS/HTTPS."
                    ),
                    limitations="Evaluated purely on static URL structure and path keywords.",
                    evidence=[
                        {
                            "scheme": parsed.scheme,
                            "path": parsed.path,
                            "query": parsed.query,
                            "destination_host": parsed.hostname,
                        }
                    ],
                    defanged_url=defanged,
                    source_location=loc,
                )
            )

        return findings
