"""
Deterministic header forensic investigation rules.

Produces structured observations (HeaderFinding) evaluating identity misalignments,
transit hop anomalies, untrusted authentication gateways, and malformed structures.
Each finding explicitly includes confidence, explanation, and forensic limitations.
"""

import re
from typing import List, Optional

from phishlens.core.models import (
    AuthenticationHeaderAnalysis,
    HeaderEvidence,
    HeaderFinding,
    RouteAnalysis,
    SenderIdentityAnalysis,
    is_reserved_test_domain,
)
from phishlens.detectors.domain_intelligence import DomainIntelligenceEngine
from phishlens.detectors.lookalike_detector import LookalikeDetector


class HeaderForensicsRulesEngine:
    """
    Deterministic rule evaluator for email headers.

    Guarantees:
    - Never issues a confirmed 'malicious' verdict based on a single weak indicator.
    - Keeps severity and confidence strictly separated.
    - Always documents investigative limitations alongside findings.
    """

    def __init__(
        self,
        lookalike_detector: Optional[LookalikeDetector] = None,
        domain_engine: Optional[DomainIntelligenceEngine] = None,
    ):
        self.lookalike_detector = lookalike_detector or LookalikeDetector()
        self.domain_engine = domain_engine or DomainIntelligenceEngine()

    def evaluate(
        self,
        route: RouteAnalysis,
        identity: SenderIdentityAnalysis,
        auth_headers: List[AuthenticationHeaderAnalysis],
    ) -> List[HeaderFinding]:
        """Run all deterministic header forensic rules and return structured findings."""
        findings: List[HeaderFinding] = []

        # 1. Identity Rules
        findings.extend(self._evaluate_identity_rules(identity))

        # 2. Routing Rules
        findings.extend(self._evaluate_routing_rules(route))

        # 3. Authentication Header Rules
        findings.extend(self._evaluate_auth_rules(auth_headers))

        return findings

    def _evaluate_identity_rules(self, identity: SenderIdentityAnalysis) -> List[HeaderFinding]:
        """Evaluate identity domain alignment and address formatting."""
        findings: List[HeaderFinding] = []

        # Sender Domain Brand Impersonation (Lookalike / Combosquatting / Typosquatting)
        for addr in identity.from_addresses:
            if addr.domain:
                d_intel = self.domain_engine.analyze(addr.domain)
                lk_matches = self.lookalike_detector.evaluate(d_intel)
                for lk in lk_matches:
                    if lk.is_impersonation_suspect:
                        is_reserved = is_reserved_test_domain(addr.domain)
                        title = (
                            f"Sender Domain Resembles Brand '{lk.matched_brand}' "
                            "(Reserved Test Domain)"
                            if is_reserved
                            else f"Sender Domain Impersonates Brand '{lk.matched_brand}'"
                        )
                        explanation = (
                            f"The author From address '{addr.address}' uses domain '{addr.domain}' "
                            f"(an RFC 2606 reserved test domain) which lexically resembles "
                            f"protected brand '{lk.matched_brand}' ({lk.explanation}). "
                            "Reserved test domains cannot be registered or delegated on public DNS."
                            if is_reserved
                            else (
                                f"The author From address '{addr.address}' uses "
                                f"domain '{addr.domain}' which lexically resembles protected "
                                f"brand '{lk.matched_brand}' ({lk.explanation}). "
                                "Static lexical resemblance indicates a suspected lookalike, "
                                "not proven cryptographic or organizational impersonation."
                            )
                        )
                        limitations = (
                            "Domain is an RFC 2606 / RFC 6761 special-use reserved test domain; "
                            "independent DNS publication records cannot be verified on "
                            "public nameservers."
                            if is_reserved
                            else (
                                "Brand matching relies on a predefined watchlist and "
                                "lexical lookalike heuristics. Static similarity does not "
                                "establish malicious intent; legitimate regional affiliates or "
                                "authorized partners must be independently verified."
                            )
                        )
                        findings.append(
                            HeaderFinding(
                                finding_id="HDR-BRAND-001",
                                category="IDENTITY",
                                severity="HIGH",
                                confidence="HIGH",
                                title=title,
                                explanation=explanation,
                                limitations=limitations,
                                evidence=[
                                    HeaderEvidence("From", addr.address),
                                    HeaderEvidence("From (domain)", addr.domain),
                                    HeaderEvidence("Impersonated-Brand", lk.matched_brand),
                                    HeaderEvidence("Match-Type", lk.match_type),
                                ],
                            )
                        )

        # Display Name Brand Claim vs Domain
        for addr in identity.from_addresses:
            if addr.display_name and addr.domain:
                disp_lower = addr.display_name.lower()
                domain_lower = addr.domain.lower()
                matched_brands: List[str] = []
                for brand in self.lookalike_detector.config.target_brands:
                    brand_lower = brand.lower()
                    pattern = rf"\b{re.escape(brand_lower)}\b"
                    if re.search(pattern, disp_lower):
                        matched_brands.append(brand)

                if matched_brands:
                    d_intel = self.domain_engine.analyze(addr.domain)
                    matches = self.lookalike_detector.evaluate(d_intel)
                    unrelated_brands: List[str] = []
                    lookalike_brands: List[str] = []

                    for brand in matched_brands:
                        brand_lower = brand.lower()
                        is_brand_legit = any(
                            m.matched_brand == brand and m.match_type == "exact_brand_domain"
                            for m in matches
                        )
                        is_brand_lookalike = any(
                            m.matched_brand == brand and m.is_impersonation_suspect for m in matches
                        )
                        if not is_brand_legit:
                            if is_brand_lookalike:
                                lookalike_brands.append(brand)
                            elif brand_lower not in domain_lower:
                                unrelated_brands.append(brand)

                    is_reserved = is_reserved_test_domain(addr.domain)
                    if lookalike_brands:
                        identity.is_display_name_spoofed = True
                        brand_str = "/".join(b.upper() for b in lookalike_brands)
                        title = (
                            f"Display Name Claims Brand '{brand_str}' with Lookalike Sender Domain"
                        )
                        explanation = (
                            f"The From display name '{addr.display_name}' explicitly claims "
                            f"brand '{brand_str}', while the sender domain '{addr.domain}' "
                            "is a lookalike domain lacking confirmed brand authorization."
                            + (
                                " (Sender domain is an RFC reserved test domain.)"
                                if is_reserved
                                else ""
                            )
                        )
                        findings.append(
                            HeaderFinding(
                                finding_id="HDR-BRAND-002",
                                category="IDENTITY",
                                severity="HIGH",
                                confidence="HIGH",
                                title=title,
                                explanation=explanation,
                                limitations=(
                                    "Some third-party agencies legitimately send mail on "
                                    "behalf of clients. Confirm SPF/DKIM delegation or vendor "
                                    "authorization."
                                ),
                                evidence=[
                                    HeaderEvidence("From (display)", addr.display_name),
                                    HeaderEvidence("From (domain)", addr.domain),
                                    HeaderEvidence("Claimed-Brand", brand_str),
                                ],
                            )
                        )
                    elif unrelated_brands:
                        identity.is_display_name_spoofed = True
                        brand_str = "/".join(b.upper() for b in unrelated_brands)
                        title = f"Display Name Claims Brand '{brand_str}' on Unrelated Domain"
                        explanation = (
                            f"The From display name '{addr.display_name}' explicitly claims "
                            f"brand '{brand_str}', but the actual transmitting domain "
                            f"'{addr.domain}' has no observed relationship to that brand."
                            + (
                                " (Sender domain is an RFC reserved test domain.)"
                                if is_reserved
                                else ""
                            )
                        )
                        findings.append(
                            HeaderFinding(
                                finding_id="HDR-BRAND-002",
                                category="IDENTITY",
                                severity="HIGH",
                                confidence="HIGH",
                                title=title,
                                explanation=explanation,
                                limitations=(
                                    "Some third-party agencies legitimately send mail on "
                                    "behalf of clients. Confirm SPF/DKIM delegation or vendor "
                                    "authorization."
                                ),
                                evidence=[
                                    HeaderEvidence("From (display)", addr.display_name),
                                    HeaderEvidence("From (domain)", addr.domain),
                                    HeaderEvidence("Claimed-Brand", brand_str),
                                ],
                            )
                        )

        # Missing From header
        if not identity.from_addresses:
            findings.append(
                HeaderFinding(
                    finding_id="HDR-ID-001",
                    category="IDENTITY",
                    severity="HIGH",
                    confidence="HIGH",
                    title="Missing Mandatory 'From' Header",
                    explanation=(
                        "The message lacks a valid RFC 5322 'From' header, which is mandatory "
                        "for all Internet email messages."
                    ),
                    limitations=(
                        "Some administrative notices or bounce messages generated by non-compliant "
                        "agents omit From, but this is highly abnormal for regular correspondence."
                    ),
                    evidence=[],
                )
            )

        # Reply-To domain mismatch
        has_reply_to_mismatch = (
            identity.is_from_reply_to_mismatch
            and identity.from_addresses
            and identity.reply_to_addresses
        )
        if has_reply_to_mismatch:
            from_addr = identity.from_addresses[0]
            reply_addr = identity.reply_to_addresses[0]
            if identity.is_mailing_list:
                findings.append(
                    HeaderFinding(
                        finding_id="HDR-ID-002",
                        category="IDENTITY",
                        severity="LOW",
                        confidence="MEDIUM",
                        title="Reply-To Domain Differs from From Domain (Mailing List Detected)",
                        explanation=(
                            f"Reply-To address ({reply_addr.address}) belongs to domain "
                            f"'{reply_addr.domain}', which differs from the From domain "
                            f"'{from_addr.domain}'. Mailing list indicators were detected; "
                            "external Reply-To routing is expected for lists and newsletters."
                        ),
                        limitations=(
                            "Legitimate mailing lists, newsletters, CRM platforms, "
                            "and ticketing systems routinely configure external Reply-To "
                            "addresses. Mailing list headers mitigate suspicious intent."
                        ),
                        evidence=[
                            HeaderEvidence("From", from_addr.address),
                            HeaderEvidence("Reply-To", reply_addr.address),
                            HeaderEvidence("Mailing-List", "true"),
                        ],
                    )
                )
            else:
                findings.append(
                    HeaderFinding(
                        finding_id="HDR-ID-002",
                        category="IDENTITY",
                        severity="MEDIUM",
                        confidence="HIGH",
                        title="Reply-To Domain Differs from From Domain",
                        explanation=(
                            f"Reply-To address ({reply_addr.address}) belongs to domain "
                            f"'{reply_addr.domain}', which differs from the From domain "
                            f"'{from_addr.domain}'. When a victim replies, correspondence will "
                            "be diverted to a separate destination."
                        ),
                        limitations=(
                            "Legitimate mailing lists, CRM platforms (e.g., Salesforce, Zendesk), "
                            "and ticketing systems routinely configure external Reply-To "
                            "addresses. This finding alone does not confirm malicious intent."
                        ),
                        evidence=[
                            HeaderEvidence("From", from_addr.address),
                            HeaderEvidence("Reply-To", reply_addr.address),
                        ],
                    )
                )

        # Sender domain mismatch
        if identity.is_from_sender_mismatch and identity.from_addresses and identity.sender_address:
            from_addr = identity.from_addresses[0]
            sender_addr = identity.sender_address
            findings.append(
                HeaderFinding(
                    finding_id="HDR-ID-003",
                    category="IDENTITY",
                    severity="LOW",
                    confidence="HIGH",
                    title="Sender Header Differs from From Header",
                    explanation=(
                        f"The RFC 5322 Sender header ({sender_addr.address}) designates a domain "
                        f"'{sender_addr.domain}' differing from the author From domain "
                        f"'{from_addr.domain}'."
                    ),
                    limitations=(
                        "Third-party mailers (e.g. Mailchimp, SendGrid) and executive assistants "
                        "properly use Sender to indicate delegated transmission under RFC 5322."
                    ),
                    evidence=[
                        HeaderEvidence("From", from_addr.address),
                        HeaderEvidence("Sender", sender_addr.address),
                    ],
                )
            )

        # Return-Path domain mismatch
        if (
            identity.is_from_return_path_mismatch
            and identity.from_addresses
            and identity.return_path_address
        ):
            from_addr = identity.from_addresses[0]
            rp_addr = identity.return_path_address
            rp_severity = "INFO" if identity.is_mailing_list else "LOW"
            rp_evidence = [
                HeaderEvidence("From", from_addr.address),
                HeaderEvidence("Return-Path", rp_addr.address),
            ]
            if identity.is_mailing_list:
                rp_evidence.append(HeaderEvidence("Mailing-List", "true"))
            findings.append(
                HeaderFinding(
                    finding_id="HDR-ID-004",
                    category="IDENTITY",
                    severity=rp_severity,
                    confidence="HIGH",
                    title="Return-Path Envelope Domain Differs from From Header",
                    explanation=(
                        f"The SMTP envelope Return-Path domain '{rp_addr.domain}' differs from "
                        f"the visible From domain '{from_addr.domain}'."
                        + (
                            " (Mailing list infrastructure detected; bounce redirection standard.)"
                            if identity.is_mailing_list
                            else ""
                        )
                    ),
                    limitations=(
                        "Envelope return-paths commonly point to bounce-handling domains operated "
                        "by third-party infrastructure. However, this causes DMARC SPF alignment "
                        "to fail unless DKIM signature alignment succeeds."
                    ),
                    evidence=rp_evidence,
                )
            )

        # Display name spoofing (embedded email differs from mailbox)
        if identity.is_display_name_spoofed and identity.from_addresses:
            from_addr = identity.from_addresses[0]
            if from_addr.display_name and "@" in from_addr.display_name:
                findings.append(
                    HeaderFinding(
                        finding_id="HDR-ID-005",
                        category="IDENTITY",
                        severity="HIGH",
                        confidence="HIGH",
                        title="Display Name Embedded Address Discrepancy",
                        explanation=(
                            f"The visible From display name '{from_addr.display_name}' contains "
                            "an embedded email address that does not match the actual transmitting "
                            f"mailbox '{from_addr.address}'. This is a frequent tactic to deceive "
                            "users on mobile email clients."
                        ),
                        limitations=(
                            "Some legacy web portals generate auto-forwarded messages with "
                            "original senders in the display text. Verify message context before "
                            "escalation."
                        ),
                        evidence=[
                            HeaderEvidence("From (raw)", from_addr.raw),
                            HeaderEvidence("From (address)", from_addr.address),
                        ],
                    )
                )

        # Reply-To mailbox diversion in spoofed message
        if (
            identity.from_addresses
            and identity.reply_to_addresses
            and identity.is_display_name_spoofed
        ):
            from_addr = identity.from_addresses[0]
            reply_addr = identity.reply_to_addresses[0]
            if from_addr.address.lower() != reply_addr.address.lower():
                findings.append(
                    HeaderFinding(
                        finding_id="HDR-ID-007",
                        category="IDENTITY",
                        severity="HIGH",
                        confidence="HIGH",
                        title="Reply-To Diverted in Display-Spoofed Message",
                        explanation=(
                            f"Display name masquerades as a protected brand or authority, and "
                            f"Reply-To ({reply_addr.address}) diverts correspondence to a "
                            f"different mailbox than From ({from_addr.address})."
                        ),
                        limitations="Static address comparison across From and Reply-To.",
                        evidence=[
                            HeaderEvidence("From", from_addr.address),
                            HeaderEvidence("Reply-To", reply_addr.address),
                        ],
                    )
                )

        # Multiple From mailboxes
        if identity.has_multiple_from:
            findings.append(
                HeaderFinding(
                    finding_id="HDR-ID-006",
                    category="IDENTITY",
                    severity="MEDIUM",
                    confidence="HIGH",
                    title="Multiple From Mailboxes Specified",
                    explanation=(
                        f"The email contains {len(identity.from_addresses)} From addresses. "
                        "RFC 5322 requires a Sender header when multiple mailboxes are listed."
                    ),
                    limitations=(
                        "Rarely used legitimately; occasionally seen in legacy groupware."
                    ),
                    evidence=[HeaderEvidence("From", a.address) for a in identity.from_addresses],
                )
            )

        return findings

    def _evaluate_routing_rules(self, route: RouteAnalysis) -> List[HeaderFinding]:
        """Evaluate Received transit hops for timing and topological anomalies."""
        findings: List[HeaderFinding] = []

        # Negative transit delay
        if route.has_timestamp_anomalies:
            anomaly_hops = [h for h in route.hops_chronological if h.is_timestamp_anomaly]
            for hop in anomaly_hops:
                if hop.delay_seconds is not None and hop.delay_seconds < -60.0:
                    sev = "MEDIUM" if hop.delay_seconds < -1800.0 else "LOW"
                    findings.append(
                        HeaderFinding(
                            finding_id="HDR-ROUTE-001",
                            category="ROUTING",
                            severity=sev,
                            confidence="MEDIUM",
                            title="Negative Inter-Hop Transit Latency",
                            explanation=(
                                f"Hop {hop.hop_index_chronological} recorded a timestamp earlier "
                                f"than the preceding hop by {abs(hop.delay_seconds):.1f} seconds. "
                                "This indicates either MTA clock drift or synthetic/forged "
                                "Received header injection."
                            ),
                            limitations=(
                                "NTP desynchronization across independent mail relays can cause "
                                "apparent negative latency. Cannot conclusively prove forgery "
                                "without cryptographic logs."
                            ),
                            evidence=[
                                HeaderEvidence(
                                    f"Received[chrono={hop.hop_index_chronological}]",
                                    hop.raw_header,
                                    position=hop.hop_index_physical,
                                )
                            ],
                        )
                    )

        # Missing timestamps in hops
        if route.has_missing_timestamps:
            missing_hops = [h for h in route.hops_physical if h.timestamp_parsed is None]
            for hop in missing_hops:
                findings.append(
                    HeaderFinding(
                        finding_id="HDR-ROUTE-002",
                        category="ROUTING",
                        severity="LOW",
                        confidence="HIGH",
                        title="Received Hop Missing Valid RFC 5322 Timestamp",
                        explanation=(
                            f"Hop at physical position {hop.hop_index_physical} does not contain "
                            "a parseable RFC 5322 timestamp token."
                        ),
                        limitations=(
                            "Some internal submission agents or custom relay scripts omit "
                            "standard date tokens."
                        ),
                        evidence=[
                            HeaderEvidence(
                                f"Received[{hop.hop_index_physical}]",
                                hop.raw_header,
                                position=hop.hop_index_physical,
                            )
                        ],
                    )
                )

        return findings

    def _evaluate_auth_rules(
        self, auth_headers: List[AuthenticationHeaderAnalysis]
    ) -> List[HeaderFinding]:
        """Evaluate upstream Authentication-Results headers and gateway trust."""
        findings: List[HeaderFinding] = []

        for ah in auth_headers:
            if ah.is_malformed:
                findings.append(
                    HeaderFinding(
                        finding_id="HDR-AUTH-001",
                        category="AUTHENTICATION",
                        severity="LOW",
                        confidence="HIGH",
                        title="Malformed Authentication-Results Header",
                        explanation=(
                            f"Authentication-Results header at index {ah.header_index} violates "
                            "RFC 8601 syntax (missing authserv-id or semicolon delimiter)."
                        ),
                        limitations=(
                            "Non-standard MTAs occasionally generate poorly formatted headers."
                        ),
                        evidence=[
                            HeaderEvidence(
                                "Authentication-Results",
                                ah.raw_header,
                                position=ah.header_index,
                                context=ah.authserv_id,
                            )
                        ],
                    )
                )

            # Untrusted gateway
            if not ah.is_trusted_gateway and not ah.is_malformed:
                if ah.authserv_id:
                    explanation_str = (
                        f"Header claims authentication results from authserv-id "
                        f"'{ah.authserv_id}', which is NOT in the configured trusted gateway "
                        "allowlist. An adversary who controls an originating mail server can "
                        "trivially forge upstream pass verdicts."
                    )
                else:
                    explanation_str = (
                        "Authentication-Results header lacks a valid authserv-id "
                        "(gateway identity). Upstream authentication claims cannot be "
                        "attributed to a verified perimeter gateway."
                    )
                findings.append(
                    HeaderFinding(
                        finding_id="HDR-AUTH-002",
                        category="AUTHENTICATION",
                        severity="LOW",
                        confidence="HIGH",
                        title="Untrusted Authentication-Results Gateway",
                        explanation=explanation_str,
                        limitations=(
                            "If this gateway is indeed your organization's legitimate border MX, "
                            "add its authserv-id to the PhishLens trusted_gateways configuration."
                        ),
                        evidence=[
                            HeaderEvidence(
                                "Authentication-Results",
                                ah.raw_header,
                                position=ah.header_index,
                                context=ah.authserv_id,
                            )
                        ],
                    )
                )

            # Reported failures
            for res in ah.results:
                if res.verdict in ("fail", "hardfail", "permerror"):
                    proto_upper = res.protocol.upper()
                    if proto_upper == "SPF":
                        fid = "HDR-AUTH-003"
                    elif proto_upper == "DKIM":
                        fid = "HDR-AUTH-004"
                    elif proto_upper == "DMARC":
                        fid = "HDR-AUTH-005"
                    elif proto_upper == "ARC":
                        fid = "HDR-AUTH-006"
                    else:
                        fid = f"HDR-AUTH-003-{proto_upper}"

                    gw_label = ah.authserv_id or "unspecified"
                    findings.append(
                        HeaderFinding(
                            finding_id=fid,
                            category="AUTHENTICATION",
                            severity="MEDIUM" if ah.is_trusted_gateway else "LOW",
                            confidence="HIGH" if ah.is_trusted_gateway else "LOW",
                            title=f"Reported {proto_upper} Failure ({res.verdict})",
                            explanation=(
                                f"Upstream gateway '{gw_label}' recorded a {proto_upper} "
                                f"verdict of '{res.verdict}' (identity: {res.identity or 'N/A'})."
                            ),
                            limitations=(
                                "This is reported telemetry from upstream, not independently "
                                "verified by PhishLens. Verification will occur in Milestone M3."
                            ),
                            evidence=[
                                HeaderEvidence(
                                    "Authentication-Results",
                                    ah.raw_header,
                                    position=ah.header_index,
                                )
                            ],
                        )
                    )

        return findings
