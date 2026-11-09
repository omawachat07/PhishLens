"""
Versioned email authentication rules engine.

Generates structured forensic findings (HeaderFinding) evaluating SPF, DKIM, DMARC,
and ARC outcomes, strictly separating technical results, severity, confidence,
and investigative limitations.
"""

from typing import List, Optional

from phishlens.core.models import (
    ARCResult,
    DKIMResult,
    DMARCResult,
    HeaderEvidence,
    HeaderFinding,
    SPFResult,
    is_reserved_test_domain,
)


class AuthenticationRulesEngine:
    """
    Evaluates authentication results against versioned forensic rules.
    """

    def evaluate(
        self,
        spf: Optional[SPFResult] = None,
        dkim_sigs: Optional[List[DKIMResult]] = None,
        dmarc: Optional[DMARCResult] = None,
        arc: Optional[ARCResult] = None,
    ) -> List[HeaderFinding]:
        """Generate findings for all authentication outcomes."""
        findings: List[HeaderFinding] = []

        # 1. SPF Rules
        if spf is not None:
            findings.extend(self._evaluate_spf(spf))

        # 2. DKIM Rules
        if dkim_sigs is not None:
            findings.extend(self._evaluate_dkim(dkim_sigs))

        # 3. DMARC Rules
        if dmarc is not None:
            findings.extend(self._evaluate_dmarc(dmarc))

        # 4. ARC Rules
        if arc is not None:
            findings.extend(self._evaluate_arc(arc))

        return findings

    def _evaluate_spf(self, spf: SPFResult) -> List[HeaderFinding]:
        findings: List[HeaderFinding] = []

        if spf.status == "pass":
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-SPF-001",
                    category="AUTHENTICATION",
                    severity="INFO",
                    confidence="HIGH",
                    title="SPF Authentication Passed",
                    explanation=(
                        f"Connecting IP {spf.client_ip} is explicitly authorized to transmit "
                        f"mail on behalf of domain '{spf.relevant_domain}'."
                    ),
                    limitations=(
                        "SPF pass only validates the envelope sender (RFC 5321 MAIL FROM). "
                        "It does NOT guarantee that the visible From header is authentic unless "
                        "aligned under DMARC."
                    ),
                    evidence=[
                        HeaderEvidence("client_ip", spf.client_ip or "N/A"),
                        HeaderEvidence("envelope_sender", spf.sender or "N/A"),
                        HeaderEvidence("spf_record", spf.record or "N/A"),
                    ],
                )
            )
        elif spf.status == "fail":
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-SPF-002",
                    category="AUTHENTICATION",
                    severity="HIGH",
                    confidence="HIGH",
                    title="SPF Hard Fail (-all)",
                    explanation=(
                        f"Connecting IP {spf.client_ip} is explicitly forbidden from sending "
                        f"mail for domain '{spf.relevant_domain}' by its published SPF policy."
                    ),
                    limitations=(
                        "Legitimate automated forwarding (e.g., auto-forward to personal inbox) "
                        "breaks SPF because the forwarding MTA changes the connecting IP without "
                        "rewriting MAIL FROM. Verify ARC or DKIM before concluding spoofing."
                    ),
                    evidence=[
                        HeaderEvidence("client_ip", spf.client_ip or "N/A"),
                        HeaderEvidence("envelope_sender", spf.sender or "N/A"),
                        HeaderEvidence("spf_record", spf.record or "N/A"),
                    ],
                )
            )
        elif spf.status == "softfail":
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-SPF-003",
                    category="AUTHENTICATION",
                    severity="MEDIUM",
                    confidence="HIGH",
                    title="SPF SoftFail (~all)",
                    explanation=(
                        f"Domain '{spf.relevant_domain}' discourages IP {spf.client_ip} from "
                        "sending mail, but has not configured a strict hard fail policy."
                    ),
                    limitations=(
                        "Common during domain SPF transitions and third-party mail integrations."
                    ),
                    evidence=[
                        HeaderEvidence("client_ip", spf.client_ip or "N/A"),
                        HeaderEvidence("envelope_sender", spf.sender or "N/A"),
                    ],
                )
            )
        elif spf.status == "unavailable":
            is_reserved = (
                spf.verification_type == "reserved_test_domain"
                or is_reserved_test_domain(spf.relevant_domain)
            )
            title = (
                "Independent SPF Evaluation Not Applicable (Reserved Domain)"
                if is_reserved
                else "Independent SPF Evaluation Unavailable"
            )
            explanation = (
                f"Domain '{spf.relevant_domain}' is an RFC 2606/6761 reserved "
                "special-use test domain (.invalid/.test/.example). Live SPF policy "
                "publishing is not applicable in public DNS."
                if is_reserved
                else (
                    "Connecting SMTP client IP was not explicitly supplied by a trusted "
                    "perimeter gateway. PhishLens strictly refuses to invent connecting IPs."
                )
            )
            limitations = (
                "Reserved test domains cannot publish live public DNS records."
                if is_reserved
                else "SPF cannot be evaluated independently without a verified TCP connecting IP."
            )
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-SPF-004",
                    category="AUTHENTICATION",
                    severity="INFO",
                    confidence="HIGH",
                    title=title,
                    explanation=explanation,
                    limitations=limitations,
                    evidence=[HeaderEvidence("domain", spf.relevant_domain or "N/A")],
                )
            )
        elif spf.status == "permerror":
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-SPF-005",
                    category="AUTHENTICATION",
                    severity="MEDIUM",
                    confidence="HIGH",
                    title="SPF Permanent Error (PermError)",
                    explanation=(
                        "SPF record syntax error or lookup limit exceeded: "
                        f"{spf.error_or_limitation}"
                    ),
                    limitations=(
                        "Indicates DNS misconfiguration or exceeding the "
                        "10-lookup limit in RFC 7208."
                    ),
                    evidence=[HeaderEvidence("domain", spf.relevant_domain or "N/A")],
                )
            )
        elif spf.status == "temperror":
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-SPF-006",
                    category="AUTHENTICATION",
                    severity="LOW",
                    confidence="HIGH",
                    title="SPF Temporary DNS Error (TempError)",
                    explanation=(
                        f"Transient DNS failure or timeout resolving SPF: {spf.error_or_limitation}"
                    ),
                    limitations=(
                        "Transient network outage or DNS server timeout; retry analysis later."
                    ),
                    evidence=[HeaderEvidence("domain", spf.relevant_domain or "N/A")],
                )
            )
        elif spf.status == "none":
            if is_reserved_test_domain(spf.relevant_domain):
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-SPF-004",
                        category="AUTHENTICATION",
                        severity="INFO",
                        confidence="HIGH",
                        title="Independent SPF Evaluation Not Applicable (Reserved Domain)",
                        explanation=(
                            f"Domain '{spf.relevant_domain}' is an RFC 2606/6761 reserved "
                            "special-use test domain. Live SPF policy publishing is not applicable."
                        ),
                        limitations="Reserved test domains cannot publish live public DNS records.",
                        evidence=[HeaderEvidence("domain", spf.relevant_domain or "N/A")],
                    )
                )
            else:
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-SPF-007",
                        category="AUTHENTICATION",
                        severity="LOW",
                        confidence="HIGH",
                        title="No Published SPF Record",
                        explanation=(
                            f"Domain '{spf.relevant_domain}' has not published an RFC 7208 "
                            "SPF policy record ('v=spf1') in DNS."
                        ),
                        limitations=(
                            "Without an SPF record, receiving mail systems cannot verify whether "
                            "the connecting IP is authorized to send on behalf of this domain."
                        ),
                        evidence=[HeaderEvidence("domain", spf.relevant_domain or "N/A")],
                    )
                )

        return findings

    def _evaluate_dkim(self, dkim_sigs: List[DKIMResult]) -> List[HeaderFinding]:
        findings: List[HeaderFinding] = []

        if not dkim_sigs or (len(dkim_sigs) == 1 and dkim_sigs[0].status == "none"):
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-DKIM-001",
                    category="AUTHENTICATION",
                    severity="LOW",
                    confidence="HIGH",
                    title="No DKIM Signatures Present",
                    explanation="The message does not contain any DKIM-Signature headers.",
                    limitations=(
                        "Not all senders sign emails with DKIM, though lack of DKIM "
                        "weakens DMARC compliance."
                    ),
                    evidence=[],
                )
            )
            return findings

        for idx, sig in enumerate(dkim_sigs):
            sig_ctx = f"sig[{idx}] d={sig.relevant_domain} s={sig.selector}"
            if sig.status == "pass":
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DKIM-002",
                        category="AUTHENTICATION",
                        severity="INFO",
                        confidence="HIGH",
                        title=f"Valid DKIM Signature ({sig.relevant_domain})",
                        explanation=(
                            f"Cryptographic signature for domain '{sig.relevant_domain}' "
                            f"(selector '{sig.selector}') verified successfully. Body and "
                            "signed headers were not modified in transit."
                        ),
                        limitations=(
                            "A valid DKIM signature proves integrity and signing domain ownership, "
                            "but does not guarantee the sender's intentions are benign."
                        ),
                        evidence=[
                            HeaderEvidence("d", sig.relevant_domain or "", context=sig_ctx),
                            HeaderEvidence("s", sig.selector or "", context=sig_ctx),
                        ],
                    )
                )
            elif sig.status == "fail":
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DKIM-003",
                        category="AUTHENTICATION",
                        severity="HIGH",
                        confidence="HIGH",
                        title=f"DKIM Signature Verification Failed ({sig.relevant_domain})",
                        explanation=(
                            f"DKIM signature for '{sig.relevant_domain}' failed verification: "
                            f"{sig.error_or_limitation}"
                        ),
                        limitations=(
                            "Forwarders (e.g. mailing lists, antivirus appliances) that alter "
                            "the body or re-write headers break valid signatures without "
                            "malicious intent."
                        ),
                        evidence=[
                            HeaderEvidence("d", sig.relevant_domain or "", context=sig_ctx),
                            HeaderEvidence("s", sig.selector or "", context=sig_ctx),
                        ],
                    )
                )
            elif sig.status == "temperror":
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DKIM-004",
                        category="AUTHENTICATION",
                        severity="LOW",
                        confidence="HIGH",
                        title=f"DKIM DNS Timeout ({sig.relevant_domain})",
                        explanation=f"DNS query timed out fetching key: {sig.error_or_limitation}",
                        limitations="Transient network error.",
                        evidence=[HeaderEvidence("d", sig.relevant_domain or "", context=sig_ctx)],
                    )
                )

            # Check if signature has expired at analysis time (informational context)
            if any(e.key == "expiration_status" for e in sig.evidence):
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DKIM-008",
                        category="AUTHENTICATION",
                        severity="INFO",
                        confidence="HIGH",
                        title=f"DKIM Signature Expired Post-Transmission ({sig.relevant_domain})",
                        explanation=(
                            f"DKIM signature for '{sig.relevant_domain}' includes an x= "
                            "expiration timestamp that elapsed prior to current analysis time. "
                            "Because cryptographic signatures expire over time, post-transmission "
                            "analysis reflects current timestamp status, not failure at delivery."
                        ),
                        limitations=(
                            "Historical verification requires trusted border gateway telemetry "
                            "or ARC seals."
                        ),
                        evidence=[HeaderEvidence("d", sig.relevant_domain or "", context=sig_ctx)],
                    )
                )

        return findings

    def _evaluate_dmarc(self, dmarc: DMARCResult) -> List[HeaderFinding]:
        findings: List[HeaderFinding] = []

        if dmarc.status == "pass":
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-DMARC-001",
                    category="AUTHENTICATION",
                    severity="INFO",
                    confidence="HIGH",
                    title="DMARC Policy Evaluation Passed",
                    explanation=(
                        f"Domain '{dmarc.from_domain}' DMARC evaluation succeeded "
                        f"(SPF aligned: {dmarc.spf_aligned}, DKIM aligned: {dmarc.dkim_aligned}). "
                        "The message satisfies published domain policy."
                    ),
                    limitations=(
                        "DMARC pass guarantees sender authenticity, "
                        "but compromised accounts can send authentic phishing."
                    ),
                    evidence=[
                        HeaderEvidence("from_domain", dmarc.from_domain or "N/A"),
                        HeaderEvidence("policy", dmarc.policy or "none"),
                        HeaderEvidence("disposition", dmarc.disposition),
                    ],
                )
            )
        elif dmarc.status == "fail":
            sev = "HIGH" if dmarc.disposition in ("reject", "quarantine") else "MEDIUM"
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-DMARC-002",
                    category="AUTHENTICATION",
                    severity=sev,
                    confidence="HIGH",
                    title=f"DMARC Enforcement Failure (Disposition: {dmarc.disposition})",
                    explanation=(
                        f"DMARC evaluation failed for '{dmarc.from_domain}'. Neither SPF nor DKIM "
                        f"both passed and aligned with the visible From domain. Domain policy is "
                        f"'p={dmarc.policy}' (disposition: {dmarc.disposition})."
                    ),
                    limitations=(
                        "Indirect mailflows (mailing lists, forwarding) frequently cause DMARC "
                        "failures on legitimate messages unless authenticated via ARC."
                    ),
                    evidence=[
                        HeaderEvidence("from_domain", dmarc.from_domain or "N/A"),
                        HeaderEvidence("published_policy", dmarc.policy or "none"),
                        HeaderEvidence("disposition", dmarc.disposition),
                    ],
                )
            )
        elif dmarc.status == "unavailable":
            if not dmarc.from_domain:
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DMARC-006",
                        category="AUTHENTICATION",
                        severity="INFO",
                        confidence="HIGH",
                        title="Independent DMARC Evaluation Unavailable (No Author Domain)",
                        explanation=(
                            "No RFC 5322 From address or author domain was present in the message; "
                            "independent DMARC evaluation could not be performed."
                        ),
                        limitations=(
                            "DMARC evaluation requires an authoritative RFC 5322 From domain."
                        ),
                        evidence=[HeaderEvidence("from_domain", "N/A")],
                    )
                )
            elif (
                is_reserved_test_domain(dmarc.from_domain)
                or dmarc.verification_type == "reserved_test_domain"
            ):
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DMARC-005",
                        category="AUTHENTICATION",
                        severity="INFO",
                        confidence="HIGH",
                        title="Independent DMARC Evaluation Not Applicable (Reserved Domain)",
                        explanation=(
                            f"Domain '{dmarc.from_domain}' is an RFC 2606/6761 reserved "
                            "special-use test domain (.invalid/.test/.example). Production "
                            "DMARC policy publishing is not applicable in public DNS."
                        ),
                        limitations="Reserved test domains cannot publish live public DNS records.",
                        evidence=[HeaderEvidence("from_domain", dmarc.from_domain or "N/A")],
                    )
                )
            elif dmarc.verification_type == "offline_skipped":
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DMARC-007",
                        category="AUTHENTICATION",
                        severity="INFO",
                        confidence="HIGH",
                        title="Independent DMARC Evaluation Skipped (Offline Mode)",
                        explanation=(
                            f"Domain '{dmarc.from_domain}' was not evaluated; strict offline mode "
                            "prohibits outbound DNS resolution."
                        ),
                        limitations=(
                            "Offline containment active; no outbound DNS queries were issued."
                        ),
                        evidence=[HeaderEvidence("from_domain", dmarc.from_domain or "N/A")],
                    )
                )
            else:
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DMARC-006",
                        category="AUTHENTICATION",
                        severity="INFO",
                        confidence="HIGH",
                        title="Independent DMARC Evaluation Unavailable",
                        explanation=(
                            f"Independent DMARC evaluation unavailable for '{dmarc.from_domain}': "
                            f"{dmarc.error_or_limitation or 'DNS records unverified'}"
                        ),
                        limitations=(
                            "Telemetry unverified; DNS resolution could not confirm policy."
                        ),
                        evidence=[HeaderEvidence("from_domain", dmarc.from_domain or "N/A")],
                    )
                )
        elif dmarc.status == "none":
            if not dmarc.from_domain:
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DMARC-006",
                        category="AUTHENTICATION",
                        severity="INFO",
                        confidence="HIGH",
                        title="Independent DMARC Evaluation Unavailable (No Author Domain)",
                        explanation=(
                            "No RFC 5322 From address or author domain was present in the message; "
                            "independent DMARC evaluation could not be performed."
                        ),
                        limitations=(
                            "DMARC evaluation requires an authoritative RFC 5322 From domain."
                        ),
                        evidence=[HeaderEvidence("from_domain", "N/A")],
                    )
                )
            elif is_reserved_test_domain(dmarc.from_domain):
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DMARC-005",
                        category="AUTHENTICATION",
                        severity="INFO",
                        confidence="HIGH",
                        title="Independent DMARC Evaluation Not Applicable (Reserved Domain)",
                        explanation=(
                            f"Domain '{dmarc.from_domain}' is an RFC 2606/6761 reserved "
                            "special-use test domain (.invalid/.test/.example). Production "
                            "DMARC policy publishing is not applicable in public DNS."
                        ),
                        limitations="Reserved test domains cannot publish live public DNS records.",
                        evidence=[HeaderEvidence("from_domain", dmarc.from_domain or "N/A")],
                    )
                )
            else:
                findings.append(
                    HeaderFinding(
                        finding_id="AUTH-DMARC-003",
                        category="AUTHENTICATION",
                        severity="LOW",
                        confidence="HIGH",
                        title="No DMARC Record Published",
                        explanation=(
                            f"Domain '{dmarc.from_domain}' has not published an RFC 9989 "
                            "(formerly RFC 7489) DMARC policy record."
                        ),
                        limitations=(
                            "Sending domain has not deployed DMARC protection against "
                            "domain impersonation."
                        ),
                        evidence=[HeaderEvidence("from_domain", dmarc.from_domain or "N/A")],
                    )
                )
        elif dmarc.status == "temperror":
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-DMARC-004",
                    category="AUTHENTICATION",
                    severity="LOW",
                    confidence="HIGH",
                    title="DMARC Temporary DNS Error (TempError)",
                    explanation=(
                        f"Temporary DNS resolution failure during DMARC policy query: "
                        f"{dmarc.error_or_limitation or 'DNS query timed out'}"
                    ),
                    limitations=(
                        "DNS timeout or transient resolver failure. DMARC policy could not "
                        "be deterministically confirmed."
                    ),
                    evidence=[HeaderEvidence("from_domain", dmarc.from_domain or "N/A")],
                )
            )

        return findings

    def _evaluate_arc(self, arc: ARCResult) -> List[HeaderFinding]:
        findings: List[HeaderFinding] = []

        if arc.status == "pass":
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-ARC-001",
                    category="AUTHENTICATION",
                    severity="INFO",
                    confidence="HIGH",
                    title=f"Valid Authenticated Received Chain (Length: {arc.chain_length})",
                    explanation=(
                        f"ARC chain of length {arc.chain_length} verified successfully. "
                        "Intermediaries preserved authentication state across transit hops."
                    ),
                    limitations=(
                        "Trust in ARC depends upon trusting the intermediate sealing domains."
                    ),
                    evidence=[HeaderEvidence("arc_chain_length", str(arc.chain_length))],
                )
            )
        elif arc.status == "invalid_chain":
            findings.append(
                HeaderFinding(
                    finding_id="AUTH-ARC-002",
                    category="AUTHENTICATION",
                    severity="MEDIUM",
                    confidence="HIGH",
                    title="Malformed or Incomplete ARC Chain",
                    explanation=f"ARC chain validation failed: {arc.error_or_limitation}",
                    limitations="Incomplete triplet headers or non-contiguous instance numbering.",
                    evidence=[HeaderEvidence("arc_instances", str(arc.instances_found))],
                )
            )

        return findings
