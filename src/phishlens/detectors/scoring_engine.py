"""
Deterministic explainable scoring and verdict synthesis engine (Milestone M7).

Synthesizes evidence from M2 (Headers), M3 (Auth), M4 (URLs), M5 (Attachments),
and M6 (Reputation) into normalized UnifiedFindings and transparent risk scoring.

Verdict rules:
- LIKELY_PHISHING: Score >= 65.0 or confirmed CRITICAL indicators.
- SUSPICIOUS: Score in [35.0, 64.9] or multiple HIGH indicators.
- INCONCLUSIVE: Score in [15.0, 34.9] or ambiguous/conflicting indicators.
- LIKELY_LEGITIMATE: Score < 15.0 and no HIGH/CRITICAL anomalies.
  (Deliberately NEVER outputs "SAFE").
"""

from typing import Any, Dict, List, Optional, Set, Tuple

from phishlens.core.attachment_models import AttachmentFinding, AttachmentInspectionReport
from phishlens.core.models import (
    AuthenticationReport,
    HeaderFinding,
    HeaderForensicsReport,
    is_reserved_test_domain,
)
from phishlens.core.url_models import URLAnalysisReport, URLFinding
from phishlens.enrichment.models import ReputationFinding, ReputationReport
from phishlens.reporting.finding_model import (
    AssessmentSummary,
    AssessmentVerdict,
    ConfidenceLevel,
    EvidenceSufficiency,
    FindingCategory,
    ScoreBreakdown,
    SeverityLevel,
    UnifiedFinding,
)


class DeterministicScoringEngine:
    """
    Synthesizes cross-milestone findings and computes bounded explainable risk scores.
    Applies correlation-aware aggregation to prevent artificial risk inflation.
    """

    def synthesize(
        self,
        header_report: Optional[HeaderForensicsReport] = None,
        auth_report: Optional[AuthenticationReport] = None,
        url_report: Optional[URLAnalysisReport] = None,
        attachment_report: Optional[AttachmentInspectionReport] = None,
        reputation_report: Optional[ReputationReport] = None,
    ) -> tuple[List[UnifiedFinding], AssessmentSummary]:
        """Run unification, categorical scoring, and verdict determination."""
        raw_candidates: List[UnifiedFinding] = []

        # 1. Normalize Header Findings (M2)
        if header_report:
            for hf in header_report.findings:
                raw_candidates.append(self._from_header_finding(hf))

        # 2. Normalize Authentication Assessment (M3)
        if auth_report:
            raw_candidates.extend(self._evaluate_auth_report(auth_report))

        # 3. Normalize URL Findings (M4)
        if url_report:
            for uf in url_report.findings:
                raw_candidates.append(self._from_url_finding(uf))

        # 4. Normalize Attachment Findings (M5)
        if attachment_report:
            for att_f in attachment_report.findings:
                raw_candidates.append(self._from_attachment_finding(att_f))

        # 5. Normalize Reputation Findings (M6)
        if reputation_report:
            for rf in reputation_report.findings:
                raw_candidates.append(self._from_reputation_finding(rf))

        # Run correlation-aware aggregation and scoring
        unified, breakdown = self._correlate_and_score(raw_candidates)

        # Count severity distributions based on authoritative unified findings
        crit_count = sum(1 for f in unified if f.severity == SeverityLevel.CRITICAL)
        high_count = sum(1 for f in unified if f.severity == SeverityLevel.HIGH)
        med_count = sum(1 for f in unified if f.severity == SeverityLevel.MEDIUM)
        low_count = sum(1 for f in unified if f.severity == SeverityLevel.LOW)
        info_count = sum(1 for f in unified if f.severity == SeverityLevel.INFO)
        total_findings_count = len(unified)

        # Count distinct critical and high signals with active score impact for verdict gating
        distinct_crit_signals = len(
            {
                f.finding_id
                for f in unified
                if f.severity == SeverityLevel.CRITICAL and f.score_impact > 0.0
            }
        )
        if not distinct_crit_signals and crit_count > 0:
            distinct_crit_signals = len(
                {f.finding_id for f in unified if f.severity == SeverityLevel.CRITICAL}
            )

        distinct_high_signals = len(
            {
                f.finding_id
                for f in unified
                if f.severity == SeverityLevel.HIGH and f.score_impact > 0.0
            }
        )
        if not distinct_high_signals and high_count > 0:
            distinct_high_signals = len(
                {f.finding_id for f in unified if f.severity == SeverityLevel.HIGH}
            )

        # Check for coordinated cross-subsystem brand impersonation
        has_hdr_brand = any(f.finding_id in ("HDR-BRAND-001", "HDR-BRAND-002") for f in unified)
        has_url_brand = any(
            f.finding_id
            in (
                "URL-LOOKALIKE-001",
                "URL-LOOKALIKE-002",
                "URL-LOOKALIKE-003",
                "URL-LOOKALIKE-004",
                "URL-MISMATCH-001",
                "URL-CTA-001",
            )
            for f in unified
        )
        is_coordinated_brand_attack = has_hdr_brand and has_url_brand

        # Evaluate evidence sufficiency
        sufficiency, subsystem_status = self._evaluate_evidence_sufficiency(
            header_report, auth_report, url_report, attachment_report, reputation_report
        )

        # Verdict Selection
        verdict, justification = self._determine_verdict(
            breakdown.total_score,
            distinct_crit_signals,
            distinct_high_signals,
            sufficiency=sufficiency,
            is_coordinated_brand_attack=is_coordinated_brand_attack,
        )

        # Confidence Selection (strictly bounded by evidence sufficiency)
        confidence = self._determine_confidence(
            unified, auth_report, sufficiency=sufficiency, verdict=verdict
        )

        # Forensic Dossier (Rules, supporting, missing, contradictory, limitations, recs)
        (
            trig_rules,
            sup_ev,
            miss_ev,
            contra_ev,
            conf_limits,
            resp_recs,
        ) = self._derive_verdict_dossier(
            unified=unified,
            breakdown=breakdown,
            verdict=verdict,
            confidence=confidence,
            sufficiency=sufficiency,
            subsystem_status=subsystem_status,
            header_report=header_report,
            auth_report=auth_report,
            url_report=url_report,
            attachment_report=attachment_report,
            reputation_report=reputation_report,
        )

        summary = AssessmentSummary(
            verdict=verdict,
            risk_score=round(breakdown.total_score, 1),
            confidence=confidence,
            justification=justification,
            score_breakdown=breakdown,
            findings_count=total_findings_count,
            critical_findings_count=crit_count,
            high_findings_count=high_count,
            medium_findings_count=med_count,
            low_findings_count=low_count,
            info_findings_count=info_count,
            evidence_sufficiency=sufficiency,
            subsystem_status=subsystem_status,
            triggered_rules=trig_rules,
            supporting_evidence=sup_ev,
            missing_evidence=miss_ev,
            contradictory_evidence=contra_ev,
            confidence_limitations=conf_limits,
            response_recommendations=resp_recs,
        )

        return unified, summary

    def _evaluate_evidence_sufficiency(
        self,
        header_report: Optional[HeaderForensicsReport],
        auth_report: Optional[AuthenticationReport],
        url_report: Optional[URLAnalysisReport],
        attachment_report: Optional[AttachmentInspectionReport],
        reputation_report: Optional[ReputationReport],
    ) -> Tuple[EvidenceSufficiency, Dict[str, str]]:
        """Evaluate completeness and reliability of available forensic evidence."""
        status: Dict[str, str] = {}

        # 1. Headers status
        if not header_report or not header_report.sender_identity:
            status["headers"] = "MISSING_OR_EMPTY"
        elif not header_report.sender_identity.from_addresses:
            status["headers"] = "MISSING_MANDATORY_FROM"
        else:
            status["headers"] = "COMPLETED"

        # 2. Authentication status
        has_positive_auth = False
        auth_state = "UNAVAILABLE"
        if auth_report:
            spf_st = (auth_report.spf.status if auth_report.spf else "").lower()
            dmarc_st = (auth_report.dmarc.status if auth_report.dmarc else "").lower()
            dkim_sigs = auth_report.dkim_signatures or []
            has_dkim_pass = any((d.status or "").lower() == "pass" for d in dkim_sigs)

            is_offline_dns = bool(
                (auth_report.dmarc and auth_report.dmarc.verification_type == "offline_unavailable")
                or (auth_report.spf and auth_report.spf.verification_type == "offline_unavailable")
            )

            if spf_st == "pass" or dmarc_st == "pass" or has_dkim_pass:
                has_positive_auth = True
                auth_state = "VERIFIED_PASS"
            elif is_offline_dns:
                # Unverified DNS in offline mode must not be treated as a confirmed failure
                auth_state = "UNVERIFIED_OFFLINE_DNS"
            elif any(s in ("fail", "softfail") for s in (spf_st, dmarc_st)) or any(
                (d.status or "").lower() == "fail" for d in dkim_sigs
            ):
                auth_state = "VERIFIED_FAIL"
            elif any(s == "temperror" for s in (spf_st, dmarc_st)):
                auth_state = "TEMPORARY_ERROR"
            elif spf_st in ("none", "unavailable") and dmarc_st in ("none", ""):
                auth_state = "NOT_PRESENT_OR_UNAVAILABLE"
            else:
                auth_state = "COMPLETED"
        status["authentication"] = auth_state

        # 3. URLs status
        if url_report:
            u_count = len(url_report.extracted_urls)
            status["urls"] = f"INSPECTED_{u_count}" if u_count > 0 else "NO_URLS"
        else:
            status["urls"] = "NOT_EVALUATED"

        # 4. Attachments status
        if attachment_report:
            a_count = len(attachment_report.inspected_attachments)
            status["attachments"] = f"INSPECTED_{a_count}" if a_count > 0 else "NO_ATTACHMENTS"
        else:
            status["attachments"] = "NOT_EVALUATED"

        # 5. Reputation status
        if reputation_report:
            status["reputation"] = "COMPLETED"
        else:
            status["reputation"] = "SKIPPED_OFFLINE_OR_NO_CONSENT"

        # Check for verified internal provenance
        is_verified_internal = False
        if (
            header_report
            and header_report.route_analysis
            and header_report.route_analysis.hops_physical
        ):
            all_ips = header_report.all_ips
            if all_ips and all(ip.classification in ("private", "loopback") for ip in all_ips):
                is_verified_internal = True

        # Overall sufficiency determination
        if status["headers"] == "MISSING_OR_EMPTY":
            sufficiency = EvidenceSufficiency.INSUFFICIENT
        elif has_positive_auth or is_verified_internal:
            sufficiency = EvidenceSufficiency.HIGH
        elif auth_state in ("VERIFIED_FAIL", "TEMPORARY_ERROR"):
            sufficiency = EvidenceSufficiency.MODERATE
        else:
            sufficiency = EvidenceSufficiency.LIMITED

        return sufficiency, status

    def _extract_observable(self, finding: UnifiedFinding) -> Optional[str]:
        """Extract primary observable indicator string for correlation."""
        if finding.observable_id:
            return finding.observable_id

        # Inspect evidence dictionaries
        for ev in finding.evidence:
            if not isinstance(ev, dict):
                continue
            # Domain matches across all findings
            for dom_key in (
                "domain",
                "from_domain",
                "registrable_domain",
                "target_domain",
                "candidate_domain",
                "hostname",
                "unicode_domain",
            ):
                val = ev.get(dom_key)
                if val and isinstance(val, str) and "." in val:
                    return f"domain:{val.lower().strip()}"

            # Brand-based observable if candidate label contains a domain structure
            if "candidate_label" in ev and ev["candidate_label"]:
                val = ev["candidate_label"]
                if isinstance(val, str) and ("." in val or "-" in val):
                    return f"domain:{val.lower().strip()}"

            # From header in header forensics
            if ev.get("header") in ("From", "From (domain)") and ev.get("value"):
                parts = str(ev["value"]).split("@")
                clean_dom = parts[-1].strip(">").strip().lower()
                if "." in clean_dom:
                    return f"domain:{clean_dom}"

            # Brand-based observable from header or URL findings
            if ev.get("header") in ("Claimed-Brand", "Impersonated-Brand") or "brand" in ev:
                b = ev.get("value") if ev.get("header") else ev.get("brand")
                if b and isinstance(b, str):
                    return f"brand:{b.lower().strip()}"

            # Attachment hash / filename
            if "sha256" in ev and ev["sha256"]:
                return f"file:{ev['sha256']}"
            if "filename" in ev and ev["filename"]:
                return f"file:{ev['filename']}"

            # URL / defanged URL
            for url_key in ("url", "raw_url", "defanged_url"):
                val = ev.get(url_key)
                if val and isinstance(val, str):
                    clean_url = val.replace("[.]", ".")
                    if "://" in clean_url:
                        from urllib.parse import urlparse

                        p = urlparse(clean_url)
                        if p.hostname:
                            return f"domain:{p.hostname.lower().strip()}"
                    return f"url:{val}"

            # IP
            for ip_key in ("client_ip", "ip", "host", "destination_ip"):
                if ip_key in ev and ev[ip_key]:
                    return f"ip:{ev[ip_key]}"
            if "indicator" in ev and ev["indicator"]:
                return f"indicator:{ev['indicator']}"

            # Gateway observable from Authentication-Results / ARC-Authentication-Results
            if finding.finding_id.startswith("HDR-AUTH-") or ev.get("header") in (
                "Authentication-Results",
                "ARC-Authentication-Results",
            ):
                gw = ev.get("context")
                if not gw and ev.get("value"):
                    v_str = str(ev["value"])
                    if ":" in v_str and v_str.lower().startswith(
                        ("authentication-results:", "arc-authentication-results:")
                    ):
                        v_str = v_str.split(":", 1)[1]
                    tokens = v_str.split(";", 1)[0].strip().split()
                    if tokens:
                        gw = tokens[0].strip("\"'").rstrip(".")
                if gw:
                    clean_gw = gw.strip().strip("\"'").rstrip(".").lower()
                    if clean_gw:
                        return f"gateway:{clean_gw}"

        return None

    def _correlate_and_score(
        self, raw_findings: List[UnifiedFinding]
    ) -> tuple[List[UnifiedFinding], ScoreBreakdown]:
        """
        Correlation-aware finding aggregation and risk score derivation.

        Applies:
        1. Exact duplicate suppression (same rule + same observable -> 0.0 contribution).
        2. Intrasystem repeated domain discounting (multiple URLs targeting same domain).
        3. Intersystem cross-source corroboration (same domain across headers and URLs).
        4. Independent indicator preservation (different observables retain full additive weight).
        """
        breakdown = ScoreBreakdown()
        correlated_findings: List[UnifiedFinding] = []

        seen_rule_observable: Set[Tuple[str, Optional[str]]] = set()
        domain_primary_source: Dict[str, Tuple[str, float]] = {}

        # Sort raw findings by raw_score_impact descending (highest impact takes primary weight)
        sorted_findings = sorted(raw_findings, key=lambda f: f.raw_score_impact, reverse=True)

        for f in sorted_findings:
            obs = self._extract_observable(f)
            f.observable_id = obs
            rule_key = (f.finding_id, obs)

            # 1. Exact duplicate rule finding on same observable
            if obs and rule_key in seen_rule_observable:
                f.score_impact = 0.0
                f.correlation_key = f"duplicate:{f.finding_id}:{obs}"
                f.corroboration_note = (
                    f"Duplicate finding '{f.finding_id}' on observable '{obs}'; "
                    "score contribution suppressed to prevent artificial inflation."
                )
                # Link to and increment occurrence count on primary finding in correlated_findings
                for prim in correlated_findings:
                    if (prim.finding_id, prim.observable_id) == rule_key:
                        prim.occurrence_count += 1
                        if f.source_locations:
                            for loc in f.source_locations:
                                if loc not in prim.source_locations:
                                    prim.source_locations.append(loc)
                        if f.evidence:
                            for ev in f.evidence:
                                if ev not in prim.evidence:
                                    prim.evidence.append(ev)
                                if isinstance(ev, dict):
                                    raw_loc = ev.get("source_location") or (
                                        f"header:{ev['header']}" if "header" in ev else None
                                    )
                                    if raw_loc:
                                        loc_str = str(raw_loc)
                                        if loc_str not in prim.source_locations:
                                            prim.source_locations.append(loc_str)
                        break
                correlated_findings.append(f)
                continue

            # Initialize occurrence count and source locations from evidence
            f.occurrence_count = 1
            if f.evidence:
                for ev in f.evidence:
                    if isinstance(ev, dict):
                        raw_loc = ev.get("source_location") or (
                            f"header:{ev['header']}" if "header" in ev else None
                        )
                        if raw_loc:
                            loc_str = str(raw_loc)
                            if loc_str not in f.source_locations:
                                f.source_locations.append(loc_str)

            seen_rule_observable.add(rule_key)

            # 2. Domain or Brand correlation across subsystems
            if obs and (obs.startswith("domain:") or obs.startswith("brand:")):
                entity_kind = "brand" if obs.startswith("brand:") else "domain"
                entity_name = obs[6:] if entity_kind == "brand" else obs[7:]
                if obs in domain_primary_source:
                    primary_subsystem, primary_impact = domain_primary_source[obs]
                    if f.subsystem_source == primary_subsystem:
                        # Repeated observation within same subsystem
                        adjusted = round(f.raw_score_impact * 0.25, 1)
                        f.score_impact = adjusted
                        f.correlation_key = f"intrasystem:{obs}"
                        f.corroboration_note = (
                            f"Additional observation of {entity_kind} '{entity_name}' within "
                            f"{f.subsystem_source}; score discounted from "
                            f"{f.raw_score_impact:.1f} to {adjusted:.1f} (75% reduction)."
                        )
                    else:
                        # Cross-subsystem corroboration (e.g. Header From + URL body)
                        adjusted = round(f.raw_score_impact * 0.5, 1)
                        f.score_impact = adjusted
                        f.correlation_key = f"cross_subsystem:{obs}"
                        f.corroboration_note = (
                            f"Cross-source corroboration of {entity_kind} '{entity_name}' across "
                            f"{primary_subsystem} and {f.subsystem_source}; bounded at 50% "
                            f"(+{adjusted:.1f}) to prevent double-counting."
                        )
                else:
                    # Primary observation of this domain/brand
                    domain_primary_source[obs] = (
                        f.subsystem_source or "UNKNOWN",
                        f.raw_score_impact,
                    )
                    f.score_impact = f.raw_score_impact
                    f.correlation_key = f"primary:{obs}"
                    f.corroboration_note = (
                        f"Primary observation of {entity_kind} '{entity_name}'; "
                        "full weight applied."
                    )
            else:
                # Independent indicator (not domain-based, e.g. attachment, auth, IP)
                f.score_impact = f.raw_score_impact
                f.correlation_key = f"independent:{obs or f.finding_id}"
                f.corroboration_note = "Independent indicator; full weight applied."

            # Update categorical breakdown
            if f.category == FindingCategory.HEADER:
                breakdown.header_score += f.score_impact
            elif f.category == FindingCategory.AUTHENTICATION:
                breakdown.auth_score += f.score_impact
            elif f.category in (FindingCategory.URL, FindingCategory.DOMAIN):
                breakdown.url_score += f.score_impact
            elif f.category == FindingCategory.ATTACHMENT:
                breakdown.attachment_score += f.score_impact
            elif f.category == FindingCategory.REPUTATION:
                breakdown.reputation_score += f.score_impact

            correlated_findings.append(f)

        raw_total = (
            breakdown.header_score
            + breakdown.auth_score
            + breakdown.url_score
            + breakdown.attachment_score
            + breakdown.reputation_score
        )
        breakdown.total_score = min(100.0, max(0.0, round(raw_total, 1)))
        return correlated_findings, breakdown

    def _determine_verdict(
        self,
        score: float,
        crit_count: int,
        high_count: int,
        sufficiency: EvidenceSufficiency = EvidenceSufficiency.MODERATE,
        is_coordinated_brand_attack: bool = False,
    ) -> tuple[AssessmentVerdict, str]:
        if crit_count > 0 or score >= 60.0:
            reasons = []
            if is_coordinated_brand_attack:
                reasons.append(
                    "coordinated cross-subsystem brand impersonation (header From + URL payload)"
                )
            if crit_count > 0:
                reasons.append(f"{crit_count} critical indicator(s)")
            if score >= 60.0:
                reasons.append(f"composite risk score of {score:.1f}/100")
            return (
                AssessmentVerdict.LIKELY_PHISHING,
                f"Elevated probability of malicious intent based on {', '.join(reasons)}.",
            )
        elif high_count >= 2 or score >= 35.0:
            return (
                AssessmentVerdict.SUSPICIOUS,
                (
                    f"Suspicious email characteristics identified (score: {score:.1f}/100, "
                    f"{high_count} high-severity indicators). Analyst review recommended."
                ),
            )
        elif score >= 15.0 or high_count == 1:
            return (
                AssessmentVerdict.INCONCLUSIVE,
                (
                    f"Mixed or unverified indicators (score: {score:.1f}/100). "
                    "Evidence is insufficient to confirm malicious intent."
                ),
            )
        else:
            # Low score (< 15.0)
            if sufficiency in (EvidenceSufficiency.INSUFFICIENT, EvidenceSufficiency.LIMITED):
                return (
                    AssessmentVerdict.INCONCLUSIVE,
                    (
                        f"Low risk score ({score:.1f}/100) with insufficient positive "
                        "cryptographic authentication or verified provenance. "
                        "Cannot certify message as legitimate."
                    ),
                )
            else:
                return (
                    AssessmentVerdict.LIKELY_LEGITIMATE,
                    (
                        f"No significant malicious indicators identified (score: {score:.1f}/100) "
                        "with verified authentication/provenance. (Note: PhishLens does not "
                        "certify any message as unconditionally safe)."
                    ),
                )

    def _determine_confidence(
        self,
        unified: List[UnifiedFinding],
        auth_report: Optional[AuthenticationReport],
        sufficiency: EvidenceSufficiency = EvidenceSufficiency.MODERATE,
        verdict: Optional[AssessmentVerdict] = None,
    ) -> ConfidenceLevel:
        # Check if there is an explicit critical finding with high confidence
        has_critical_high = any(
            f.severity == SeverityLevel.CRITICAL and f.confidence == ConfidenceLevel.HIGH
            for f in unified
        )

        # 1. Critical indicators (e.g. active malicious payloads, RTLO spoofing)
        # provide high confidence in malicious intent even with partial email headers
        if has_critical_high:
            return ConfidenceLevel.HIGH

        # 2. If DNS observation timeouts or critical lookups timed out, degrade to LOW
        if auth_report and any(
            "timeout" in (obs.error_message or "").lower() for obs in auth_report.dns_observations
        ):
            return ConfidenceLevel.LOW

        # 3. If evidence sufficiency is INSUFFICIENT, confidence cannot exceed LOW
        if sufficiency == EvidenceSufficiency.INSUFFICIENT:
            return ConfidenceLevel.LOW

        # 4. If evidence sufficiency is LIMITED, non-critical findings cannot claim HIGH confidence
        if sufficiency == EvidenceSufficiency.LIMITED:
            return ConfidenceLevel.MEDIUM

        # 5. For MODERATE or HIGH sufficiency, allow HIGH confidence if strong findings exist
        if any(
            f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH)
            and f.confidence == ConfidenceLevel.HIGH
            for f in unified
        ):
            return ConfidenceLevel.HIGH

        return ConfidenceLevel.MEDIUM

    def _derive_verdict_dossier(
        self,
        unified: List[UnifiedFinding],
        breakdown: ScoreBreakdown,
        verdict: AssessmentVerdict,
        confidence: ConfidenceLevel,
        sufficiency: EvidenceSufficiency,
        subsystem_status: Dict[str, str],
        header_report: Optional[HeaderForensicsReport],
        auth_report: Optional[AuthenticationReport],
        url_report: Optional[URLAnalysisReport],
        attachment_report: Optional[AttachmentInspectionReport],
        reputation_report: Optional[ReputationReport],
    ) -> Tuple[List[str], List[Dict[str, Any]], List[str], List[str], List[str], List[str]]:
        """
        Derive explainable forensic dossier:
        1. triggered_rules
        2. supporting_evidence
        3. missing_evidence
        4. contradictory_evidence
        5. confidence_limitations
        6. response_recommendations
        """
        raw_rules: List[str] = [
            f.finding_id
            for f in unified
            if f.severity != SeverityLevel.INFO
            and (f.score_impact > 0.0 or f.raw_score_impact > 0.0)
        ]
        # Include critical/high INFO rules if any
        for f in unified:
            if (
                f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH)
                and f.finding_id not in raw_rules
            ):
                raw_rules.append(f.finding_id)
        # Deduplicate rule identifiers preserving first encounter order
        triggered_rules: List[str] = list(dict.fromkeys(raw_rules))

        supporting_evidence: List[Dict[str, Any]] = []
        seen_supp_keys: Set[Tuple[str, Optional[str]]] = set()
        for f in unified:
            if (
                f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH, SeverityLevel.MEDIUM)
                or f.score_impact > 0.0
            ):
                supp_key = (f.finding_id, f.observable_id)
                if supp_key in seen_supp_keys:
                    # Append evidence from additional observation without creating duplicate row
                    for item in supporting_evidence:
                        if (item["finding_id"], item.get("observable")) == supp_key:
                            if isinstance(item.get("evidence"), list) and f.evidence:
                                for ev in f.evidence:
                                    if ev not in item["evidence"]:
                                        item["evidence"].append(ev)
                            item["occurrence_count"] = item.get("occurrence_count", 1) + 1
                            if f.source_locations:
                                for loc in f.source_locations:
                                    if loc not in item.setdefault("source_locations", []):
                                        item["source_locations"].append(loc)
                            break
                    continue
                seen_supp_keys.add(supp_key)
                detail_str = f.description or ""
                if not detail_str and f.evidence:
                    detail_str = str(f.evidence)
                supporting_evidence.append(
                    {
                        "finding_id": f.finding_id,
                        "title": f.title,
                        "signal": f"{f.finding_id} ({f.title})",
                        "detail": detail_str,
                        "severity": f.severity.value,
                        "score_impact": f.score_impact,
                        "evidence": list(f.evidence) if f.evidence else [],
                        "observable": f.observable_id,
                        "occurrence_count": getattr(f, "occurrence_count", 1),
                        "source_locations": list(getattr(f, "source_locations", [])),
                    }
                )

        missing_evidence: List[str] = []
        if subsystem_status.get("headers") == "MISSING_OR_EMPTY":
            missing_evidence.append("RFC 5322 header structure is missing or unparseable.")
        if subsystem_status.get("authentication") in (
            "NOT_PRESENT_OR_UNAVAILABLE",
            "UNAVAILABLE",
        ):
            missing_evidence.append(
                "Independent connecting IP unsupplied; independent SPF evaluation unavailable."
            )
        if auth_report and not auth_report.dkim_signatures:
            missing_evidence.append("No cryptographic DKIM signatures present in message headers.")
        if auth_report:
            dmarc = auth_report.dmarc
            if not dmarc or not dmarc.from_domain:
                missing_evidence.append("No author domain available to evaluate DMARC.")
            elif (
                is_reserved_test_domain(dmarc.from_domain)
                or dmarc.verification_type == "reserved_test_domain"
            ):
                missing_evidence.append(
                    "Author domain is an RFC 2606/6761 reserved test domain; "
                    "independent DMARC evaluation is not applicable."
                )
            elif dmarc.verification_type == "offline_skipped":
                missing_evidence.append(
                    "Independent DMARC evaluation not conducted (strict offline mode active)."
                )
            elif dmarc.status in ("none", ""):
                missing_evidence.append(
                    f"Author domain '{dmarc.from_domain}' publishes no DMARC policy record "
                    f"(_dmarc.{dmarc.from_domain})."
                )
        if subsystem_status.get("reputation") == "SKIPPED_OFFLINE_OR_NO_CONSENT":
            missing_evidence.append(
                "External threat intelligence reputation feeds skipped "
                "(offline containment active)."
            )

        contradictory_evidence: List[str] = []
        has_suspicious = breakdown.total_score >= 35.0 or any(
            f.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL) for f in unified
        )
        if auth_report and has_suspicious:
            if auth_report.dmarc and auth_report.dmarc.status == "pass":
                contradictory_evidence.append(
                    "Message author domain satisfies strict DMARC alignment "
                    "despite suspicious content."
                )
            if any((d.status or "").lower() == "pass" for d in (auth_report.dkim_signatures or [])):
                contradictory_evidence.append(
                    "Valid cryptographic DKIM signature present from authoritative sending domain."
                )
        if (
            header_report
            and header_report.all_ips
            and all(ip.classification in ("private", "loopback") for ip in header_report.all_ips)
        ):
            if has_suspicious:
                contradictory_evidence.append(
                    "All transit hops resolve to internal private RFC 1918 address space."
                )

        confidence_limitations: List[str] = []
        if sufficiency in (EvidenceSufficiency.INSUFFICIENT, EvidenceSufficiency.LIMITED):
            confidence_limitations.append(
                "Evidence completeness is limited; unverified external relays or absent "
                "authentication records prevent high confidence."
            )
        confidence_limitations.append(
            "Offline forensic analysis cannot verify live domain age, dynamic DNS changes, "
            "or active URL landing pages."
        )
        if header_report and header_report.route_analysis:
            hops = header_report.route_analysis.hops_physical
            if len(hops) > 1 and not (
                auth_report and auth_report.arc and auth_report.arc.status == "pass"
            ):
                confidence_limitations.append(
                    "Unsealed intermediate Received hops can be injected by upstream MTAs "
                    "without cryptographic ARC seals."
                )

        response_recommendations: List[str] = []
        if verdict == AssessmentVerdict.LIKELY_PHISHING:
            response_recommendations.extend(
                [
                    "Quarantine or purge message from recipient mailboxes via SOC mail admin.",
                    "Do not interact with extracted URLs or execute attached payloads.",
                    "Search mail gateway telemetry for other recipients receiving identical "
                    "Message-ID, Subject, or sender.",
                    "If recipient accessed embedded links, initiate credential reset and "
                    "revoke active session tokens.",
                    "Preserve raw RFC 5322 .eml message for evidence archival and rule training.",
                ]
            )
        elif verdict == AssessmentVerdict.SUSPICIOUS:
            response_recommendations.extend(
                [
                    "Contact sender via verified out-of-band channel (phone/internal chat) "
                    "to confirm legitimacy.",
                    "Advise recipient not to open attachments or authenticate on linked domains.",
                    "Handoff attachment metadata to BinaryScope for static reverse engineering "
                    "if file payload exists.",
                    "Export normalized observables to IntelGraph for threat cluster tracking.",
                ]
            )
        elif verdict == AssessmentVerdict.INCONCLUSIVE:
            response_recommendations.extend(
                [
                    "Exercise caution: evidence is insufficient to verify legitimacy or "
                    "confirm malicious intent.",
                    "Check whether message was expected business correspondence or an "
                    "auto-forwarded mailing list.",
                    "Inspect intermediate gateway logs to identify actual connecting IP "
                    "for SPF verification.",
                ]
            )
        elif verdict == AssessmentVerdict.LIKELY_LEGITIMATE:
            response_recommendations.extend(
                [
                    "Message exhibits consistent sender identity, positive authentication, "
                    "and zero high-risk indicators.",
                    "Standard organizational security awareness guidelines remain applicable.",
                ]
            )

        return (
            triggered_rules,
            supporting_evidence,
            missing_evidence,
            contradictory_evidence,
            confidence_limitations,
            response_recommendations,
        )

    def _from_header_finding(self, hf: HeaderFinding) -> UnifiedFinding:
        sev_map = {
            "CRITICAL": (SeverityLevel.CRITICAL, 30.0),
            "HIGH": (SeverityLevel.HIGH, 20.0),
            "MEDIUM": (SeverityLevel.MEDIUM, 10.0),
            "LOW": (SeverityLevel.LOW, 3.0),
            "INFO": (SeverityLevel.INFO, 0.0),
        }
        sev_enum, impact = sev_map.get(hf.severity.upper(), (SeverityLevel.INFO, 0.0))
        conf_enum = (
            ConfidenceLevel[hf.confidence.upper()]
            if hf.confidence.upper() in ConfidenceLevel.__members__
            else ConfidenceLevel.MEDIUM
        )

        evidence_list = []
        source_locations = []
        for e in hf.evidence:
            h_name = getattr(e, "header_name", getattr(e, "field_name", "Header"))
            h_val = getattr(e, "header_value", getattr(e, "raw_value", ""))
            ctx = getattr(e, "context", None)
            pos = getattr(e, "position", None)
            ev_dict: Dict[str, Any] = {"header": h_name, "value": h_val}
            if ctx is not None:
                ev_dict["context"] = ctx
            if pos is not None:
                ev_dict["position"] = pos
                source_locations.append(f"header:{h_name}[#{pos}]")
            else:
                source_locations.append(f"header:{h_name}")
            evidence_list.append(ev_dict)

        cat = (
            FindingCategory.AUTHENTICATION
            if getattr(hf, "category", "").upper() == "AUTHENTICATION"
            else FindingCategory.HEADER
        )

        return UnifiedFinding(
            finding_id=hf.finding_id,
            category=cat,
            severity=sev_enum,
            confidence=conf_enum,
            title=hf.title,
            description=hf.explanation,
            limitations=hf.limitations,
            score_impact=impact,
            raw_score_impact=impact,
            evidence=evidence_list,
            subsystem_source="M2_HEADER_FORENSICS",
            source_locations=source_locations,
        )

    def _evaluate_auth_report(self, ar: AuthenticationReport) -> List[UnifiedFinding]:
        findings: List[UnifiedFinding] = []

        # DMARC
        if ar.dmarc:
            status = (ar.dmarc.status or "").lower()
            if status == "fail":
                policy = (ar.dmarc.policy or ar.dmarc.effective_policy or "").lower()
                from_dom = ar.dmarc.from_domain or ar.dmarc.relevant_domain or "author domain"
                impact = 30.0 if policy == "reject" else 20.0
                findings.append(
                    UnifiedFinding(
                        finding_id="AUTH-DMARC-FAIL",
                        category=FindingCategory.AUTHENTICATION,
                        severity=SeverityLevel.HIGH,
                        confidence=ConfidenceLevel.HIGH,
                        title=f"DMARC Verification Failed (Policy: {policy or 'none'})",
                        description=(
                            f"Message failed DMARC alignment for author domain '{from_dom}'."
                        ),
                        limitations="Based on authoritative DNS policy lookup and message headers.",
                        score_impact=impact,
                        raw_score_impact=impact,
                        evidence=[{"from_domain": from_dom, "policy": policy}],
                        subsystem_source="M3_AUTHENTICATION",
                    )
                )

        # SPF
        if ar.spf and (ar.spf.status or "").lower() == "fail":
            scope_dom = ar.spf.relevant_domain or ar.spf.sender or "domain"
            findings.append(
                UnifiedFinding(
                    finding_id="AUTH-SPF-FAIL",
                    category=FindingCategory.AUTHENTICATION,
                    severity=SeverityLevel.MEDIUM,
                    confidence=ConfidenceLevel.HIGH,
                    title="SPF Evaluation Result: Fail",
                    description=(
                        f"Connecting IP {ar.spf.client_ip} is not authorized to send mail "
                        f"for '{scope_dom}'."
                    ),
                    limitations="Evaluated against published DNS SPF record.",
                    score_impact=15.0,
                    raw_score_impact=15.0,
                    evidence=[{"client_ip": ar.spf.client_ip, "domain": scope_dom}],
                    subsystem_source="M3_AUTHENTICATION",
                )
            )

        # DKIM
        dkim_sigs = getattr(ar, "dkim_signatures", getattr(ar, "dkim", []))
        if dkim_sigs and any((d.status or "").lower() == "fail" for d in dkim_sigs):
            findings.append(
                UnifiedFinding(
                    finding_id="AUTH-DKIM-FAIL",
                    category=FindingCategory.AUTHENTICATION,
                    severity=SeverityLevel.MEDIUM,
                    confidence=ConfidenceLevel.HIGH,
                    title="DKIM Signature Verification Failed",
                    description=(
                        "One or more cryptographic DKIM signatures failed verification "
                        "or body hash comparison."
                    ),
                    limitations="Cryptographic verification of RFC 6376 signature.",
                    score_impact=15.0,
                    raw_score_impact=15.0,
                    evidence=[{"signatures_count": len(dkim_sigs)}],
                    subsystem_source="M3_AUTHENTICATION",
                )
            )

        return findings

    def _from_url_finding(self, uf: URLFinding) -> UnifiedFinding:
        sev_map = {
            "CRITICAL": (SeverityLevel.CRITICAL, 30.0),
            "HIGH": (SeverityLevel.HIGH, 25.0),
            "MEDIUM": (SeverityLevel.MEDIUM, 15.0),
            "LOW": (SeverityLevel.LOW, 5.0),
            "INFO": (SeverityLevel.INFO, 0.0),
        }
        sev_enum, impact = sev_map.get(uf.severity.upper(), (SeverityLevel.INFO, 0.0))
        conf_enum = (
            ConfidenceLevel[uf.confidence.upper()]
            if uf.confidence.upper() in ConfidenceLevel.__members__
            else ConfidenceLevel.MEDIUM
        )

        url_locations: List[str] = [uf.source_location] if uf.source_location else []

        return UnifiedFinding(
            finding_id=uf.finding_id,
            category=FindingCategory.URL if "URL" in uf.category else FindingCategory.DOMAIN,
            severity=sev_enum,
            confidence=conf_enum,
            title=uf.title,
            description=uf.explanation,
            limitations=uf.limitations,
            score_impact=impact,
            raw_score_impact=impact,
            evidence=uf.evidence,
            subsystem_source="M4_URL_INTELLIGENCE",
            source_locations=url_locations,
        )

    def _from_attachment_finding(self, af: AttachmentFinding) -> UnifiedFinding:
        sev_map = {
            "CRITICAL": (SeverityLevel.CRITICAL, 35.0),
            "HIGH": (SeverityLevel.HIGH, 25.0),
            "MEDIUM": (SeverityLevel.MEDIUM, 15.0),
            "LOW": (SeverityLevel.LOW, 5.0),
            "INFO": (SeverityLevel.INFO, 0.0),
        }
        sev_enum, impact = sev_map.get(af.severity.upper(), (SeverityLevel.INFO, 0.0))
        conf_enum = (
            ConfidenceLevel[af.confidence.upper()]
            if af.confidence.upper() in ConfidenceLevel.__members__
            else ConfidenceLevel.MEDIUM
        )

        return UnifiedFinding(
            finding_id=af.finding_id,
            category=FindingCategory.ATTACHMENT,
            severity=sev_enum,
            confidence=conf_enum,
            title=af.title,
            description=af.explanation,
            limitations=af.limitations,
            score_impact=impact,
            raw_score_impact=impact,
            evidence=af.evidence,
            subsystem_source="M5_ATTACHMENT_INSPECTION",
        )

    def _from_reputation_finding(self, rf: ReputationFinding) -> UnifiedFinding:
        sev_map = {
            "CRITICAL": (SeverityLevel.CRITICAL, 40.0),
            "HIGH": (SeverityLevel.HIGH, 25.0),
            "MEDIUM": (SeverityLevel.MEDIUM, 15.0),
            "LOW": (SeverityLevel.LOW, 5.0),
            "INFO": (SeverityLevel.INFO, 0.0),
        }
        sev_enum, impact = sev_map.get(rf.severity.upper(), (SeverityLevel.INFO, 0.0))
        conf_enum = (
            ConfidenceLevel[rf.confidence.upper()]
            if rf.confidence.upper() in ConfidenceLevel.__members__
            else ConfidenceLevel.MEDIUM
        )

        return UnifiedFinding(
            finding_id=rf.finding_id,
            category=FindingCategory.REPUTATION,
            severity=sev_enum,
            confidence=conf_enum,
            title=rf.title,
            description=rf.explanation,
            limitations=rf.limitations,
            score_impact=impact,
            raw_score_impact=impact,
            evidence=rf.evidence,
            subsystem_source="M6_REPUTATION_ENRICHMENT",
        )
