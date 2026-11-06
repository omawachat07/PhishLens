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

from typing import Dict, List, Optional, Set, Tuple

from phishlens.core.attachment_models import AttachmentFinding, AttachmentInspectionReport
from phishlens.core.models import AuthenticationReport, HeaderFinding, HeaderForensicsReport, ParsedEmail
from phishlens.core.url_models import URLAnalysisReport, URLFinding
from phishlens.enrichment.models import ReputationFinding, ReputationReport
from phishlens.reporting.finding_model import (
    AssessmentSummary,
    AssessmentVerdict,
    ConfidenceLevel,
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
        parsed_email: Optional[ParsedEmail] = None,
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

        # Count severity distributions
        crit_count = sum(1 for f in unified if f.severity == SeverityLevel.CRITICAL)
        high_count = sum(1 for f in unified if f.severity == SeverityLevel.HIGH)
        med_count = sum(1 for f in unified if f.severity == SeverityLevel.MEDIUM)
        low_count = sum(1 for f in unified if f.severity == SeverityLevel.LOW)
        info_count = sum(1 for f in unified if f.severity == SeverityLevel.INFO)

        # Evidence sufficiency is assessed independently from risk scoring.\n        evidence_gaps = self._evidence_gaps(parsed_email) if parsed_email is not None else []\n\n        # Verdict Selection\n        verdict, justification = self._determine_verdict(\n            breakdown.total_score, crit_count, high_count, insufficient_evidence=bool(evidence_gaps)\n        )\n\n        # Confidence Selection\n        confidence = (\n            ConfidenceLevel.LOW\n            if evidence_gaps\n            else self._determine_confidence(unified, auth_report)\n        )

        summary = AssessmentSummary(
            verdict=verdict,
            risk_score=round(breakdown.total_score, 1),
            confidence=confidence,
            justification=justification,
            score_breakdown=breakdown,
            critical_findings_count=crit_count,
            high_findings_count=high_count,
            medium_findings_count=med_count,
            low_findings_count=low_count,
            info_findings_count=info_count,
            evidence_completeness=(\n                "INSUFFICIENT" if evidence_gaps else ("BASELINE_PRESENT" if parsed_email else "NOT_ASSESSED")\n            ),
            evidence_gaps=evidence_gaps,
        )

        return unified, summary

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
            if ev.get("header") == "From" and "@" in str(ev.get("value", "")):
                parts = str(ev["value"]).split("@")
                if len(parts) > 1:
                    clean_dom = parts[-1].strip(">").strip().lower()
                    return f"domain:{clean_dom}"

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
            if "client_ip" in ev and ev["client_ip"]:
                return f"ip:{ev['client_ip']}"
            if "indicator" in ev and ev["indicator"]:
                return f"indicator:{ev['indicator']}"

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
                correlated_findings.append(f)
                continue

            seen_rule_observable.add(rule_key)

            # 2. Domain correlation (across same domain observed in multiple findings)
            if obs and obs.startswith("domain:"):
                domain_name = obs[7:]
                if domain_name in domain_primary_source:
                    primary_subsystem, primary_impact = domain_primary_source[domain_name]
                    if f.subsystem_source == primary_subsystem:
                        # Repeated observation within same subsystem
                        adjusted = round(f.raw_score_impact * 0.25, 1)
                        f.score_impact = adjusted
                        f.correlation_key = f"intrasystem:{obs}"
                        f.corroboration_note = (
                            f"Additional observation of domain '{domain_name}' within "
                            f"{f.subsystem_source}; score discounted from "
                            f"{f.raw_score_impact:.1f} to {adjusted:.1f} (75% reduction)."
                        )
                    else:
                        # Cross-subsystem corroboration (e.g. Header From + URL body)
                        adjusted = round(f.raw_score_impact * 0.5, 1)
                        f.score_impact = adjusted
                        f.correlation_key = f"cross_subsystem:{obs}"
                        f.corroboration_note = (
                            f"Cross-source corroboration of domain '{domain_name}' across "
                            f"{primary_subsystem} and {f.subsystem_source}; bounded at 50% "
                            f"(+{adjusted:.1f}) to prevent double-counting."
                        )
                else:
                    # Primary observation of this domain
                    domain_primary_source[domain_name] = (
                        f.subsystem_source or "UNKNOWN",
                        f.raw_score_impact,
                    )
                    f.score_impact = f.raw_score_impact
                    f.correlation_key = f"primary:{obs}"
                    f.corroboration_note = (
                        f"Primary observation of domain '{domain_name}'; full weight applied."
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

    @staticmethod\n    def _evidence_gaps(parsed_email: ParsedEmail) -> List[str]:\n        """Identify minimum structural gaps that prevent a legitimate conclusion."""\n        gaps: List[str] = []\n        if not (parsed_email.metadata.from_header or "").strip():\n            gaps.append("Missing or unparseable From header")\n        readable_body = any(\n            (part.content_type or "").lower().startswith("text/") and not part.is_attachment\n            for part in parsed_email.parts\n        )\n        if not readable_body:\n            gaps.append("No readable text body part was extracted")\n        if parsed_email.errors:\n            gaps.append(f"Parser reported {len(parsed_email.errors)} error(s)")\n        return gaps\n\n    def _determine_verdict(\n        self, score: float, crit_count: int, high_count: int, insufficient_evidence: bool = False\n    ) -> tuple[AssessmentVerdict, str]:
        if crit_count > 0 or score >= 65.0:
            reasons = []
            if crit_count > 0:
                reasons.append(f"{crit_count} critical indicator(s)")
            if score >= 65.0:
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
        elif insufficient_evidence:\n            return (\n                AssessmentVerdict.INCONCLUSIVE,\n                (\n                    f"Insufficient email evidence for a likely-legitimate conclusion (score: {score:.1f}/100). "\n                    "Review the missing sender or readable body evidence before closing this assessment."\n                ),\n            )\n        elif score >= 15.0 or high_count == 1:
            return (
                AssessmentVerdict.INCONCLUSIVE,
                (
                    f"Mixed or unverified indicators (score: {score:.1f}/100). "
                    "Evidence is insufficient to confirm malicious intent."
                ),
            )
        else:
            return (
                AssessmentVerdict.LIKELY_LEGITIMATE,
                (
                    f"No significant malicious indicators identified (score: {score:.1f}/100). "
                    "Note: PhishLens does not certify any message as unconditionally safe."
                ),
            )

    def _determine_confidence(
        self, unified: List[UnifiedFinding], auth_report: Optional[AuthenticationReport]
    ) -> ConfidenceLevel:
        if any(
            f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH)
            and f.confidence == ConfidenceLevel.HIGH
            for f in unified
        ):
            return ConfidenceLevel.HIGH
        if auth_report and any(
            "timeout" in (obs.error_message or "").lower() for obs in auth_report.dns_observations
        ):
            return ConfidenceLevel.LOW
        return ConfidenceLevel.MEDIUM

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
        for e in hf.evidence:
            h_name = getattr(e, "header_name", getattr(e, "field_name", "Header"))
            h_val = getattr(e, "header_value", getattr(e, "raw_value", ""))
            evidence_list.append({"header": h_name, "value": h_val})

        return UnifiedFinding(
            finding_id=hf.finding_id,
            category=FindingCategory.HEADER,
            severity=sev_enum,
            confidence=conf_enum,
            title=hf.title,
            description=hf.explanation,
            limitations=hf.limitations,
            score_impact=impact,
            raw_score_impact=impact,
            evidence=evidence_list,
            subsystem_source="M2_HEADER_FORENSICS",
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
