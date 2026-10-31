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

from typing import List, Optional

from phishlens.core.attachment_models import AttachmentFinding, AttachmentInspectionReport
from phishlens.core.models import AuthenticationReport, HeaderFinding, HeaderForensicsReport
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
        unified: List[UnifiedFinding] = []
        breakdown = ScoreBreakdown()

        # 1. Normalize Header Findings (M2)
        if header_report:
            for hf in header_report.findings:
                u = self._from_header_finding(hf)
                unified.append(u)
                breakdown.header_score += u.score_impact

        # 2. Normalize Authentication Assessment (M3)
        if auth_report:
            auth_findings = self._evaluate_auth_report(auth_report)
            for af in auth_findings:
                unified.append(af)
                breakdown.auth_score += af.score_impact

        # 3. Normalize URL Findings (M4)
        if url_report:
            for uf in url_report.findings:
                u = self._from_url_finding(uf)
                unified.append(u)
                breakdown.url_score += u.score_impact

        # 4. Normalize Attachment Findings (M5)
        if attachment_report:
            for att_f in attachment_report.findings:
                u = self._from_attachment_finding(att_f)
                unified.append(u)
                breakdown.attachment_score += u.score_impact

        # 5. Normalize Reputation Findings (M6)
        if reputation_report:
            for rf in reputation_report.findings:
                u = self._from_reputation_finding(rf)
                unified.append(u)
                breakdown.reputation_score += u.score_impact

        # Compute Total Score clamped to [0.0, 100.0]
        raw_total = (
            breakdown.header_score
            + breakdown.auth_score
            + breakdown.url_score
            + breakdown.attachment_score
            + breakdown.reputation_score
        )
        breakdown.total_score = min(100.0, max(0.0, raw_total))

        # Count severity distributions
        crit_count = sum(1 for f in unified if f.severity == SeverityLevel.CRITICAL)
        high_count = sum(1 for f in unified if f.severity == SeverityLevel.HIGH)
        med_count = sum(1 for f in unified if f.severity == SeverityLevel.MEDIUM)
        low_count = sum(1 for f in unified if f.severity == SeverityLevel.LOW)
        info_count = sum(1 for f in unified if f.severity == SeverityLevel.INFO)

        # Verdict Selection
        verdict, justification = self._determine_verdict(
            breakdown.total_score, crit_count, high_count
        )

        # Confidence Selection
        confidence = self._determine_confidence(unified, auth_report)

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
        )

        return unified, summary

    def _determine_verdict(
        self, score: float, crit_count: int, high_count: int
    ) -> tuple[AssessmentVerdict, str]:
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
        elif score >= 15.0 or high_count == 1:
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
            evidence=rf.evidence,
            subsystem_source="M6_REPUTATION_ENRICHMENT",
        )
