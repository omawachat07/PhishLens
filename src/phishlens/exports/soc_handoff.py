"""
SOC Incident Response Handoff Export (Milestone M4).

Generates a structured, actionable handoff package for Tier 1 / Tier 2 SOC analysts,
incident responders, and ticketing systems (Jira, ServiceNow, TheHive).
"""

from typing import Any, Dict, List

from phishlens.exports.intelgraph import export_intelgraph_indicators


def export_soc_handoff(report: Any) -> Dict[str, Any]:
    """
    Generate an authoritative SOC handoff export package from an InvestigationReport or dictionary.
    """
    if hasattr(report, "to_dict"):
        data: Dict[str, Any] = report.to_dict()
    elif isinstance(report, dict):
        data = report
    else:
        raise TypeError(f"Expected InvestigationReport or dict, got {type(report).__name__}")

    case_id = data.get("case_id", "UNKNOWN_CASE")
    assessment = data.get("assessment", {})
    breakdown = assessment.get("score_breakdown", {})
    findings = data.get("findings", [])

    # Extract indicators via intelgraph normalizer
    intel_export = export_intelgraph_indicators(data)
    observables = intel_export.get("observables", [])

    # High / Critical findings summary
    notable_findings: List[Dict[str, Any]] = []
    for f in findings:
        sev = f.get("severity", "INFO")
        if sev in ("CRITICAL", "HIGH", "MEDIUM"):
            notable_findings.append(
                {
                    "finding_id": f.get("finding_id"),
                    "severity": sev,
                    "title": f.get("title"),
                    "score_impact": f.get("score_impact"),
                    "description": f.get("description"),
                }
            )

    # Attachments summary
    att_data = data.get("attachment_inspection", {})
    att_summary: List[Dict[str, Any]] = []
    if isinstance(att_data, dict):
        for a in att_data.get("inspected_attachments", []):
            att_summary.append(
                {
                    "filename": a.get("sanitized_filename"),
                    "sha256": a.get("sha256"),
                    "detected_type": a.get("detected_file_type"),
                    "size_bytes": a.get("raw_size_bytes"),
                }
            )

    # Practical Response Checklist
    recommendations = assessment.get("response_recommendations") or [
        "Preserve original RFC 5322 message bytes and cryptographic hashes.",
        "Perform out-of-band verification with sender before taking administrative action.",
        "Request authorized mailbox quarantine or purge if verdict is LIKELY_PHISHING.",
        "Search email gateway logs for identical Subject or Message-ID patterns.",
        (
            "If credential harvesting link was accessed, initiate user credential reset "
            "and revoke active sessions."
        ),
    ]

    return {
        "export_source": "PhishLens SOC Workbench",
        "export_format": "soc_incident_handoff_v1",
        "case_id": case_id,
        "timestamp": data.get("timestamp"),
        "email_metadata": {
            "subject": data.get("subject"),
            "from": data.get("from"),
            "to": data.get("to"),
            "date": data.get("date"),
            "message_id": data.get("message_id"),
            "return_path": data.get("return_path"),
            "reply_to": data.get("reply_to"),
            "raw_size_bytes": data.get("raw_size_bytes"),
            "source_type": data.get("source_type", "pasted_rfc5322"),
            "target_sha256": data.get("target_sha256"),
        },
        "verdict_and_assessment": {
            "verdict": assessment.get("verdict", "INCONCLUSIVE"),
            "risk_score": assessment.get("risk_score", 0.0),
            "confidence": assessment.get("confidence", "MEDIUM"),
            "evidence_sufficiency": assessment.get("evidence_sufficiency", "MODERATE"),
            "forensic_rationale": assessment.get("justification", ""),
            "score_breakdown": breakdown,
        },
        "detection_engineering": {
            "triggered_rules": assessment.get("triggered_rules", []),
            "notable_findings": notable_findings,
            "corroborating_signals": assessment.get("supporting_evidence", []),
            "contradictory_signals": assessment.get("contradictory_evidence", []),
        },
        "indicators_of_compromise": {
            "total_count": len(observables),
            "observables": observables,
        },
        "attachments_triage": {
            "count": len(att_summary),
            "items": att_summary,
        },
        "mime_triage": {
            "total_parts": len(data.get("mime_parts", [])),
            "recovered_parts_count": sum(
                1 for p in data.get("mime_parts", []) if p.get("is_recovered")
            ),
            "parts": [
                {
                    "part_id": p.get("part_id"),
                    "content_type": p.get("content_type"),
                    "is_attachment": p.get("is_attachment"),
                    "is_recovered": p.get("is_recovered", False),
                    "recovery_source": p.get("recovery_source"),
                    "recovery_note": p.get("recovery_note"),
                    "sha256": p.get("sha256"),
                }
                for p in data.get("mime_parts", [])
            ],
        },
        "analyst_response_guidance": {
            "action_checklist": recommendations,
            "automation_safe": False,
            "disclaimer": (
                "PhishLens provides defensive triage recommendations. "
                "Active mailbox remediation requires authorized human confirmation."
            ),
        },
        "evidence_limitations": {
            "missing_evidence": assessment.get("missing_evidence", []),
            "confidence_limitations": assessment.get("confidence_limitations", []),
        },
    }
