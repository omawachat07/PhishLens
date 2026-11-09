"""
Exports & Public Interoperability View (Milestone M4 / Public Release).

Provides interactive preview and download of standardized investigation artifacts:
- JSON Investigation Report: Full structured machine-readable case record.
- Markdown Investigation Summary: Human-readable brief for ticketing or case notes.
- SOC Incident Handoff: Tier 1/2 response checklist and ticketing export.
- STIX 2.1 / Threat Indicators: Normalized observables (domains, IPs, URLs, hashes).
- Attachment Hash Report: Static attachment triage, SHA-256 digests, and MIME signatures.
- Evidence Integrity Manifest: Cryptographic evidence preservation record and hash seal.
"""

import html
import json
from typing import Any, Dict, List

import streamlit as st

from phishlens.exports.binaryscope import export_binaryscope_attachments
from phishlens.exports.casetrace import export_casetrace_record
from phishlens.exports.intelgraph import export_intelgraph_indicators
from phishlens.exports.soc_handoff import export_soc_handoff
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import render_top_bar, render_verdict_pill


def _generate_markdown_summary(data: Dict[str, Any]) -> str:
    """Generate a clean, structured Markdown investigation summary."""
    case_id = data.get("case_id", "UNKNOWN")
    assessment = data.get("assessment", {})
    verdict = assessment.get("verdict", "INCONCLUSIVE")
    score = float(assessment.get("risk_score", 0.0))
    confidence = assessment.get("confidence", "MEDIUM")
    justification = assessment.get("justification", "")
    breakdown = assessment.get("score_breakdown", {})
    findings = data.get("findings", [])

    lines = [
        f"# PhishLens Forensic Case Summary: {case_id}",
        f"**Target Message SHA-256:** `{data.get('target_sha256', '')}`  ",
        f"**Subject:** {data.get('subject', '(No Subject)')}  ",
        f"**From:** {data.get('from', '(Unknown Sender)')}  ",
        f"**Timestamp:** {data.get('timestamp', '')}  ",
        "",
        "## 1. Executive Summary & Verdict",
        f"- **Verdict:** `{verdict}`",
        f"- **Composite Risk Score:** {score:.1f} / 100",
        f"- **Analytic Confidence:** `{confidence}`",
        f"- **Forensic Justification:** {justification}",
        "",
        "### Categorical Score Breakdown",
        f"- Headers Risk: {breakdown.get('header_score', 0.0):.1f}",
        f"- Authentication Risk: {breakdown.get('auth_score', 0.0):.1f}",
        f"- URLs & Domains Risk: {breakdown.get('url_score', 0.0):.1f}",
        f"- Attachments Risk: {breakdown.get('attachment_score', 0.0):.1f}",
        f"- Reputation Risk: {breakdown.get('reputation_score', 0.0):.1f}",
        f"- Composite Score: {breakdown.get('total_score', score):.1f} / 100",
        "",
        f"## 2. Forensic Findings Inventory ({len(findings)} findings)",
        "",
    ]

    if not findings:
        lines.append("*No adversarial findings or anomalies identified.*")
    else:
        for f in findings:
            lines.extend(
                [
                    f"### [{f.get('severity', 'INFO')}] {f.get('title', 'Finding')} (`{f.get('finding_id', '')}`)",
                    (
                        f"- **Category:** {f.get('category', '')} | "
                        f"**Confidence:** {f.get('confidence', '')} | "
                        f"**Impact:** +{f.get('score_impact', 0.0):.1f}"
                    ),
                    f"- **Explanation:** {f.get('description', '')}",
                    f"- **Limitations:** {f.get('limitations', 'N/A')}",
                    "",
                ]
            )

    recs: List[str] = assessment.get("response_recommendations", [])
    if recs:
        lines.extend(
            [
                "## 3. Recommended Defensive Response Actions",
                "",
            ]
        )
        for r in recs:
            lines.append(f"- [ ] {r}")
        lines.append("")

    return "\n".join(lines)


def render_exports_view(db: InvestigationDatabase) -> None:
    """Render the Exports & Integrations view."""
    render_top_bar("Exports & Integrations")

    st.title("Exports & Portfolio Integrations")
    st.caption(
        "Generate standardized, verifiable export artifacts for ticketing, SIEM/SOAR platforms, "
        "evidence preservation, and threat intelligence sharing."
    )

    active_id = st.session_state.get("active_case_id")
    ephemeral_report = st.session_state.get("ephemeral_demo_report")
    has_demo = ephemeral_report is not None

    cases = db.list_investigations(limit=100)
    db_case_ids = [c["case_id"] for c in cases]

    case_options: List[str] = []
    if has_demo and ephemeral_report is not None:
        case_options.append(f"[DEMO] {ephemeral_report.case_id}")
    case_options.extend(db_case_ids)

    if not case_options:
        st.info("No investigation cases recorded. Ingest an email in 'Email Investigation' first.")
        return

    # Determine default selector index
    default_idx = 0
    if active_id:
        demo_tag = f"[DEMO] {active_id}"
        if demo_tag in case_options:
            default_idx = case_options.index(demo_tag)
        elif active_id in case_options:
            default_idx = case_options.index(active_id)

    c_sel1, c_sel2 = st.columns([3, 1])
    with c_sel1:
        selected_case_opt = st.selectbox(
            "Select Case to Export:",
            options=case_options,
            index=default_idx,
            key="export_case_selector",
        )
        selected_case = selected_case_opt.replace("[DEMO] ", "").strip()
        st.session_state["active_case_id"] = selected_case

    # Retrieve report dictionary
    is_demo_view = selected_case_opt.startswith("[DEMO]")
    if is_demo_view and ephemeral_report is not None:
        report: Dict[str, Any] = ephemeral_report.to_dict()
        authoritative_verdict = ephemeral_report.summary.verdict.value
    else:
        case_record = db.get_investigation_by_case_id(selected_case)
        if not case_record:
            st.error(f"Could not load data for case '{selected_case}'.")
            return
        report = case_record.get("report", {})
        authoritative_verdict = case_record.get("verdict") or report.get("assessment", {}).get(
            "verdict", "INCONCLUSIVE"
        )

    # Enforce verdict consistency across report dictionary
    if "assessment" not in report:
        report["assessment"] = {}
    report["assessment"]["verdict"] = authoritative_verdict

    with c_sel2:
        st.markdown(
            f'<div style="padding-top: 24px;">{render_verdict_pill(authoritative_verdict)}</div>',
            unsafe_allow_html=True,
        )

    tab_json, tab_md, tab_soc, tab_stix, tab_attachments, tab_manifest = st.tabs(
        [
            "JSON Report",
            "Markdown Summary",
            "SOC Incident Handoff",
            "Threat Indicators (STIX)",
            "Attachment Hash Report",
            "Evidence Integrity Manifest",
        ]
    )

    # 1. Full JSON Report
    with tab_json:
        st.subheader("Structured JSON Investigation Report")
        st.markdown(
            "Complete forensic case file including raw metadata, header forensics, "
            "cryptographic authentication results, extracted URLs, attachment findings, and full risk breakdown."
        )

        json_bytes = json.dumps(report, indent=2).encode("utf-8")
        st.download_button(
            "Download Full JSON Report",
            data=json_bytes,
            file_name=f"{selected_case}_full_investigation_report.json",
            mime="application/json",
            use_container_width=True,
        )

        with st.expander("Preview JSON Investigation Report", expanded=False):
            st.json(report)

    # 2. Markdown Summary
    with tab_md:
        st.subheader("Markdown Investigation Summary")
        st.markdown(
            "Formatted Markdown brief summarizing executive verdict, risk scores, forensic findings, "
            "and defensive response recommendations. Ideal for pasting into Jira, ServiceNow, or GitHub issues."
        )

        md_content = _generate_markdown_summary(report)
        st.download_button(
            "Download Markdown Brief",
            data=md_content,
            file_name=f"{selected_case}_investigation_summary.md",
            mime="text/markdown",
            use_container_width=True,
        )

        with st.expander("Preview Formatted Markdown", expanded=True):
            st.markdown(md_content)

    # 3. SOC Incident Handoff
    with tab_soc:
        st.subheader("SOC Incident Handoff Package")
        st.markdown(
            "Action-oriented handoff package containing Tier 1/Tier 2 triage checklists, notable findings, "
            "corroborating signals, and mailbox remediation guidance."
        )

        soc_data = export_soc_handoff(report)
        # Ensure verdict consistency
        if "verdict_and_assessment" in soc_data:
            soc_data["verdict_and_assessment"]["verdict"] = authoritative_verdict

        st.markdown("##### Recommended Defensive Action Checklist")
        actions = soc_data.get("analyst_response_guidance", {}).get("action_checklist", [])
        for act in actions:
            st.markdown(f"- [ ] {html.escape(act)}")

        st.download_button(
            "Download SOC Incident Handoff (JSON)",
            data=json.dumps(soc_data, indent=2),
            file_name=f"{selected_case}_soc_handoff.json",
            mime="application/json",
            use_container_width=True,
        )

        with st.expander("Preview SOC Handoff JSON", expanded=False):
            st.json(soc_data)

    # 4. Threat Indicators (STIX 2.1 / IOC Bundle)
    with tab_stix:
        st.subheader("Threat Indicators & Observables (STIX 2.1 Compatible)")
        st.markdown(
            "Normalized observables extracted from email transit headers, authentication parameters, "
            "and embedded link bodies (domains, public IPs, URLs, attachment digests)."
        )

        intel_data = export_intelgraph_indicators(report)
        st.metric("Normalized Observables Extracted", intel_data.get("total_observables", 0))

        st.download_button(
            "Download Threat Indicators JSON",
            data=json.dumps(intel_data, indent=2),
            file_name=f"{selected_case}_threat_indicators.json",
            mime="application/json",
            use_container_width=True,
        )

        with st.expander("Preview Normalized Observables", expanded=True):
            st.json(intel_data)

    # 5. Attachment Hash Report
    with tab_attachments:
        st.subheader("Attachment Hash & Static Triage Report")
        st.markdown(
            "Extracted file digests (SHA-256, MD5), MIME type verification, extension discrepancy analysis, "
            "and active content (macro/script) indicators."
        )

        bs_data = export_binaryscope_attachments(report)
        st.metric("Attachments Inspected", bs_data.get("total_attachments", 0))

        st.download_button(
            "Download Attachment Hash Report (JSON)",
            data=json.dumps(bs_data, indent=2),
            file_name=f"{selected_case}_attachment_hash_report.json",
            mime="application/json",
            use_container_width=True,
        )

        with st.expander("Preview Attachment Metadata", expanded=True):
            st.json(bs_data)

    # 6. Evidence Integrity Manifest
    with tab_manifest:
        st.subheader("Cryptographic Evidence Integrity Manifest")
        st.markdown(
            "Proof of evidence preservation including SHA-256 payload digest, ingestion timestamp, "
            "and immutable custody verification status."
        )

        ct_data = export_casetrace_record(report)

        st.download_button(
            "Download Evidence Integrity Manifest (JSON)",
            data=json.dumps(ct_data, indent=2),
            file_name=f"{selected_case}_evidence_integrity_manifest.json",
            mime="application/json",
            use_container_width=True,
        )

        with st.expander("Preview Evidence Manifest", expanded=True):
            st.json(ct_data)
