"""
Exports & Portfolio Integrations View (Milestone M4).

Provides interactive preview and download of standardized handoff packages:
- IntelGraph: Normalized email indicators (domains, IPs, URLs, hashes).
- BinaryScope: Attachment metadata and static triage for reverse engineering.
- SOC Incident Handoff: Tier 1/2 response checklist and ticketing export.
- CaseTrace: Cryptographic evidence preservation record.
"""

import html
import json
from typing import Any, Dict

import streamlit as st

from phishlens.exports.binaryscope import export_binaryscope_attachments
from phishlens.exports.casetrace import export_casetrace_record
from phishlens.exports.intelgraph import export_intelgraph_indicators
from phishlens.exports.soc_handoff import export_soc_handoff
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import render_top_bar, render_verdict_pill


def render_exports_view(db: InvestigationDatabase) -> None:
    """Render the Exports & Integrations view."""
    render_top_bar("Exports & Integrations")

    st.title("📦 Exports & Portfolio Integrations")
    st.caption(
        "Generate documented, machine-readable handoff artifacts for sister portfolio projects "
        "and enterprise SOC ticketing platforms."
    )

    cases = db.list_investigations(limit=100)
    if not cases:
        st.info("No investigation cases recorded. Ingest an email in 'Email Investigation' first.")
        return

    case_ids = [c["case_id"] for c in cases]
    active_id = st.session_state.get("active_case_id")
    sel_index = case_ids.index(active_id) if active_id in case_ids else 0

    c_sel1, c_sel2 = st.columns([3, 1])
    with c_sel1:
        selected_case = st.selectbox("Select Case to Export:", options=case_ids, index=sel_index)
        st.session_state["active_case_id"] = selected_case

    case_record = db.get_investigation_by_case_id(selected_case)
    if not case_record:
        st.error(f"Could not load data for case '{selected_case}'.")
        return

    report: Dict[str, Any] = case_record.get("report", {})
    assessment: Dict[str, Any] = report.get("assessment", {})

    with c_sel2:
        st.markdown(
            f'<div style="padding-top: 24px;">{render_verdict_pill(assessment.get("verdict", "INCONCLUSIVE"))}</div>',
            unsafe_allow_html=True,
        )

    tab_intel, tab_binary, tab_soc, tab_casetrace = st.tabs(
        [
            "🌐 IntelGraph (Threat Intel)",
            "🔬 BinaryScope (Malware Triage)",
            "📋 SOC Incident Handoff",
            "🔒 CaseTrace (Evidence Seal)",
        ]
    )

    # 1. IntelGraph
    with tab_intel:
        st.subheader("IntelGraph Observables Handoff")
        st.markdown(
            "Extracts normalized domains, IPs, URLs, and attachment digests for ingestion into **IntelGraph**, "
            "which maintains IOC confidence graphs and STIX 2.1 bundles."
        )

        intel_data = export_intelgraph_indicators(report)
        st.metric("Normalized Observables Extracted", intel_data.get("total_observables", 0))

        st.download_button(
            "⬇️ Download IntelGraph JSON Handoff",
            data=json.dumps(intel_data, indent=2),
            file_name=f"{selected_case}_intelgraph_handoff.json",
            mime="application/json",
            use_container_width=True,
        )

        with st.expander("Preview IntelGraph JSON Payload", expanded=True):
            st.json(intel_data)

    # 2. BinaryScope
    with tab_binary:
        st.subheader("BinaryScope Attachment Triage Handoff")
        st.markdown(
            "Extracts static attachment hashes, MIME mismatches, and macro indicators. "
            "Delegates PE header disassembly and section entropy analysis to **BinaryScope**."
        )

        bs_data = export_binaryscope_attachments(report)
        st.metric("Attachments Extracted", bs_data.get("total_attachments", 0))

        st.download_button(
            "⬇️ Download BinaryScope JSON Handoff",
            data=json.dumps(bs_data, indent=2),
            file_name=f"{selected_case}_binaryscope_handoff.json",
            mime="application/json",
            use_container_width=True,
        )

        with st.expander("Preview BinaryScope JSON Payload", expanded=True):
            st.json(bs_data)

    # 3. SOC Incident Handoff
    with tab_soc:
        st.subheader("SOC Analyst Incident Handoff Package")
        st.markdown(
            "Comprehensive dossier package for Tier 1 / Tier 2 security operations, ticketing ingestion "
            "(Jira, ServiceNow, TheHive), and out-of-band response."
        )

        soc_data = export_soc_handoff(report)

        st.markdown("##### 📋 Recommended Defensive Action Checklist")
        actions = soc_data.get("analyst_response_guidance", {}).get("action_checklist", [])
        for act in actions:
            st.markdown(f"- [ ] {html.escape(act)}")

        st.download_button(
            "⬇️ Download SOC Incident Handoff Package (JSON)",
            data=json.dumps(soc_data, indent=2),
            file_name=f"{selected_case}_soc_handoff.json",
            mime="application/json",
            use_container_width=True,
        )

        with st.expander("Preview Full SOC Handoff Package", expanded=False):
            st.json(soc_data)

    # 4. CaseTrace
    with tab_casetrace:
        st.subheader("CaseTrace Digital Evidence Preservation Record")
        st.markdown(
            "Cryptographic proof of evidence integrity for chain of custody and forensic admissibility in **CaseTrace**."
        )

        ct_data = export_casetrace_record(report)

        st.download_button(
            "⬇️ Download CaseTrace Evidence Record (JSON)",
            data=json.dumps(ct_data, indent=2),
            file_name=f"{selected_case}_casetrace_record.json",
            mime="application/json",
            use_container_width=True,
        )

        with st.expander("Preview CaseTrace Record", expanded=True):
            st.json(ct_data)
