"""
Investigation History and Case Search View (Milestone M9).
"""

import pandas as pd
import streamlit as st

from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import render_top_bar


def render_history(db: InvestigationDatabase) -> None:
    """Render historical case records with filter and search capabilities."""
    render_top_bar("Case History")

    st.title("🗄️ Case Repository & Audit History")
    st.caption("Search, filter, inspect, and export historical forensic investigation cases.")

    col1, col2 = st.columns([3, 1])
    with col1:
        search_query = st.text_input(
            "Search by Case ID, Subject, From, or SHA-256:",
            placeholder="e.g., PL-ABCD1234, paypal, invoice, or sha256...",
        )
    with col2:
        verdict_filter = st.selectbox(
            "Filter Verdict:",
            options=["ALL", "LIKELY_PHISHING", "SUSPICIOUS", "INCONCLUSIVE", "LIKELY_LEGITIMATE"],
        )

    cases = db.list_investigations(limit=200)
    if not cases:
        st.info("No investigations stored in database yet.")
        return

    # Filter logic
    filtered = []
    q = search_query.strip().lower()
    for c in cases:
        match_search = (
            not q
            or q in c["case_id"].lower()
            or q in (c["subject"] or "").lower()
            or q in c["sha256"].lower()
            or q in (c["from_address"] or "").lower()
        )
        match_verdict = (verdict_filter == "ALL") or (c["verdict"] == verdict_filter)

        if match_search and match_verdict:
            filtered.append(c)

    st.markdown(f"**Found {len(filtered)} matching cases:**")

    if not filtered:
        st.warning("No records match your search filter criteria.")
        return

    table_data = [
        {
            "Case ID": c["case_id"],
            "Verdict": c["verdict"],
            "Risk Score": f"{c['risk_score']:.1f}",
            "Confidence": c["confidence"],
            "Subject": (c["subject"] or "(No Subject)")[:40],
            "From": (c["from_address"] or "(Unknown)")[:30],
            "Created At": c["created_at"],
        }
        for c in filtered
    ]

    st.dataframe(pd.DataFrame(table_data), use_container_width=True, hide_index=True)

    # Actions row
    st.markdown("---")
    col_act1, col_act2 = st.columns(2)
    with col_act1:
        inspect_id = st.selectbox("Select Case to Open:", options=[c["case_id"] for c in filtered])
        if st.button("🔍 Open Case in Deep-Dive", type="primary", use_container_width=True):
            st.session_state["active_case_id"] = inspect_id
            st.session_state["nav"] = "Investigation Deep-Dive"
            st.rerun()

    with col_act2:
        del_id = st.selectbox(
            "Select Case to Delete:", options=[c["case_id"] for c in filtered], key="del_select"
        )
        if st.button("🗑️ Delete Case Record", type="secondary", use_container_width=True):
            if db.delete_investigation(del_id):
                st.success(f"Case '{del_id}' permanently deleted from repository.")
                st.rerun()
            else:
                st.error("Failed to delete case.")
