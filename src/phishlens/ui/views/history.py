"""
Investigation History and Case Search View (Milestone M9).
"""

import pandas as pd
import streamlit as st

from phishlens.storage.database import InvestigationDatabase


def render_history(db: InvestigationDatabase) -> None:
    """Render historical case records with filter and search capabilities."""
    st.title("🗄️ Investigation Case History")
    st.caption("Search, filter, and review completed email forensic investigations.")

    col1, col2 = st.columns([3, 1])
    with col1:
        search_query = st.text_input(
            "Search by Case ID, Subject, or SHA-256:",
            placeholder="e.g., PL-ABCD1234 or paypal or hash...",
        )
    with col2:
        verdict_filter = st.selectbox(
            "Filter Verdict:",
            options=["ALL", "LIKELY_PHISHING", "SUSPICIOUS", "INCONCLUSIVE", "LIKELY_LEGITIMATE"],
        )

    cases = db.list_investigations(limit=100)
    if not cases:
        st.info("No investigations stored in database.")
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
        st.warning("No cases match your search criteria.")
        return

    table_data = [
        {
            "Case ID": c["case_id"],
            "Verdict": c["verdict"],
            "Risk Score": f"{c['risk_score']:.1f}",
            "Subject": (c["subject"] or "")[:35],
            "From": (c["from_address"] or "")[:30],
            "Created At": c["created_at"],
        }
        for c in filtered
    ]

    st.dataframe(pd.DataFrame(table_data), use_container_width=True, hide_index=True)

    # Actions row
    st.markdown("---")
    col_act1, col_act2 = st.columns(2)
    with col_act1:
        inspect_id = st.selectbox(
            "Select Case to Inspect:", options=[c["case_id"] for c in filtered]
        )
        if st.button("Inspect Case in Deep-Dive"):
            st.session_state["active_case_id"] = inspect_id
            st.session_state["nav"] = "Investigation Deep-Dive"
            st.rerun()

    with col_act2:
        del_id = st.selectbox(
            "Select Case to Delete:", options=[c["case_id"] for c in filtered], key="del_select"
        )
        if st.button("Delete Case Record", type="secondary"):
            if db.delete_investigation(del_id):
                st.success(f"Case '{del_id}' permanently deleted.")
                st.rerun()
            else:
                st.error("Failed to delete case.")
