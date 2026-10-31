"""
SOC Dashboard View (Milestone M9).
"""

import pandas as pd
import streamlit as st

from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import render_metric_card


def render_dashboard(db: InvestigationDatabase) -> None:
    """Render high-level SOC investigation metrics and recent case timeline."""
    st.title("🛡️ SOC Operations Dashboard")
    st.caption("Real-time forensic telemetry and phishing investigation metrics.")

    stats = db.get_statistics()
    v_dist = stats.get("verdict_distribution", {})

    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        render_metric_card("Total Cases", stats.get("total_investigations", 0))
    with col2:
        render_metric_card(
            "Phishing",
            v_dist.get("LIKELY_PHISHING", 0),
            "High confidence malicious",
        )
    with col3:
        render_metric_card(
            "Suspicious",
            v_dist.get("SUSPICIOUS", 0),
            "Requires analyst review",
        )
    with col4:
        render_metric_card(
            "Legitimate",
            v_dist.get("LIKELY_LEGITIMATE", 0),
            "No active anomalies",
        )
    with col5:
        render_metric_card(
            "Avg Risk Score",
            f"{stats.get('average_risk_score', 0.0)}/100",
        )

    st.markdown("---")
    st.subheader("Recent Case Activity")

    cases = db.list_investigations(limit=15)
    if not cases:
        st.info(
            "No investigations recorded yet. Use the 'New Analysis' workbench to ingest an email."
        )
        return

    # Table representation
    table_data = []
    for c in cases:
        table_data.append(
            {
                "Case ID": c["case_id"],
                "Verdict": c["verdict"],
                "Risk Score": f"{c['risk_score']:.1f}",
                "Confidence": c["confidence"],
                "Subject": c["subject"] or "(No Subject)",
                "Sender": c["from_address"] or "(Unknown)",
                "Date": c["created_at"],
            }
        )

    df = pd.DataFrame(table_data)
    st.dataframe(df, use_container_width=True, hide_index=True)

    # Quick Case Selector
    case_ids = [c["case_id"] for c in cases]
    selected_case = st.selectbox("Inspect Recent Case:", options=[""] + case_ids)
    if selected_case:
        if st.button("Open Case Investigation"):
            st.session_state["active_case_id"] = selected_case
            st.session_state["nav"] = "Investigation Deep-Dive"
            st.rerun()
