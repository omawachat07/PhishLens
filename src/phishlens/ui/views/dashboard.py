"""
SOC Dashboard View (Milestone M9).
"""

import pandas as pd
import streamlit as st

from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import (
    render_metric_card,
    render_top_bar,
    render_verdict_pill,
)


def render_dashboard(db: InvestigationDatabase) -> None:
    """Render high-level SOC investigation metrics, threat distribution, and case activity."""
    render_top_bar("Security Overview")

    st.title("🛡️ SOC Operations & Threat Overview")
    st.caption("Live telemetry, triage metrics, and risk distribution across ingested cases.")

    stats = db.get_statistics()
    v_dist = stats.get("verdict_distribution", {})

    # Top KPI Metrics Row
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_metric_card(
            "Total Ingested",
            stats.get("total_investigations", 0),
            "Cases in SOC repository",
        )
    with c2:
        render_metric_card(
            "Confirmed Phishing",
            v_dist.get("LIKELY_PHISHING", 0),
            "High confidence malicious",
            badge=render_verdict_pill("LIKELY_PHISHING"),
        )
    with c3:
        render_metric_card(
            "Suspicious Triage",
            v_dist.get("SUSPICIOUS", 0),
            "Analyst review required",
            badge=render_verdict_pill("SUSPICIOUS"),
        )
    with c4:
        render_metric_card(
            "Inconclusive",
            v_dist.get("INCONCLUSIVE", 0),
            "Insufficient signals",
            badge=render_verdict_pill("INCONCLUSIVE"),
        )
    with c5:
        avg_score = stats.get("average_risk_score", 0.0)
        render_metric_card(
            "Mean Risk Score",
            f"{avg_score:.1f}/100",
            f"Legitimate: {v_dist.get('LIKELY_LEGITIMATE', 0)}",
            badge=render_verdict_pill("LIKELY_LEGITIMATE"),
        )

    st.markdown("---")

    # Threat Distribution & Quick Actions
    col_chart, col_actions = st.columns([2, 1])

    with col_chart:
        st.subheader("Verdict Distribution")
        chart_data = {
            "Verdict": ["Phishing", "Suspicious", "Inconclusive", "Legitimate"],
            "Cases": [
                v_dist.get("LIKELY_PHISHING", 0),
                v_dist.get("SUSPICIOUS", 0),
                v_dist.get("INCONCLUSIVE", 0),
                v_dist.get("LIKELY_LEGITIMATE", 0),
            ],
        }
        df_chart = pd.DataFrame(chart_data).set_index("Verdict")
        st.bar_chart(df_chart, height=220)

    with col_actions:
        st.subheader("SOC Quick Actions")
        st.markdown(
            """
            <div class="soc-card" style="padding: 14px;">
                <div style="font-weight: 700; color: #A78BFA; margin-bottom: 6px;">Investigation Launchpad</div>
                <div style="font-size: 0.78rem; color: #94A3B8; margin-bottom: 12px;">
                    Fast-track analysis of suspicious inbound message artifacts or isolated URLs.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("🔬 New Email Investigation", type="primary", use_container_width=True):
            st.session_state["nav"] = "Email Investigation"
            st.rerun()
        if st.button("🧪 Detection Engineering Lab", use_container_width=True):
            st.session_state["nav"] = "Detection Engineering Lab"
            st.rerun()
        if st.button("📦 Exports & Integrations", use_container_width=True):
            st.session_state["nav"] = "Exports & Integrations"
            st.rerun()

    st.markdown("---")
    st.subheader("Recent Case Activity & Telemetry")

    cases = db.list_investigations(limit=25)
    if not cases:
        st.info("No investigations recorded yet. Ingest a sample using 'Email Investigation'.")
        return

    # Table representation with clean formatting
    table_data = []
    for c in cases:
        table_data.append(
            {
                "Case ID": c["case_id"],
                "Verdict": c["verdict"],
                "Risk Score": f"{c['risk_score']:.1f}",
                "Confidence": c["confidence"],
                "Subject": (c["subject"] or "(No Subject)")[:45],
                "Sender": (c["from_address"] or "(Unknown)")[:35],
                "Ingested At": c["created_at"],
            }
        )

    df = pd.DataFrame(table_data)
    st.dataframe(df, use_container_width=True, hide_index=True)

    # Quick Case Inspector Jump
    case_ids = [c["case_id"] for c in cases]
    c_jump1, c_jump2 = st.columns([3, 1])
    with c_jump1:
        selected_case = st.selectbox("Inspect Recent Case Record:", options=[""] + case_ids)
    with c_jump2:
        st.write("")
        st.write("")
        if selected_case and st.button("Open Deep-Dive", type="primary", use_container_width=True):
            st.session_state["active_case_id"] = selected_case
            st.session_state["nav"] = "Investigation Deep-Dive"
            st.rerun()
