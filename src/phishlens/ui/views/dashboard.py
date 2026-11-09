"""
Security Overview Dashboard View.
Provides high-level threat metrics, risk distribution, and case history across analyzed email records.
"""

import altair as alt
import pandas as pd
import streamlit as st

from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import (
    render_metric_card,
    render_top_bar,
)


def render_dashboard(db: InvestigationDatabase) -> None:
    """Render high-level investigation metrics, threat distribution, and recent case activity."""
    render_top_bar("Security Overview")

    st.title("Security Overview")
    st.caption(
        "Empirical threat metrics, risk distribution, and case history across analyzed email records."
    )

    stats = db.get_statistics()
    v_dist = stats.get("verdict_distribution", {})
    total = int(stats.get("total_investigations", 0))
    avg_score = float(stats.get("average_risk_score", 0.0))

    # Top KPI Metrics (Two balanced rows of 3 columns for optimal responsive width)
    r1_c1, r1_c2, r1_c3 = st.columns(3)
    with r1_c1:
        render_metric_card(
            "Total Analysed",
            total,
            f"N = {total} verified cases" if total > 0 else "No cases recorded",
        )
    with r1_c2:
        score_val = f"{avg_score:.1f} / 100" if total > 0 else "N/A"
        score_sub = f"Mean across {total} emails" if total > 0 else "No data"
        render_metric_card(
            "Mean Risk Score",
            score_val,
            score_sub,
        )
    with r1_c3:
        phish_n = int(v_dist.get("LIKELY_PHISHING", 0))
        pct_phish = (phish_n / total * 100.0) if total > 0 else 0.0
        render_metric_card(
            "Likely Phishing",
            phish_n,
            f"{phish_n}/{total} ({pct_phish:.1f}%)" if total > 0 else "0/0 (0.0%)",
            accent_color="#B54747",
        )

    r2_c1, r2_c2, r2_c3 = st.columns(3)
    with r2_c1:
        susp_n = int(v_dist.get("SUSPICIOUS", 0))
        pct_susp = (susp_n / total * 100.0) if total > 0 else 0.0
        render_metric_card(
            "Suspicious",
            susp_n,
            f"{susp_n}/{total} ({pct_susp:.1f}%)" if total > 0 else "0/0 (0.0%)",
            accent_color="#A36B18",
        )
    with r2_c2:
        inconc_n = int(v_dist.get("INCONCLUSIVE", 0))
        pct_inconc = (inconc_n / total * 100.0) if total > 0 else 0.0
        render_metric_card(
            "Inconclusive",
            inconc_n,
            f"{inconc_n}/{total} ({pct_inconc:.1f}%)" if total > 0 else "0/0 (0.0%)",
            accent_color="#28658A",
        )
    with r2_c3:
        legit_n = int(v_dist.get("LIKELY_LEGITIMATE", 0))
        pct_legit = (legit_n / total * 100.0) if total > 0 else 0.0
        render_metric_card(
            "Likely Legitimate",
            legit_n,
            f"{legit_n}/{total} ({pct_legit:.1f}%)" if total > 0 else "0/0 (0.0%)",
            accent_color="#28745B",
        )

    st.markdown("---")

    # Threat Distribution & Quick Actions
    col_chart, col_actions = st.columns([2, 1])

    with col_chart:
        st.subheader("Verdict Distribution")
        if total > 0:
            df_chart = pd.DataFrame(
                {
                    "Verdict": ["Phishing", "Suspicious", "Inconclusive", "Legitimate"],
                    "Cases": [
                        v_dist.get("LIKELY_PHISHING", 0),
                        v_dist.get("SUSPICIOUS", 0),
                        v_dist.get("INCONCLUSIVE", 0),
                        v_dist.get("LIKELY_LEGITIMATE", 0),
                    ],
                }
            )
            chart = (
                alt.Chart(df_chart)
                .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
                .encode(
                    x=alt.X("Verdict:N", sort=None, axis=alt.Axis(labelAngle=0, title=None)),
                    y=alt.Y("Cases:Q", axis=alt.Axis(tickMinStep=1, title="Case Count")),
                    color=alt.Color(
                        "Verdict:N",
                        scale=alt.Scale(
                            domain=["Phishing", "Suspicious", "Inconclusive", "Legitimate"],
                            range=["#B54747", "#A36B18", "#28658A", "#28745B"],
                        ),
                        legend=None,
                    ),
                    tooltip=["Verdict", "Cases"],
                )
                .properties(height=220)
                .configure_view(strokeWidth=0)
                .configure_axis(
                    labelColor="#657481",
                    titleColor="#657481",
                    gridColor="#E8EDEC",
                    domainColor="#DDE4E5",
                )
            )
            st.altair_chart(chart, use_container_width=True)
        else:
            st.info(
                "No investigations recorded yet. Analyze an email in Email Investigation "
                "or examine a link in URL & Domain Analysis to populate metrics."
            )

    with col_actions:
        st.subheader("Workbench Actions")
        st.markdown(
            """
            <div class="workbench-card" style="padding: 14px; margin-bottom: 12px;">
                <div style="font-weight: 600; color: #176B67; margin-bottom: 4px; font-size: 0.88rem;">Investigation Launchpad</div>
                <div style="font-size: 0.78rem; color: #657481; line-height: 1.4;">
                    Fast-track analysis of suspicious inbound message artifacts, isolated URLs, or file digests.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("Analyze an Email", type="primary", use_container_width=True):
            st.session_state["nav"] = "Email Investigation"
            st.rerun()
        if st.button("Analyze a URL or Domain", use_container_width=True):
            st.session_state["nav"] = "URL & Domain Analysis"
            st.rerun()
        if st.button("Check a File Hash", use_container_width=True):
            st.session_state["nav"] = "File Hash Lookup"
            st.rerun()

    st.markdown("---")
    st.subheader("Recent Case Activity & Telemetry")

    cases = db.list_investigations(limit=25)
    if not cases:
        st.info("No investigations recorded yet. Ingest a sample using Email Investigation.")
        return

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
