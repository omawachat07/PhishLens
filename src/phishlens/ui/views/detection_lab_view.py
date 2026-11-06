"""
Email Threat Detection Engineering Lab View (Milestone M3).

Provides detection rule catalog inspection, empirical corpus replay,
confusion matrix evaluation with honest sample denominators, and false-positive root cause analysis.
"""

import html
import json
from typing import Any, Dict, List

import pandas as pd
import streamlit as st

from phishlens.detection_lab import (
    AttackFamily,
    DetectionLabRunner,
    DetectionRule,
    LabEvaluationResult,
    RuleLifecycleStatus,
    RuleSeverity,
    get_default_rule_catalog,
)
from phishlens.ui.components import (
    render_metric_card,
    render_rule_status_pill,
    render_severity_pill,
    render_top_bar,
)


def _get_active_evaluation(
    runner: DetectionLabRunner, dataset_type: str = "synthetic_regression"
) -> LabEvaluationResult:
    """Retrieve or compute cached lab evaluation in session state."""
    key = f"lab_eval_{dataset_type}"
    if key not in st.session_state:
        st.session_state[key] = runner.run_evaluation(dataset_type=dataset_type)
    return st.session_state[key]  # type: ignore[no-any-return]


def render_detection_lab() -> None:
    """Render the Detection Engineering Lab interface."""
    render_top_bar("Detection Engineering Lab")

    st.title("🧪 Email Threat Detection Engineering Lab")
    st.caption(
        "Engineer, test, evaluate, and version email threat detection rules against "
        "synthetic regression and held-out validation corpora."
    )

    runner = DetectionLabRunner()
    catalog = get_default_rule_catalog()

    tab_catalog, tab_replay, tab_metrics, tab_fp_fn, tab_history = st.tabs(
        [
            "📜 Rule Catalog Browser",
            "▶️ Replay Benchmark Runner",
            "📊 Performance & Metrics",
            "🔬 FP / FN Investigation",
            "📚 Version History",
        ]
    )

    # ---------------------------------------------------------
    # TAB 1: Rule Catalog Browser
    # ---------------------------------------------------------
    with tab_catalog:
        st.subheader("Email Threat Detection Rule Catalog")
        st.caption(
            "Versioned, modular detection rules mapped to email attack vectors and MITRE ATT&CK."
        )

        f_col1, f_col2, f_col3, f_col4 = st.columns(4)
        with f_col1:
            family_options = ["All Families"] + [f.value for f in AttackFamily]
            sel_family = st.selectbox("Attack Family:", options=family_options, index=0)
        with f_col2:
            status_options = ["All Statuses"] + [s.value for s in RuleLifecycleStatus]
            sel_status = st.selectbox("Lifecycle Status:", options=status_options, index=0)
        with f_col3:
            sev_options = ["All Severities"] + [s.value for s in RuleSeverity]
            sel_sev = st.selectbox("Severity:", options=sev_options, index=0)
        with f_col4:
            search_query = st.text_input("Search (ID / Name / MITRE):", value="").strip().lower()

        filtered_rules: List[DetectionRule] = []
        for r in catalog:
            if sel_family != "All Families" and r.attack_family.value != sel_family:
                continue
            if sel_status != "All Statuses" and r.status.value != sel_status:
                continue
            if sel_sev != "All Severities" and r.severity.value != sel_sev:
                continue
            if search_query:
                haystack = (f"{r.rule_id} {r.name} {r.mitre_attack_id} {r.description}").lower()
                if search_query not in haystack:
                    continue
            filtered_rules.append(r)

        st.markdown(f"**Displaying {len(filtered_rules)} of {len(catalog)} rules in catalog:**")

        for rule in filtered_rules:
            mitre_badge = (
                f'<span style="background-color: rgba(56, 189, 248, 0.12); color: #38BDF8; '
                f"border: 1px solid #38BDF8; padding: 2px 8px; border-radius: 4px; font-weight: 700; "
                f'font-size: 0.72rem;">ATT&CK: {html.escape(rule.mitre_attack_id or "N/A")}</span>'
            )
            version_badge = (
                f'<span style="background-color: rgba(167, 139, 250, 0.12); color: #A78BFA; '
                f"border: 1px solid #A78BFA; padding: 2px 8px; border-radius: 4px; font-weight: 700; "
                f'font-size: 0.72rem;">v{html.escape(rule.version)}</span>'
            )

            expander_title = (
                f"[{rule.severity.value}] {rule.rule_id}: {rule.name} (v{rule.version})"
            )
            with st.expander(expander_title, expanded=False):
                header_html = (
                    f'<div style="display: flex; gap: 10px; align-items: center; margin-bottom: 12px; flex-wrap: wrap;">'
                    f"{render_rule_status_pill(rule.status.value)}"
                    f"{render_severity_pill(rule.severity.value)}"
                    f"{version_badge}"
                    f"{mitre_badge}"
                    f'<span style="color: #94A3B8; font-size: 0.76rem;">Score Impact: +{rule.score_impact:.1f} | Conf Weight: {rule.confidence_weight:.2f}</span>'
                    f"</div>"
                )
                st.markdown(header_html, unsafe_allow_html=True)

                st.write(rule.description)

                c_left, c_right = st.columns(2)
                with c_left:
                    st.markdown("##### Attack Vector & Signals")
                    st.markdown(f"- **Attack Family:** `{rule.attack_family.value}`")
                    st.markdown(f"- **Behavior:** {rule.attack_behavior}")
                    st.markdown(
                        f"- **Required Signals:** {', '.join(f'`{s}`' for s in rule.required_signals)}"
                    )
                    st.markdown(
                        f"- **Test Fixtures:** {', '.join(f'`{f}`' for f in rule.test_fixtures)}"
                    )

                with c_right:
                    st.markdown("##### Detection Logic & Safeguards")
                    st.markdown(f"**Logic Summary:** {rule.detection_logic_summary}")
                    st.markdown(
                        f"**False Positive Considerations:** {rule.false_positive_considerations}"
                    )
                    st.markdown(f"**Known Limitations:** {rule.known_limitations}")

                if rule.changelog:
                    st.markdown("##### Version History")
                    for entry in rule.changelog:
                        st.caption(
                            f"- **v{entry.get('version')}** ({entry.get('date')} by {entry.get('author')}): {entry.get('changes')}"
                        )

    # ---------------------------------------------------------
    # TAB 2: Replay Benchmark Runner
    # ---------------------------------------------------------
    with tab_replay:
        st.subheader("Empirical Corpus Replay & Test Harness")
        st.caption(
            "Replay detection rules against standardized email corpora to measure precision, recall, and decision boundaries."
        )

        r_col1, r_col2 = st.columns(2)
        with r_col1:
            dataset_choice = st.radio(
                "Select Evaluation Dataset:",
                options=[
                    "Synthetic Regression Corpus (N=20: 10 Phish, 10 Benign)",
                    "Independent Held-Out Corpus (N=50: 25 Phish, 25 Benign - Apache SpamAssassin)",
                ],
                index=0,
            )
            d_type = (
                "synthetic_regression" if "Synthetic" in dataset_choice else "independent_held_out"
            )

        with r_col2:
            status_filter = st.radio(
                "Rule Lifecycle Filter:",
                options=["ACTIVE Rules Only (Production)", "ACTIVE + TESTING Rules (Staging)"],
                index=1,
            )
            filter_st = RuleLifecycleStatus.ACTIVE if "ACTIVE Rules Only" in status_filter else None

        if st.button("🚀 Execute Replay Evaluation", type="primary", use_container_width=True):
            with st.spinner(f"Replaying detection engine across {dataset_choice}..."):
                eval_result = runner.run_evaluation(
                    dataset_type=d_type, rule_filter_status=filter_st
                )
                st.session_state["current_lab_result"] = eval_result
                st.success(
                    f"Replay complete for **{eval_result.dataset_name}**! "
                    f"Evaluated {eval_result.total_samples} samples across {len(eval_result.per_rule_stats)} rules."
                )

        st.markdown("---")
        st.markdown("#### About the Evaluation Datasets")
        ds_c1, ds_c2 = st.columns(2)
        with ds_c1:
            st.markdown(
                """
                <div class="soc-card">
                    <div style="font-weight: 700; color: #A78BFA; margin-bottom: 6px;">Synthetic Regression Corpus (N=20)</div>
                    <div style="font-size: 0.8rem; color: #CBD5E1; line-height: 1.45;">
                        Controlled synthetic RFC 5322 test cases exercising specific evasion techniques
                        (credential harvesting, display spoofing, lookalike domains, double-extensions)
                        and verified benign business communications. Zero false positives expected.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with ds_c2:
            st.markdown(
                """
                <div class="soc-card">
                    <div style="font-weight: 700; color: #38BDF8; margin-bottom: 6px;">Independent Held-Out Corpus (N=50)</div>
                    <div style="font-size: 0.8rem; color: #CBD5E1; line-height: 1.45;">
                        Real-world emails from the Apache SpamAssassin public benchmark. 25 verified phishing
                        and 25 verified ham. Never used during rule authoring or parameter tuning.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # ---------------------------------------------------------
    # TAB 3: Performance Metrics & Denominators
    # ---------------------------------------------------------
    with tab_metrics:
        active_res: LabEvaluationResult = st.session_state.get(
            "current_lab_result", _get_active_evaluation(runner, "synthetic_regression")
        )

        st.subheader(f"Evaluation Metrics: {active_res.dataset_name}")
        st.info(f"**Scientific Disclosure:** {active_res.sample_size_disclosure}")

        m_c1, m_c2, m_c3, m_c4, m_c5, m_c6 = st.columns(6)
        with m_c1:
            render_metric_card(
                "Precision",
                f"{active_res.precision * 100:.1f}%",
                f"TP: {active_res.confusion_matrix.true_positives}",
            )
        with m_c2:
            render_metric_card(
                "Recall",
                f"{active_res.recall * 100:.1f}%",
                f"of {active_res.phishing_samples} Phish",
            )
        with m_c3:
            render_metric_card("F1 Score", f"{active_res.f1_score * 100:.1f}%", "Harmonic Mean")
        with m_c4:
            render_metric_card(
                "Specificity",
                f"{active_res.specificity * 100:.1f}%",
                f"TN: {active_res.confusion_matrix.true_negatives}",
            )
        with m_c5:
            render_metric_card(
                "FP Rate",
                f"{active_res.false_positive_rate * 100:.1f}%",
                f"FP: {active_res.confusion_matrix.false_positives}",
            )
        with m_c6:
            render_metric_card(
                "Coverage",
                f"{active_res.decision_coverage * 100:.1f}%",
                f"Decided: {active_res.confusion_matrix.decided_samples}/{active_res.total_samples}",
            )

        st.markdown("### Empirical Confusion Matrix")
        cm = active_res.confusion_matrix
        cm_cols = st.columns(5)
        with cm_cols[0]:
            st.metric("True Positives (TP)", cm.true_positives, help="Phishing correctly detected")
        with cm_cols[1]:
            st.metric("True Negatives (TN)", cm.true_negatives, help="Benign correctly identified")
        with cm_cols[2]:
            st.metric("False Positives (FP)", cm.false_positives, help="Benign flagged as threat")
        with cm_cols[3]:
            st.metric(
                "False Negatives (FN)", cm.false_negatives, help="Phishing missed as legitimate"
            )
        with cm_cols[4]:
            inc_tot = cm.inconclusive_phish + cm.inconclusive_benign
            st.metric(
                "Inconclusive Cases",
                f"{inc_tot} / {active_res.total_samples}",
                help="Withheld due to conservative offline containment",
            )

        st.markdown("---")
        st.subheader("Per-Rule Empirical Trigger Performance")
        rule_stat_rows: List[Dict[str, Any]] = []
        for s in active_res.per_rule_stats:
            rule_stat_rows.append(
                {
                    "Rule ID": s.rule_id,
                    "Rule Name": s.rule_name,
                    "Attack Family": s.attack_family,
                    "Status": s.status,
                    "Phish Triggers": s.triggers_on_phish,
                    "Benign Triggers": s.triggers_on_benign,
                    "Phish Trigger Rate": f"{s.trigger_rate_phish * 100:.1f}%",
                    "Benign Trigger Rate": f"{s.trigger_rate_benign * 100:.1f}%",
                }
            )

        st.dataframe(pd.DataFrame(rule_stat_rows), use_container_width=True, hide_index=True)

        st.download_button(
            "⬇️ Export Lab Evaluation Report (JSON)",
            data=json.dumps(active_res.to_dict(), indent=2),
            file_name=f"detection_lab_{active_res.dataset_type}_evaluation.json",
            mime="application/json",
            use_container_width=True,
        )

    # ---------------------------------------------------------
    # TAB 4: FP / FN Investigation
    # ---------------------------------------------------------
    with tab_fp_fn:
        active_res = st.session_state.get(
            "current_lab_result", _get_active_evaluation(runner, "synthetic_regression")
        )

        st.subheader("Misclassification & Inconclusive Root-Cause Analysis")
        st.caption(
            "Forensic investigation into false positives, false negatives, and offline withheld verdicts."
        )

        fp_tab, fn_tab, inc_tab = st.tabs(
            [
                f"🚨 False Positives ({len(active_res.false_positives)})",
                f"⚠️ False Negatives ({len(active_res.false_negatives)})",
                f"🔒 Inconclusive Analysis ({len(active_res.inconclusive_cases)})",
            ]
        )

        with fp_tab:
            if not active_res.false_positives:
                st.success(
                    "Zero False Positives recorded in this evaluation run! Benign traffic cleanly separated."
                )
            else:
                for idx, fp in enumerate(active_res.false_positives):
                    with st.expander(
                        f"FP #{idx + 1}: {fp.get('sample_name')} — Verdict: {fp.get('verdict')}"
                    ):
                        st.markdown(f"**Root Cause:** {fp.get('root_cause')}")
                        st.markdown(f"**Risk Score:** `{fp.get('risk_score')}`")
                        st.markdown(f"**Triggered Rules:** `{fp.get('triggered_rules')}`")
                        st.caption(
                            "Analyst Recommendation: Review threshold weights or add domain allowlist exception."
                        )

        with fn_tab:
            if not active_res.false_negatives:
                st.success(
                    "Zero False Negatives recorded! No phishing sample was misclassified as LIKELY_LEGITIMATE."
                )
            else:
                for idx, fn in enumerate(active_res.false_negatives):
                    with st.expander(
                        f"FN #{idx + 1}: {fn.get('sample_name')} — Verdict: {fn.get('verdict')}"
                    ):
                        st.markdown(f"**Root Cause:** {fn.get('root_cause')}")
                        st.markdown(f"**Risk Score:** `{fn.get('risk_score')}`")
                        st.markdown(f"**Triggered Rules:** `{fn.get('triggered_rules')}`")
                        st.caption(
                            "Analyst Recommendation: Add rule targeting this evasion signature."
                        )

        with inc_tab:
            st.markdown(
                """
                **Forensic Rationale for Inconclusive Verdicts:**
                In offline containment mode, live DNS resolvers cannot verify SPF records, DKIM public keys, or DMARC alignment.
                PhishLens adheres to the defensive security principle:
                > *Absence of malicious indicators is not positive proof of safety without verified cryptographic authentication.*
                """
            )
            inc_df = pd.DataFrame(
                [
                    {
                        "Sample": inc.get("sample_name"),
                        "Ground Truth": inc.get("ground_truth"),
                        "Verdict": inc.get("verdict"),
                        "Risk Score": inc.get("risk_score"),
                        "Inconclusive Reason": inc.get("inconclusive_reason"),
                    }
                    for inc in active_res.inconclusive_cases
                ]
            )
            st.dataframe(inc_df, use_container_width=True, hide_index=True)

    # ---------------------------------------------------------
    # TAB 5: Version History
    # ---------------------------------------------------------
    with tab_history:
        st.subheader("Detection Rule Versioning & Revision Audit")
        st.caption(
            "Immutable changelogs and version progression for detection engineering governance."
        )

        history_rows: List[Dict[str, Any]] = []
        for r in catalog:
            for ch in r.changelog:
                history_rows.append(
                    {
                        "Rule ID": r.rule_id,
                        "Rule Name": r.name,
                        "Version": f"v{ch.get('version')}",
                        "Date": ch.get("date"),
                        "Author": ch.get("author"),
                        "Changes": ch.get("changes"),
                    }
                )

        st.dataframe(pd.DataFrame(history_rows), use_container_width=True, hide_index=True)
