"""
Investigation Deep-Dive View (Milestone M9).
"""

import html
import json

import pandas as pd
import streamlit as st

from phishlens.core.models import AuthenticationStatus
from phishlens.exports.binaryscope import export_binaryscope_attachments
from phishlens.exports.intelgraph import export_intelgraph_indicators
from phishlens.exports.soc_handoff import export_soc_handoff
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import (
    render_auth_status_pill,
    render_severity_pill,
    render_sufficiency_pill,
    render_top_bar,
    render_verdict_pill,
)
from phishlens.ui.floating import (
    render_floating_evidence_trigger,
    render_floating_url_trigger,
    render_risk_score_smart_badge,
    render_smart_tooltip,
)


def render_investigation_view(db: InvestigationDatabase) -> None:
    """Render comprehensive 10-section case investigation deep-dive interface."""
    render_top_bar("Investigation Deep-Dive")

    st.title("🔍 Investigation Deep-Dive")

    active_id = st.session_state.get("active_case_id")
    cases = db.list_investigations(limit=100)
    case_ids = [c["case_id"] for c in cases]

    if not case_ids:
        st.warning("No cases found in database. Ingest an email in 'Email Investigation' first.")
        return

    # Case Selector Bar
    c_sel1, c_sel2 = st.columns([3, 1])
    with c_sel1:
        selected_case = st.selectbox(
            "Active Forensic Case:",
            options=case_ids,
            index=case_ids.index(active_id) if active_id in case_ids else 0,
        )
        st.session_state["active_case_id"] = selected_case

    case_record = db.get_investigation_by_case_id(selected_case)
    if not case_record:
        st.error(f"Could not load record for case '{selected_case}'.")
        return

    report = case_record.get("report", {})
    assessment = report.get("assessment", {})
    breakdown = assessment.get("score_breakdown", {})
    findings = report.get("findings", [])
    evidence_sufficiency = assessment.get("evidence_sufficiency", "MODERATE")

    # Responsive Midnight Violet Case Banner
    st.markdown(
        f"""
        <div class="soc-card" style="padding: 22px; margin-bottom: 20px;">
            <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 16px;">
                <div style="flex: 1; min-width: 280px;">
                    <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px;">
                        <span style="font-size: 0.75rem; color: #94A3B8; text-transform: uppercase; letter-spacing: 0.8px; font-weight: 700;">Case Dossier</span>
                        {render_sufficiency_pill(evidence_sufficiency)}
                    </div>
                    <h2 style="margin: 0; color: #F8FAFC; font-weight: 800; letter-spacing: -0.5px;">{html.escape(selected_case)}</h2>
                    <div style="color: #94A3B8; font-size: 0.82rem; margin-top: 6px;">
                        Target SHA-256: <code class="break-words">{report.get("target_sha256", "")}</code>
                    </div>
                </div>
                <div style="display: flex; align-items: center; gap: 20px; text-align: right;">
                    <div>
                        <div style="font-size: 0.72rem; color: #94A3B8; text-transform: uppercase; margin-bottom: 4px;">Final Verdict</div>
                        <div>{render_verdict_pill(assessment.get("verdict", "INCONCLUSIVE"))}</div>
                    </div>
                    <div style="border-left: 1px solid #302B45; padding-left: 20px;">
                        <div style="font-size: 0.72rem; color: #94A3B8; text-transform: uppercase; margin-bottom: 4px;">
                            Risk Score {render_smart_tooltip("ℹ", "Hover or click to view deterministic score breakdown across subsystems.")}
                        </div>
                        <div style="margin-top: 2px;">
                            {render_risk_score_smart_badge(assessment.get("risk_score", 0.0), breakdown)}
                        </div>
                        <div style="font-size: 0.72rem; color: #A78BFA; margin-top: 4px;">
                            Confidence: {assessment.get("confidence", "MEDIUM")}
                        </div>
                    </div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # 10 Structured Forensic Sections
    tabs = st.tabs(
        [
            "📊 Executive Overview",
            "📨 Email Metadata",
            "🛣️ Routing & Headers",
            "🔑 SPF / DKIM / DMARC",
            "🔗 URLs & Domains",
            "📎 Attachments",
            "🛡️ Reputation",
            f"🚨 Detailed Findings ({len(findings)})",
            "⏱️ Timeline",
            "💾 Deliverables",
        ]
    )

    # Tab 1: Executive Overview
    with tabs[0]:
        st.subheader("Executive Assessment & Risk Justification")
        st.info(
            f"**Forensic Rationale:** {assessment.get('justification', 'No justification recorded.')}"
        )

        col1, col2 = st.columns([1, 1])
        with col1:
            st.markdown("### Forensic Subsystem Health")
            sub_status = assessment.get("subsystem_status", {})
            sub_rows = [
                {
                    "Subsystem": "M2: Header Forensics",
                    "Status": sub_status.get("headers", "EVALUATED"),
                },
                {
                    "Subsystem": "M3: Cryptographic Auth",
                    "Status": sub_status.get("authentication", "EVALUATED"),
                },
                {"Subsystem": "M4: URLs & Domains", "Status": sub_status.get("urls", "EVALUATED")},
                {
                    "Subsystem": "M5: Attachment Inspection",
                    "Status": sub_status.get("attachments", "EVALUATED"),
                },
                {
                    "Subsystem": "M6: Threat Reputation",
                    "Status": sub_status.get("reputation", "EVALUATED"),
                },
            ]
            st.dataframe(pd.DataFrame(sub_rows), use_container_width=True, hide_index=True)

        with col2:
            st.markdown("### Categorical Risk Contribution")
            chart_data = {
                "Subsystem": [
                    "Headers",
                    "Authentication",
                    "URLs & Domains",
                    "Attachments",
                    "Reputation",
                ],
                "Risk Contribution": [
                    breakdown.get("header_score", 0.0),
                    breakdown.get("auth_score", 0.0),
                    breakdown.get("url_score", 0.0),
                    breakdown.get("attachment_score", 0.0),
                    breakdown.get("reputation_score", 0.0),
                ],
            }
            st.bar_chart(pd.DataFrame(chart_data).set_index("Subsystem"), height=200)

        st.markdown("---")
        st.subheader("Forensic Decision Dossier")
        st.caption("Deterministic multi-subsystem evidence synthesis and decision transparency.")

        dos_c1, dos_c2 = st.columns(2)
        with dos_c1:
            st.markdown("##### 🎯 Triggered Detection Rules")
            triggered_rules = assessment.get("triggered_rules", [])
            if triggered_rules:
                for tr in triggered_rules:
                    st.markdown(f"- 🏷️ `{tr}`")
            else:
                st.caption("No specific high or medium detection rules were triggered.")

            st.markdown("##### 🔍 Corroborating Evidence Signals")
            sup_ev = assessment.get("supporting_evidence", [])
            if sup_ev:
                for se in sup_ev:
                    st.markdown(f"- **{se.get('signal', 'Signal')}**: {se.get('detail', '')}")
            else:
                st.caption("No positive adversarial corroborating signals identified.")

            st.markdown("##### ⚖️ Contradictory Evidence")
            contradictory = assessment.get("contradictory_evidence", [])
            if contradictory:
                for c in contradictory:
                    st.warning(f"⚠️ {c}")
            else:
                st.caption("No conflicting or contradictory indicators observed.")

        with dos_c2:
            st.markdown("##### ❓ Missing or Unverified Evidence")
            missing = assessment.get("missing_evidence", [])
            if missing:
                for m in missing:
                    st.markdown(f"- ⚪ {m}")
            else:
                st.caption("All primary evidence domains were evaluated.")

            st.markdown("##### 🛡️ Confidence Limitations")
            limitations = assessment.get("confidence_limitations", [])
            if limitations:
                for lim in limitations:
                    st.caption(f"ℹ️ {lim}")
            else:
                st.caption("Standard offline forensic confidence boundaries apply.")

            st.markdown("##### 📋 Recommended Analyst Actions")
            actions = assessment.get("response_recommendations", [])
            if actions:
                for act in actions:
                    st.markdown(f"- [ ] {act}")
            else:
                st.caption("No urgent containment or remediation steps indicated.")

    # Tab 2: Email Metadata
    with tabs[1]:
        st.subheader("RFC 5322 Message Metadata")
        m_col1, m_col2 = st.columns(2)
        with m_col1:
            st.markdown(f"**Subject:** `{report.get('subject') or '(No Subject)'}`")
            st.markdown(f"**Author (From):** `{report.get('from') or '(Unknown)'}`")
            to_list = report.get("to") or []
            st.markdown(
                f"**Recipients (To):** {', '.join(f'`{t}`' for t in to_list) if to_list else '*(None)*'}"
            )
            cc_list = report.get("cc") or []
            if cc_list:
                st.markdown(f"**Carbon Copy (Cc):** {', '.join(f'`{c}`' for c in cc_list)}")
            st.markdown(f"**Date:** `{report.get('date') or '(Not Present)'}`")

        with m_col2:
            st.markdown(f"**Message-ID:** `{report.get('message_id') or '(None)'}`")
            st.markdown(f"**Return-Path:** `{report.get('return_path') or '(None)'}`")
            st.markdown(f"**Reply-To:** `{report.get('reply_to') or '(None)'}`")
            st.markdown(f"**Ingested File Size:** `{report.get('raw_size_bytes', 0):,} bytes`")
            st.markdown("**Target SHA-256:**")
            st.code(report.get("target_sha256", "(none)"))

    # Tab 3: Routing and Received Headers
    with tabs[2]:
        st.subheader("Transit Hop Forensics & Relay Trace")
        hdr_forensics = report.get("header_forensics")
        if not hdr_forensics:
            st.info("No header forensics data available.")
        else:
            route = hdr_forensics.get("route_analysis", {})
            hops = route.get("hops_chronological") or route.get("hops_physical") or []
            if hops:
                hop_rows = []
                for h in hops:
                    delay_val = h.get("delay_seconds")
                    delay_str = f"{delay_val:.1f}s" if delay_val is not None else "-"
                    peer_ip = str(h.get("from_tcp_peer_ip") or h.get("from_claimed_ip") or "")
                    is_internal = peer_ip.startswith(
                        (
                            "10.",
                            "192.168.",
                            "127.",
                            "172.16.",
                            "172.17.",
                            "172.18.",
                            "172.19.",
                            "172.20.",
                            "172.21.",
                            "172.22.",
                            "172.23.",
                            "172.24.",
                            "172.25.",
                            "172.26.",
                            "172.27.",
                            "172.28.",
                            "172.29.",
                            "172.30.",
                            "172.31.",
                        )
                    ) or peer_ip in ("::1", "localhost")
                    boundary = (
                        "Internal (LAN/Edge)"
                        if is_internal
                        else ("External (WAN)" if peer_ip else "Unknown")
                    )
                    hop_rows.append(
                        {
                            "Hop #": h.get("hop_index_physical"),
                            "By Host": h.get("by_host") or "-",
                            "From Host": h.get("from_host") or "-",
                            "Claimed IP": h.get("from_claimed_ip") or "-",
                            "TCP Peer IP": h.get("from_tcp_peer_ip") or "-",
                            "Boundary": boundary,
                            "Transit Delay": delay_str,
                            "Anomalies": ", ".join(h.get("delay_anomalies", [])) or "None",
                        }
                    )
                st.dataframe(pd.DataFrame(hop_rows), use_container_width=True, hide_index=True)
                st.caption(
                    "🛡️ Forensic Transit Principle: Received headers are prepended in reverse chronological order "
                    "(Hop #0 is recipient gateway). Intermediate hops prior to the trusted border gateway "
                    "are untrusted and subject to sender spoofing."
                )
            else:
                st.info("No Received transit hops identified in message headers.")

            st.markdown("---")
            st.subheader("Sender Identity Forensic Alignments")
            ident = hdr_forensics.get("sender_identity", {})
            id_col1, id_col2 = st.columns(2)
            with id_col1:
                st.write(
                    f"- Multiple RFC 5322 From: **{'YES (VIOLATION)' if ident.get('has_multiple_from') else 'NO'}**"
                )
                st.write(
                    f"- Display Name Masquerading: **{'YES (SUSPECT)' if ident.get('is_display_name_spoofed') else 'NO'}**"
                )
                st.write(
                    f"- Mailing List Infrastructure: **{'YES' if ident.get('is_mailing_list') else 'NO'}**"
                )
            with id_col2:
                st.write(
                    f"- From / Reply-To Domain Mismatch: **{'YES' if ident.get('is_from_reply_to_mismatch') else 'NO'}**"
                )
                st.write(
                    f"- From / Return-Path Domain Mismatch: **{'YES' if ident.get('is_from_return_path_mismatch') else 'NO'}**"
                )
                st.write(
                    f"- From / Sender Header Mismatch: **{'YES' if ident.get('is_from_sender_mismatch') else 'NO'}**"
                )

            st.markdown("#### 📘 SOC Guide: Sender Identity Threat Classes")
            g_c1, g_c2, g_c3 = st.columns(3)
            with g_c1:
                st.markdown(
                    """
                    <div class="soc-card" style="padding: 12px;">
                        <div style="font-weight: 700; color: #F472B6; font-size: 0.85rem; margin-bottom: 4px;">Display-Name Spoofing</div>
                        <div style="font-size: 0.76rem; color: #94A3B8; line-height: 1.4;">
                            Adversary places a trusted brand or executive in the free-text display name while transmitting from an unrelated mailbox.
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with g_c2:
                st.markdown(
                    """
                    <div class="soc-card" style="padding: 12px;">
                        <div style="font-weight: 700; color: #38BDF8; font-size: 0.85rem; margin-bottom: 4px;">Domain Impersonation / Lookalike</div>
                        <div style="font-size: 0.76rem; color: #94A3B8; line-height: 1.4;">
                            Adversary registers a typosquatted, homoglyphic, or cousin domain (e.g., <code>micros0ft.com</code>) designed to mimic legitimate domain.
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with g_c3:
                st.markdown(
                    """
                    <div class="soc-card" style="padding: 12px;">
                        <div style="font-weight: 700; color: #A78BFA; font-size: 0.85rem; margin-bottom: 4px;">From / Reply-To Mismatch</div>
                        <div style="font-size: 0.76rem; color: #94A3B8; line-height: 1.4;">
                            Routing deviation directing analyst or victim responses away from the visible sender. Characteristic of BEC wire and payroll fraud.
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    # Tab 4: SPF / DKIM / DMARC
    with tabs[3]:
        st.subheader("Standardized Email Authentication Diagnostics (RFC 9989)")
        auth = report.get("authentication")
        if not auth:
            st.info("No authentication evaluation recorded.")
        else:
            spf = auth.get("spf", {})
            dmarc = auth.get("dmarc", {})
            dkim_list = auth.get("dkim_signatures", [])
            arc = auth.get("arc", {})

            spf_status = str(spf.get("status") or "none")
            dmarc_status = str(dmarc.get("status") or "none")
            sig_count = len(dkim_list)
            first_sig = dkim_list[0] if dkim_list else {}
            dkim_status = str(first_sig.get("status") if sig_count > 0 else "none")
            arc_status = str(arc.get("status") or "none")

            c1, c2, c3, c4 = st.columns(4)

            # SPF Card
            with c1:
                spf_imp = AuthenticationStatus.from_protocol_result(spf_status).analyst_implication
                st.markdown(
                    f"""
                    <div class="soc-card" style="min-height: 290px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                            <span style="font-weight: 700; color: #A78BFA; font-size: 0.9rem;">
                                SPF (RFC 7208) {render_smart_tooltip("ℹ", "RFC 7208 Sender Policy Framework: validates connecting client IP.")}
                            </span>
                            {render_auth_status_pill(spf_status)}
                        </div>
                        <div style="font-size: 0.76rem; color: #94A3B8;">Connecting Client IP:</div>
                        <code>{html.escape(str(spf.get("client_ip") or "None"))}</code>
                        <div style="font-size: 0.76rem; color: #94A3B8; margin-top: 8px;">Evaluated Domain:</div>
                        <code>{html.escape(str(spf.get("relevant_domain") or "None"))}</code>
                        <div style="font-size: 0.76rem; color: #94A3B8; margin-top: 8px;">Analyst Implication:</div>
                        <div style="font-size: 0.72rem; color: #CBD5E1; line-height: 1.35;">{html.escape(spf_imp)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            # DKIM Card
            with c2:
                dkim_imp = AuthenticationStatus.from_protocol_result(
                    dkim_status
                ).analyst_implication
                st.markdown(
                    f"""
                    <div class="soc-card" style="min-height: 290px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                            <span style="font-weight: 700; color: #A78BFA; font-size: 0.9rem;">
                                DKIM (RFC 6376) {render_smart_tooltip("ℹ", "RFC 6376 Cryptographic domain signatures.")}
                            </span>
                            {render_auth_status_pill(dkim_status if sig_count > 0 else "NOT_PRESENT")}
                        </div>
                        <div style="font-size: 0.76rem; color: #94A3B8;">Signatures Detected:</div>
                        <div style="font-size: 1.1rem; font-weight: 700; color: #F8FAFC;">{sig_count}</div>
                        <div style="font-size: 0.76rem; color: #94A3B8; margin-top: 8px;">Signing Domain (d=):</div>
                        <code>{html.escape(str(first_sig.get("relevant_domain") or "None"))}</code>
                        <div style="font-size: 0.76rem; color: #94A3B8; margin-top: 8px;">Analyst Implication:</div>
                        <div style="font-size: 0.72rem; color: #CBD5E1; line-height: 1.35;">{html.escape(dkim_imp)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            # DMARC Card
            with c3:
                dmarc_imp = AuthenticationStatus.from_protocol_result(
                    dmarc_status
                ).analyst_implication
                st.markdown(
                    f"""
                    <div class="soc-card" style="min-height: 290px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                            <span style="font-weight: 700; color: #A78BFA; font-size: 0.9rem;">
                                DMARC (RFC 9989) {render_smart_tooltip("ℹ", "RFC 9989 Domain authentication and alignment policy.")}
                            </span>
                            {render_auth_status_pill(dmarc_status)}
                        </div>
                        <div style="font-size: 0.76rem; color: #94A3B8;">Author Domain (From):</div>
                        <code>{html.escape(str(dmarc.get("from_domain") or dmarc.get("relevant_domain") or "None"))}</code>
                        <div style="font-size: 0.76rem; color: #94A3B8; margin-top: 8px;">Policy (p=):</div>
                        <code>{html.escape(str(dmarc.get("policy") or "none"))}</code>
                        <div style="font-size: 0.76rem; color: #94A3B8; margin-top: 8px;">Analyst Implication:</div>
                        <div style="font-size: 0.72rem; color: #CBD5E1; line-height: 1.35;">{html.escape(dmarc_imp)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            # ARC Card
            with c4:
                arc_imp = AuthenticationStatus.from_protocol_result(arc_status).analyst_implication
                st.markdown(
                    f"""
                    <div class="soc-card" style="min-height: 290px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                            <span style="font-weight: 700; color: #A78BFA; font-size: 0.9rem;">
                                ARC (RFC 8617) {render_smart_tooltip("ℹ", "RFC 8617 Authenticated Received Chain across intermediate mail gateways.")}
                            </span>
                            {render_auth_status_pill(arc_status)}
                        </div>
                        <div style="font-size: 0.76rem; color: #94A3B8;">Chain Length:</div>
                        <div style="font-size: 1.1rem; font-weight: 700; color: #F8FAFC;">{arc.get("chain_length", 0)} Hop(s)</div>
                        <div style="font-size: 0.76rem; color: #94A3B8; margin-top: 8px;">Chain Complete:</div>
                        <code>{"YES" if arc.get("is_chain_complete") else "NO"}</code>
                        <div style="font-size: 0.76rem; color: #94A3B8; margin-top: 8px;">Analyst Implication:</div>
                        <div style="font-size: 0.72rem; color: #CBD5E1; line-height: 1.35;">{html.escape(arc_imp)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    # Tab 5: URLs & Domains
    with tabs[4]:
        st.subheader("Extracted URLs & Domain Intelligence")
        url_data = report.get("url_analysis")
        if not url_data:
            st.info("No URLs extracted or analyzed in this message.")
        else:
            urls = url_data.get("extracted_urls", [])
            st.markdown(f"**Total Extracted Observables:** `{len(urls)}`")
            if urls:
                url_rows = []
                for u in urls:
                    url_rows.append(
                        {
                            "Raw URL": u.get("raw_url"),
                            "Defanged / Normalized": u.get("normalized_url") or u.get("raw_url"),
                            "Source Location": u.get("source_location"),
                            "Anchor Text": u.get("anchor_text") or "-",
                        }
                    )
                st.dataframe(pd.DataFrame(url_rows), use_container_width=True, hide_index=True)

                st.markdown("#### Quick URL Deep-Dive (Anchored Floating Detail Panels)")
                cols_count = min(3, len(urls))
                url_btn_cols = st.columns(cols_count)
                for idx, u in enumerate(urls[:6]):
                    raw_u = u.get("raw_url", "")
                    norm_u = u.get("normalized_url") or raw_u
                    meta = {
                        "url": norm_u,
                        "raw_url": raw_u,
                        "source_location": u.get("source_location"),
                        "anchor_text": u.get("anchor_text"),
                    }
                    with url_btn_cols[idx % cols_count]:
                        st.markdown(
                            f'<div style="margin-bottom: 8px;">'
                            f"{render_floating_url_trigger(raw_u, meta, label=f'Inspect Observable #{idx + 1}')}"
                            f"</div>",
                            unsafe_allow_html=True,
                        )

            domains = url_data.get("domains_analyzed", [])
            if domains:
                st.markdown("### Domain Structural Scrutiny & Lookalikes")
                dom_rows = [
                    {
                        "Domain": d.get("domain") or d.get("raw_hostname"),
                        "Brand Impersonation": f"YES ({d.get('lookalike_matched_brand')})"
                        if d.get("is_lookalike")
                        else "NO",
                        "Entropy Score": f"{d.get('entropy_score', 0.0):.2f}"
                        if d.get("entropy_score") is not None
                        else "-",
                        "High Entropy": "YES" if d.get("has_high_entropy") else "NO",
                        "IP Literal Host": "YES" if d.get("is_ip_address") else "NO",
                    }
                    for d in domains
                ]
                st.dataframe(pd.DataFrame(dom_rows), use_container_width=True, hide_index=True)

    # Tab 6: Attachments
    with tabs[5]:
        st.subheader("Attachment Inspection & Archive Forensics")
        att_data = report.get("attachment_inspection")
        if not att_data or not att_data.get("inspected_attachments"):
            st.info("No email attachments identified.")
        else:
            atts = att_data.get("inspected_attachments", [])
            att_rows = []
            for a in atts:
                att_rows.append(
                    {
                        "ID": a.get("attachment_id"),
                        "Filename": a.get("sanitized_filename"),
                        "Declared MIME": a.get("declared_mime_type"),
                        "Detected Type": a.get("detected_file_type"),
                        "Active Macros": "YES" if a.get("has_active_content") else "NO",
                        "RTLO Unicode": "YES" if a.get("has_rtlo") else "NO",
                        "Archive": "YES" if a.get("is_archive") else "NO",
                        "SHA-256": a.get("sha256")[:20] + "...",
                    }
                )
            st.dataframe(pd.DataFrame(att_rows), use_container_width=True, hide_index=True)

    # Tab 7: Reputation
    with tabs[6]:
        st.subheader("Consent-Controlled Threat Intelligence")
        rep_data = report.get("reputation_enrichment")
        if not rep_data or not rep_data.get("consent_granted"):
            st.info(
                "External threat intelligence queries were bypassed "
                "(Offline mode enforced or analyst authorization not granted)."
            )
        else:
            st.success(f"Analyst Authorization: `{rep_data.get('analyst_id')}`")
            results = rep_data.get("results", [])
            if results:
                rep_rows = [
                    {
                        "Observable": r.get("target"),
                        "Type": r.get("query_type"),
                        "Provider": r.get("provider_name"),
                        "Malicious": "YES" if r.get("is_malicious") else "NO",
                        "Score / Ratio": f"{r.get('malicious_count')}/{r.get('total_engines')}",
                        "Cache Hit": "YES" if r.get("cached") else "NO",
                    }
                    for r in results
                ]
                st.dataframe(pd.DataFrame(rep_rows), use_container_width=True, hide_index=True)

    # Tab 8: Detailed Findings
    with tabs[7]:
        st.subheader(f"Discovered Forensic Findings ({len(findings)})")
        if not findings:
            st.success("Zero anomalies or adversarial indicators identified.")
        else:
            for f in findings:
                sev = f.get("severity", "INFO")
                title = f.get("title", "Finding")
                fid = f.get("finding_id", "PL-000")
                impact = f.get("score_impact", 0.0)
                desc = f.get("description", "")
                lim = f.get("limitations", "")

                with st.expander(f"[{sev}] {title} ({fid}) — Impact: +{impact:.1f}"):
                    st.markdown(
                        f"**Category:** `{f.get('category')}` | **Severity:** {render_severity_pill(sev)} | "
                        f"**Confidence:** `{f.get('confidence')}`",
                        unsafe_allow_html=True,
                    )
                    st.write(desc)
                    if lim:
                        st.caption(f"**Forensic Limitations:** {lim}")
                    evidence = f.get("evidence")
                    if evidence:
                        st.markdown(
                            f'<div style="margin: 8px 0;">'
                            f"{render_floating_evidence_trigger(fid, evidence, label='Open Floating Evidence Inspector')}"
                            f"</div>",
                            unsafe_allow_html=True,
                        )
                        st.markdown("**Corroborating Evidence:**")
                        st.json(evidence)

    # Tab 9: Timeline
    with tabs[8]:
        st.subheader("Case Forensics Chronology")
        st.caption("Sequential event trace from transmission to SOC intake.")
        t_rows = [
            {
                "Stage": "1. Ingestion",
                "Event": "Message received into PhishLens buffer",
                "Timestamp": case_record.get("created_at"),
            },
            {
                "Stage": "2. Header Forensics",
                "Event": "Transit hops and identity alignment evaluated",
                "Timestamp": "-",
            },
            {
                "Stage": "3. Authentication",
                "Event": "SPF, DKIM, and DMARC evaluated",
                "Timestamp": "-",
            },
            {
                "Stage": "4. URL & Domain Intel",
                "Event": "Normalized URLs and tested for lookalike patterns",
                "Timestamp": "-",
            },
            {
                "Stage": "5. Attachment Safety",
                "Event": "MIME sniffed and macro inspection executed",
                "Timestamp": "-",
            },
            {
                "Stage": "6. Scoring Synthesis",
                "Event": f"Verdict '{assessment.get('verdict')}' produced with score {assessment.get('risk_score')}",
                "Timestamp": "-",
            },
        ]
        st.dataframe(pd.DataFrame(t_rows), use_container_width=True, hide_index=True)

    # Tab 10: Deliverables
    with tabs[9]:
        st.subheader("Export Investigation Deliverables")
        st.caption("Archive, export, or integrate investigation findings into ticketing systems.")

        d_col1, d_col2, d_col3 = st.columns(3)
        with d_col1:
            json_blob = json.dumps(report, indent=2)
            st.download_button(
                "⬇️ Download Structured JSON",
                data=json_blob,
                file_name=f"{selected_case}_report.json",
                mime="application/json",
                use_container_width=True,
            )
        with d_col2:
            md_lines = [
                f"# PhishLens Investigation Case Dossier: {selected_case}",
                f"**Verdict:** {assessment.get('verdict')}",
                f"**Risk Score:** {assessment.get('risk_score')} / 100",
                f"**Evidence Sufficiency:** {evidence_sufficiency}",
                f"**Subject:** {report.get('subject')}",
                f"**Author (From):** {report.get('from')}",
                f"**Forensic Rationale:** {assessment.get('justification')}",
                "",
                "## Findings:",
            ]
            for f in findings:
                md_lines.append(
                    f"- **[{f.get('severity')}] {f.get('title')}** (`{f.get('finding_id')}`): {f.get('description')}"
                )
            st.download_button(
                "⬇️ Download Markdown Brief",
                data="\n".join(md_lines),
                file_name=f"{selected_case}_report.md",
                mime="text/markdown",
                use_container_width=True,
            )
        with d_col3:
            html_blob = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{selected_case}</title></head>
<body style="background:#0B0B14;color:#F8FAFC;font-family:sans-serif;padding:24px;">
<h1 style="color:#A78BFA;">PhishLens Report: {html.escape(selected_case)}</h1>
<p><strong>Verdict:</strong> {html.escape(str(assessment.get("verdict")))} | <strong>Risk Score:</strong> {assessment.get("risk_score")}/100</p>
<p><strong>Subject:</strong> {html.escape(str(report.get("subject")))}</p>
<hr style="border-color:#302B45;">
<h3>Findings ({len(findings)})</h3>
{"".join(f"<p><strong>[{html.escape(str(f.get('severity')))}]</strong> {html.escape(str(f.get('title')))}: {html.escape(str(f.get('description')))}</p>" for f in findings)}
</body></html>"""
            st.download_button(
                "⬇️ Download HTML Report",
                data=html_blob,
                file_name=f"{selected_case}_report.html",
                mime="text/html",
                use_container_width=True,
            )

        st.markdown("---")
        st.subheader("Portfolio Interoperability & Handoff Packages")
        st.caption(
            "Structured JSON exports designed for sister portfolio tools and SIEM ticketing."
        )

        p_col1, p_col2, p_col3 = st.columns(3)
        with p_col1:
            intel_payload = export_intelgraph_indicators(report)
            st.download_button(
                "🌐 Download IntelGraph IOCs",
                data=json.dumps(intel_payload, indent=2),
                file_name=f"{selected_case}_intelgraph.json",
                mime="application/json",
                use_container_width=True,
                help="Normalized observables (domains, IPs, URLs, hashes) for IntelGraph IOC graph repository.",
            )
        with p_col2:
            bs_payload = export_binaryscope_attachments(report)
            st.download_button(
                "🔬 Download BinaryScope Triage",
                data=json.dumps(bs_payload, indent=2),
                file_name=f"{selected_case}_binaryscope.json",
                mime="application/json",
                use_container_width=True,
                help="Attachment metadata and hashes for BinaryScope static reverse engineering.",
            )
        with p_col3:
            soc_payload = export_soc_handoff(report)
            st.download_button(
                "📋 Download SOC Handoff Package",
                data=json.dumps(soc_payload, indent=2),
                file_name=f"{selected_case}_soc_handoff.json",
                mime="application/json",
                use_container_width=True,
                help="Complete IR package with response checklist and evidence dossier for ticketing systems.",
            )
