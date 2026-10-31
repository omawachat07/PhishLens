"""
Investigation Deep-Dive View (Milestone M9).
"""

import html
import json

import pandas as pd
import streamlit as st

from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import render_verdict_pill


def render_investigation_view(db: InvestigationDatabase) -> None:
    """Render comprehensive multi-tab case investigation interface."""
    st.title("🔍 Case Investigation Deep-Dive")

    active_id = st.session_state.get("active_case_id")
    cases = db.list_investigations(limit=100)
    case_ids = [c["case_id"] for c in cases]

    if not case_ids:
        st.warning("No cases found in database. Ingest an email in 'New Analysis' first.")
        return

    # Case Selector
    selected_case = st.selectbox(
        "Active Case:",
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

    # Top Case Summary Header
    st.markdown(
        f"""
        <div style="background-color: #111827; border: 1px solid #1e293b; border-radius: 8px; padding: 20px; margin-bottom: 20px;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <span style="font-size: 0.8rem; color: #64748b; text-transform: uppercase;">Case Record</span>
                    <h2 style="margin: 0; color: #f8fafc;">{html.escape(selected_case)}</h2>
                    <div style="color: #94a3b8; font-size: 0.85rem; margin-top: 4px;">Target SHA-256: <code>{report.get("target_sha256", "")}</code></div>
                </div>
                <div style="text-align: right;">
                    <div style="margin-bottom: 6px;">{render_verdict_pill(assessment.get("verdict", "INCONCLUSIVE"))}</div>
                    <div style="font-size: 1.6rem; font-weight: 800; color: #f8fafc;">
                        {assessment.get("risk_score", 0.0)} <span style="font-size: 0.85rem; color: #64748b;">/ 100</span>
                    </div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tabs = st.tabs(
        [
            "📊 Overview",
            "🛣️ Routing & Headers",
            "🔑 Authentication",
            "🔗 URLs & Domains",
            "📎 Attachments",
            "🛡️ Reputation",
            "🚨 Findings (" + str(len(findings)) + ")",
            "💾 Deliverables",
        ]
    )

    # Tab 1: Overview
    with tabs[0]:
        st.subheader("Executive Summary & Risk Justification")
        st.info(assessment.get("justification", "No justification recorded."))

        col1, col2 = st.columns(2)
        with col1:
            st.markdown("### Message Metadata")
            st.markdown(f"**Subject:** `{report.get('subject') or '(No Subject)'}`")
            st.markdown(f"**From:** `{report.get('from') or '(Unknown)'}`")
            to_list = report.get("to") or []
            st.markdown(
                f"**To:** {', '.join(f'`{t}`' for t in to_list) if to_list else '*(None)*'}"
            )
            st.markdown(f"**Created At:** `{case_record.get('created_at')}`")

        with col2:
            st.markdown("### Categorical Risk Distribution")
            chart_data = {
                "Subsystem": [
                    "Headers",
                    "Authentication",
                    "URLs/Domains",
                    "Attachments",
                    "Reputation",
                ],
                "Risk Score": [
                    breakdown.get("header_score", 0.0),
                    breakdown.get("auth_score", 0.0),
                    breakdown.get("url_score", 0.0),
                    breakdown.get("attachment_score", 0.0),
                    breakdown.get("reputation_score", 0.0),
                ],
            }
            st.bar_chart(pd.DataFrame(chart_data).set_index("Subsystem"))

    # Tab 2: Routing & Headers
    with tabs[1]:
        st.subheader("Transit Hop Forensics")
        hdr_forensics = report.get("header_forensics")
        if not hdr_forensics:
            st.info("No header forensics data available.")
        else:
            route = hdr_forensics.get("route_analysis", {})
            hops = route.get("hops_chronological") or route.get("hops_physical") or []
            if hops:
                hop_rows = []
                for h in hops:
                    hop_rows.append(
                        {
                            "Hop #": h.get("hop_index_physical"),
                            "By Host": h.get("by_host") or "-",
                            "From Host": h.get("from_host") or "-",
                            "Claimed IP": h.get("from_claimed_ip") or "-",
                            "TCP Peer IP": h.get("from_tcp_peer_ip") or "-",
                            "Delay (s)": f"{h.get('delay_seconds'):.1f}"
                            if h.get("delay_seconds") is not None
                            else "-",
                        }
                    )
                st.dataframe(pd.DataFrame(hop_rows), use_container_width=True, hide_index=True)
            else:
                st.write("No Received hops discovered.")

            st.markdown("### Sender Identity Alignments")
            ident = hdr_forensics.get("sender_identity", {})
            st.write(f"- Multiple From Addresses: **{ident.get('has_multiple_from', False)}**")
            st.write(
                f"- Display Name Spoofing Suspected: **{ident.get('is_display_name_spoofed', False)}**"
            )
            st.write(
                f"- From / Reply-To Mismatch: **{ident.get('is_from_reply_to_mismatch', False)}**"
            )
            st.write(
                f"- From / Return-Path Mismatch: **{ident.get('is_from_return_path_mismatch', False)}**"
            )

    # Tab 3: Authentication
    with tabs[2]:
        st.subheader("Email Authentication Diagnostics")
        auth = report.get("authentication")
        if not auth:
            st.info("No authentication evaluation recorded.")
        else:
            c1, c2, c3 = st.columns(3)
            spf = auth.get("spf", {})
            dmarc = auth.get("dmarc", {})
            dkim_list = auth.get("dkim_signatures", [])

            with c1:
                st.markdown("#### SPF Evaluation")
                st.write(f"Status: **{spf.get('status', 'NONE').upper()}**")
                st.write(f"Client IP: `{spf.get('client_ip') or 'None'}`")
                st.write(f"Evaluated Scope: `{spf.get('relevant_domain') or 'None'}`")

            with c2:
                st.markdown("#### DMARC (RFC 9989)")
                st.write(f"Status: **{dmarc.get('status', 'NONE').upper()}**")
                st.write(
                    f"Author Domain: `{dmarc.get('from_domain') or dmarc.get('relevant_domain') or 'None'}`"
                )
                st.write(
                    f"Effective Policy: `{dmarc.get('effective_policy') or dmarc.get('policy') or 'none'}`"
                )
                st.write(f"Subdomain Policy: `{dmarc.get('subdomain_policy') or 'none'}`")
                st.write(f"Test Mode (t=y): **{dmarc.get('is_test_mode', False)}**")

            with c3:
                st.markdown("#### DKIM Signatures")
                st.write(f"Signatures Count: **{len(dkim_list)}**")
                for idx, d in enumerate(dkim_list):
                    st.write(
                        f"Sig #{idx + 1}: **{d.get('status', 'NONE').upper()}** (domain: `{d.get('relevant_domain')}`)"
                    )

    # Tab 4: URLs & Domains
    with tabs[3]:
        st.subheader("URL & Domain Intelligence")
        url_data = report.get("url_analysis")
        if not url_data:
            st.info("No URL analysis recorded.")
        else:
            urls = url_data.get("extracted_urls", [])
            st.markdown(f"**Total Extracted URLs:** {len(urls)}")
            if urls:
                url_rows = []
                for u in urls:
                    url_rows.append(
                        {
                            "Raw URL": u.get("raw_url"),
                            "Defanged URL": u.get("normalized_url") or u.get("raw_url"),
                            "Location": u.get("source_location"),
                            "Anchor Text": u.get("anchor_text") or "-",
                        }
                    )
                st.dataframe(pd.DataFrame(url_rows), use_container_width=True, hide_index=True)

            domains = url_data.get("domains_analyzed", [])
            if domains:
                st.markdown("### Domain Reputation & Entropy")
                dom_rows = [
                    {
                        "Domain": d.get("domain"),
                        "Lookalike Impersonation": d.get("is_lookalike", False),
                        "High Entropy": d.get("has_high_entropy", False),
                        "IP Host": d.get("is_ip_address", False),
                    }
                    for d in domains
                ]
                st.dataframe(pd.DataFrame(dom_rows), use_container_width=True, hide_index=True)

    # Tab 5: Attachments
    with tabs[4]:
        st.subheader("Attachment Inspection & Archive Forensics")
        att_data = report.get("attachment_inspection")
        if not att_data or not att_data.get("inspected_attachments"):
            st.info("No attachments present in this email.")
        else:
            atts = att_data.get("inspected_attachments", [])
            att_rows = []
            for a in atts:
                att_rows.append(
                    {
                        "ID": a.get("attachment_id"),
                        "Filename": a.get("sanitized_filename"),
                        "Declared MIME": a.get("declared_mime_type"),
                        "Sniffed Type": a.get("detected_file_type"),
                        "Active Content / Macros": "YES" if a.get("has_active_content") else "NO",
                        "RTLO": "YES" if a.get("has_rtlo") else "NO",
                        "Archive": "YES" if a.get("is_archive") else "NO",
                        "SHA-256": a.get("sha256")[:16] + "...",
                    }
                )
            st.dataframe(pd.DataFrame(att_rows), use_container_width=True, hide_index=True)

    # Tab 6: Reputation
    with tabs[5]:
        st.subheader("Consent-Controlled Threat Intelligence")
        rep_data = report.get("reputation_enrichment")
        if not rep_data or not rep_data.get("consent_granted"):
            st.info(
                "External threat intelligence lookups were skipped (Analyst consent not granted or offline mode active)."
            )
        else:
            st.success(f"Consent authorized by: `{rep_data.get('analyst_id')}`")
            results = rep_data.get("results", [])
            if results:
                rep_rows = [
                    {
                        "Target": r.get("target"),
                        "Type": r.get("query_type"),
                        "Provider": r.get("provider_name"),
                        "Malicious": r.get("is_malicious"),
                        "Engines": f"{r.get('malicious_count')}/{r.get('total_engines')}",
                        "Cached": r.get("cached"),
                    }
                    for r in results
                ]
                st.dataframe(pd.DataFrame(rep_rows), use_container_width=True, hide_index=True)

    # Tab 7: Findings
    with tabs[6]:
        st.subheader(f"Detailed Forensic Findings ({len(findings)})")
        if not findings:
            st.success("No anomalies or policy failures identified.")
        else:
            for f in findings:
                sev = f.get("severity", "INFO")
                title = f.get("title", "Finding")
                fid = f.get("finding_id", "PL-000")
                impact = f.get("score_impact", 0.0)
                desc = f.get("description", "")
                lim = f.get("limitations", "")

                with st.expander(f"[{sev}] {title} ({fid})"):
                    st.markdown(
                        f"**Category:** `{f.get('category')}` | **Impact:** `+{impact:.1f}` | **Confidence:** `{f.get('confidence')}`"
                    )
                    st.write(desc)
                    st.caption(f"Forensic Limitations: {lim}")
                    evidence = f.get("evidence")
                    if evidence:
                        st.json(evidence)

    # Tab 8: Deliverables
    with tabs[7]:
        st.subheader("Export Investigation Deliverables")
        st.caption(
            "Download forensic reports for external archival, ticketing, or SIEM integration."
        )

        col_a, col_b, col_c = st.columns(3)
        with col_a:
            json_blob = json.dumps(report, indent=2)
            st.download_button(
                "⬇️ Download Structured JSON",
                data=json_blob,
                file_name=f"{selected_case}_report.json",
                mime="application/json",
                use_container_width=True,
            )
        with col_b:
            # Generate markdown brief on the fly
            md_lines = [
                f"# PhishLens Investigation: {selected_case}",
                f"**Verdict:** {assessment.get('verdict')}",
                f"**Risk Score:** {assessment.get('risk_score')} / 100",
                f"**Subject:** {report.get('subject')}",
                f"**From:** {report.get('from')}",
                f"**Rationale:** {assessment.get('justification')}",
                "",
                "## Findings:",
            ]
            for f in findings:
                md_lines.append(
                    f"- **[{f.get('severity')}] {f.get('title')}** (`{f.get('finding_id')}`): {f.get('description')}"
                )
            md_blob = "\n".join(md_lines)
            st.download_button(
                "⬇️ Download Markdown Brief",
                data=md_blob,
                file_name=f"{selected_case}_report.md",
                mime="text/markdown",
                use_container_width=True,
            )
        with col_c:
            # We can download a clean HTML deliverable
            html_blob = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{selected_case}</title></head>
<body style="background:#0b0f19;color:#e2e8f0;font-family:sans-serif;padding:24px;">
<h1>PhishLens Report: {html.escape(selected_case)}</h1>
<p><strong>Verdict:</strong> {html.escape(str(assessment.get("verdict")))} | <strong>Risk Score:</strong> {assessment.get("risk_score")}/100</p>
<p><strong>Subject:</strong> {html.escape(str(report.get("subject")))}</p>
<hr>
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
