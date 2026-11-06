"""
Standalone URL & Domain Investigation View (Milestone M9).
"""

import html
import json

import streamlit as st

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.parsers.url_extractor import normalize_defanged_url
from phishlens.ui.components import (
    render_metric_card,
    render_severity_pill,
    render_sufficiency_pill,
    render_top_bar,
    render_verdict_pill,
)
from phishlens.ui.floating import (
    render_floating_url_trigger,
)


def render_url_investigation(engine: PhishLensEngine) -> None:
    """Render dedicated standalone URL investigation workbench."""
    render_top_bar("URL Investigation")

    st.title("🔗 Standalone URL & Domain Scanner")
    st.caption(
        "Safe static evaluation of suspicious links, phishing kits, and lookalike domains. "
        "Strictly zero outbound HTTP requests, redirects, or sandbox detonations."
    )

    st.markdown(
        """
        <div style="background: rgba(139, 92, 246, 0.08); border: 1px solid #302B45; border-radius: 8px; padding: 14px 18px; margin-bottom: 20px;">
            <div style="display: flex; align-items: center; gap: 8px;">
                <span style="font-size: 1.1rem;">🛡️</span>
                <span style="color: #A78BFA; font-weight: 700; font-size: 0.9rem;">Defensive Static Forensics</span>
            </div>
            <div style="color: #94A3B8; font-size: 0.8rem; margin-top: 4px;">
                Supports defanged URLs (e.g., <code>hxxps://</code>, <code>[.]</code>, <code>[dot]</code>), bare hostnames,
                and multipart query parameters. Lexical heuristics, brand lookalike algorithms, and credential path patterns
                operate entirely in-memory.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Input Section
    col_input, col_presets = st.columns([3, 1])
    with col_presets:
        st.markdown("#### Quick Load Samples")
        if st.button("Sample 1: PayPal Lookalike", use_container_width=True):
            st.session_state["url_input_text"] = (
                "hxxps://paypal-security-update[.]com/login/verify.php"
            )
        if st.button("Sample 2: Internal IP Literal", use_container_width=True):
            st.session_state["url_input_text"] = "http://192.168.1.100:8080/admin/auth"
        if st.button("Sample 3: Multi-URL Phish Batch", use_container_width=True):
            st.session_state["url_input_text"] = (
                "hxxps://login-microsoftonline[.]com/common/oauth2\n"
                "http://secure-banking-update.net/signin\n"
                "https://www.google.com"
            )

    with col_input:
        default_val = st.session_state.get("url_input_text", "")
        url_text = st.text_area(
            "Enter suspicious URLs (one per line or comma-separated):",
            value=default_val,
            height=140,
            placeholder="e.g. hxxps://secure-account-verify[.]com/login\nhttp://10.0.0.1/auth\nwww.chase-online-login.xyz",
        )

    if st.button("🚀 Analyze URLs", type="primary", use_container_width=True):
        if not url_text.strip():
            st.warning("Please enter at least one URL or hostname to analyze.")
            return

        raw_urls = [
            line.strip() for line in url_text.replace(",", "\n").splitlines() if line.strip()
        ]

        with st.spinner(
            "Extracting structural metadata, evaluating lookalikes, and synthesizing risk..."
        ):
            url_report, findings, summary = engine.analyze_urls(raw_urls)
            st.session_state["last_url_scan"] = {
                "report": url_report,
                "findings": findings,
                "summary": summary,
                "raw_urls": raw_urls,
            }

    # Display Results if available
    if "last_url_scan" in st.session_state:
        scan = st.session_state["last_url_scan"]
        url_report = scan["report"]
        findings = scan["findings"]
        summary = scan["summary"]

        st.markdown("---")
        st.subheader("Batch Investigation Results")

        # Top Metric Cards
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            render_metric_card(
                "Batch Verdict",
                summary.verdict.value,
                "Synthesized risk assessment",
                badge=render_verdict_pill(summary.verdict.value),
            )
        with c2:
            render_metric_card(
                "Risk Score",
                f"{summary.risk_score:.1f}/100",
                f"Confidence: {summary.confidence.value}",
            )
        with c3:
            render_metric_card(
                "URLs Analyzed",
                len(url_report.extracted_urls),
                f"Unique Domains: {len(url_report.domains_analyzed)}",
            )
        with c4:
            render_metric_card(
                "Findings Count",
                len(findings),
                f"Evidence: {summary.evidence_sufficiency.value}",
                badge=render_sufficiency_pill(summary.evidence_sufficiency.value),
            )

        st.info(f"**Forensic Rationale:** {summary.justification}")

        # Individual URL Breakdown Cards
        st.markdown("### Observable Breakdown & Structural Intelligence")

        for idx, u in enumerate(url_report.extracted_urls):
            p = url_report.parsed_urls[idx] if idx < len(url_report.parsed_urls) else None
            norm_url = u.normalized_url or normalize_defanged_url(u.raw_url)[0]
            # Find domain intelligence for this URL's domain
            domain_meta = next(
                (
                    d
                    for d in url_report.domains_analyzed
                    if (p and (d.raw_hostname == p.hostname or d.raw_hostname == p.raw_host))
                ),
                None,
            )
            reg_domain = domain_meta.registrable_domain if domain_meta else None

            # Lookalike match for this domain
            lk_match = next(
                (
                    m
                    for m in url_report.lookalike_matches
                    if (
                        p
                        and (
                            m.candidate_label == p.hostname
                            or (reg_domain and m.candidate_label in reg_domain)
                        )
                    )
                ),
                None,
            )

            # Filter findings relevant to this URL
            url_findings = [
                f
                for f in findings
                if (norm_url in " ".join(str(e.get("value", "")) for e in f.evidence))
                or (
                    p
                    and p.hostname
                    and p.hostname in " ".join(str(e.get("value", "")) for e in f.evidence)
                )
                or (
                    reg_domain
                    and reg_domain in " ".join(str(e.get("value", "")) for e in f.evidence)
                )
            ]

            url_meta = {
                "url": norm_url,
                "raw_url": u.raw_url,
                "hostname": p.hostname if p else None,
                "registrable_domain": reg_domain,
                "scheme": p.scheme if p else None,
                "port": p.port if p else None,
                "is_ip_literal": domain_meta.is_ip_literal if domain_meta else False,
                "is_lookalike": bool(lk_match),
                "lookalike_matched_brand": lk_match.matched_brand if lk_match else None,
                "lookalike_match_type": lk_match.match_type if lk_match else None,
                "findings": [
                    {"finding_id": f.finding_id, "title": f.title, "severity": f.severity.value}
                    for f in url_findings
                ],
            }

            st.markdown(
                f"""
                <div class="soc-card">
                    <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px;">
                        <div style="flex: 1; min-width: 200px;">
                            <span style="font-size: 0.72rem; color: #94A3B8; text-transform: uppercase; letter-spacing: 0.5px;">URL Observable #{idx + 1}</span>
                            <div style="font-size: 1.05rem; font-weight: 700; color: #F8FAFC; margin-top: 2px;" class="break-words">
                                <code>{html.escape(norm_url)}</code>
                            </div>
                            <div style="font-size: 0.75rem; color: #94A3B8; margin-top: 4px;">
                                Raw Input: <span class="break-words" style="color: #A78BFA;">{html.escape(u.raw_url)}</span>
                            </div>
                        </div>
                        <div style="margin-left: 12px;">
                            {render_floating_url_trigger(norm_url, url_meta, label="Floating Detail Sheet")}
                        </div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            col_meta1, col_meta2, col_meta3, col_meta4 = st.columns(4)
            with col_meta1:
                st.caption("Hostname / Netloc")
                st.code((p.hostname if p else None) or (p.raw_host if p else None) or "(none)")
            with col_meta2:
                st.caption("Registrable Domain")
                st.code(reg_domain or "(none)")
            with col_meta3:
                st.caption("Scheme & Port")
                port_str = f":{p.port}" if (p and p.port) else ""
                scheme_str = (p.scheme.upper() if p else "UNKNOWN") + port_str
                st.code(scheme_str)
            with col_meta4:
                st.caption("IP Literal")
                st.code("YES" if (domain_meta and domain_meta.is_ip_literal) else "NO")

            # Domain Lookalike or Anomaly details
            if lk_match:
                st.error(
                    f"🚨 **Lookalike Impersonation Suspected!** "
                    f"Matches brand: `{lk_match.matched_brand}` "
                    f"(Match type: `{lk_match.match_type}`)"
                )
            if domain_meta and domain_meta.is_suspicious_tld:
                st.warning(
                    f"⚠️ **Suspicious TLD:** Domain uses high-risk or suspicious TLD (`.{domain_meta.suffix}`)."
                )
            if domain_meta and domain_meta.has_confusables:
                st.warning(
                    "⚠️ **Homoglyph / Confusables Detected:** Domain contains confusable characters."
                )
            if domain_meta and domain_meta.warnings:
                for w in domain_meta.warnings:
                    st.info(f"ℹ️ {w}")

            # Display specific findings for this URL
            if url_findings:
                st.markdown(f"**Discovered Findings for URL #{idx + 1}:**")
                for f in url_findings:
                    st.markdown(
                        f"- {render_severity_pill(f.severity.value)} **{f.title}** (`{f.finding_id}`) "
                        f"— Score impact: `+{f.score_impact:.1f}` pts. {f.description}",
                        unsafe_allow_html=True,
                    )
            else:
                st.caption("No specific high-confidence anomalies triggered for this URL.")

        # Batch Export Deliverables
        st.markdown("---")
        st.subheader("Export URL Scan Deliverables")
        exp_col1, exp_col2 = st.columns(2)
        with exp_col1:
            export_dict = {
                "scan_type": "STANDALONE_URL_INVESTIGATION",
                "verdict": summary.verdict.value,
                "risk_score": summary.risk_score,
                "confidence": summary.confidence.value,
                "justification": summary.justification,
                "extracted_urls": [
                    {
                        "raw_url": u.raw_url,
                        "normalized_url": u.normalized_url or normalize_defanged_url(u.raw_url)[0],
                        "hostname": (
                            url_report.parsed_urls[i].hostname
                            if i < len(url_report.parsed_urls)
                            else None
                        ),
                        "registrable_domain": next(
                            (
                                d.registrable_domain
                                for d in url_report.domains_analyzed
                                if i < len(url_report.parsed_urls)
                                and (
                                    d.raw_hostname == url_report.parsed_urls[i].hostname
                                    or d.raw_hostname == url_report.parsed_urls[i].raw_host
                                )
                            ),
                            None,
                        ),
                        "scheme": (
                            url_report.parsed_urls[i].scheme
                            if i < len(url_report.parsed_urls)
                            else None
                        ),
                        "is_ip_literal": next(
                            (
                                d.is_ip_literal
                                for d in url_report.domains_analyzed
                                if i < len(url_report.parsed_urls)
                                and (
                                    d.raw_hostname == url_report.parsed_urls[i].hostname
                                    or d.raw_hostname == url_report.parsed_urls[i].raw_host
                                )
                            ),
                            False,
                        ),
                    }
                    for i, u in enumerate(url_report.extracted_urls)
                ],
                "findings": [
                    {
                        "finding_id": f.finding_id,
                        "title": f.title,
                        "severity": f.severity.value,
                        "impact": f.score_impact,
                        "description": f.description,
                    }
                    for f in findings
                ],
            }
            st.download_button(
                "⬇️ Download Scan JSON",
                data=json.dumps(export_dict, indent=2),
                file_name="phishlens_url_scan.json",
                mime="application/json",
                use_container_width=True,
            )
        with exp_col2:
            md_lines = [
                "# PhishLens Standalone URL Investigation Report",
                f"**Batch Verdict:** {summary.verdict.value}",
                f"**Risk Score:** {summary.risk_score:.1f} / 100",
                f"**Confidence:** {summary.confidence.value}",
                f"**Evidence Sufficiency:** {summary.evidence_sufficiency.value}",
                "",
                f"**Rationale:** {summary.justification}",
                "",
                "## Analyzed URLs:",
            ]
            for idx, u in enumerate(url_report.extracted_urls):
                md_lines.append(f"{idx + 1}. `{u.normalized_url or u.raw_url}`")
            md_lines.append("")
            md_lines.append("## Discovered Findings:")
            for f in findings:
                md_lines.append(
                    f"- **[{f.severity.value}] {f.title}** (`{f.finding_id}`): {f.description}"
                )

            st.download_button(
                "⬇️ Download Markdown Report",
                data="\n".join(md_lines),
                file_name="phishlens_url_scan.md",
                mime="text/markdown",
                use_container_width=True,
            )
