"""
Threat Intelligence and Brand Watchlist View.
Presents local heuristic dictionaries, reputation architecture, and data privacy boundaries.
"""

import streamlit as st

from phishlens.detectors.lookalike_detector import LookalikeDetector
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import render_metric_card, render_top_bar


def render_threat_intel(db: InvestigationDatabase) -> None:
    """Render threat intelligence center, cached observables, and brand watchlists."""
    render_top_bar("Threat Intelligence")

    st.title("Threat Intelligence & Observables")
    st.caption(
        "Manage monitored brand assets, inspect local reputation caches, and review privacy boundaries."
    )

    tab_watchlist, tab_cache, tab_privacy = st.tabs(
        [
            "Protected Brand Watchlist",
            "Reputation Architecture",
            "Data Privacy & Invariants",
        ]
    )

    detector = LookalikeDetector()

    with tab_watchlist:
        st.subheader("Protected Brand Watchlist (Local Static Configuration)")
        st.info(
            "**Configuration Notice:** The target brands and high-risk TLDs listed below are "
            "**locally bundled static heuristic dictionaries** versioned within the PhishLens ruleset. "
            "They are used for local, offline Damerau-Levenshtein distance matching, token combosquatting, "
            "and IDN Punycode homoglyph analysis. They are **not live cloud feeds** or dynamic threat lists."
        )

        brands = sorted(detector.config.target_brands)
        high_risk_tlds = sorted(detector.config.suspicious_tlds)

        c1, c2 = st.columns([2, 1])
        with c1:
            st.markdown(f"**Monitored Brands ({len(brands)}) — Static Heuristic Dictionary**")
            brand_cols = st.columns(3)
            for idx, brand in enumerate(brands):
                with brand_cols[idx % 3]:
                    st.markdown(f"- `{brand}`")

        with c2:
            st.markdown(
                f"**High-Risk Suspicious TLDs ({len(high_risk_tlds)}) — Local Scrutiny List**"
            )
            st.caption(
                "Domains registered under these TLDs trigger elevated structural scrutiny during local parsing."
            )
            for tld in high_risk_tlds:
                st.code(tld)

    with tab_cache:
        st.subheader("Reputation Intelligence & Lookup Modes")
        st.caption(
            "Clear separation between local offline heuristics and external reputation provider lookups."
        )

        c_heur, c_ext = st.columns(2)
        with c_heur:
            st.markdown(
                """
                <div class="workbench-card" style="padding: 16px;">
                    <div style="color: #176B67; font-weight: 600; font-size: 0.9rem; margin-bottom: 8px;">1. Local Heuristic Analysis (Always Active)</div>
                    <ul style="color: #657481; font-size: 0.8rem; line-height: 1.6; margin-bottom: 0;">
                        <li><strong>RFC 5322 Parsing</strong>: Headers, hops, timestamps, identity alignment.</li>
                        <li><strong>Auth Verification</strong>: SPF, DKIM, DMARC, ARC evaluation.</li>
                        <li><strong>Lookalike Engine</strong>: Damerau-Levenshtein edit distance, homoglyph detection.</li>
                        <li><strong>Attachment Sniffing</strong>: Magic byte validation, RTLO, archive bounds.</li>
                        <li><strong>Network Status</strong>: 100% offline, zero socket connections.</li>
                    </ul>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c_ext:
            st.markdown(
                """
                <div class="workbench-card" style="padding: 16px;">
                    <div style="color: #28658A; font-weight: 600; font-size: 0.9rem; margin-bottom: 8px;">2. External Reputation Feeds (Opt-In Only)</div>
                    <ul style="color: #657481; font-size: 0.8rem; line-height: 1.6; margin-bottom: 0;">
                        <li><strong>Gated Lookups</strong>: Requires explicit authorization per investigation.</li>
                        <li><strong>Zero Body Transmission</strong>: Email content and attachments are NEVER uploaded.</li>
                        <li><strong>Query Observables</strong>: Public SHA-256 digests and stripped domains only.</li>
                        <li><strong>Internal IP Filter</strong>: Private RFC 1918 IPs are filtered and blocked locally.</li>
                        <li><strong>Provider Status</strong>: VirusTotal API (when configured by user).</li>
                    </ul>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown("##### Local Cache Status")
        stats = db.get_statistics()
        c_cases, c_mode = st.columns(2)
        with c_cases:
            render_metric_card(
                "Total Stored Cases",
                stats.get("total_investigations", 0),
                "Cases in local database",
            )
        with c_mode:
            render_metric_card(
                "Reputation Cache Mode",
                "Local In-Memory Cache",
                "Eliminates redundant network queries",
            )

    with tab_privacy:
        st.subheader("Consent-Controlled Data Boundary Architecture")
        st.markdown(
            """
            <div class="workbench-card" style="padding: 18px; margin-bottom: 16px;">
                <div style="color: #176B67; font-weight: 600; font-size: 0.95rem; margin-bottom: 6px;">Data Privacy &amp; Boundary Matrix</div>
                <p style="color: #657481; font-size: 0.84rem; line-height: 1.45;">
                    PhishLens enforces cryptographic boundary isolation. No sensitive communications,
                    email bodies, attachments, or private internal IP addresses ever leave the host machine.
                </p>
                <table style="width: 100%; border-collapse: collapse; font-size: 0.82rem; margin-top: 12px;">
                    <tr style="border-bottom: 1px solid #DDE4E5; color: #657481; text-align: left;">
                        <th style="padding: 8px;">Observable Category</th>
                        <th style="padding: 8px;">Offline Mode</th>
                        <th style="padding: 8px;">Consent Granted</th>
                        <th style="padding: 8px;">Boundary Rule</th>
                    </tr>
                    <tr style="border-bottom: 1px solid #E8EDEC;">
                        <td style="padding: 8px; color: #1D2935; font-weight: 500;">Full Email Body / Subject / Content</td>
                        <td style="padding: 8px; color: #28745B; font-weight: 600;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #28745B; font-weight: 600;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #657481;">Zero outbound transmission. Evaluated locally in-memory.</td>
                    </tr>
                    <tr style="border-bottom: 1px solid #E8EDEC;">
                        <td style="padding: 8px; color: #1D2935; font-weight: 500;">Attachment Files / Binaries</td>
                        <td style="padding: 8px; color: #28745B; font-weight: 600;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #28745B; font-weight: 600;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #657481;">Statically inspected; files are never executed or detonated.</td>
                    </tr>
                    <tr style="border-bottom: 1px solid #E8EDEC;">
                        <td style="padding: 8px; color: #1D2935; font-weight: 500;">Attachment SHA-256 Digest</td>
                        <td style="padding: 8px; color: #28745B; font-weight: 600;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #176B67; font-weight: 600;">Queried (VirusTotal)</td>
                        <td style="padding: 8px; color: #657481;">Hash lookup only with explicit authorization.</td>
                    </tr>
                    <tr style="border-bottom: 1px solid #E8EDEC;">
                        <td style="padding: 8px; color: #1D2935; font-weight: 500;">Normalized Domain Names</td>
                        <td style="padding: 8px; color: #28745B; font-weight: 600;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #176B67; font-weight: 600;">Queried (Public DNS/VT)</td>
                        <td style="padding: 8px; color: #657481;">Stripped of all URL paths, queries, and authentication tokens.</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px; color: #1D2935; font-weight: 500;">RFC 1918 Private IP Addresses</td>
                        <td style="padding: 8px; color: #28745B; font-weight: 600;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #28745B; font-weight: 600;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #657481;">Strictly filtered before external query formation.</td>
                    </tr>
                </table>
            </div>
            """,
            unsafe_allow_html=True,
        )
