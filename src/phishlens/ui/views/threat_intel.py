"""
Threat Intelligence and Brand Watchlist View (Milestone M9).
"""

import streamlit as st

from phishlens.detectors.lookalike_detector import LookalikeDetector
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import render_metric_card, render_top_bar


def render_threat_intel(db: InvestigationDatabase) -> None:
    """Render threat intelligence center, cached observables, and brand watchlists."""
    render_top_bar("Threat Intelligence")

    st.title("🛡️ Threat Intelligence & Observables")
    st.caption(
        "Manage monitored brand assets, inspect local reputation caches, and review privacy boundaries."
    )

    tab_watchlist, tab_cache, tab_privacy = st.tabs(
        [
            "🏢 Brand Impersonation Watchlist",
            "💾 Reputation Cache & Telemetry",
            "🔒 Data Privacy & Invariants",
        ]
    )

    detector = LookalikeDetector()

    with tab_watchlist:
        st.subheader("Protected Brand Watchlist")
        st.markdown(
            "PhishLens evaluates all email sender headers, display names, and URL hostnames "
            "against protected brand patterns using token combosquatting, Levenshtein edit-distance heuristics, "
            "and homoglyph Punycode detection."
        )

        brands = sorted(detector.config.target_brands)
        high_risk_tlds = sorted(detector.config.suspicious_tlds)

        c1, c2 = st.columns([2, 1])
        with c1:
            st.markdown(f"**Monitored Brands ({len(brands)})**")
            brand_cols = st.columns(3)
            for idx, brand in enumerate(brands):
                with brand_cols[idx % 3]:
                    st.markdown(f"- `{brand}`")

        with c2:
            st.markdown(f"**High-Risk Suspicious TLDs ({len(high_risk_tlds)})**")
            st.caption("Domains registered under these TLDs trigger elevated structural scrutiny.")
            for tld in high_risk_tlds:
                st.code(tld)

    with tab_cache:
        st.subheader("Local Reputation Cache")
        st.caption(
            "Reputation records cached locally to eliminate redundant network queries and preserve operational privacy."
        )

        stats = db.get_statistics()
        c_cases, c_avg = st.columns(2)
        with c_cases:
            render_metric_card("Total Stored Cases", stats.get("total_investigations", 0))
        with c_avg:
            render_metric_card("Database Path", db.db_path)

        st.info(
            "💡 **Reputation Cache Status:** When offline mode is active or analyst consent is withheld, "
            "zero external queries are executed. Lookups draw solely from verified local rules and cache hits."
        )

    with tab_privacy:
        st.subheader("Consent-Controlled Data Boundary Architecture")
        st.markdown(
            """
            <div style="background-color: #171525; border: 1px solid #302B45; border-radius: 8px; padding: 18px; margin-bottom: 16px;">
                <h4 style="color: #A78BFA; margin-top: 0;">SOC Privacy Guarantee Matrix</h4>
                <p style="color: #94A3B8; font-size: 0.85rem;">
                    PhishLens enforces cryptographic boundary isolation. No sensitive customer communications,
                    email bodies, attachments, or private internal IP addresses ever leave the host machine.
                </p>
                <table style="width: 100%; border-collapse: collapse; font-size: 0.82rem; margin-top: 12px;">
                    <tr style="border-bottom: 1px solid #302B45; color: #94A3B8; text-align: left;">
                        <th style="padding: 8px;">Observable Category</th>
                        <th style="padding: 8px;">Offline Mode</th>
                        <th style="padding: 8px;">Consent Granted</th>
                        <th style="padding: 8px;">Boundary Rule</th>
                    </tr>
                    <tr style="border-bottom: 1px solid #201C32;">
                        <td style="padding: 8px; color: #F8FAFC;">Full Email Body / Subject / Content</td>
                        <td style="padding: 8px; color: #34D399;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #34D399;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #94A3B8;">Zero outbound transmission. Evaluated locally in-memory.</td>
                    </tr>
                    <tr style="border-bottom: 1px solid #201C32;">
                        <td style="padding: 8px; color: #F8FAFC;">Attachment Files / Binaries</td>
                        <td style="padding: 8px; color: #34D399;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #34D399;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #94A3B8;">Statically inspected; files are never executed or detonated.</td>
                    </tr>
                    <tr style="border-bottom: 1px solid #201C32;">
                        <td style="padding: 8px; color: #F8FAFC;">Attachment SHA-256 Digest</td>
                        <td style="padding: 8px; color: #34D399;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #38BDF8;">Queried (VirusTotal)</td>
                        <td style="padding: 8px; color: #94A3B8;">Hash lookup only with explicit analyst authorization.</td>
                    </tr>
                    <tr style="border-bottom: 1px solid #201C32;">
                        <td style="padding: 8px; color: #F8FAFC;">Normalized Domain Names</td>
                        <td style="padding: 8px; color: #34D399;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #38BDF8;">Queried (Public DNS/VT)</td>
                        <td style="padding: 8px; color: #94A3B8;">Stripped of all URL paths, queries, and authentication tokens.</td>
                    </tr>
                    <tr>
                        <td style="padding: 8px; color: #F8FAFC;">RFC 1918 Private IP Addresses</td>
                        <td style="padding: 8px; color: #34D399;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #34D399;">NEVER LEAVES</td>
                        <td style="padding: 8px; color: #94A3B8;">Strictly filtered before external query formation.</td>
                    </tr>
                </table>
            </div>
            """,
            unsafe_allow_html=True,
        )
