"""
Email Investigation Workbench View (Milestone M9).
"""

from typing import Optional

import streamlit as st

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.enrichment.models import ConsentRecord, ReputationQueryType
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import (
    render_top_bar,
)


def render_new_analysis(engine: PhishLensEngine, db: InvestigationDatabase) -> None:
    """Render email ingestion, configuration, and analysis workbench."""
    render_top_bar("Email Investigation")

    st.title("🔬 Email Investigation Workbench")
    st.caption("Upload or paste raw RFC 5322 message bytes for deterministic forensic evaluation.")

    tab_upload, tab_paste = st.tabs(["📁 Upload .eml File", "📝 Paste Raw Email Text"])

    raw_payload: Optional[bytes] = None

    with tab_upload:
        uploaded_file = st.file_uploader(
            "Select an RFC 5322 (.eml, .txt, or .msg) email file:",
            type=["eml", "txt", "msg"],
            help="Files are analyzed strictly in-memory without shell execution or remote file detonation.",
        )
        if uploaded_file is not None:
            raw_payload = uploaded_file.read()
            st.success(f"File '{uploaded_file.name}' loaded ({len(raw_payload):,} bytes).")

    with tab_paste:
        pasted_text = st.text_area(
            "Paste raw message headers and body:",
            height=240,
            placeholder="From: support@example.com\nTo: user@example.com\nSubject: Account Verification\n\nDear Customer...",
        )
        if pasted_text.strip() and raw_payload is None:
            raw_payload = pasted_text.encode("utf-8")

    st.markdown("---")
    st.subheader("Analysis Controls & Privacy Boundaries")

    col1, col2 = st.columns(2)
    with col1:
        offline_toggle = st.checkbox(
            "🔒 Force Strict Offline Mode",
            value=engine.offline_mode,
            help="Substitutes all live DNS lookups with synthetic records and blocks all external network queries.",
        )
    with col2:
        consent_toggle = st.checkbox(
            "🌐 Grant Consent for External Threat Intelligence",
            value=False,
            disabled=offline_toggle,
            help=(
                "Explicit analyst authorization to query VirusTotal and external feeds. "
                "Queries public observables only (SHA-256 hashes and stripped domains). "
                "Email body text and attachments are NEVER transmitted."
            ),
        )

    # Granular privacy disclosures & category selection
    query_types = [
        ReputationQueryType.HASH,
        ReputationQueryType.DOMAIN,
        ReputationQueryType.IP,
    ]
    if consent_toggle and not offline_toggle:
        st.info(
            "**Data Boundary Disclosure:**\n"
            "- **Allowed to leave environment:** Cryptographic SHA-256 digests, sanitized hostnames (paths/query parameters strictly stripped), and public connecting IP addresses.\n"
            "- **NEVER leaves environment:** Raw email bodies, email headers, full URLs with parameters, uncompressed files, or private RFC 1918 IPs."
        )
        c_hash = st.checkbox("Query Attachment SHA-256 Hashes", value=True)
        c_dom = st.checkbox("Query Stripped Hostnames / Domains", value=True)
        c_ip = st.checkbox("Query Public Connecting IPs", value=True)

        query_types = []
        if c_hash:
            query_types.append(ReputationQueryType.HASH)
        if c_dom:
            query_types.append(ReputationQueryType.DOMAIN)
        if c_ip:
            query_types.append(ReputationQueryType.IP)

    analyst_name = st.text_input("Analyst Sign-off Identifier:", value="soc_analyst_1")

    if st.button("🚀 Execute Forensic Investigation", type="primary", use_container_width=True):
        if not raw_payload:
            st.error("Please upload an .eml file or paste email text to begin analysis.")
            return

        with st.spinner(
            "Executing defensive forensic pipeline across headers, authentication, URLs, and attachments..."
        ):
            consent = (
                ConsentRecord(
                    granted=True,
                    analyst_id=analyst_name,
                    allowed_providers=["VirusTotal"],
                    allowed_query_types=query_types,
                )
                if (consent_toggle and not offline_toggle)
                else None
            )

            # Ensure engine reflects selected offline mode
            engine.offline_mode = offline_toggle

            try:
                report = engine.analyze(raw_payload, consent=consent, save=True)
                st.session_state["active_case_id"] = report.case_id
                st.session_state["nav"] = "Investigation Deep-Dive"
                st.success(
                    f"Investigation complete: Case `{report.case_id}` created with verdict `{report.summary.verdict.value}`!"
                )
                st.rerun()
            except Exception as e:
                st.error(f"Investigation failed: {e}")
