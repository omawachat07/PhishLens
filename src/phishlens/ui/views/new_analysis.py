"""
Email Investigation Workbench View (Milestone M9).
"""

from pathlib import Path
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

    tab_upload, tab_paste, tab_demo = st.tabs(
        ["📁 Upload .eml File", "📝 Paste Raw Email Text", "⚡ 1-Click Synthetic Demo Scenarios"]
    )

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

    with tab_demo:
        st.markdown(
            "##### Pre-configured synthetic scenarios (100% safe, offline, zero-execution):"
        )
        demo_scenarios = {
            "1. Credential Phishing (Deceptive Anchor Mismatch)": {
                "file": "phish_04_anchor_mismatch.eml",
                "ground_truth": "PHISHING",
                "expected_verdict": "LIKELY_PHISHING",
                "desc": "Anchor text displays chase.com while actual href points to deceptive verification domain.",
            },
            "2. Executive Display-Name Impersonation & BEC": {
                "file": "phish_09_display_spoof_bec.eml",
                "ground_truth": "PHISHING",
                "expected_verdict": "LIKELY_PHISHING / SUSPICIOUS",
                "desc": "Display name impersonates CEO while From/Reply-To addresses divert to attacker mailbox.",
            },
            "3. Lookalike Sender Domain (Combosquatting)": {
                "file": "phish_02_brand_m365.eml",
                "ground_truth": "PHISHING",
                "expected_verdict": "LIKELY_PHISHING",
                "desc": "Sender domain uses combosquatting pattern mimicking Microsoft 365 security notifications.",
            },
            "4. Suspicious Attachment (.pdf.exe Double Extension)": {
                "file": "phish_06_double_extension.eml",
                "ground_truth": "PHISHING",
                "expected_verdict": "LIKELY_PHISHING",
                "desc": "Invoice masquerade attachment with .pdf.exe double extension and Windows PE magic header.",
            },
            "5. Macro-Enabled Document Delivery (.docm)": {
                "file": "phish_07_macro_docm.eml",
                "ground_truth": "PHISHING",
                "expected_verdict": "LIKELY_PHISHING / SUSPICIOUS",
                "desc": "Inbound document containing active VBA macro indicators inside OOXML container.",
            },
            "6. IP-Literal Destination on Non-Standard Port": {
                "file": "phish_05_ip_literal_port.eml",
                "ground_truth": "PHISHING",
                "expected_verdict": "LIKELY_PHISHING",
                "desc": "URL uses raw public IP address with high port (8080) bypassing standard domain controls.",
            },
            "7. Homoglyph / Punycode URL Obfuscation": {
                "file": "phish_10_homoglyph_url.eml",
                "ground_truth": "PHISHING",
                "expected_verdict": "LIKELY_PHISHING",
                "desc": "IDN homoglyph spoofing mimicking trusted brand using Cyrillic/Greek characters in ASCII Punycode.",
            },
            "8. Legitimate Business Correspondence (Benign)": {
                "file": "benign_01_internal_memo.eml",
                "ground_truth": "BENIGN",
                "expected_verdict": "LIKELY_LEGITIMATE / INCONCLUSIVE",
                "desc": "Standard internal employee memo with matching internal headers and zero adversarial indicators.",
            },
            "9. Legitimate Corporate Newsletter (Benign)": {
                "file": "benign_03_newsletter.eml",
                "ground_truth": "BENIGN",
                "expected_verdict": "LIKELY_LEGITIMATE / INCONCLUSIVE",
                "desc": "Marketing newsletter with standard List-Unsubscribe headers and consistent relay transit.",
            },
            "10. Forwarded Message (Conservative Inconclusive)": {
                "file": "benign_07_forwarded_message.eml",
                "ground_truth": "BENIGN",
                "expected_verdict": "INCONCLUSIVE",
                "desc": "Forwarded email lacking authoritative edge authentication; conservatively held as inconclusive.",
            },
        }

        selected_demo_name = st.selectbox(
            "Choose Demonstration Scenario:", options=list(demo_scenarios.keys())
        )
        demo_info = demo_scenarios[selected_demo_name]

        st.info(
            f"**Scenario Description:** {demo_info['desc']}\n\n"
            f"- **Ground Truth:** `{demo_info['ground_truth']}`\n"
            f"- **Expected Decision:** `{demo_info['expected_verdict']}`"
        )

        fixtures_dir = (
            Path(__file__).resolve().parent.parent.parent.parent.parent
            / "tests"
            / "fixtures"
            / "validation_corpus"
        )
        target_fixture = fixtures_dir / demo_info["file"]

        if target_fixture.exists():
            if st.button(
                f"⚡ Load '{selected_demo_name}' into Workbench", use_container_width=True
            ):
                raw_payload = target_fixture.read_bytes()
                st.session_state["loaded_demo_bytes"] = raw_payload
                st.success(
                    f"Loaded '{demo_info['file']}' ({len(raw_payload):,} bytes). "
                    f"Ready for analysis!"
                )

        if "loaded_demo_bytes" in st.session_state and raw_payload is None:
            raw_payload = st.session_state["loaded_demo_bytes"]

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
