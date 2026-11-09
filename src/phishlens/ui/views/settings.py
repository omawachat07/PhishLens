"""
Privacy, Safety Guarantees & Platform Information View.

Presents public privacy commitments, defensive execution safety guarantees,
and architectural boundaries. Internal developer diagnostics are strictly
gated behind development mode (PHISHLENS_DEV_MODE=1).
"""

import os

import streamlit as st

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import render_top_bar


def render_settings(engine: PhishLensEngine, db: InvestigationDatabase) -> None:
    """Render public privacy guarantees, security boundaries, and guarded dev diagnostics."""
    render_top_bar("Privacy & Safety")

    st.title("Privacy & Defensive Safety Guarantees")
    st.caption(
        "Operational security guarantees, data containment policies, and deployment boundaries."
    )

    # 1. Deployment Warning
    st.markdown(
        """
        <div class="workbench-card" style="border-left: 4px solid #A36B18; padding: 16px 20px; margin-bottom: 24px;">
            <div style="color: #A36B18; font-weight: 600; font-size: 0.95rem; margin-bottom: 4px;">
                Shared Multi-User Public Deployment: NOT READY
            </div>
            <div style="color: #657481; font-size: 0.84rem; line-height: 1.55;">
                PhishLens is engineered for <strong>single-analyst local workstation triage</strong> and air-gapped forensic analysis.
                Shared public web deployment (where untrusted visitors concurrently share a single server instance) is
                <strong>NOT READY</strong>. The default SQLite database does not provide multi-tenant isolation, row-level access control,
                or per-user session encryption. Do not host this application as an open multi-user public service.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # 2. Defensive Safety Invariants
    st.markdown("### Defensive Execution Invariants")
    c_inv1, c_inv2 = st.columns(2)
    with c_inv1:
        st.markdown(
            """
            <div class="workbench-card" style="padding: 16px;">
                <div style="color: #176B67; font-weight: 600; font-size: 0.88rem; margin-bottom: 6px;">Zero-Execution Static Sandbox</div>
                <p style="color: #657481; font-size: 0.8rem; line-height: 1.5; margin-bottom: 0;">
                    Attachments and payloads are examined purely as passive byte buffers in memory.
                    Executables (PE, ELF), scripts (PowerShell, VBScript), and macros are never spawned,
                    interpreted, or passed to system viewers.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c_inv2:
        st.markdown(
            """
            <div class="workbench-card" style="padding: 16px;">
                <div style="color: #176B67; font-weight: 600; font-size: 0.88rem; margin-bottom: 6px;">Decompression Resource Bounding</div>
                <p style="color: #657481; font-size: 0.8rem; line-height: 1.5; margin-bottom: 0;">
                    Strict archive recursion limits (depth &le; 3, max 100 entries, 100:1 compression ratio limit)
                    prevent ZIP bomb resource exhaustion. Traversal paths (<code>../</code>) and symbolic links are neutralized.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    c_inv3, c_inv4 = st.columns(2)
    with c_inv3:
        st.markdown(
            """
            <div class="workbench-card" style="padding: 16px;">
                <div style="color: #28658A; font-weight: 600; font-size: 0.88rem; margin-bottom: 6px;">Opt-in Consent Intelligence Gating</div>
                <p style="color: #657481; font-size: 0.8rem; line-height: 1.5; margin-bottom: 0;">
                    Zero network queries are issued without explicit authorization per investigation.
                    External threat intelligence queries transmit only one-way cryptographic SHA-256 digests and stripped hostnames.
                    Raw email bodies, employee names, and attachments are NEVER uploaded.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c_inv4:
        st.markdown(
            """
            <div class="workbench-card" style="padding: 16px;">
                <div style="color: #28658A; font-weight: 600; font-size: 0.88rem; margin-bottom: 6px;">Parameterized SQL &amp; Sanitization</div>
                <p style="color: #657481; font-size: 0.8rem; line-height: 1.5; margin-bottom: 0;">
                    100% of SQLite database operations utilize parameterized queries with strict type serialization.
                    All rendered strings in reports and UI widgets are HTML-escaped to prevent injection vulnerabilities.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("---")

    # 3. Security & Vulnerability Reporting
    st.markdown("### Security Policy & Vulnerability Reporting")
    st.markdown(
        "If you discover a security vulnerability or boundary defect in PhishLens, "
        "please report it responsibly through private channels. "
        "See [SECURITY.md](https://github.com/omawachat07/PhishLens/blob/main/SECURITY.md) for full details."
    )

    # 4. Developer Diagnostics (Gated behind PHISHLENS_DEV_MODE=1)
    is_dev_mode = os.environ.get("PHISHLENS_DEV_MODE") == "1"
    if is_dev_mode:
        st.markdown("---")
        with st.expander("Developer Diagnostics (Active Development Mode Only)", expanded=False):
            st.warning(
                "Developer mode is ACTIVE (`PHISHLENS_DEV_MODE=1`). Internal telemetry enabled."
            )

            if st.button("Execute Internal Engine Self-Check", type="primary"):
                try:
                    test_eml = b"From: test@example.com\r\nTo: user@example.com\r\nSubject: Health Check\r\n\r\nOK"
                    rep = engine.analyze(test_eml, save=False)
                    st.success(
                        f"Pipeline operational: Generated test case `{rep.case_id}` "
                        f"with verdict `{rep.summary.verdict.value}`."
                    )
                except Exception as e:
                    st.error(f"Self-check failed: {e}")
