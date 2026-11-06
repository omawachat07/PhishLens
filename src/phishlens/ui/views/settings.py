"""
Platform Settings & Diagnostics View (Milestone M9).
"""

import sys

import streamlit as st

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import render_top_bar


def render_settings(engine: PhishLensEngine, db: InvestigationDatabase) -> None:
    """Render platform health, configuration status, and diagnostic metrics."""
    render_top_bar("Platform Diagnostics")

    st.title("⚙️ Platform Settings & Diagnostics")
    st.caption("Verify defensive subsystem status, database health, and operational boundaries.")

    st.markdown("### Runtime Telemetry & Environment")
    col1, col2, col3 = st.columns(3)
    with col1:
        st.write(f"Python Runtime: `{sys.version.split()[0]}`")
        st.write(f"Host Platform: `{sys.platform}`")
    with col2:
        st.write(f"Database Target: `{db.db_path}`")
        st.write(f"In-Memory Database: `{'YES' if db._is_memory else 'NO'}`")
    with col3:
        st.write(f"Default Offline Mode: `{'ACTIVE' if engine.offline_mode else 'INACTIVE'}`")
        st.write(f"DNS Resolver: `{type(engine.dns_resolver).__name__}`")

    st.markdown("---")
    st.markdown("### Trusted Gateway Allowlist")
    st.caption(
        "Configured mail transfer agent hostnames whose Authentication-Results "
        "headers are treated as authoritative by the header forensics parser."
    )
    if engine.trusted_gateways:
        for gw in engine.trusted_gateways:
            st.code(gw)
    else:
        st.info(
            "No upstream gateways currently allowlisted. All Authentication-Results are marked 'untrusted_gateway'."
        )

    st.markdown("---")
    st.markdown("### Defensive Safety Invariants")
    c_inv1, c_inv2 = st.columns(2)
    with c_inv1:
        st.markdown(
            """
            - ✅ **Zero-Execution Static Sandbox**: Attachments are examined purely in-memory via byte signatures and AST/macro scanners. Binaries or scripts are never executed.
            - ✅ **Decompression Ratio Enforcement**: Zip bomb defenses enforce max 3 levels recursion and max 100:1 compression ratio limit.
            """
        )
    with c_inv2:
        st.markdown(
            """
            - ✅ **Consent Enforcement**: Zero outbound traffic without explicit analyst authorization. Strips paths/queries from domain lookups.
            - ✅ **Parameterized SQL**: 100% of SQLite operations utilize parameterized queries with strict type serialization.
            """
        )

    st.markdown("---")
    st.markdown("### Engine Diagnostic Self-Test")
    if st.button("🧪 Execute Internal Engine Self-Check", type="primary"):
        try:
            # Quick self-test synthetic evaluation
            test_eml = (
                b"From: test@example.com\r\nTo: user@example.com\r\nSubject: Health Check\r\n\r\nOK"
            )
            rep = engine.analyze(test_eml, save=False)
            st.success(
                f"✅ Engine self-check PASSED: Pipeline operational! Generated test case `{rep.case_id}` "
                f"with verdict `{rep.summary.verdict.value}`."
            )
        except Exception as e:
            st.error(f"❌ Self-check failed: {e}")
