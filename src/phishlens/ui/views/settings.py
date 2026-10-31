"""
Platform Settings & Diagnostics View (Milestone M9).
"""

import sys

import streamlit as st

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.storage.database import InvestigationDatabase


def render_settings(engine: PhishLensEngine, db: InvestigationDatabase) -> None:
    """Render platform health, configuration status, and diagnostic metrics."""
    st.title("⚙️ Platform Settings & Diagnostics")
    st.caption("Verify defensive subsystem status, database health, and operational boundaries.")

    st.markdown("### Runtime Environment")
    col1, col2, col3 = st.columns(3)
    with col1:
        st.write(f"Python Version: `{sys.version.split()[0]}`")
        st.write(f"Platform: `{sys.platform}`")
    with col2:
        st.write(f"Database Path: `{db.db_path}`")
        st.write(f"In-Memory Database: `{'YES' if db._is_memory else 'NO'}`")
    with col3:
        st.write(f"Offline Mode Default: `{'YES' if engine.offline_mode else 'NO'}`")
        st.write(f"Resolver Type: `{type(engine.dns_resolver).__name__}`")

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
    st.write(
        "✅ **Zero-Execution Architecture**: Active payloads are statically evaluated in memory."
    )
    st.write(
        "✅ **Decompression Limits**: Enforces 3 levels max depth and 100:1 max compression ratio."
    )
    st.write(
        "✅ **Consent Enforcement**: Zero outbound traffic without explicit analyst authorization."
    )
    st.write(
        "✅ **SQL Parameterization**: Parameterized queries active across all SQLite operations."
    )
