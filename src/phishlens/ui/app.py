"""
PhishLens SOC Web Application (Milestone M9).

Streamlit-based SOC operations interface for defensive email forensics.
"""

import sys
from pathlib import Path

import streamlit as st

# Ensure src directory is in sys.path for standalone streamlit execution
src_dir = Path(__file__).resolve().parent.parent.parent
if str(src_dir) not in sys.path:
    sys.path.insert(0, str(src_dir))

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import apply_soc_theme
from phishlens.ui.floating import inject_floating_ui
from phishlens.ui.views.dashboard import render_dashboard
from phishlens.ui.views.detection_lab_view import render_detection_lab
from phishlens.ui.views.exports_view import render_exports_view
from phishlens.ui.views.history import render_history
from phishlens.ui.views.investigation_view import render_investigation_view
from phishlens.ui.views.new_analysis import render_new_analysis
from phishlens.ui.views.settings import render_settings
from phishlens.ui.views.threat_intel import render_threat_intel
from phishlens.ui.views.url_investigation import render_url_investigation


def get_services() -> tuple[PhishLensEngine, InvestigationDatabase]:
    """Retrieve or initialize persistent database and engine in session state."""
    if "db" not in st.session_state:
        st.session_state["db"] = InvestigationDatabase("phishlens.db")
    if "engine" not in st.session_state:
        st.session_state["engine"] = PhishLensEngine(
            database=st.session_state["db"],
            offline_mode=False,
        )
    return st.session_state["engine"], st.session_state["db"]


def main() -> None:
    """Streamlit entry point."""
    st.set_page_config(
        page_title="PhishLens | Defensive Email Investigation & SOC Workbench",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    apply_soc_theme()
    inject_floating_ui()
    engine, db = get_services()

    # Sidebar Header with Logo
    st.sidebar.markdown(
        """
        <div style="padding: 10px 0 16px 0;">
            <div style="display: flex; align-items: center; gap: 10px;">
                <span style="font-size: 1.8rem;">🛡️</span>
                <div>
                    <h2 style="margin: 0; color: #A78BFA; font-weight: 800; font-size: 1.35rem; letter-spacing: -0.5px;">PhishLens</h2>
                    <div style="color: #94A3B8; font-size: 0.68rem; text-transform: uppercase; letter-spacing: 1px; font-weight: 600;">
                        SOC FORENSICS PLATFORM
                    </div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    nav_options = [
        "Security Overview",
        "Email Investigation",
        "URL Investigation",
        "Investigation Deep-Dive",
        "Detection Engineering Lab",
        "Case History",
        "Exports & Integrations",
        "Threat Intelligence",
        "Platform Diagnostics",
    ]

    # Handle programmatic view redirection requested by other views (e.g. analysis complete)
    if "nav" in st.session_state and st.session_state["nav"] in nav_options:
        st.session_state["nav_radio"] = st.session_state.pop("nav")

    selected_nav = st.sidebar.radio(
        "Navigation",
        options=nav_options,
        key="nav_radio",
        label_visibility="collapsed",
    )

    # Sidebar Footer Telemetry
    st.sidebar.markdown("---")
    st.sidebar.markdown(
        f"""
        <div style="font-size: 0.72rem; color: #94A3B8; line-height: 1.6;">
            <div><strong>Version:</strong> v0.1.0-soc</div>
            <div><strong>Database:</strong> SQLite ({db.db_path})</div>
            <div><strong>Mode:</strong> {"🔒 Strict Offline" if engine.offline_mode else "🌐 Intel Permitted"}</div>
            <div><strong>Active Analyst:</strong> soc_analyst_1</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Route Views
    if selected_nav == "Security Overview":
        render_dashboard(db)
    elif selected_nav == "Email Investigation":
        render_new_analysis(engine, db)
    elif selected_nav == "URL Investigation":
        render_url_investigation(engine)
    elif selected_nav == "Investigation Deep-Dive":
        render_investigation_view(db)
    elif selected_nav == "Detection Engineering Lab":
        render_detection_lab()
    elif selected_nav == "Case History":
        render_history(db)
    elif selected_nav == "Exports & Integrations":
        render_exports_view(db)
    elif selected_nav == "Threat Intelligence":
        render_threat_intel(db)
    elif selected_nav == "Platform Diagnostics":
        render_settings(engine, db)


if __name__ == "__main__":
    main()
