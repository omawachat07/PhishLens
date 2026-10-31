"""
PhishLens SOC Web Application (Milestone M9).

Streamlit-based SOC operations interface for defensive email forensics.
"""

import streamlit as st

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.components import apply_soc_theme
from phishlens.ui.views.dashboard import render_dashboard
from phishlens.ui.views.history import render_history
from phishlens.ui.views.investigation_view import render_investigation_view
from phishlens.ui.views.new_analysis import render_new_analysis
from phishlens.ui.views.settings import render_settings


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
        page_title="PhishLens | Defensive Email Investigation",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    apply_soc_theme()
    engine, db = get_services()

    # Sidebar Navigation
    st.sidebar.markdown(
        """
        <div style="padding: 10px 0 16px 0;">
            <h2 style="margin: 0; color: #38bdf8; font-weight: 800; letter-spacing: 0.5px;">PhishLens</h2>
            <div style="color: #64748b; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 1px;">
                Defensive Email Investigation
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    nav_options = [
        "Dashboard",
        "New Analysis",
        "Investigation Deep-Dive",
        "Case History",
        "Platform Diagnostics",
    ]

    current_nav = st.session_state.get("nav", "Dashboard")
    nav_index = nav_options.index(current_nav) if current_nav in nav_options else 0

    selected_nav = st.sidebar.radio(
        "Navigation",
        options=nav_options,
        index=nav_index,
        label_visibility="collapsed",
    )
    st.session_state["nav"] = selected_nav

    st.sidebar.markdown("---")
    st.sidebar.caption("PhishLens v0.1.0-dev | Project 03 SOC Platform")

    # Route Views
    if selected_nav == "Dashboard":
        render_dashboard(db)
    elif selected_nav == "New Analysis":
        render_new_analysis(engine, db)
    elif selected_nav == "Investigation Deep-Dive":
        render_investigation_view(db)
    elif selected_nav == "Case History":
        render_history(db)
    elif selected_nav == "Platform Diagnostics":
        render_settings(engine, db)


if __name__ == "__main__":
    main()
