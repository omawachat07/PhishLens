"""
Reusable SOC UI components and Midnight Violet dark styling helpers.
"""

import html
from typing import Any, Optional

import streamlit as st


def apply_soc_theme() -> None:
    """Inject Midnight Violet SOC dark theme stylesheet."""
    st.markdown(
        """
        <style>
        /* Google Fonts import */
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap');

        /* Root variables */
        :root {
            --bg-main: #0B0B14;
            --bg-sidebar: #11111D;
            --bg-card: #171525;
            --bg-card-hover: #1E1B32;
            --bg-elevated: #201C32;
            --border-subtle: #302B45;
            --border-hover: #4E466E;
            --primary-violet: #A78BFA;
            --secondary-violet: #8B5CF6;
            --accent-pink: #F472B6;
            --accent-cyan: #38BDF8;
            --color-success: #34D399;
            --color-warning: #FBBF24;
            --color-danger: #FB7185;
            --text-main: #F8FAFC;
            --text-muted: #94A3B8;
        }

        /* Streamlit App Container */
        .stApp {
            background-color: var(--bg-main) !important;
            color: var(--text-main) !important;
            font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif !important;
        }

        /* Sidebar Styling */
        section[data-testid="stSidebar"] {
            background-color: var(--bg-sidebar) !important;
            border-right: 1px solid var(--border-subtle) !important;
        }
        section[data-testid="stSidebar"] * {
            color: #E2E8F0 !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label {
            background-color: transparent !important;
            border-radius: 8px !important;
            padding: 8px 12px !important;
            margin-bottom: 4px !important;
            transition: all 0.2s ease !important;
            color: var(--text-muted) !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label:hover {
            background-color: rgba(167, 139, 250, 0.08) !important;
            color: var(--text-main) !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label[data-checked="true"] {
            background: linear-gradient(90deg, rgba(139, 92, 246, 0.2) 0%, rgba(167, 139, 250, 0.05) 100%) !important;
            border-left: 3px solid var(--primary-violet) !important;
            color: #ffffff !important;
            font-weight: 600 !important;
        }

        /* Metric and SOC Cards */
        .soc-card {
            background: var(--bg-card);
            border: 1px solid var(--border-subtle);
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 16px;
            box-shadow: 0 4px 20px -2px rgba(0, 0, 0, 0.5);
            transition: transform 0.2s ease, border-color 0.2s ease;
        }
        .soc-card:hover {
            border-color: var(--border-hover);
        }

        .metric-card {
            background: linear-gradient(145deg, #171525 0%, #151323 100%);
            border: 1px solid var(--border-subtle);
            border-radius: 10px;
            padding: 16px;
            margin-bottom: 12px;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3);
            transition: transform 0.15s ease, border-color 0.15s ease;
        }
        .metric-card:hover {
            transform: translateY(-2px);
            border-color: var(--primary-violet);
        }
        .metric-title {
            color: var(--text-muted);
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            font-weight: 600;
            margin-bottom: 6px;
        }
        .metric-val {
            color: var(--text-main);
            font-size: 1.85rem;
            font-weight: 800;
            line-height: 1.1;
        }

        /* Responsive Pills */
        .verdict-badge {
            display: inline-flex;
            align-items: center;
            padding: 4px 12px;
            border-radius: 20px;
            font-weight: 700;
            font-size: 0.82rem;
            letter-spacing: 0.5px;
            text-transform: uppercase;
            box-shadow: 0 2px 8px rgba(0,0,0,0.3);
            white-space: nowrap;
        }
        .severity-badge {
            display: inline-flex;
            align-items: center;
            padding: 2px 8px;
            border-radius: 6px;
            font-weight: 700;
            font-size: 0.72rem;
            letter-spacing: 0.3px;
            white-space: nowrap;
        }

        /* Long String and Code Break Fixes */
        code, pre {
            font-family: 'JetBrains Mono', monospace !important;
            color: var(--accent-cyan) !important;
            background-color: #12101F !important;
            border: 1px solid var(--border-subtle) !important;
            border-radius: 6px !important;
            word-break: break-all !important;
            overflow-wrap: anywhere !important;
            white-space: pre-wrap !important;
        }
        .break-words {
            word-break: break-all !important;
            overflow-wrap: anywhere !important;
        }

        /* Top Bar Styling */
        .top-bar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 12px 18px;
            background: var(--bg-sidebar);
            border: 1px solid var(--border-subtle);
            border-radius: 8px;
            margin-bottom: 24px;
        }
        .health-dot {
            width: 8px;
            height: 8px;
            background-color: var(--color-success);
            border-radius: 50%;
            display: inline-block;
            margin-right: 6px;
            box-shadow: 0 0 8px var(--color-success);
            animation: pulse-dot 2s infinite ease-in-out;
        }
        @keyframes pulse-dot {
            0%, 100% { opacity: 1; transform: scale(1); }
            50% { opacity: 0.6; transform: scale(0.9); }
        }

        /* Tab styling */
        .stTabs [data-baseweb="tab-list"], [role="tablist"] {
            gap: 6px;
            background-color: var(--bg-sidebar);
            padding: 6px;
            border-radius: 8px;
            border: 1px solid var(--border-subtle);
        }
        .stTabs [data-baseweb="tab"], [data-testid="stTab"] {
            border-radius: 6px !important;
            color: var(--text-muted) !important;
            font-weight: 600 !important;
            padding: 6px 14px !important;
            border: none !important;
        }
        .stTabs [aria-selected="true"], [data-testid="stTab"][aria-selected="true"] {
            background-color: var(--bg-card) !important;
            color: var(--primary-violet) !important;
            border: 1px solid var(--border-subtle) !important;
        }

        /* Dataframes & Tables */
        div[data-testid="stDataFrame"] {
            border: 1px solid var(--border-subtle);
            border-radius: 8px;
            overflow: hidden;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_verdict_pill(verdict: str) -> str:
    """Return styled HTML pill for investigation verdict."""
    v_clean = html.escape(str(verdict).upper())
    if "PHISHING" in v_clean:
        bg = "rgba(251, 113, 133, 0.15)"
        border = "#FB7185"
        fg = "#FB7185"
        icon = "🚨"
    elif "SUSPICIOUS" in v_clean:
        bg = "rgba(251, 191, 36, 0.15)"
        border = "#FBBF24"
        fg = "#FBBF24"
        icon = "⚠️"
    elif "INCONCLUSIVE" in v_clean:
        bg = "rgba(56, 189, 248, 0.15)"
        border = "#38BDF8"
        fg = "#38BDF8"
        icon = "⚖️"
    else:  # LIKELY_LEGITIMATE
        bg = "rgba(52, 211, 153, 0.15)"
        border = "#34D399"
        fg = "#34D399"
        icon = "🛡️"

    return (
        f'<span class="verdict-badge" style="background-color: {bg}; border: 1px solid {border}; color: {fg};">'
        f'<span style="margin-right: 5px;">{icon}</span>{v_clean}</span>'
    )


def render_sufficiency_pill(sufficiency: str) -> str:
    """Return styled HTML pill for evidence sufficiency level."""
    s_clean = html.escape(str(sufficiency).upper())
    if "HIGH" in s_clean:
        fg = "#34D399"
        bg = "rgba(52, 211, 153, 0.12)"
    elif "MODERATE" in s_clean:
        fg = "#38BDF8"
        bg = "rgba(56, 189, 248, 0.12)"
    elif "LIMITED" in s_clean:
        fg = "#FBBF24"
        bg = "rgba(251, 191, 36, 0.12)"
    else:  # INSUFFICIENT
        fg = "#94A3B8"
        bg = "rgba(148, 163, 184, 0.12)"

    return (
        f'<span style="background-color: {bg}; border: 1px solid {fg}; color: {fg}; '
        f'padding: 3px 8px; border-radius: 4px; font-weight: 600; font-size: 0.72rem; letter-spacing: 0.4px;">'
        f"{s_clean} EVIDENCE</span>"
    )


def render_severity_pill(severity: str) -> str:
    """Return styled HTML pill for finding severity."""
    s_clean = html.escape(str(severity).upper())
    sev_map = {
        "CRITICAL": ("#FB7185", "rgba(251, 113, 133, 0.18)"),
        "HIGH": ("#F472B6", "rgba(244, 114, 182, 0.18)"),
        "MEDIUM": ("#FBBF24", "rgba(251, 191, 36, 0.18)"),
        "LOW": ("#38BDF8", "rgba(56, 189, 248, 0.18)"),
        "INFO": ("#94A3B8", "rgba(148, 163, 184, 0.18)"),
    }
    fg, bg = sev_map.get(s_clean, ("#94A3B8", "rgba(148, 163, 184, 0.18)"))
    return (
        f'<span class="severity-badge" style="background-color: {bg}; border: 1px solid {fg}; color: {fg};">'
        f"{s_clean}</span>"
    )


def render_auth_status_pill(status: Optional[str]) -> str:
    """Return standardized, unambiguous status pill for SPF/DKIM/DMARC (RFC 9989)."""
    if not status or status.upper() in ("NONE", "EMPTY", ""):
        s_norm = "NOT_PRESENT"
    else:
        s_norm = status.upper().replace("-", "_")

    if s_norm in ("PASS", "ALIGNED_PASS"):
        fg, bg, icon = "#34D399", "rgba(52, 211, 153, 0.15)", "✓"
    elif s_norm in ("FAIL", "PERMFAIL", "REJECT", "DISCARD"):
        fg, bg, icon = "#FB7185", "rgba(251, 113, 133, 0.15)", "✕"
    elif s_norm in ("SOFTFAIL", "NEUTRAL", "QUARANTINE"):
        fg, bg, icon = "#FBBF24", "rgba(251, 191, 36, 0.15)", "⚠"
    elif s_norm == "NOT_PRESENT":
        fg, bg, icon = "#94A3B8", "rgba(148, 163, 184, 0.12)", "○"
    elif s_norm in ("NOT_EVALUATED", "SKIPPED"):
        fg, bg, icon = "#818CF8", "rgba(129, 140, 248, 0.15)", "⏸"
    elif s_norm in ("UNAVAILABLE", "TEMPORARY_ERROR", "TEMPFAIL"):
        fg, bg, icon = "#FBBF24", "rgba(251, 191, 36, 0.15)", "⌛"
    else:
        fg, bg, icon = "#94A3B8", "rgba(148, 163, 184, 0.12)", "?"

    return (
        f'<span style="display: inline-flex; align-items: center; background-color: {bg}; '
        f"border: 1px solid {fg}; color: {fg}; padding: 2px 8px; border-radius: 4px; "
        f'font-weight: 700; font-size: 0.72rem; letter-spacing: 0.5px;">'
        f'<span style="margin-right: 4px;">{icon}</span>{s_norm}</span>'
    )


def render_rule_status_pill(status: str) -> str:
    """Return styled HTML pill for detection rule lifecycle status."""
    s_clean = html.escape(str(status).upper())
    if s_clean == "ACTIVE":
        bg = "rgba(52, 211, 153, 0.15)"
        border = "#34D399"
        fg = "#34D399"
        icon = "🟢"
    elif s_clean == "TESTING":
        bg = "rgba(56, 189, 248, 0.15)"
        border = "#38BDF8"
        fg = "#38BDF8"
        icon = "🧪"
    elif s_clean == "DRAFT":
        bg = "rgba(251, 191, 36, 0.15)"
        border = "#FBBF24"
        fg = "#FBBF24"
        icon = "📝"
    else:  # DISABLED
        bg = "rgba(148, 163, 184, 0.15)"
        border = "#94A3B8"
        fg = "#94A3B8"
        icon = "⚪"

    return (
        f'<span style="display: inline-flex; align-items: center; background-color: {bg}; '
        f"border: 1px solid {border}; color: {fg}; padding: 2px 8px; border-radius: 4px; "
        f'font-weight: 700; font-size: 0.72rem; letter-spacing: 0.5px;">'
        f'<span style="margin-right: 4px;">{icon}</span>{s_clean}</span>'
    )


def render_metric_card(
    title: str,
    value: Any,
    subtext: Optional[str] = None,
    badge: Optional[str] = None,
) -> None:
    """Render a styled Midnight Violet metric card."""
    sub_html = (
        f'<div style="color: #94A3B8; font-size: 0.75rem; margin-top: 6px;">{html.escape(subtext)}</div>'
        if subtext
        else ""
    )
    badge_html = f'<div style="float: right;">{badge}</div>' if badge else ""
    st.markdown(
        f"""
        <div class="metric-card">
            {badge_html}
            <div class="metric-title">{html.escape(title)}</div>
            <div class="metric-val">{html.escape(str(value))}</div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_top_bar(current_section: str, analyst_id: str = "soc_analyst_1") -> None:
    """Render SOC top bar with breadcrumb, health status, and analyst telemetry."""
    st.markdown(
        f"""
        <div class="top-bar">
            <div style="display: flex; align-items: center; gap: 8px;">
                <span style="color: #94A3B8; font-size: 0.85rem;">PhishLens SOC</span>
                <span style="color: #4E466E;">/</span>
                <span style="color: #A78BFA; font-weight: 700; font-size: 0.85rem;">{html.escape(current_section)}</span>
            </div>
            <div style="display: flex; align-items: center; gap: 16px; font-size: 0.75rem;">
                <div style="display: flex; align-items: center;">
                    <span class="health-dot"></span>
                    <span style="color: #34D399; font-weight: 600;">Engine Operational</span>
                </div>
                <div style="color: #94A3B8;">Analyst: <strong style="color: #F8FAFC;">{html.escape(analyst_id)}</strong></div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
