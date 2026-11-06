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

        /* Root variables - Light-first SOC Analyst Palette */
        :root {
            --bg-main: #F4F7FA;
            --bg-sidebar: #111827;
            --bg-card: #FFFFFF;
            --bg-card-hover: #F8FAFC;
            --bg-elevated: #FFFFFF;
            --border-subtle: #E2E8F0;
            --border-hover: #CBD5E1;
            --primary-teal: #0F766E;
            --secondary-cyan: #0891B2;
            --color-warning: #D97706;
            --color-danger: #DC2626;
            --color-success: #16A34A;
            --text-main: #172033;
            --text-muted: #64748B;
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
            border-right: 1px solid #1F2937 !important;
        }
        section[data-testid="stSidebar"] * {
            color: #E2E8F0 !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label {
            background-color: transparent !important;
            border-radius: 6px !important;
            padding: 8px 12px !important;
            margin-bottom: 3px !important;
            transition: all 0.15s ease !important;
            color: #94A3B8 !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label:hover {
            background-color: rgba(255, 255, 255, 0.05) !important;
            color: #FFFFFF !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label[data-checked="true"] {
            background: rgba(15, 118, 110, 0.25) !important;
            border-left: 3px solid #0F766E !important;
            color: #FFFFFF !important;
            font-weight: 600 !important;
        }

        /* Metric and SOC Cards */
        .soc-card {
            background: var(--bg-card);
            border: 1px solid var(--border-subtle);
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 16px;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.05);
            transition: border-color 0.15s ease;
        }
        .soc-card:hover {
            border-color: var(--border-hover);
        }

        .metric-card {
            background: #FFFFFF;
            border: 1px solid var(--border-subtle);
            border-radius: 8px;
            padding: 16px;
            margin-bottom: 12px;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.05);
            transition: border-color 0.15s ease;
        }
        .metric-card:hover {
            border-color: var(--primary-teal);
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
            box-shadow: 0 1px 2px rgba(0,0,0,0.05);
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
            color: #0F766E !important;
            background-color: #F1F5F9 !important;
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
            background: #FFFFFF;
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
            box-shadow: 0 0 6px var(--color-success);
            animation: pulse-dot 2s infinite ease-in-out;
        }
        @keyframes pulse-dot {
            0%, 100% { opacity: 1; transform: scale(1); }
            50% { opacity: 0.6; transform: scale(0.9); }
        }

        /* Tab styling */
        .stTabs [data-baseweb="tab-list"] {
            gap: 6px;
            background-color: #F1F5F9;
            padding: 6px;
            border-radius: 8px;
            border: 1px solid var(--border-subtle);
        }
        .stTabs [data-baseweb="tab"] {
            border-radius: 6px !important;
            color: var(--text-muted) !important;
            font-weight: 600 !important;
            padding: 6px 14px !important;
            border: none !important;
        }
        .stTabs [aria-selected="true"] {
            background-color: #FFFFFF !important;
            color: var(--primary-teal) !important;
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
