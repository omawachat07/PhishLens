"""
PhishLens UI components and professional human-crafted design system.
Adheres to the official PhishLens design tokens, typography, and status semantics.
"""

import html
from typing import Any, Optional

import streamlit as st


def apply_soc_theme() -> None:
    """Inject PhishLens design system stylesheet and component overrides."""
    st.markdown(
        """
        <style>
        /* Design System Core Tokens */
        :root {
            --color-canvas-bg: #F4F6F5;
            --color-surface-primary: #FFFFFF;
            --color-surface-secondary: #EEF2F1;
            --color-sidebar-bg: #172B3A;
            --color-sidebar-elevated: #203C4D;
            --color-brand-primary: #176B67;
            --color-brand-hover: #125653;
            --color-brand-subtle: #E6F0EF;
            --color-text-primary: #1D2935;
            --color-text-secondary: #657481;
            --color-text-muted: #84919B;
            --color-border-subtle: #DDE4E5;
            --color-border-divider: #E8EDEC;

            /* Security Status Semantics */
            --status-critical: #8F2929;
            --status-high: #B54747;
            --status-suspicious: #A36B18;
            --status-inconclusive: #28658A;
            --status-positive: #28745B;
            --status-neutral: #64748B;
        }

        /* Base Application Canvas */
        .stApp {
            background-color: var(--color-canvas-bg) !important;
            color: var(--color-text-primary) !important;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif !important;
        }

        /* Streamlit Top Header Bar — Blend cleanly with canvas to remove stark white clash */
        header[data-testid="stHeader"] {
            background-color: var(--color-canvas-bg) !important;
            border-bottom: 1px solid var(--color-border-divider) !important;
        }
        header[data-testid="stHeader"] * {
            color: var(--color-text-secondary) !important;
        }

        /* Main Content Container Spacing */
        .block-container {
            padding-top: 1.8rem !important;
            padding-bottom: 3rem !important;
            max-width: 1280px !important;
        }

        /* Headings & Typography */
        h1 {
            color: var(--color-text-primary) !important;
            font-weight: 700 !important;
            font-size: 1.65rem !important;
            letter-spacing: -0.02em !important;
            margin-bottom: 0.35rem !important;
        }
        h2 {
            color: var(--color-text-primary) !important;
            font-weight: 600 !important;
            font-size: 1.25rem !important;
            letter-spacing: -0.01em !important;
            margin-top: 1.2rem !important;
            margin-bottom: 0.5rem !important;
        }
        h3 {
            color: var(--color-text-primary) !important;
            font-weight: 600 !important;
            font-size: 1.05rem !important;
            margin-top: 1rem !important;
            margin-bottom: 0.4rem !important;
        }
        p, span, label {
            color: var(--color-text-primary);
        }

        /* Sidebar Shell & Navigation */
        section[data-testid="stSidebar"] {
            background-color: var(--color-sidebar-bg) !important;
            border-right: 1px solid var(--color-sidebar-elevated) !important;
        }
        section[data-testid="stSidebar"] * {
            color: #EEF2F1 !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] {
            gap: 2px !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label {
            background-color: transparent !important;
            border-radius: 6px !important;
            padding: 7px 12px !important;
            margin-bottom: 2px !important;
            transition: all 0.15s ease !important;
            color: #84919B !important;
            font-size: 0.86rem !important;
            font-weight: 500 !important;
            cursor: pointer !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label:hover {
            background-color: rgba(255, 255, 255, 0.05) !important;
            color: #FFFFFF !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label[data-checked="true"],
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label[data-selected="true"] {
            background-color: var(--color-sidebar-elevated) !important;
            border-left: 3px solid #2DD4BF !important;
            color: #FFFFFF !important;
            font-weight: 600 !important;
        }
        /* Hide radio circle dots in sidebar for sleek modern navigation list */
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label > div > div:first-child:not([data-testid="stMarkdownContainer"]) {
            display: none !important;
        }
        section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label div[data-testid="stMarkdownContainer"] {
            margin-left: 0 !important;
        }

        /* Primary and Secondary Buttons */
        button[kind="primary"], button[data-testid="stBaseButton-primary"],
        button[kind="primary"] *, button[data-testid="stBaseButton-primary"] * {
            background-color: var(--color-brand-primary) !important;
            color: #FFFFFF !important;
            border-color: var(--color-brand-primary) !important;
            border-radius: 6px !important;
            font-weight: 600 !important;
            font-size: 0.88rem !important;
            box-shadow: 0 1px 2px rgba(23, 43, 58, 0.08) !important;
            transition: background-color 0.15s ease, border-color 0.15s ease !important;
        }
        button[kind="primary"]:hover, button[data-testid="stBaseButton-primary"]:hover,
        button[kind="primary"]:hover *, button[data-testid="stBaseButton-primary"]:hover * {
            background-color: var(--color-brand-hover) !important;
            border-color: var(--color-brand-hover) !important;
            color: #FFFFFF !important;
        }
        button[kind="secondary"], button[data-testid="stBaseButton-secondary"],
        button[kind="secondary"] *, button[data-testid="stBaseButton-secondary"] * {
            background-color: var(--color-surface-primary) !important;
            color: var(--color-text-primary) !important;
            border: 1px solid var(--color-border-subtle) !important;
            border-radius: 6px !important;
            font-weight: 500 !important;
            font-size: 0.88rem !important;
            box-shadow: 0 1px 2px rgba(23, 43, 58, 0.04) !important;
            transition: all 0.15s ease !important;
        }
        button[kind="secondary"]:hover, button[data-testid="stBaseButton-secondary"]:hover,
        button[kind="secondary"]:hover *, button[data-testid="stBaseButton-secondary"]:hover * {
            background-color: var(--color-surface-secondary) !important;
            border-color: #CBD5E1 !important;
            color: var(--color-brand-primary) !important;
        }

        /* Responsive Layout Rules */
        @media (max-width: 1100px) {
            div[data-testid="stHorizontalBlock"] {
                flex-wrap: wrap !important;
            }
            div[data-testid="stHorizontalBlock"] > div[data-testid="column"] {
                width: calc(33.333% - 12px) !important;
                min-width: calc(33.333% - 12px) !important;
                flex: 1 1 calc(33.333% - 12px) !important;
                margin-bottom: 10px !important;
            }
        }
        @media (max-width: 640px) {
            div[data-testid="stHorizontalBlock"] {
                flex-wrap: wrap !important;
            }
            div[data-testid="stHorizontalBlock"] > div[data-testid="column"] {
                width: 100% !important;
                min-width: 100% !important;
                flex: 1 1 100% !important;
                margin-bottom: 12px !important;
            }
        }

        /* Form Inputs & Textareas */
        input[type="text"], input[type="number"], textarea,
        div[data-baseweb="input"], div[data-baseweb="textarea"] {
            background-color: var(--color-surface-primary) !important;
            color: var(--color-text-primary) !important;
            border: 1px solid var(--color-border-subtle) !important;
            border-radius: 6px !important;
        }
        input[type="text"]:focus, textarea:focus,
        div[data-baseweb="input"]:focus-within, div[data-baseweb="textarea"]:focus-within {
            border-color: var(--color-brand-primary) !important;
            box-shadow: 0 0 0 2px rgba(23, 107, 103, 0.15) !important;
        }

        /* File Uploader Dropzone */
        div[data-testid="stFileUploader"] {
            background-color: var(--color-surface-primary) !important;
            border: 1px dashed var(--color-border-subtle) !important;
            border-radius: 8px !important;
            padding: 10px 14px !important;
        }
        div[data-testid="stFileUploader"] * {
            color: var(--color-text-primary) !important;
        }

        /* Workbench Cards & Containers */
        .workbench-card {
            background: var(--color-surface-primary);
            border: 1px solid var(--color-border-subtle);
            border-radius: 8px;
            padding: 18px 20px;
            margin-bottom: 16px;
            box-shadow: 0 1px 3px rgba(23, 43, 58, 0.04);
        }

        /* Metric KPI Cards */
        .metric-card {
            background: var(--color-surface-primary);
            border: 1px solid var(--color-border-subtle);
            border-radius: 8px;
            padding: 14px 16px;
            margin-bottom: 12px;
            box-shadow: 0 1px 3px rgba(23, 43, 58, 0.03);
            transition: border-color 0.15s ease, box-shadow 0.15s ease;
            min-height: 104px;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
        }
        .metric-card:hover {
            border-color: var(--color-brand-primary);
            box-shadow: 0 2px 6px rgba(23, 43, 58, 0.07);
        }
        .metric-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            gap: 8px;
            margin-bottom: 4px;
        }
        .metric-title {
            color: var(--color-text-secondary);
            font-size: 0.72rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            font-weight: 600;
            line-height: 1.3;
        }
        .metric-val {
            color: var(--color-text-primary);
            font-size: 1.45rem;
            font-weight: 700;
            line-height: 1.2;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .metric-sub {
            color: var(--color-text-muted);
            font-size: 0.74rem;
            margin-top: 4px;
            line-height: 1.3;
        }

        /* Top Breadcrumb Bar */
        .top-bar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 10px 16px;
            background: var(--color-surface-primary);
            border: 1px solid var(--color-border-subtle);
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 1px 2px rgba(23, 43, 58, 0.02);
        }
        .health-dot {
            width: 8px;
            height: 8px;
            background-color: var(--status-positive);
            border-radius: 50%;
            display: inline-block;
            margin-right: 6px;
        }

        /* Streamlit Tabs Navigation */
        .stTabs [data-baseweb="tab-list"], [role="tablist"] {
            gap: 4px;
            background-color: var(--color-surface-secondary);
            padding: 4px;
            border-radius: 8px;
            border: 1px solid var(--color-border-subtle);
            margin-bottom: 18px;
        }
        .stTabs [data-baseweb="tab"], [data-testid="stTab"] {
            border-radius: 6px !important;
            color: var(--color-text-secondary) !important;
            font-weight: 500 !important;
            font-size: 0.84rem !important;
            padding: 6px 14px !important;
            border: none !important;
            background: transparent !important;
            transition: all 0.15s ease !important;
        }
        .stTabs [data-baseweb="tab"]:hover, [data-testid="stTab"]:hover {
            color: var(--color-text-primary) !important;
            background-color: rgba(255, 255, 255, 0.6) !important;
        }
        .stTabs [aria-selected="true"], [data-testid="stTab"][aria-selected="true"] {
            background-color: var(--color-surface-primary) !important;
            color: var(--color-brand-primary) !important;
            border: 1px solid var(--color-border-subtle) !important;
            font-weight: 600 !important;
            box-shadow: 0 1px 2px rgba(23, 43, 58, 0.04) !important;
        }

        /* Code and Monospace Elements */
        code, pre {
            font-family: ui-monospace, "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace !important;
            color: var(--color-text-primary) !important;
            background-color: var(--color-surface-secondary) !important;
            border: 1px solid var(--color-border-subtle) !important;
            border-radius: 4px !important;
            word-break: break-all !important;
            overflow-wrap: anywhere !important;
            white-space: pre-wrap !important;
            font-size: 0.84rem !important;
        }

        /* Tables and DataFrames */
        div[data-testid="stDataFrame"] {
            border: 1px solid var(--color-border-subtle);
            border-radius: 6px;
            background: var(--color-surface-primary);
            overflow: hidden;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_verdict_pill(verdict: str) -> str:
    """Return styled HTML pill for investigation verdict using professional status semantics."""
    v_clean = html.escape(str(verdict).upper())
    if "PHISHING" in v_clean:
        color = "#B54747"
        bg = "rgba(181, 71, 71, 0.10)"
    elif "SUSPICIOUS" in v_clean:
        color = "#A36B18"
        bg = "rgba(163, 107, 24, 0.10)"
    elif "INCONCLUSIVE" in v_clean:
        color = "#28658A"
        bg = "rgba(40, 101, 138, 0.10)"
    else:  # LIKELY_LEGITIMATE
        color = "#28745B"
        bg = "rgba(40, 116, 91, 0.10)"

    return (
        f'<span class="verdict-badge" style="display: inline-flex; align-items: center; '
        f"gap: 5px; padding: 2px 8px; border-radius: 4px; font-weight: 600; font-size: 0.72rem; "
        f"letter-spacing: 0.04em; text-transform: uppercase; background-color: {bg}; "
        f'border: 1px solid {color}; color: {color}; white-space: nowrap;">'
        f'<span style="font-size: 0.60rem; line-height: 1;">●</span>{v_clean}</span>'
    )


def render_sufficiency_pill(sufficiency: str) -> str:
    """Return styled HTML pill for evidence sufficiency level."""
    s_clean = html.escape(str(sufficiency).upper())
    if "HIGH" in s_clean:
        fg = "#28745B"
        bg = "rgba(40, 116, 91, 0.10)"
    elif "MODERATE" in s_clean:
        fg = "#28658A"
        bg = "rgba(40, 101, 138, 0.10)"
    elif "LIMITED" in s_clean:
        fg = "#A36B18"
        bg = "rgba(163, 107, 24, 0.10)"
    else:  # INSUFFICIENT
        fg = "#84919B"
        bg = "rgba(132, 145, 155, 0.10)"

    return (
        f'<span style="background-color: {bg}; border: 1px solid {fg}; color: {fg}; '
        f'padding: 2px 7px; border-radius: 4px; font-weight: 600; font-size: 0.70rem; letter-spacing: 0.04em;">'
        f"{s_clean} EVIDENCE</span>"
    )


def render_severity_pill(severity: str) -> str:
    """Return styled HTML pill for finding severity."""
    s_clean = html.escape(str(severity).upper())
    sev_map = {
        "CRITICAL": ("#8F2929", "rgba(143, 41, 41, 0.10)"),
        "HIGH": ("#B54747", "rgba(181, 71, 71, 0.10)"),
        "MEDIUM": ("#A36B18", "rgba(163, 107, 24, 0.10)"),
        "LOW": ("#28658A", "rgba(40, 101, 138, 0.10)"),
        "INFO": ("#64748B", "rgba(100, 116, 139, 0.10)"),
    }
    fg, bg = sev_map.get(s_clean, ("#64748B", "rgba(100, 116, 139, 0.10)"))
    return (
        f'<span class="severity-badge" style="display: inline-flex; align-items: center; '
        f"gap: 4px; padding: 2px 7px; border-radius: 4px; font-weight: 600; font-size: 0.70rem; "
        f"letter-spacing: 0.04em; text-transform: uppercase; background-color: {bg}; "
        f'border: 1px solid {fg}; color: {fg}; white-space: nowrap;">'
        f'<span style="font-size: 0.55rem; line-height: 1;">●</span>{s_clean}</span>'
    )


def render_auth_status_pill(status: Optional[str]) -> str:
    """Return standardized, unambiguous status pill for SPF/DKIM/DMARC (RFC 9989)."""
    if not status or status.upper() in ("NONE", "EMPTY", ""):
        s_norm = "NOT_PRESENT"
    else:
        s_norm = status.upper().replace("-", "_")

    if s_norm in ("PASS", "ALIGNED_PASS"):
        fg, bg = "#28745B", "rgba(40, 116, 91, 0.10)"
    elif s_norm in ("FAIL", "PERMFAIL", "REJECT", "DISCARD"):
        fg, bg = "#B54747", "rgba(181, 71, 71, 0.10)"
    elif s_norm in ("SOFTFAIL", "NEUTRAL", "QUARANTINE"):
        fg, bg = "#A36B18", "rgba(163, 107, 24, 0.10)"
    elif s_norm == "NOT_PRESENT":
        fg, bg = "#84919B", "rgba(132, 145, 155, 0.10)"
    elif s_norm in ("NOT_EVALUATED", "SKIPPED"):
        fg, bg = "#64748B", "rgba(100, 116, 139, 0.10)"
    elif s_norm in ("UNAVAILABLE", "TEMPORARY_ERROR", "TEMPFAIL"):
        fg, bg = "#A36B18", "rgba(163, 107, 24, 0.10)"
    else:
        fg, bg = "#64748B", "rgba(100, 116, 139, 0.10)"

    return (
        f'<span style="display: inline-flex; align-items: center; background-color: {bg}; '
        f"border: 1px solid {fg}; color: {fg}; padding: 2px 7px; border-radius: 4px; "
        f'font-weight: 600; font-size: 0.70rem; letter-spacing: 0.04em; white-space: nowrap;">'
        f"{s_norm}</span>"
    )


def render_rule_status_pill(status: str) -> str:
    """Return styled HTML pill for detection rule lifecycle status."""
    s_clean = html.escape(str(status).upper())
    if s_clean == "ACTIVE":
        bg = "rgba(40, 116, 91, 0.10)"
        border = "#28745B"
        fg = "#28745B"
    elif s_clean == "TESTING":
        bg = "rgba(40, 101, 138, 0.10)"
        border = "#28658A"
        fg = "#28658A"
    elif s_clean == "DRAFT":
        bg = "rgba(163, 107, 24, 0.10)"
        border = "#A36B18"
        fg = "#A36B18"
    else:  # DISABLED
        bg = "rgba(132, 145, 155, 0.10)"
        border = "#84919B"
        fg = "#84919B"

    return (
        f'<span style="display: inline-flex; align-items: center; gap: 4px; background-color: {bg}; '
        f"border: 1px solid {border}; color: {fg}; padding: 2px 7px; border-radius: 4px; "
        f'font-weight: 600; font-size: 0.70rem; letter-spacing: 0.04em; white-space: nowrap;">'
        f'<span style="font-size: 0.55rem; line-height: 1;">●</span>{s_clean}</span>'
    )


def render_metric_card(
    title: str,
    value: Any,
    subtext: Optional[str] = None,
    badge: Optional[str] = None,
    accent_color: Optional[str] = None,
) -> None:
    """Render a styled PhishLens metric card with single-line values and clean layout."""
    sub_html = f'<div class="metric-sub">{html.escape(str(subtext))}</div>' if subtext else ""
    badge_html = f"<div>{badge}</div>" if badge else ""
    accent_style = f"border-top: 3px solid {accent_color};" if accent_color else ""

    card_html = (
        f'<div class="metric-card" style="{accent_style}">'
        f'<div class="metric-header">'
        f'<div class="metric-title">{html.escape(str(title))}</div>'
        f"{badge_html}"
        f"</div>"
        f'<div class="metric-val">{html.escape(str(value))}</div>'
        f"{sub_html}"
        f"</div>"
    )
    st.markdown(card_html, unsafe_allow_html=True)


def render_top_bar(
    current_section: str,
    status_label: str = "Engine Operational (Offline Safe)",
) -> None:
    """Render public workbench top bar with breadcrumb navigation and operational status."""
    top_html = (
        f'<div class="top-bar">'
        f'<div style="display: flex; align-items: center; gap: 8px;">'
        f'<span style="color: var(--color-text-secondary); font-size: 0.85rem; font-weight: 500;">PhishLens</span>'
        f'<span style="color: var(--color-border-subtle);">/</span>'
        f'<span style="color: var(--color-brand-primary); font-weight: 600; font-size: 0.85rem;">{html.escape(str(current_section))}</span>'
        f"</div>"
        f'<div style="display: flex; align-items: center; gap: 6px; font-size: 0.78rem;">'
        f'<span class="health-dot"></span>'
        f'<span style="color: var(--status-positive); font-weight: 600;">{html.escape(str(status_label))}</span>'
        f"</div>"
        f"</div>"
    )
    if hasattr(st, "html"):
        st.html(top_html)
    else:
        st.markdown(top_html, unsafe_allow_html=True)
