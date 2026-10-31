"""
Reusable SOC UI components and dark styling helpers (Milestone M9).
"""

import html
from typing import Any, Optional

import streamlit as st


def apply_soc_theme() -> None:
    """Inject custom SOC dark theme stylesheet."""
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #0b0f19;
            color: #e2e8f0;
        }
        .metric-card {
            background-color: #111827;
            border: 1px solid #1e293b;
            border-radius: 8px;
            padding: 16px;
            margin-bottom: 12px;
        }
        .metric-title {
            color: #94a3b8;
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 4px;
        }
        .metric-val {
            color: #f8fafc;
            font-size: 1.8rem;
            font-weight: 700;
        }
        .finding-card {
            background-color: #111827;
            border-radius: 6px;
            padding: 14px;
            margin-bottom: 12px;
        }
        code {
            color: #38bdf8 !important;
            background-color: #1e293b !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_verdict_pill(verdict: str) -> str:
    """Return styled HTML pill for investigation verdict."""
    v_clean = html.escape(verdict)
    if "PHISHING" in verdict:
        bg, fg = "#dc2626", "#ffffff"
    elif "SUSPICIOUS" in verdict:
        bg, fg = "#ea580c", "#ffffff"
    elif "INCONCLUSIVE" in verdict:
        bg, fg = "#2563eb", "#ffffff"
    else:
        bg, fg = "#16a34a", "#ffffff"

    return (
        f'<span style="background-color: {bg}; color: {fg}; padding: 4px 12px; '
        f'border-radius: 12px; font-weight: 700; font-size: 0.85rem; letter-spacing: 0.5px;">'
        f"{v_clean}</span>"
    )


def render_severity_pill(severity: str) -> str:
    """Return styled HTML pill for finding severity."""
    s_clean = html.escape(severity)
    sev_map = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#3b82f6",
        "INFO": "#64748b",
    }
    color = sev_map.get(severity.upper(), "#94a3b8")
    return (
        f'<span style="background-color: {color}; color: #000000; padding: 2px 8px; '
        f'border-radius: 4px; font-weight: 700; font-size: 0.75rem;">'
        f"{s_clean}</span>"
    )


def render_metric_card(title: str, value: Any, subtext: Optional[str] = None) -> None:
    """Render a styled metric card in Streamlit."""
    sub_html = (
        f'<div style="color: #64748b; font-size: 0.75rem; margin-top: 4px;">{html.escape(subtext)}</div>'
        if subtext
        else ""
    )
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-title">{html.escape(title)}</div>
            <div class="metric-val">{html.escape(str(value))}</div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )
