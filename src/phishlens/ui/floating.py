"""
PhishLens Floating UI Integration Module (Milestone M9).

Integrates official @floating-ui/dom (v1.8.0) into Streamlit.
Provides contextual investigation popovers, smart tooltips,
floating URL intelligence panels, and evidence inspection popovers.
"""

import html
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import streamlit as st
import streamlit.components.v1 as components

ASSETS_DIR = Path(__file__).resolve().parent / "assets"


def get_floating_assets() -> tuple[str, str, str]:
    """Load Floating UI library, styles, and coordinator script from assets."""
    lib_path = ASSETS_DIR / "floating-ui.dom.min.js"
    css_path = ASSETS_DIR / "phishlens-floating.css"
    js_path = ASSETS_DIR / "phishlens-floating.js"

    lib_code = lib_path.read_text(encoding="utf-8") if lib_path.exists() else ""
    css_code = css_path.read_text(encoding="utf-8") if css_path.exists() else ""
    js_code = js_path.read_text(encoding="utf-8") if js_path.exists() else ""

    return lib_code, css_code, js_code


def inject_floating_ui() -> None:
    """
    Inject Floating UI library bundle and coordinator into the Streamlit session.
    Idempotent across reruns.
    """
    lib_code, css_code, js_code = get_floating_assets()

    # 1. Inject Stylesheet into the parent document
    if css_code:
        st.markdown(f"<style>{css_code}</style>", unsafe_allow_html=True)

    # 2. Inject Floating UI JS Bundle and Coordinator
    # We embed a lightweight bridge that loads the library on the top window/document
    injection_html = f"""
    <script>
    (function() {{
        const targetDoc = typeof window.parent !== 'undefined' && window.parent.document ? window.parent.document : document;
        const targetWin = typeof window.parent !== 'undefined' && window.parent ? window.parent : window;

        // Ensure FloatingUIDOM library is loaded on top window
        if (!targetWin.FloatingUIDOM) {{
            const libScript = targetDoc.createElement('script');
            libScript.id = 'phishlens-floating-lib';
            libScript.textContent = {json.dumps(lib_code)};
            targetDoc.head.appendChild(libScript);
        }}

        // Ensure PhishLens Floating coordinator is active
        if (!targetWin.__phishlensFloatingUI) {{
            const coordScript = targetDoc.createElement('script');
            coordScript.id = 'phishlens-floating-coord';
            coordScript.textContent = {json.dumps(js_code)};
            targetDoc.head.appendChild(coordScript);
        }} else {{
            targetWin.__phishlensFloatingUI.scanAndBindTriggers();
        }}
    }})();
    </script>
    """
    components.html(injection_html, height=0)


def render_smart_tooltip(
    text: str,
    tooltip: str,
    placement: str = "top",
    is_html: bool = False,
) -> str:
    """Return an accessible HTML element with an attached Floating UI smart tooltip."""
    attr = "data-floating-tooltip-html" if is_html else "data-floating-tooltip"
    return (
        f'<span {attr}="{html.escape(tooltip)}" '
        f'data-tooltip-placement="{html.escape(placement)}" '
        f'class="floating-trigger" style="text-decoration: underline dotted #A78BFA; cursor: help;">'
        f"{html.escape(text)}</span>"
    )


def render_risk_score_smart_badge(
    score: float,
    breakdown: Optional[Dict[str, float]] = None,
    verdict: Optional[str] = None,
) -> str:
    """
    Return an interactive risk score badge styled by risk classification with attached tooltip.

    Derives semantic badge styling from the assessment verdict (or canonical score threshold):
    - Muted green for low-risk assessments (e.g. LIKELY_LEGITIMATE).
    - Amber for suspicious / elevated-risk assessments (SUSPICIOUS).
    - Red for likely-phishing / high-risk assessments (LIKELY_PHISHING).
    - Neutral slate for inconclusive assessments (INCONCLUSIVE).

    Uses high-contrast dark text on light backgrounds meeting WCAG AA (>= 4.5:1)
    and eliminates decorative gradients, glows, and purple/lavender styling.
    """
    bd = breakdown or {}
    hdr = bd.get("header_score", 0.0)
    auth = bd.get("auth_score", 0.0)
    url = bd.get("url_score", 0.0)
    att = bd.get("attachment_score", 0.0)
    rep = bd.get("reputation_score", 0.0)

    # Derive semantic palette strictly aligned with verdict classification
    v_clean = str(verdict or "").upper()
    if "PHISHING" in v_clean or (not verdict and score >= 60.0):
        # Likely-phishing / high risk: Red
        border_color = "#B54747"
        bg_color = "rgba(181, 71, 71, 0.10)"
    elif "SUSPICIOUS" in v_clean or (not verdict and score >= 35.0):
        # Suspicious / elevated risk: Amber
        border_color = "#A36B18"
        bg_color = "rgba(163, 107, 24, 0.10)"
    elif "INCONCLUSIVE" in v_clean or (not verdict and score >= 15.0):
        # Inconclusive: Neutral slate
        border_color = "#64748B"
        bg_color = "rgba(71, 85, 105, 0.10)"
    else:
        # Low risk / legitimate: Muted green
        border_color = "#28745B"
        bg_color = "rgba(40, 116, 91, 0.10)"

    text_color = "#000000"

    tooltip_html = (
        f'<div style="text-align: left; font-size: 0.74rem;">'
        f'<strong style="color: #F8FAFC;">Deterministic Score Breakdown:</strong>'
        f'<div style="margin-top: 4px;">• Headers: <code style="color:#38BDF8;">+{hdr:.1f}</code></div>'
        f'<div>• Auth: <code style="color:#38BDF8;">+{auth:.1f}</code></div>'
        f'<div>• URLs/Domains: <code style="color:#38BDF8;">+{url:.1f}</code></div>'
        f'<div>• Attachments: <code style="color:#38BDF8;">+{att:.1f}</code></div>'
        f'<div>• Reputation: <code style="color:#38BDF8;">+{rep:.1f}</code></div>'
        f'<div style="margin-top: 4px; border-top: 1px solid #302B45; padding-top: 4px; color: #94A3B8;">'
        f'Total: <strong style="color: #F8FAFC;">{score:.1f} / 100</strong> (Clamped)'
        f"</div></div>"
    )

    return (
        f'<span data-floating-tooltip-html="{html.escape(tooltip_html)}" '
        f'data-tooltip-placement="top" '
        f'class="floating-trigger risk-score-badge" '
        f'style="display: inline-flex; align-items: baseline; background-color: {bg_color}; '
        f"border: 1px solid {border_color}; color: {text_color} !important; border-radius: 4px; "
        f'padding: 2px 8px; font-weight: 700; font-size: 0.88rem; cursor: pointer; white-space: nowrap;">'
        f'{score:.1f}<span style="font-size: 0.72rem; color: {text_color} !important; margin-left: 3px; font-weight: 600;">/100 ℹ</span>'
        f"</span>"
    )


def render_floating_url_trigger(
    raw_url: str,
    meta: Dict[str, Any],
    label: Optional[str] = None,
) -> str:
    """Return an interactive trigger button that opens a Floating UI URL detail panel."""
    meta_json = json.dumps(meta)
    display_label = label or (raw_url[:35] + "..." if len(raw_url) > 35 else raw_url)

    return (
        f'<span data-floating-url-meta="{html.escape(meta_json)}" '
        f'class="floating-trigger" '
        f'role="button" tabindex="0" '
        f'style="display: inline-flex; align-items: center; background: rgba(56, 189, 248, 0.12); '
        f"border: 1px solid #38BDF8; color: #38BDF8; border-radius: 4px; padding: 2px 8px; "
        f'font-size: 0.75rem; font-weight: 600; cursor: pointer;">'
        f"🔗 {html.escape(display_label)}"
        f"</span>"
    )


def render_floating_evidence_trigger(
    finding_id: str,
    evidence: List[Dict[str, Any]],
    label: str = "Inspect Evidence",
) -> str:
    """Return an interactive trigger that pops up a Floating UI evidence inspection sheet."""
    ev_json = json.dumps(evidence)

    return (
        f'<button data-floating-evidence-meta="{html.escape(ev_json)}" '
        f'data-finding-id="{html.escape(finding_id)}" '
        f'class="floating-trigger" '
        f'role="button" tabindex="0" '
        f'style="background: rgba(139, 92, 246, 0.15); border: 1px solid #A78BFA; '
        f"color: #F8FAFC; border-radius: 6px; padding: 3px 10px; font-size: 0.75rem; "
        f'font-weight: 600; cursor: pointer;">'
        f"🔍 {html.escape(label)}"
        f"</button>"
    )


def render_contextual_popover(
    trigger_html: str,
    title: str,
    content_html: str,
) -> str:
    """Wrap any trigger HTML element to open a Floating UI contextual popover."""
    return (
        f'<span data-floating-popover="{html.escape(content_html)}" '
        f'data-popover-title="{html.escape(title)}" '
        f'class="floating-trigger" '
        f'role="button" tabindex="0">'
        f"{trigger_html}"
        f"</span>"
    )
