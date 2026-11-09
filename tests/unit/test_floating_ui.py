"""
Unit and integration tests for PhishLens Floating UI Integration (Milestone M9).

Validates:
1. Asset loading (bundled @floating-ui/dom v1.8.0, CSS, and JS coordinator).
2. HTML generation and attribute encoding for:
   - Smart tooltips (plain text and rich HTML).
   - Interactive risk score breakdown badge.
   - Floating URL intelligence triggers.
   - Floating evidence inspection triggers.
   - Contextual popovers.
3. Streamlit AppTest integration:
   - Injection into live app session without exceptions.
   - Rendering of floating elements in Investigation Deep-Dive.
   - Rendering of floating triggers in URL Investigation.
"""

import html
import json
from pathlib import Path

from streamlit.testing.v1 import AppTest

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.storage.database import InvestigationDatabase
from phishlens.ui.floating import (
    get_floating_assets,
    render_contextual_popover,
    render_floating_evidence_trigger,
    render_floating_url_trigger,
    render_risk_score_smart_badge,
    render_smart_tooltip,
)

APP_PATH = str(
    Path(__file__).resolve().parent.parent.parent / "src" / "phishlens" / "ui" / "app.py"
)
FIXTURE_PATH = (
    Path(__file__).resolve().parent.parent
    / "fixtures"
    / "synthetic"
    / "e2e_phishing_credential.eml"
)


# ============================================================================
# Asset Loading & Bundle Tests
# ============================================================================


def test_get_floating_assets():
    """Verify that Floating UI bundle, CSS, and coordinator are properly loaded."""
    lib_code, css_code, js_code = get_floating_assets()

    # Verify official @floating-ui/dom bundle
    assert len(lib_code) > 10000, "Floating UI library bundle should be substantial"
    assert "computePosition" in lib_code
    assert "autoUpdate" in lib_code
    assert "flip" in lib_code
    assert "shift" in lib_code
    assert "arrow" in lib_code

    # Verify theme CSS
    assert len(css_code) > 500, "CSS should be present"
    assert "#phishlens-floating-portal" in css_code
    assert ".phishlens-floating" in css_code
    assert "z-index: 999999" in css_code
    assert ".risk-score-badge *" not in css_code, "Must not have overbroad wildcard selector"
    assert ".phishlens-floating-tooltip" in css_code

    # Verify coordinator script
    assert len(js_code) > 1000, "Coordinator JS should be present"
    assert "__phishlensFloatingUI" in js_code
    assert "scanAndBindTriggers" in js_code
    assert "MutationObserver" in js_code


# ============================================================================
# HTML Component Helper Tests
# ============================================================================


def test_render_smart_tooltip_plain_text():
    """Verify smart tooltip generation with plain text escaping."""
    rendered = render_smart_tooltip("Test Text", "Helpful tooltip with <brackets> & quotes")
    assert "data-floating-tooltip=" in rendered
    assert 'data-tooltip-placement="top"' in rendered
    assert "Helpful tooltip with &lt;brackets&gt; &amp; quotes" in rendered
    assert "Test Text" in rendered


def test_render_smart_tooltip_html():
    """Verify smart tooltip generation with HTML mode."""
    html_content = "<strong>Bold</strong> <em>tip</em>"
    rendered = render_smart_tooltip(
        "Hover Me", html_content, placement="bottom-start", is_html=True
    )
    assert "data-floating-tooltip-html=" in rendered
    assert 'data-tooltip-placement="bottom-start"' in rendered
    assert html.escape(html_content) in rendered


def test_render_risk_score_smart_badge():
    """Verify risk score smart badge displays clamped score and categorical breakdown."""
    breakdown = {
        "header_score": 15.0,
        "auth_score": 25.0,
        "url_score": 30.0,
        "attachment_score": 0.0,
        "reputation_score": 10.0,
    }
    badge_html = render_risk_score_smart_badge(80.0, breakdown)

    assert "80.0" in badge_html
    assert "data-floating-tooltip-html=" in badge_html
    assert "Deterministic Score Breakdown" in badge_html
    assert "+15.0" in badge_html
    assert "+25.0" in badge_html
    assert "+30.0" in badge_html


def test_render_risk_score_smart_badge_empty_breakdown():
    """Verify badge gracefully handles empty or None score breakdown."""
    badge_html = render_risk_score_smart_badge(45.5, None)
    assert "45.5" in badge_html
    assert "+0.0" in badge_html
    assert "45.5 / 100" in badge_html


def test_render_risk_score_smart_badge_verdict_alignment_and_contrast():
    """Verify risk score badge derives colors from verdict and uses black text."""
    # 1. Suspicious assessment (Amber border: #A36B18, solid black text #000000)
    badge_suspicious = render_risk_score_smart_badge(39.8, None, verdict="SUSPICIOUS")
    assert "39.8" in badge_suspicious
    assert "/100" in badge_suspicious
    assert "#000000" in badge_suspicious
    assert "#A36B18" in badge_suspicious
    assert "rgba(163, 107, 24, 0.10)" in badge_suspicious
    # Verify no purple/lavender styling
    assert "#8B5CF6" not in badge_suspicious
    assert "#A78BFA" not in badge_suspicious
    assert "rgba(167, 139, 250" not in badge_suspicious

    # 2. Phishing assessment (Red border: #B54747, solid black text #000000)
    badge_phish = render_risk_score_smart_badge(75.0, None, verdict="LIKELY_PHISHING")
    assert "#000000" in badge_phish
    assert "#B54747" in badge_phish
    assert "rgba(181, 71, 71, 0.10)" in badge_phish

    # 3. Inconclusive assessment (Neutral slate border: #64748B, solid black text #000000)
    badge_inc = render_risk_score_smart_badge(20.0, None, verdict="INCONCLUSIVE")
    assert "#000000" in badge_inc
    assert "#64748B" in badge_inc
    assert "rgba(71, 85, 105, 0.10)" in badge_inc

    # 4. Legitimate / Low risk assessment (Muted green border: #28745B, solid black text #000000)
    badge_legit = render_risk_score_smart_badge(5.0, None, verdict="LIKELY_LEGITIMATE")
    assert "#000000" in badge_legit
    assert "#28745B" in badge_legit
    assert "rgba(40, 116, 91, 0.10)" in badge_legit


def test_render_floating_url_trigger():
    """Verify URL trigger embeds JSON metadata safely and respects custom/truncated label."""
    meta = {
        "url": "https://secure-login.micros0ft-verify.com/login.php",
        "hostname": "secure-login.micros0ft-verify.com",
        "registrable_domain": "micros0ft-verify.com",
        "is_lookalike": True,
        "lookalike_matched_brand": "microsoft",
    }
    # Test with custom label
    trigger_html = render_floating_url_trigger(meta["url"], meta, label="Deep-Dive Observable")
    assert "data-floating-url-meta=" in trigger_html
    assert "Deep-Dive Observable" in trigger_html
    assert 'role="button"' in trigger_html
    assert 'tabindex="0"' in trigger_html

    # Ensure JSON payload parses back correctly
    unescaped_meta_json = html.unescape(
        trigger_html.split('data-floating-url-meta="')[1].split('"')[0]
    )
    parsed = json.loads(unescaped_meta_json)
    assert parsed["hostname"] == "secure-login.micros0ft-verify.com"
    assert parsed["is_lookalike"] is True

    # Test default label truncation
    long_url = "https://example.com/" + "a" * 50
    default_trigger = render_floating_url_trigger(long_url, {"url": long_url})
    assert "..." in default_trigger


def test_render_floating_evidence_trigger():
    """Verify evidence inspection button formats structured evidence items."""
    evidence = [
        {"rule_id": "HDR-001", "anomaly": "Display name mismatch", "weight": 15},
        {"rule_id": "AUTH-003", "anomaly": "DMARC rejection", "weight": 35},
    ]
    ev_html = render_floating_evidence_trigger("FINDING-001", evidence, label="View Evidence")

    assert "data-floating-evidence-meta=" in ev_html
    assert 'data-finding-id="FINDING-001"' in ev_html
    assert "View Evidence" in ev_html

    # Check that evidence json parses back accurately
    unescaped_ev_json = html.unescape(
        ev_html.split('data-floating-evidence-meta="')[1].split('"')[0]
    )
    parsed_ev = json.loads(unescaped_ev_json)
    assert len(parsed_ev) == 2
    assert parsed_ev[0]["rule_id"] == "HDR-001"
    assert parsed_ev[1]["weight"] == 35


def test_render_contextual_popover():
    """Verify contextual popover wrapper formats dialog trigger correctly."""
    wrapper = render_contextual_popover(
        "<button>Click Me</button>",
        "Diagnostic Information",
        "<p>Detailed diagnostic report content.</p>",
    )
    assert "data-floating-popover=" in wrapper
    assert 'data-popover-title="Diagnostic Information"' in wrapper
    assert "<button>Click Me</button>" in wrapper
    assert 'role="button"' in wrapper


# ============================================================================
# Streamlit AppTest Integration Tests
# ============================================================================


def _create_apptest_with_investigation() -> AppTest:
    """Helper to start AppTest with an active analyzed case."""
    with open(FIXTURE_PATH, "rb") as f:
        sample_raw = f.read().decode("utf-8")

    mem_db = InvestigationDatabase(":memory:")
    engine = PhishLensEngine(database=mem_db, offline_mode=True)
    report = engine.analyze(sample_raw)

    at = AppTest.from_file(APP_PATH)
    at.session_state["db"] = mem_db
    at.session_state["engine"] = engine
    at.session_state["active_case_id"] = report.case_id
    at.run()
    return at


def test_apptest_floating_ui_injection_on_startup():
    """Verify Floating UI is injected on startup without crashing the app."""
    at = _create_apptest_with_investigation()
    assert not at.exception
    # Verify the app title and navigation are rendered
    assert len(at.title) >= 1


def test_apptest_investigation_view_floating_triggers():
    """Verify Investigation Deep-Dive renders floating triggers cleanly."""
    at = _create_apptest_with_investigation()
    at.sidebar.radio[0].set_value("Investigation Deep-Dive").run()
    assert not at.exception

    # Confirm case dossier rendered
    assert any("Investigation Deep-Dive" in t.value for t in at.title)

    # Verify markdown contains floating triggers for risk score badge and URLs
    all_markdown = " ".join([m.value for m in at.markdown])
    assert "data-floating-tooltip" in all_markdown or "data-floating-tooltip-html" in all_markdown
    assert "data-floating-url-meta" in all_markdown
    assert "data-floating-evidence-meta" in all_markdown


def test_apptest_url_investigation_floating_trigger():
    """Verify URL Investigation workbench renders floating trigger buttons."""
    at = _create_apptest_with_investigation()
    at.sidebar.radio[0].set_value("URL & Domain Analysis").run()
    assert not at.exception

    assert any("URL & Domain Analysis" in t.value for t in at.title)

    # Input a test URL and click Analyze
    url_input = at.text_area[0]
    url_input.input("https://paypal-security-update.com/signin")

    analyze_btn = next(b for b in at.button if "Analyze URLs" in b.label)
    analyze_btn.click().run()
    assert not at.exception

    # Check that floating URL trigger was rendered in results
    all_markdown = " ".join([m.value for m in at.markdown])
    assert "data-floating-url-meta" in all_markdown
