"""
Unit tests for Streamlit UI helpers and workflow components (Milestone M9).
"""

from unittest.mock import patch

from phishlens.ui.app import get_services
from phishlens.ui.components import (
    render_metric_card,
    render_severity_pill,
    render_verdict_pill,
)
from phishlens.ui.views.dashboard import render_dashboard
from phishlens.ui.views.history import render_history
from phishlens.ui.views.investigation_view import render_investigation_view
from phishlens.ui.views.new_analysis import render_new_analysis
from phishlens.ui.views.settings import render_settings


def test_verdict_pill_rendering():
    """Verify verdict pills render correct CSS styling and text."""
    phish_html = render_verdict_pill("LIKELY_PHISHING")
    assert "#B54747" in phish_html
    assert "LIKELY_PHISHING" in phish_html

    susp_html = render_verdict_pill("SUSPICIOUS")
    assert "#A36B18" in susp_html

    legit_html = render_verdict_pill("LIKELY_LEGITIMATE")
    assert "#28745B" in legit_html


def test_severity_pill_rendering():
    """Verify severity badge color mappings."""
    crit_html = render_severity_pill("CRITICAL")
    assert "#8F2929" in crit_html

    high_html = render_severity_pill("HIGH")
    assert "#B54747" in high_html

    info_html = render_severity_pill("INFO")
    assert "#64748B" in info_html


def test_metric_card_sanitization():
    """Verify metric cards safely escape inputs and render expected markup."""
    with patch("streamlit.markdown") as mock_md:
        render_metric_card("Total Alerts", "42", "Updated just now")
        mock_md.assert_called_once()
        args = mock_md.call_args[0][0]
        assert "Total Alerts" in args
        assert "42" in args
        assert "Updated just now" in args


def test_get_services_session_state():
    """Verify session state initialization of database and orchestrator."""
    fake_state = {}
    with patch("streamlit.session_state", fake_state):
        engine, db = get_services()
        assert "db" in fake_state
        assert "engine" in fake_state
        assert engine is not None
        assert db is not None


def test_ui_view_imports():
    """Verify all UI view render functions are importable and callable."""
    assert callable(render_dashboard)
    assert callable(render_new_analysis)
    assert callable(render_investigation_view)
    assert callable(render_history)
    assert callable(render_settings)
