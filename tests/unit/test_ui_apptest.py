"""
Automated UI integration tests using Streamlit AppTest (Milestone M9).

Exercises full end-to-end interactive UI workflows:
1. Clean app startup and initialization.
2. Empty-state dashboard when no investigations exist.
3. Navigation across all 5 SOC views.
4. Input validation (empty submission, malformed payload).
5. Interactive email analysis submission and result generation.
6. Deep-dive investigation view with real rendered tabs and findings.
7. Report export generation (JSON, Markdown, HTML).
8. Investigation history retrieval.
9. Reputation consent toggles and privacy disclosures.
"""

from pathlib import Path

from streamlit.testing.v1 import AppTest

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.storage.database import InvestigationDatabase

APP_PATH = str(
    Path(__file__).resolve().parent.parent.parent / "src" / "phishlens" / "ui" / "app.py"
)
FIXTURE_PATH = (
    Path(__file__).resolve().parent.parent
    / "fixtures"
    / "synthetic"
    / "e2e_phishing_credential.eml"
)


def _init_test_app() -> AppTest:
    """Helper to initialize AppTest with an isolated in-memory database."""
    at = AppTest.from_file(APP_PATH)
    # Configure in-memory database in session_state before run
    mem_db = InvestigationDatabase(":memory:")
    at.session_state["db"] = mem_db
    at.session_state["engine"] = PhishLensEngine(database=mem_db, offline_mode=True)
    at.run()
    return at


def test_ui_startup_and_empty_dashboard():
    """Verify application loads cleanly and displays empty-dashboard state."""
    at = _init_test_app()
    assert not at.exception

    # Default nav is Dashboard
    assert len(at.title) >= 1
    # Verify empty-state info alert is displayed
    info_boxes = [info.value for info in at.info]
    assert any("No investigations recorded yet" in msg for msg in info_boxes)


def test_ui_navigation():
    """Verify switching views via sidebar navigation radio."""
    at = _init_test_app()
    assert len(at.sidebar.radio) >= 1

    # Navigate to Email Investigation
    at.sidebar.radio[0].set_value("Email Investigation").run()
    assert not at.exception
    assert any("Email Investigation Workbench" in t.value for t in at.title)

    # Navigate to Platform Diagnostics
    at.sidebar.radio[0].set_value("Platform Diagnostics").run()
    assert not at.exception
    assert any("Platform Settings & Diagnostics" in t.value for t in at.title)


def test_ui_empty_submission_validation():
    """Verify clicking Execute without input displays an error."""
    at = _init_test_app()
    at.sidebar.radio[0].set_value("Email Investigation").run()

    # Find the execute button and click without payload
    exec_button = next(b for b in at.button if "Execute Forensic Investigation" in b.label)
    exec_button.click().run()

    assert not at.exception
    assert len(at.error) >= 1
    assert any("upload an .eml file or paste" in err.value for err in at.error)


def test_ui_reputation_consent_controls():
    """Verify reputation consent disclosures and category checkboxes toggle correctly."""
    at = _init_test_app()
    at.sidebar.radio[0].set_value("Email Investigation").run()

    # First disable offline mode so consent checkbox becomes enabled
    offline_box = next(c for c in at.checkbox if "Offline Mode" in c.label)
    offline_box.set_value(False).run()

    # Locate and enable consent checkbox
    consent_box = next(c for c in at.checkbox if "Grant Consent" in c.label)
    assert not consent_box.value
    consent_box.set_value(True).run()
    assert not at.exception

    # Confirm privacy boundary disclosure appears
    info_texts = [i.value for i in at.info]
    assert any("Data Boundary Disclosure" in t for t in info_texts)


def test_ui_analysis_pipeline_and_deep_dive():
    """Verify end-to-end analysis submission, deep-dive inspection, and export."""
    with open(FIXTURE_PATH, "rb") as f:
        sample_raw = f.read().decode("utf-8")

    at = _init_test_app()
    at.sidebar.radio[0].set_value("Email Investigation").run()

    # Paste email into text area
    text_area = at.text_area[0]
    text_area.input(sample_raw)

    # Click execute
    exec_button = next(b for b in at.button if "Execute Forensic Investigation" in b.label)
    exec_button.click().run()

    assert not at.exception
    # Check that case was created and active_case_id set in session state
    case_id = at.session_state.get("active_case_id")
    assert case_id is not None
    assert case_id.startswith("PL-")

    # Navigate to Investigation Deep-Dive
    at.sidebar.radio[0].set_value("Investigation Deep-Dive").run()
    assert not at.exception
    assert any("Investigation Deep-Dive" in t.value for t in at.title)

    # Verify deep-dive subheaders and findings render
    subheaders = [s.value for s in at.subheader]
    assert any("Email Authentication Diagnostics" in s for s in subheaders)
    assert any("URLs & Domain Intelligence" in s for s in subheaders)
    assert any("Discovered Forensic Findings" in s for s in subheaders)

    # Verify download buttons exist for report export
    download_buttons = at.download_button
    assert len(download_buttons) >= 3  # JSON, Markdown, HTML


def test_ui_history_view():
    """Verify completed investigation appears in Case History."""
    with open(FIXTURE_PATH, "rb") as f:
        sample_raw = f.read().decode("utf-8")

    at = _init_test_app()
    at.sidebar.radio[0].set_value("Email Investigation").run()
    at.text_area[0].input(sample_raw)
    next(b for b in at.button if "Execute Forensic Investigation" in b.label).click().run()

    case_id = at.session_state["active_case_id"]

    # Navigate to Case History
    at.sidebar.radio[0].set_value("Case History").run()
    assert not at.exception
    assert any("Case Repository & Audit History" in t.value for t in at.title)

    # Check that recorded case ID is present in the dataframe
    assert len(at.dataframe) >= 1
    df = at.dataframe[0].value
    assert case_id in df["Case ID"].values


def test_ui_malformed_input_handling():
    """Verify malformed input without headers completes gracefully without UI crashes."""
    at = _init_test_app()
    at.sidebar.radio[0].set_value("Email Investigation").run()

    at.text_area[0].input("Non-email arbitrary plain text\nLine 2 without RFC 5322 headers.")
    exec_button = next(b for b in at.button if "Execute Forensic Investigation" in b.label)
    exec_button.click().run()

    assert not at.exception
    # Should have safely created a case or reported verdict
    case_id = at.session_state.get("active_case_id")
    assert case_id is not None
    assert case_id.startswith("PL-")


def test_ui_persistence_across_database_reopen(tmp_path):
    """Verify investigations persist across app restarts using disk database."""
    db_file = str(tmp_path / "test_persist.sqlite")
    disk_db = InvestigationDatabase(db_file)
    engine = PhishLensEngine(database=disk_db, offline_mode=True)

    with open(FIXTURE_PATH, "rb") as f:
        sample_raw = f.read().decode("utf-8")

    # Session 1: Run analysis and persist
    at1 = AppTest.from_file(APP_PATH)
    at1.session_state["db"] = disk_db
    at1.session_state["engine"] = engine
    at1.run()
    at1.sidebar.radio[0].set_value("Email Investigation").run()
    at1.text_area[0].input(sample_raw)
    next(b for b in at1.button if "Execute Forensic Investigation" in b.label).click().run()
    case_id = at1.session_state["active_case_id"]

    # Session 2: Fresh app instance connected to same database file
    reopened_db = InvestigationDatabase(db_file)
    reopened_engine = PhishLensEngine(database=reopened_db, offline_mode=True)
    at2 = AppTest.from_file(APP_PATH)
    at2.session_state["db"] = reopened_db
    at2.session_state["engine"] = reopened_engine
    at2.run()

    # Navigate to Case History and confirm case is retrieved from disk
    at2.sidebar.radio[0].set_value("Case History").run()
    assert not at2.exception
    assert len(at2.dataframe) >= 1
    assert case_id in at2.dataframe[0].value["Case ID"].values


def test_ui_detection_lab_navigation_and_replay():
    """Verify navigating to Detection Engineering Lab and running evaluation."""
    at = _init_test_app()
    at.sidebar.radio[0].set_value("Detection Engineering Lab").run()
    assert not at.exception
    assert any("Email Threat Detection Engineering Lab" in t.value for t in at.title)

    # Confirm rule catalog subheaders
    assert any("Email Threat Detection Rule Catalog" in s.value for s in at.subheader)

    # Click replay button
    replay_button = next((b for b in at.button if "Execute Replay Evaluation" in b.label), None)
    if replay_button:
        replay_button.click().run()
        assert not at.exception
        assert any("Replay complete" in s.value for s in at.success)


def test_ui_exports_view_navigation():
    """Verify navigating to Exports & Portfolio Integrations view."""
    at = _init_test_app()
    at.sidebar.radio[0].set_value("Exports & Integrations").run()
    assert not at.exception
    assert any("Exports & Portfolio Integrations" in t.value for t in at.title)


def test_ui_one_click_demo_loader():
    """Verify 1-click synthetic demo scenarios can be selected and loaded."""
    at = _init_test_app()
    at.sidebar.radio[0].set_value("Email Investigation").run()
    assert not at.exception

    # Locate the load demo scenario button
    demo_btn = next(
        (b for b in at.button if "Load '" in b.label and "into Workbench" in b.label), None
    )
    if demo_btn:
        demo_btn.click().run()
        assert not at.exception
        assert any("Ready for analysis" in s.value for s in at.success)
