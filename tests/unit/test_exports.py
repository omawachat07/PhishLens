"""
Unit tests for Portfolio Interoperability Exports (Milestone M4).

Validates:
1. IntelGraph indicator export schema and observable extraction.
2. BinaryScope attachment metadata export and reverse engineering guidance.
3. SOC incident handoff package and defensive action checklist.
4. CaseTrace cryptographic evidence preservation record.
"""

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.exports.binaryscope import export_binaryscope_attachments
from phishlens.exports.casetrace import export_casetrace_record
from phishlens.exports.intelgraph import export_intelgraph_indicators
from phishlens.exports.soc_handoff import export_soc_handoff


def _create_sample_report():
    engine = PhishLensEngine(offline_mode=True)
    raw_email = (
        b"From: Security Team <security@micros0ft-verify.com>\r\n"
        b"To: victim@example.org\r\n"
        b"Subject: Critical Account Verification\r\n"
        b"Date: Fri, 07 Nov 2026 01:00:00 +0000\r\n"
        b"Message-ID: <123456@micros0ft-verify.com>\r\n"
        b"Received: from mail.micros0ft-verify.com ([198.51.100.24]) "
        b"by mx.example.org with ESMTP; Fri, 07 Nov 2026 01:00:01 +0000\r\n"
        b"Content-Type: multipart/mixed; boundary=\"BOUNDARY\"\r\n"
        b"\r\n"
        b"--BOUNDARY\r\n"
        b"Content-Type: text/html\r\n"
        b"\r\n"
        b"<html><body>Please verify at "
        b"<a href=\"https://micros0ft-verify.com/login\">Verify Now</a></body></html>\r\n"
        b"--BOUNDARY\r\n"
        b"Content-Type: application/pdf; name=\"invoice.pdf.exe\"\r\n"
        b"Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n"
        b"--BOUNDARY--\r\n"
    )
    return engine.analyze(raw_email)


def test_intelgraph_export_contract():
    """Verify IntelGraph handoff matches schema and extracts observables."""
    report = _create_sample_report()
    data = export_intelgraph_indicators(report)

    assert data["export_source"] == "PhishLens"
    assert data["case_id"].startswith("PL-")
    assert len(data["target_sha256"]) == 64
    assert data["total_observables"] > 0
    assert isinstance(data["observables"], list)

    obs_types = {obs["type"] for obs in data["observables"]}
    assert "domain" in obs_types
    assert "url" in obs_types
    assert "ipv4" in obs_types

    # Verify lookalike metadata is attached
    lookalike_obs = next(
        (o for o in data["observables"] if o.get("is_lookalike")),
        None,
    )
    assert lookalike_obs is not None
    assert "micros0ft" in lookalike_obs["value"]


def test_binaryscope_export_contract():
    """Verify BinaryScope attachment handoff matches schema and flags executable."""
    report = _create_sample_report()
    data = export_binaryscope_attachments(report)

    assert data["export_source"] == "PhishLens"
    assert data["case_id"].startswith("PL-")
    assert data["total_attachments"] >= 1

    att = data["attachments"][0]
    assert att["filename"] == "invoice.pdf.exe"
    assert att["has_double_extension"] is True
    assert len(att["sha256"]) == 64
    assert "BinaryScope" in att["handoff_recommendation"]


def test_soc_handoff_export_contract():
    """Verify SOC incident handoff package structure and response checklist."""
    report = _create_sample_report()
    data = export_soc_handoff(report)

    assert data["export_source"] == "PhishLens SOC Workbench"
    assert data["export_format"] == "soc_incident_handoff_v1"
    assert data["case_id"].startswith("PL-")

    # Email metadata
    assert data["email_metadata"]["subject"] == "Critical Account Verification"

    # Verdict
    assert data["verdict_and_assessment"]["verdict"] in (
        "LIKELY_PHISHING",
        "SUSPICIOUS",
        "INCONCLUSIVE",
    )

    # Response guidance
    actions = data["analyst_response_guidance"]["action_checklist"]
    assert len(actions) >= 3
    assert data["analyst_response_guidance"]["automation_safe"] is False

    # Detection engineering
    assert "triggered_rules" in data["detection_engineering"]
    assert "corroborating_signals" in data["detection_engineering"]


def test_casetrace_export_contract():
    """Verify CaseTrace cryptographic evidence preservation seal."""
    report = _create_sample_report()
    data = export_casetrace_record(report)

    assert data["export_source"] == "PhishLens"
    assert data["case_id"].startswith("PL-")
    assert len(data["raw_email_sha256"]) == 64
    assert data["custody_status"] == "SEALED"
    assert "SHA-256" in data["hash_verification"]
