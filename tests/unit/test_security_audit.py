"""
Security audit and defensive boundary tests (Milestone M8).

Verifies:
- SQL injection immunity via parameterized queries.
- Directory and path traversal neutralization.
- Safe HTML report generation (zero active scripts / remote resource injection).
- Strict offline boundary (zero external network lookups).
"""

import io
import zipfile
from unittest.mock import patch

from phishlens.core.models import HeaderCollection, MessageMetadata, ParsedEmail
from phishlens.core.orchestrator import PhishLensEngine
from phishlens.detectors.archive_inspector import SafeArchiveInspector
from phishlens.detectors.attachment_sniffing import sanitize_filename
from phishlens.reporting.finding_model import (
    AssessmentSummary,
    AssessmentVerdict,
    ConfidenceLevel,
    ScoreBreakdown,
)
from phishlens.reporting.report_generator import InvestigationReport
from phishlens.storage.database import InvestigationDatabase


def test_sql_injection_defense():
    """Verify parameterized queries withstand aggressive SQL injection payloads."""
    db = InvestigationDatabase(":memory:")

    malicious_inputs = [
        "' OR '1'='1",
        "'; DROP TABLE investigations; --",
        "admin'--",
        "' UNION SELECT 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 --",
        "1; WAITFOR DELAY '0:0:5'--",
    ]

    for attack_str in malicious_inputs:
        # Case search should safely return None without SQL syntax error
        result = db.get_investigation_by_case_id(attack_str)
        assert result is None

        sha_result = db.get_investigation_by_sha256(attack_str)
        assert sha_result is None

        del_result = db.delete_investigation(attack_str)
        assert del_result is False


def test_path_traversal_neutralization():
    """Ensure directory traversal payloads cannot traverse or escape."""
    traversal_filenames = [
        "../../../../../../etc/shadow",
        "..\\..\\..\\Windows\\System32\\cmd.exe",
        "/etc/passwd",
        "C:\\boot.ini",
        "foo/bar/../../secret.txt",
    ]

    for raw in traversal_filenames:
        cleaned = sanitize_filename(raw)
        assert ".." not in cleaned
        assert "/" not in cleaned
        assert "\\" not in cleaned


def test_archive_path_traversal_flagging():
    """Verify archive traversal attempts are caught and flagged."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../../etc/cron.d/malicious", b"* * * * * root reboot")
    payload = buf.getvalue()

    inspector = SafeArchiveInspector()
    is_arch, _, entries, _ = inspector.inspect_archive(payload)
    assert is_arch is True
    assert len(entries) == 1
    assert entries[0].path_traversal_suspect is True


def test_html_report_zero_script_injection():
    """Verify HTML export sanitizes XSS injection payloads and contains zero scripts."""
    xss_payload = "<script>alert('pwned')</script><img src=x onerror=alert(1)>"
    malicious_email = ParsedEmail(
        raw_bytes=b"From: test@attack.com\r\nSubject: test\r\n\r\nhi",
        sha256="1122334455667788112233445566778811223344556677881122334455667788",
        size_bytes=50,
        headers=HeaderCollection(),
        metadata=MessageMetadata(
            subject=xss_payload,
            from_header=xss_payload,
        ),
        parts=[],
        is_multipart=False,
    )

    summary = AssessmentSummary(
        verdict=AssessmentVerdict.SUSPICIOUS,
        risk_score=50.0,
        confidence=ConfidenceLevel.MEDIUM,
        justification=xss_payload,
        score_breakdown=ScoreBreakdown(),
    )

    report = InvestigationReport(
        email=malicious_email,
        summary=summary,
        findings=[],
        case_id="CASE-XSS-001",
    )

    html_out = report.to_html()

    # Assert that no raw unescaped script tag exists
    assert "<script>" not in html_out
    assert "<script" not in html_out.lower()
    assert "&lt;script&gt;" in html_out


def test_offline_zero_network_guarantee():
    """Verify offline mode triggers zero external HTTP or socket requests."""
    engine = PhishLensEngine(offline_mode=True)
    raw_email = (
        b"From: ceo@target.com\r\n"
        b"To: victim@target.com\r\n"
        b"Subject: Review\r\n\r\n"
        b"Please review http://external-phish.com/link immediately."
    )

    with patch("urllib.request.urlopen") as mock_urlopen, patch("socket.socket") as mock_sock:
        report = engine.analyze(raw_email, save=False)
        assert report is not None
        mock_urlopen.assert_not_called()
        mock_sock.assert_not_called()
