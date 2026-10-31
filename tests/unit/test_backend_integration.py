"""
End-to-end backend integration tests (Milestone M8).

Validates:
- Complete ingestion-to-verdict pipeline orchestration.
- SQLite persistence, retrieval, and metrics aggregation.
- Offline mode guarantee.
"""

from pathlib import Path

from phishlens.auth.dns_resolver import MockDNSResolver
from phishlens.core.orchestrator import PhishLensEngine
from phishlens.reporting.finding_model import AssessmentVerdict
from phishlens.storage.database import InvestigationDatabase

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures" / "synthetic"


def test_e2e_phishing_email_pipeline():
    """Verify full pipeline analysis and SQLite persistence of synthetic phishing email."""
    eml_path = FIXTURES_DIR / "e2e_phishing_credential.eml"
    with open(eml_path, "rb") as f:
        raw_eml = f.read()

    db = InvestigationDatabase(":memory:")
    mock_dns = MockDNSResolver()
    # Add SPF & DMARC records to drive authentication failure on spoofed domain
    mock_dns.set_records("paypal-security-update.com", "TXT", ["v=spf1 -all"])
    mock_dns.set_records("_dmarc.paypal-security-update.com", "TXT", ["v=DMARC1; p=reject;"])

    engine = PhishLensEngine(database=db, dns_resolver=mock_dns, offline_mode=True)

    report = engine.analyze(raw_eml, case_id="CASE-E2E-001")

    # Assertions on analysis report
    assert report.case_id == "CASE-E2E-001"
    assert report.summary.verdict in (
        AssessmentVerdict.LIKELY_PHISHING,
        AssessmentVerdict.SUSPICIOUS,
    )
    assert len(report.findings) > 0
    assert report.summary.risk_score > 0.0

    # Persistence verification
    record = db.get_investigation_by_case_id("CASE-E2E-001")
    assert record is not None
    assert record["case_id"] == "CASE-E2E-001"
    assert record["verdict"] == report.summary.verdict.value
    assert record["report"]["subject"] == "URGENT: Your PayPal account has been restricted"

    # Query by SHA-256
    by_sha = db.get_investigation_by_sha256(report.email.sha256)
    assert by_sha is not None
    assert by_sha["case_id"] == "CASE-E2E-001"

    # Stats verification
    stats = db.get_statistics()
    assert stats["total_investigations"] == 1
    assert stats["average_risk_score"] == report.summary.risk_score


def test_e2e_benign_internal_pipeline():
    """Verify full pipeline on benign internal email yields LIKELY_LEGITIMATE."""
    eml_path = FIXTURES_DIR / "e2e_benign_internal.eml"
    with open(eml_path, "rb") as f:
        raw_eml = f.read()

    db = InvestigationDatabase(":memory:")
    mock_dns = MockDNSResolver()
    engine = PhishLensEngine(database=db, dns_resolver=mock_dns, offline_mode=True)

    report = engine.analyze(raw_eml, case_id="CASE-BENIGN-001")

    assert report.summary.verdict == AssessmentVerdict.LIKELY_LEGITIMATE
    assert report.summary.risk_score < 15.0

    cases = db.list_investigations()
    assert len(cases) == 1
    assert cases[0]["case_id"] == "CASE-BENIGN-001"


def test_database_deletion():
    """Verify cascading deletion of investigation records."""
    eml_path = FIXTURES_DIR / "e2e_benign_internal.eml"
    with open(eml_path, "rb") as f:
        raw_eml = f.read()

    db = InvestigationDatabase(":memory:")
    engine = PhishLensEngine(database=db, offline_mode=True)
    engine.analyze(raw_eml, case_id="CASE-DEL-001")

    assert db.get_investigation_by_case_id("CASE-DEL-001") is not None
    deleted = db.delete_investigation("CASE-DEL-001")
    assert deleted is True
    assert db.get_investigation_by_case_id("CASE-DEL-001") is None
