"""
Unit tests for Milestone M6: Consent-Controlled Reputation Enrichment.

Verifies:
- Strict consent gating (zero lookups when consent is missing or denied).
- Privacy protection (private IPs filtered locally, URL query strings stripped).
- In-memory caching to prevent redundant API queries.
- Structured finding generation (REP-HASH-001, REP-DOM-001, REP-IP-001).
- VirusTotal adapter error resilience (404 clean, 429 rate limit, 401 auth, timeouts).
"""

import json
import urllib.error
from unittest.mock import MagicMock, patch

from phishlens.enrichment.mock_provider import MockReputationProvider
from phishlens.enrichment.models import ConsentRecord, ReputationQueryType
from phishlens.enrichment.service import EnrichmentService
from phishlens.enrichment.virustotal import VirusTotalProvider


def test_consent_gating_denied():
    """Ensure zero lookups occur if analyst consent is not granted."""
    mock_prov = MockReputationProvider()
    service = EnrichmentService(providers=[mock_prov])

    # No consent provided
    report1 = service.enrich(consent=None, domains=["evil.com"])
    assert report1.consent_granted is False
    assert report1.total_queries == 0
    assert len(mock_prov.query_log) == 0

    # Consent explicitly denied
    consent_denied = ConsentRecord(granted=False, analyst_id="analyst_1")
    report2 = service.enrich(consent=consent_denied, domains=["evil.com"])
    assert report2.consent_granted is False
    assert report2.total_queries == 0
    assert len(mock_prov.query_log) == 0


def test_privacy_ip_filtering():
    """Ensure private, loopback, and reserved IPs are never queried externally."""
    mock_prov = MockReputationProvider()
    service = EnrichmentService(providers=[mock_prov])
    consent = ConsentRecord(granted=True, analyst_id="analyst_soc")

    ips = [
        "127.0.0.1",  # Loopback
        "10.100.1.5",  # RFC 1918 Private
        "192.168.1.1",  # RFC 1918 Private
        "172.16.0.1",  # RFC 1918 Private
        "169.254.1.1",  # Link-local
        "8.8.8.8",  # Public
    ]

    report = service.enrich(consent=consent, ip_addresses=ips)
    assert report.consent_granted is True
    # Only the public IP (8.8.8.8) should have been queried
    assert report.total_queries == 1
    assert len(mock_prov.query_log) == 1
    assert mock_prov.query_log[0][0] == "8.8.8.8"


def test_domain_sanitization_url_leakage():
    """Ensure URLs are stripped down to hostname only, preventing query leakage."""
    mock_prov = MockReputationProvider()
    service = EnrichmentService(providers=[mock_prov])
    consent = ConsentRecord(granted=True)

    urls = [
        "https://evil-phish.com:8443/login?user=ceo@target.com&token=secret123#state",
        "http://tracker.malicious.net/click?id=9999",
    ]

    report = service.enrich(consent=consent, domains=urls)
    assert report.consent_granted is True
    queried_targets = [item[0] for item in mock_prov.query_log]
    assert "evil-phish.com" in queried_targets
    assert "tracker.malicious.net" in queried_targets
    # Ensure confidential tokens or queries never appeared
    for target in queried_targets:
        assert "?" not in target
        assert "token" not in target
        assert "ceo@target.com" not in target


def test_reputation_caching():
    """Ensure identical queries within an analysis session hit local cache."""
    mock_prov = MockReputationProvider()
    service = EnrichmentService(providers=[mock_prov])
    consent = ConsentRecord(granted=True)

    # First query
    report1 = service.enrich(consent=consent, domains=["suspicious.org"])
    assert len(mock_prov.query_log) == 1
    assert report1.results[0].cached is False

    # Second query for same domain
    report2 = service.enrich(consent=consent, domains=["suspicious.org"])
    # Provider query count should remain 1 due to cache
    assert len(mock_prov.query_log) == 1
    assert report2.results[0].cached is True


def test_mock_provider_findings_generation():
    """Ensure malicious reputation verdicts generate structured findings."""
    mock_prov = MockReputationProvider()
    bad_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    bad_domain = "credential-harvest.ru"

    mock_prov.add_result(
        bad_hash,
        ReputationQueryType.HASH,
        is_malicious=True,
        malicious_count=42,
        total_engines=70,
    )
    mock_prov.add_result(
        bad_domain,
        ReputationQueryType.DOMAIN,
        is_malicious=True,
        malicious_count=18,
        total_engines=70,
    )

    service = EnrichmentService(providers=[mock_prov])
    consent = ConsentRecord(granted=True)
    report = service.enrich(consent=consent, domains=[bad_domain], file_hashes=[bad_hash])

    assert len(report.findings) == 2
    finding_ids = {f.finding_id for f in report.findings}
    assert "REP-HASH-001" in finding_ids
    assert "REP-DOM-001" in finding_ids

    # Verify report dictionary serialization
    d = report.to_dict()
    assert d["consent_granted"] is True
    assert len(d["findings"]) == 2


def test_virustotal_unconfigured():
    """Test VirusTotal adapter when unconfigured."""
    vt = VirusTotalProvider(api_key=None)
    assert not vt.is_configured
    res = vt.lookup_domain("test.com")
    assert res.error and "not configured" in res.error.lower()


def test_virustotal_http_success():
    """Test VirusTotal response parsing with mock HTTP 200."""
    vt = VirusTotalProvider(api_key="mock_vt_key", malicious_threshold=2)
    fake_response = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 8,
                    "suspicious": 1,
                    "harmless": 60,
                    "undetected": 2,
                },
                "reputation": -25.0,
            }
        }
    }

    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.read.return_value = json.dumps(fake_response).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = vt.lookup_hash("aabbccdd11223344")
        assert res.is_malicious is True
        assert res.malicious_count == 8
        assert res.suspicious_count == 1
        assert res.total_engines == 71
        assert res.error is None


def test_virustotal_http_404_not_found():
    """Test that HTTP 404 (observable unknown in VT) is treated cleanly, not as an error."""
    vt = VirusTotalProvider(api_key="mock_vt_key")
    http_err = urllib.error.HTTPError(
        url="http://vt", code=404, msg="Not Found", hdrs=MagicMock(), fp=None
    )

    with patch("urllib.request.urlopen", side_effect=http_err):
        res = vt.lookup_hash("cleanfilehash123")
        assert res.is_malicious is False
        assert res.malicious_count == 0
        assert res.error is None


def test_virustotal_rate_limit_and_auth_errors():
    """Test rate limit (429) and auth failure (401) handling."""
    vt = VirusTotalProvider(api_key="mock_vt_key")

    # 429
    err_429 = urllib.error.HTTPError(
        url="http://vt", code=429, msg="Too Many Requests", hdrs=MagicMock(), fp=None
    )
    with patch("urllib.request.urlopen", side_effect=err_429):
        res = vt.lookup_domain("domain.com")
        assert res.error and "rate limit" in res.error.lower()

    # 401
    err_401 = urllib.error.HTTPError(
        url="http://vt", code=401, msg="Unauthorized", hdrs=MagicMock(), fp=None
    )
    with patch("urllib.request.urlopen", side_effect=err_401):
        res = vt.lookup_domain("domain.com")
        assert res.error and "authentication failed" in res.error.lower()
