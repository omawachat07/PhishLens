"""
Tests for conservative public-IP eligibility and special-purpose address handling (Phase 2).

Verifies that RFC 6890 / IANA special-purpose address ranges (documentation, benchmarking,
shared address space, private, loopback, link-local, etc.) are strictly excluded from
outbound threat intelligence enrichment, generating zero external provider queries.
"""

import pytest

from phishlens.enrichment.mock_provider import MockReputationProvider
from phishlens.enrichment.models import ConsentRecord, ReputationQueryType
from phishlens.enrichment.service import EnrichmentService
from phishlens.parsers.hops import IPClassifier


@pytest.mark.parametrize(
    "ip_address,expected_eligible",
    [
        # Documentation ranges (TEST-NET-1, TEST-NET-2, TEST-NET-3)
        ("198.51.100.42", False),  # PHISH-05 address (TEST-NET-2)
        ("192.0.2.10", False),  # TEST-NET-1
        ("203.0.113.10", False),  # TEST-NET-3
        # Private IPv4 (RFC 1918)
        ("10.0.0.1", False),
        ("172.16.5.1", False),
        ("192.168.1.254", False),
        # Loopback IPv4 and IPv6
        ("127.0.0.1", False),
        ("127.0.0.53", False),
        ("::1", False),
        # Link-local IPv4 and IPv6
        ("169.254.1.1", False),
        ("fe80::1", False),
        ("fe80::200:5aee:feaa:20a2", False),
        # IPv6 documentation space (RFC 3849)
        ("2001:db8::1", False),
        ("2001:0db8:85a3:0000:0000:8a2e:0370:7334", False),
        # Benchmarking ranges (RFC 2544 / RFC 5180)
        ("198.18.0.1", False),
        ("198.19.255.254", False),
        ("2001:2::1", False),
        # Shared address space (RFC 6598 / CGNAT)
        ("100.64.0.1", False),
        ("100.127.255.254", False),
        # Other special IPv4
        ("0.0.0.0", False),
        ("255.255.255.255", False),
        ("224.0.0.1", False),  # Multicast
        ("240.0.0.1", False),  # Reserved
        ("192.88.99.1", False),  # 6to4 Anycast
        # Other special IPv6
        ("::", False),  # Unspecified
        ("ff02::1", False),  # Multicast
        ("100::1", False),  # Discard prefix
        ("fc00::1", False),  # Unique local
        # Valid globally routable public IPv4
        ("8.8.8.8", True),
        ("93.184.216.34", True),
        ("1.1.1.1", True),
        # Valid globally routable public IPv6
        ("2606:4700:4700::1111", True),
        ("2001:4860:4860::8888", True),
        # IP with port notation
        ("198.51.100.42:8080", False),
        ("8.8.8.8:53", True),
    ],
)
def test_public_ip_eligibility_classification(ip_address: str, expected_eligible: bool):
    """Verify conservative public eligibility across all special-purpose address ranges."""
    assert IPClassifier.is_public_eligible(ip_address) == expected_eligible


def test_zero_provider_queries_for_special_purpose_ips():
    """Prove that special-purpose IPs generate zero provider queries even with consent."""
    mock_prov = MockReputationProvider("MockVT")
    service = EnrichmentService(providers=[mock_prov], enabled=True)

    consent = ConsentRecord(
        granted=True,
        analyst_id="soc_analyst",
        allowed_providers=["MockVT"],
        allowed_query_types=[ReputationQueryType.IP],
    )

    special_ips = [
        "198.51.100.42",
        "192.0.2.10",
        "203.0.113.10",
        "10.0.0.1",
        "127.0.0.1",
        "::1",
        "169.254.1.1",
        "fe80::1",
        "2001:db8::1",
        "198.18.0.1",
        "100.64.0.1",
    ]

    report = service.enrich(consent=consent, ip_addresses=special_ips)

    # Must generate exactly ZERO provider queries
    assert len(mock_prov.query_log) == 0
    assert report.total_queries == 0
    assert len(report.results) == 0


def test_public_ips_queried_when_eligible():
    """Verify that only genuinely public routable IPs are queried."""
    mock_prov = MockReputationProvider("MockVT")
    service = EnrichmentService(providers=[mock_prov], enabled=True)

    consent = ConsentRecord(
        granted=True,
        analyst_id="soc_analyst",
        allowed_providers=["MockVT"],
        allowed_query_types=[ReputationQueryType.IP],
    )

    mixed_ips = [
        "198.51.100.42",  # Special (filtered)
        "8.8.8.8",  # Public (queried)
        "10.0.0.1",  # Private (filtered)
        "2606:4700:4700::1111",  # Public IPv6 (queried)
        "::1",  # Loopback (filtered)
    ]

    report = service.enrich(consent=consent, ip_addresses=mixed_ips)

    queried_ips = [q[0] for q in mock_prov.query_log]
    assert "8.8.8.8" in queried_ips
    assert "2606:4700:4700::1111" in queried_ips
    assert "198.51.100.42" not in queried_ips
    assert "10.0.0.1" not in queried_ips
    assert "::1" not in queried_ips
    assert report.total_queries == 2
