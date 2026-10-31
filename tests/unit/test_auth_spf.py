"""
Unit tests for RFC 7208 SPF evaluation engine with mocked DNS resolution.
"""

from phishlens.auth.dns_resolver import MockDNSResolver
from phishlens.auth.spf import SPFEvaluator


def test_spf_missing_connecting_ip():
    """Verify SPF returns 'unavailable' when client_ip is not explicitly supplied."""
    resolver = MockDNSResolver()
    evaluator = SPFEvaluator(resolver)

    result = evaluator.evaluate(client_ip=None, sender="user@example.com")
    assert result.status == "unavailable"
    assert "strictly refuses to guess" in (result.error_or_limitation or "")

    result_empty = evaluator.evaluate(client_ip="   ", sender="user@example.com")
    assert result_empty.status == "unavailable"


def test_spf_pass_ip4_direct():
    """Verify SPF pass on direct ip4 CIDR match."""
    resolver = MockDNSResolver({("example.com", "TXT"): ["v=spf1 ip4:198.51.100.0/24 -all"]})
    evaluator = SPFEvaluator(resolver)

    result = evaluator.evaluate(client_ip="198.51.100.25", sender="user@example.com")
    assert result.status == "pass"
    assert result.client_ip == "198.51.100.25"
    assert result.relevant_domain == "example.com"
    assert result.error_or_limitation is None


def test_spf_fail_hardfail():
    """Verify SPF fail when IP is not in ip4 mechanism and -all matches."""
    resolver = MockDNSResolver({("example.com", "TXT"): ["v=spf1 ip4:198.51.100.0/24 -all"]})
    evaluator = SPFEvaluator(resolver)

    result = evaluator.evaluate(client_ip="203.0.113.5", sender="user@example.com")
    assert result.status == "fail"


def test_spf_softfail():
    """Verify SPF softfail when ~all matches."""
    resolver = MockDNSResolver({("example.com", "TXT"): ["v=spf1 ip4:198.51.100.0/24 ~all"]})
    evaluator = SPFEvaluator(resolver)

    result = evaluator.evaluate(client_ip="203.0.113.5", sender="user@example.com")
    assert result.status == "softfail"


def test_spf_neutral():
    """Verify SPF neutral when ?all matches."""
    resolver = MockDNSResolver({("example.com", "TXT"): ["v=spf1 ?all"]})
    evaluator = SPFEvaluator(resolver)

    result = evaluator.evaluate(client_ip="198.51.100.1", sender="user@example.com")
    assert result.status == "neutral"


def test_spf_none_when_no_record():
    """Verify SPF none when domain has no SPF TXT record."""
    resolver = MockDNSResolver({("example.com", "TXT"): ["some-other-text=value"]})
    evaluator = SPFEvaluator(resolver)

    result = evaluator.evaluate(client_ip="198.51.100.1", sender="user@example.com")
    assert result.status == "none"


def test_spf_permerror_multiple_records():
    """Verify RFC 7208 §3.2 permerror when multiple SPF records exist."""
    resolver = MockDNSResolver(
        {
            ("example.com", "TXT"): [
                "v=spf1 ip4:198.51.100.0/24 -all",
                "v=spf1 ip4:203.0.113.0/24 -all",
            ]
        }
    )
    evaluator = SPFEvaluator(resolver)

    result = evaluator.evaluate(client_ip="198.51.100.1", sender="user@example.com")
    assert result.status == "permerror"
    assert "Multiple" in (result.error_or_limitation or "")


def test_spf_temperror_on_dns_timeout():
    """Verify SPF temperror when DNS query times out."""
    resolver = MockDNSResolver()
    resolver.set_timeout("example.com", "TXT")
    evaluator = SPFEvaluator(resolver)

    result = evaluator.evaluate(client_ip="198.51.100.1", sender="user@example.com")
    assert result.status == "temperror"
    assert "timed out" in (result.error_or_limitation or "")


def test_spf_lookup_limit_exceeded():
    """Verify RFC 7208 10-lookup ceiling triggers permerror on deep includes."""
    # Build recursive includes: dom0 -> dom1 -> dom2 ... dom11
    records_map = {}
    for i in range(12):
        records_map[(f"dom{i}.example", "TXT")] = [f"v=spf1 include:dom{i + 1}.example -all"]
    records_map[("dom12.example", "TXT")] = ["v=spf1 ip4:10.0.0.1 -all"]

    resolver = MockDNSResolver(records_map)
    evaluator = SPFEvaluator(resolver)

    result = evaluator.evaluate(client_ip="198.51.100.1", sender="user@dom0.example")
    assert result.status == "permerror"
    assert "lookup limit" in (result.error_or_limitation or "").lower()


def test_spf_a_and_mx_mechanisms():
    """Verify SPF evaluation of 'a' and 'mx' mechanisms."""
    resolver = MockDNSResolver(
        {
            ("example.com", "TXT"): ["v=spf1 mx a:custom.example.com -all"],
            ("example.com", "MX"): ["10 mail.example.com"],
            ("mail.example.com", "A"): ["198.51.100.50"],
            ("custom.example.com", "A"): ["198.51.100.99"],
        }
    )
    evaluator = SPFEvaluator(resolver)

    # Match via MX host A record
    res_mx = evaluator.evaluate(client_ip="198.51.100.50", sender="user@example.com")
    assert res_mx.status == "pass"

    # Match via A mechanism
    res_a = evaluator.evaluate(client_ip="198.51.100.99", sender="user@example.com")
    assert res_a.status == "pass"

    # Mismatch
    res_other = evaluator.evaluate(client_ip="203.0.113.1", sender="user@example.com")
    assert res_other.status == "fail"
