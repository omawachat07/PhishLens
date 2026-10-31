"""
Unit tests for RFC 7489 DMARC evaluation engine with alignment and policy verification.
"""

from phishlens.auth.dmarc import DMARCEvaluator
from phishlens.auth.dns_resolver import MockDNSResolver
from phishlens.core.models import DKIMResult, SPFResult


def test_dmarc_pass_both_aligned():
    """Verify DMARC pass when both SPF and DKIM pass and align."""
    resolver = MockDNSResolver(
        {("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; aspf=r; adkim=r;"]}
    )
    evaluator = DMARCEvaluator(resolver)

    spf_res = SPFResult(status="pass", relevant_domain="example.com")
    dkim_res = [DKIMResult(status="pass", relevant_domain="example.com")]

    result = evaluator.evaluate(
        from_address_or_domain="user@example.com",
        spf_result=spf_res,
        dkim_results=dkim_res,
    )

    assert result.status == "pass"
    assert result.spf_aligned is True
    assert result.dkim_aligned is True
    assert result.policy == "reject"
    assert result.disposition == "none"


def test_dmarc_pass_spf_only_aligned():
    """Verify DMARC pass when SPF aligns but DKIM fails or is absent."""
    resolver = MockDNSResolver({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=quarantine;"]})
    evaluator = DMARCEvaluator(resolver)

    spf_res = SPFResult(status="pass", relevant_domain="example.com")
    dkim_res = [DKIMResult(status="fail", relevant_domain="example.com")]

    result = evaluator.evaluate(
        from_address_or_domain="user@example.com",
        spf_result=spf_res,
        dkim_results=dkim_res,
    )

    assert result.status == "pass"
    assert result.spf_aligned is True
    assert result.dkim_aligned is False
    assert result.disposition == "none"


def test_dmarc_pass_dkim_only_aligned():
    """Verify DMARC pass when DKIM aligns but SPF fails (e.g. forwarded mail)."""
    resolver = MockDNSResolver({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject;"]})
    evaluator = DMARCEvaluator(resolver)

    spf_res = SPFResult(status="fail", relevant_domain="forwarder.net")
    dkim_res = [DKIMResult(status="pass", relevant_domain="example.com")]

    result = evaluator.evaluate(
        from_address_or_domain="user@example.com",
        spf_result=spf_res,
        dkim_results=dkim_res,
    )

    assert result.status == "pass"
    assert result.spf_aligned is False
    assert result.dkim_aligned is True
    assert result.disposition == "none"


def test_dmarc_fail_neither_aligned():
    """Verify DMARC fail and disposition enforcement when neither SPF nor DKIM aligns."""
    resolver = MockDNSResolver({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject;"]})
    evaluator = DMARCEvaluator(resolver)

    spf_res = SPFResult(status="fail", relevant_domain="attacker.example.org")
    dkim_res = [DKIMResult(status="fail", relevant_domain="attacker.example.org")]

    result = evaluator.evaluate(
        from_address_or_domain="user@example.com",
        spf_result=spf_res,
        dkim_results=dkim_res,
    )

    assert result.status == "fail"
    assert result.spf_aligned is False
    assert result.dkim_aligned is False
    assert result.policy == "reject"
    assert result.disposition == "reject"


def test_dmarc_relaxed_vs_strict_alignment():
    """Verify distinction between relaxed and strict alignment."""
    # Strict alignment policy
    resolver_strict = MockDNSResolver(
        {("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; aspf=s; adkim=s;"]}
    )
    evaluator_strict = DMARCEvaluator(resolver_strict)

    # Subdomain mail.example.com vs from example.com
    spf_res = SPFResult(status="pass", relevant_domain="mail.example.com")
    dkim_res = [DKIMResult(status="pass", relevant_domain="mail.example.com")]

    res_strict = evaluator_strict.evaluate("user@example.com", spf_res, dkim_res)
    assert res_strict.status == "fail"
    assert res_strict.spf_aligned is False
    assert res_strict.dkim_aligned is False

    # Relaxed alignment policy
    resolver_relaxed = MockDNSResolver(
        {("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; aspf=r; adkim=r;"]}
    )
    evaluator_relaxed = DMARCEvaluator(resolver_relaxed)

    res_relaxed = evaluator_relaxed.evaluate("user@example.com", spf_res, dkim_res)
    assert res_relaxed.status == "pass"
    assert res_relaxed.spf_aligned is True
    assert res_relaxed.dkim_aligned is True


def test_dmarc_organizational_domain_fallback():
    """Verify DMARC policy query falls back to organizational domain for subdomains."""
    resolver = MockDNSResolver(
        {
            # Record only exists at org domain _dmarc.example.com,
            # not at _dmarc.sub.corp.example.com
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=quarantine; sp=reject;"]
        }
    )
    evaluator = DMARCEvaluator(resolver)

    spf_res = SPFResult(status="fail", relevant_domain="evil.net")
    res = evaluator.evaluate("user@sub.corp.example.com", spf_res, [])

    assert res.status == "fail"
    assert res.policy == "quarantine"
    assert res.subdomain_policy == "reject"
    assert res.disposition == "reject"  # sp applies to subdomains


def test_dmarc_missing_record():
    """Verify DMARC returns none when no record exists."""
    resolver = MockDNSResolver()
    evaluator = DMARCEvaluator(resolver)

    res = evaluator.evaluate("user@example.com", None, [])
    assert res.status == "none"
    assert "No DMARC record found" in (res.error_or_limitation or "")


def test_dmarc_malformed_record():
    """Verify permerror on invalid DMARC syntax."""
    resolver = MockDNSResolver(
        {("_dmarc.example.com", "TXT"): ["v=DMARC1; p=invalid_policy_name;"]}
    )
    evaluator = DMARCEvaluator(resolver)

    res = evaluator.evaluate("user@example.com", None, [])
    assert res.status == "permerror"
    assert "Invalid or missing" in (res.error_or_limitation or "")


def test_dmarc_dns_timeout():
    """Verify temperror when DNS query times out."""
    resolver = MockDNSResolver()
    resolver.set_timeout("_dmarc.example.com", "TXT")
    evaluator = DMARCEvaluator(resolver)

    res = evaluator.evaluate("user@example.com", None, [])
    assert res.status == "temperror"
    assert "timed out" in (res.error_or_limitation or "").lower()
