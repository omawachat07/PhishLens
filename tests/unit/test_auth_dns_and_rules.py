"""
Unit tests for LiveDNSResolver, AuthenticationRulesEngine, and edge cases in SPF/DKIM/ARC.
"""

from unittest.mock import MagicMock

from phishlens.auth.dns_resolver import LiveDNSResolver, MockDNSResolver
from phishlens.auth.rules import AuthenticationRulesEngine
from phishlens.auth.spf import SPFEvaluator
from phishlens.core.models import (
    DKIMResult,
    DMARCResult,
    SPFResult,
)


def test_mock_dns_resolver_all_query_types():
    """Verify MockDNSResolver correctly handles A, AAAA, MX, and TXT queries."""
    records_map = {
        ("mail.example.com", "A"): ["192.0.2.1"],
        ("mail.example.com", "AAAA"): ["2001:db8::1"],
        ("example.com", "MX"): [(10, "mail.example.com")],
        ("example.com", "TXT"): ["v=spf1 -all"],
    }
    resolver = MockDNSResolver(records_map)

    a_recs, obs_a = resolver.resolve_a("mail.example.com")
    assert a_recs == ["192.0.2.1"]
    assert obs_a.status == "SUCCESS"

    aaaa, obs_aaaa = resolver.resolve_aaaa("mail.example.com")
    assert aaaa == ["2001:db8::1"]

    mx, obs_mx = resolver.resolve_mx("example.com")
    assert mx == [(10, "mail.example.com")]

    txt, obs_txt = resolver.resolve_txt("example.com")
    assert txt == ["v=spf1 -all"]

    # Unknown query returns empty with NO_RECORDS status
    unk, obs_unk = resolver.resolve_a("nonexistent.example.com")
    assert unk == []
    assert obs_unk.status == "NO_RECORDS"


def test_live_dns_resolver_mocked():
    """Verify LiveDNSResolver cache, query ceiling, and exception handling without network calls."""
    import dns.resolver

    resolver = LiveDNSResolver(timeout_seconds=2.0, max_retries=1, max_total_queries=3)
    mock_engine = MagicMock()
    resolver._resolver = mock_engine

    # 1. Successful answer
    mock_rr = MagicMock()
    mock_rr.strings = [b"v=spf1 ~all"]
    mock_answers = MagicMock()
    mock_answers.ttl = 300
    mock_answers.__iter__.return_value = iter([mock_rr])
    mock_engine.resolve.return_value = mock_answers

    txt1, obs1 = resolver.resolve_txt("example.com")
    assert txt1 == ["v=spf1 ~all"]
    assert obs1.status == "SUCCESS"

    # 2. Second query should hit cache and not increment query_counter
    txt2, obs2 = resolver.resolve_txt("example.com")
    assert txt2 == ["v=spf1 ~all"]
    assert obs2.status == "SUCCESS"
    assert resolver.query_counter == 1

    # 3. MX resolution formatting
    mock_mx_rr = MagicMock()
    mock_mx_rr.preference = 10
    mock_exchange = MagicMock()
    mock_exchange.to_text.return_value = "mail.example.com"
    mock_mx_rr.exchange = mock_exchange
    mock_mx_answers = MagicMock()
    mock_mx_answers.ttl = 60
    mock_mx_answers.__iter__.return_value = iter([mock_mx_rr])
    mock_engine.resolve.return_value = mock_mx_answers

    mx_recs, obs_mx = resolver.resolve_mx("example.com")
    assert len(mx_recs) == 1
    assert mx_recs[0] == (10, "mail.example.com")

    # 4. Timeout exception
    mock_engine.resolve.side_effect = dns.resolver.LifetimeTimeout()
    _, obs_timeout = resolver.resolve_a("timeout.example.com")
    assert obs_timeout.status == "TIMEOUT"

    # 5. Query ceiling limit enforcement (max_total_queries = 3)
    _, obs_ceiling = resolver.resolve_a("overflow.example.com")
    assert obs_ceiling.status == "ERROR"
    assert "exceeded" in (obs_ceiling.error_message or "")


def test_rules_engine_all_spf_findings():
    """Verify AuthenticationRulesEngine generates findings for all SPF statuses."""
    engine = AuthenticationRulesEngine()

    statuses = [
        ("pass", "AUTH-SPF-001"),
        ("fail", "AUTH-SPF-002"),
        ("softfail", "AUTH-SPF-003"),
        ("unavailable", "AUTH-SPF-004"),
        ("permerror", "AUTH-SPF-005"),
        ("temperror", "AUTH-SPF-006"),
    ]

    for status, expected_id in statuses:
        spf_res = SPFResult(
            status=status,
            relevant_domain="example.com",
            client_ip="192.0.2.1",
            sender="sender@example.com",
            error_or_limitation="Test condition",
        )
        findings = engine.evaluate(spf=spf_res)
        assert any(f.finding_id == expected_id for f in findings)


def test_rules_engine_all_dkim_and_dmarc_findings():
    """Verify AuthenticationRulesEngine generates findings for DKIM and DMARC scenarios."""
    engine = AuthenticationRulesEngine()

    # DKIM pass, fail, temperror
    dkim_pass = DKIMResult(status="pass", relevant_domain="example.com", selector="s1")
    dkim_fail = DKIMResult(
        status="fail",
        relevant_domain="evil.com",
        selector="s2",
        error_or_limitation="body hash mismatch",
    )
    dkim_temp = DKIMResult(
        status="temperror",
        relevant_domain="slow.com",
        selector="s3",
        error_or_limitation="timeout",
    )

    findings = engine.evaluate(dkim_sigs=[dkim_pass, dkim_fail, dkim_temp])
    found_ids = {f.finding_id for f in findings}
    assert "AUTH-DKIM-002" in found_ids
    assert "AUTH-DKIM-003" in found_ids
    assert "AUTH-DKIM-004" in found_ids

    # DMARC none, pass, fail
    dmarc_none = DMARCResult(status="none", from_domain="unprotected.com")
    findings_dmarc_none = engine.evaluate(dmarc=dmarc_none)
    assert any(f.finding_id == "AUTH-DMARC-003" for f in findings_dmarc_none)

    dmarc_pass = DMARCResult(status="pass", from_domain="legit.com", disposition="none")
    findings_dmarc_pass = engine.evaluate(dmarc=dmarc_pass)
    assert any(f.finding_id == "AUTH-DMARC-001" for f in findings_dmarc_pass)

    dmarc_fail = DMARCResult(
        status="fail",
        from_domain="spoofed.com",
        policy="reject",
        disposition="reject",
    )
    findings_dmarc_fail = engine.evaluate(dmarc=dmarc_fail)
    assert any(f.finding_id == "AUTH-DMARC-002" for f in findings_dmarc_fail)


def test_spf_advanced_mechanisms_and_redirect():
    """Verify SPF evaluator handles ip6, a, mx with CIDR prefixes and redirect= modifiers."""
    resolver = MockDNSResolver(
        {
            # Domain with ip6 match
            ("ipv6.example.com", "TXT"): ["v=spf1 ip6:2001:db8::/32 -all"],
            # Domain with a and mx mechanisms
            ("hosts.example.com", "TXT"): ["v=spf1 a:mail.example.com/24 mx -all"],
            ("mail.example.com", "A"): ["192.0.2.55"],
            ("hosts.example.com", "MX"): [(10, "mx1.example.com")],
            ("mx1.example.com", "A"): ["198.51.100.10"],
            # Domain with redirect
            ("alias.example.com", "TXT"): ["v=spf1 redirect=target.example.com"],
            ("target.example.com", "TXT"): ["v=spf1 ip4:203.0.113.0/24 -all"],
            # Domain with invalid syntax
            ("syntax.example.com", "TXT"): ["v=spf1 invalidmechanism -all"],
        }
    )
    evaluator = SPFEvaluator(resolver)

    # 1. IPv6 match
    res_ip6 = evaluator.evaluate("2001:db8::99", "user@ipv6.example.com")
    assert res_ip6.status == "pass"

    # 2. IPv6 fail
    res_ip6_fail = evaluator.evaluate("2001:db9::1", "user@ipv6.example.com")
    assert res_ip6_fail.status == "fail"

    # 3. 'a' mechanism with CIDR
    res_a = evaluator.evaluate("192.0.2.100", "user@hosts.example.com")
    assert res_a.status == "pass"

    # 4. 'mx' mechanism
    res_mx = evaluator.evaluate("198.51.100.10", "user@hosts.example.com")
    assert res_mx.status == "pass"

    # 5. Redirect modifier evaluation
    res_red = evaluator.evaluate("203.0.113.5", "user@alias.example.com")
    assert res_red.status == "pass"

    # 6. Syntax error -> permerror
    res_syn = evaluator.evaluate("192.0.2.1", "user@syntax.example.com")
    assert res_syn.status == "permerror"

    # 7. Invalid client IP format
    res_bad_ip = evaluator.evaluate("invalid-ip-format", "user@example.com")
    assert res_bad_ip.status == "permerror"


def test_spf_void_lookup_limit():
    """Verify SPFEvaluator enforces maximum void lookups (RFC 7208 §4.6.4)."""
    # 3 void includes (domains that do not exist or return NXDOMAIN)
    resolver = MockDNSResolver(
        {
            ("void.example.com", "TXT"): [
                (
                    "v=spf1 include:nx1.example.com "
                    "include:nx2.example.com include:nx3.example.com -all"
                )
            ]
        }
    )
    evaluator = SPFEvaluator(resolver)
    res = evaluator.evaluate("192.0.2.1", "user@void.example.com")
    assert res.status == "permerror"
    assert "void dns lookup limit" in (res.error_or_limitation or "").lower()


def test_arc_broken_chain_scenarios():
    """Verify ARCAnalyzer handles broken sequence numbers, missing headers, and invalid cv."""
    from phishlens.auth.arc import ARCAnalyzer

    resolver = MockDNSResolver()
    analyzer = ARCAnalyzer(resolver)

    # 1. Incomplete triplet (has seal and sig, but missing AAR)
    incomplete_headers = (
        b"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=example.com; s=s1; b=abc;\r\n"
        b"ARC-Message-Signature: i=1; a=rsa-sha256; d=example.com; s=s1; bh=xyz; b=123;\r\n"
        b"From: user@example.com\r\n\r\nBody"
    )
    res_inc = analyzer.analyze(incomplete_headers)
    assert res_inc.status == "invalid_chain"
    assert "incomplete" in (res_inc.error_or_limitation or "").lower()

    # 2. Non-contiguous numbering (i=2 without i=1)
    gap_headers = (
        b"ARC-Seal: i=2; a=rsa-sha256; cv=pass; d=example.com; s=s1; b=abc;\r\n"
        b"ARC-Message-Signature: i=2; a=rsa-sha256; d=example.com; s=s1; bh=xyz; b=123;\r\n"
        b"ARC-Authentication-Results: i=2; mx.google.com; spf=pass;\r\n"
        b"From: user@example.com\r\n\r\nBody"
    )
    res_gap = analyzer.analyze(gap_headers)
    assert res_gap.status == "invalid_chain"
    assert "contiguous" in (res_gap.error_or_limitation or "").lower()

    # 3. i=1 with cv=pass instead of cv=none
    bad_cv1_headers = (
        b"ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=example.com; s=s1; b=abc;\r\n"
        b"ARC-Message-Signature: i=1; a=rsa-sha256; d=example.com; s=s1; bh=xyz; b=123;\r\n"
        b"ARC-Authentication-Results: i=1; mx.google.com; spf=pass;\r\n"
        b"From: user@example.com\r\n\r\nBody"
    )
    res_bad_cv = analyzer.analyze(bad_cv1_headers)
    assert res_bad_cv.status == "invalid_chain"
    assert "must be cv=none" in (res_bad_cv.error_or_limitation or "").lower()


def test_arc_cryptographic_verification_mocked():
    """Verify ARCAnalyzer handles dkim.arc_verify outcomes (pass, fail, exception)."""
    from unittest.mock import patch

    import dkim

    from phishlens.auth.arc import ARCAnalyzer

    resolver = MockDNSResolver()
    analyzer = ARCAnalyzer(resolver)

    valid_headers = (
        b"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=example.com; s=s1; b=abc;\r\n"
        b"ARC-Message-Signature: i=1; a=rsa-sha256; d=example.com; s=s1; bh=xyz; b=123;\r\n"
        b"ARC-Authentication-Results: i=1; mx.google.com; spf=pass;\r\n"
        b"From: user@example.com\r\n\r\nBody\r\n"
    )

    # 1. dkim.CV_Pass
    with patch("dkim.arc_verify", return_value=(dkim.CV_Pass, [], "pass")):
        res_pass = analyzer.analyze(valid_headers)
        assert res_pass.status == "pass"
        assert res_pass.chain_length == 1

    # 2. dkim.CV_Fail
    with patch("dkim.arc_verify", return_value=(dkim.CV_Fail, [], "bad seal")):
        res_fail = analyzer.analyze(valid_headers)
        assert res_fail.status == "fail"
        assert "verification failed" in (res_fail.error_or_limitation or "").lower()

    # 3. Exception in arc_verify (RFC 8617 §5.2.1: verification errors report 'fail')
    with patch("dkim.arc_verify", side_effect=ValueError("corrupt arc tags")):
        res_exc = analyzer.analyze(valid_headers)
        assert res_exc.status == "fail"


def test_dkim_multiple_signatures_and_errors():
    """Verify DKIMVerifier parses multiple DKIM signatures and handles DNS error states."""
    from phishlens.auth.dkim import DKIMVerifier

    resolver = MockDNSResolver()
    verifier = DKIMVerifier(resolver)

    # Message with two signatures
    two_sig_msg = (
        b"DKIM-Signature: v=1; a=rsa-sha256; d=corp.com; s=s1; bh=abc=; b=xyz=; h=from;\r\n"
        b"DKIM-Signature: v=1; a=rsa-sha256; d=marketing.com; s=m2; bh=def=; b=uvw=; h=from;\r\n"
        b"From: sales@marketing.com\r\n\r\nHello"
    )
    results = verifier.verify(two_sig_msg)
    assert len(results) == 2
    domains = {r.relevant_domain for r in results}
    assert domains == {"corp.com", "marketing.com"}

    # DNS Error state (simulate resolver error for public key)
    error_resolver = MockDNSResolver()
    error_resolver.timeouts.add(("s1._domainkey.corp.com", "TXT"))
    error_verifier = DKIMVerifier(error_resolver)
    one_sig_msg = (
        b"DKIM-Signature: v=1; a=rsa-sha256; d=corp.com; s=s1; bh=abc=; b=xyz=; h=from;\r\n"
        b"From: sales@corp.com\r\n\r\nHello"
    )
    res_err = error_verifier.verify(one_sig_msg)
    assert len(res_err) == 1
    assert res_err[0].status == "temperror"


def test_live_dns_resolver_nxdomain_and_noanswer():
    """Verify LiveDNSResolver handles NXDOMAIN, NoAnswer, and general exceptions."""
    import dns.resolver

    resolver = LiveDNSResolver(timeout_seconds=2.0)
    mock_engine = MagicMock()
    resolver._resolver = mock_engine

    # 1. NXDOMAIN
    mock_engine.resolve.side_effect = dns.resolver.NXDOMAIN()
    recs_nx, obs_nx = resolver.resolve_txt("missing.example.com")
    assert recs_nx == []
    assert obs_nx.status == "NXDOMAIN"

    # 2. NoAnswer
    mock_engine.resolve.side_effect = dns.resolver.NoAnswer()
    recs_no, obs_no = resolver.resolve_a("nodata.example.com")
    assert recs_no == []
    assert obs_no.status == "NO_RECORDS"

    # 3. General Exception
    mock_engine.resolve.side_effect = RuntimeError("Socket error")
    recs_err, obs_err = resolver.resolve_aaaa("error.example.com")
    assert recs_err == []
    assert obs_err.status == "ERROR"


def test_spf_mechanisms_mismatch_and_qualifiers():
    """Verify SPF evaluator handles non-matching a/mx mechanisms, +all, and ?all."""
    resolver = MockDNSResolver(
        {
            # 'a' mechanism does not match connecting IP
            ("mismatch_a.example.com", "TXT"): ["v=spf1 a:other.example.com -all"],
            ("other.example.com", "A"): ["198.51.100.50"],
            # 'mx' mechanism does not match connecting IP
            ("mismatch_mx.example.com", "TXT"): ["v=spf1 mx:othermx.example.com -all"],
            ("othermx.example.com", "MX"): [(10, "mailhost.example.com")],
            ("mailhost.example.com", "A"): ["198.51.100.60"],
            # '?all' neutral
            ("neutral.example.com", "TXT"): ["v=spf1 ?all"],
            # '+all' pass
            ("open.example.com", "TXT"): ["v=spf1 +all"],
            # 'exists' mechanism
            ("exists.example.com", "TXT"): ["v=spf1 exists:valid.example.com -all"],
            ("valid.example.com", "A"): ["192.0.2.1"],
        }
    )
    evaluator = SPFEvaluator(resolver)

    # 1. 'a' mechanism mismatch -> falls through to -all -> fail
    res_a_mismatch = evaluator.evaluate("192.0.2.1", "user@mismatch_a.example.com")
    assert res_a_mismatch.status == "fail"

    # 2. 'mx' mechanism mismatch -> falls through to -all -> fail
    res_mx_mismatch = evaluator.evaluate("192.0.2.1", "user@mismatch_mx.example.com")
    assert res_mx_mismatch.status == "fail"

    # 3. Neutral ?all
    res_neu = evaluator.evaluate("192.0.2.1", "user@neutral.example.com")
    assert res_neu.status == "neutral"

    # 4. Pass +all
    res_pass = evaluator.evaluate("192.0.2.1", "user@open.example.com")
    assert res_pass.status == "pass"

    # 5. Exists mechanism
    res_exists = evaluator.evaluate("192.0.2.1", "user@exists.example.com")
    assert res_exists.status == "pass"


def test_dkim_error_branches(monkeypatch):
    """Verify DKIMVerifier branch coverage for dkim missing, parser failures, and key errors."""
    import dkim

    from phishlens.auth import dkim as dkim_mod
    from phishlens.auth.dkim import DKIMVerifier

    resolver = MockDNSResolver()
    verifier = DKIMVerifier(resolver)
    msg = (
        b"DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s1; bh=x; b=y; h=from;\r\n"
        b"From: a@b.com\r\n\r\nMsg"
    )

    # 1. dkim is None
    monkeypatch.setattr(dkim_mod, "dkim", None)
    res_nodkim = verifier.verify(msg)
    assert len(res_nodkim) == 1
    assert res_nodkim[0].status == "temperror"

    # Restore dkim
    monkeypatch.setattr(dkim_mod, "dkim", dkim)

    # 2. dkim.DKIM initialization failure
    monkeypatch.setattr(dkim, "DKIM", MagicMock(side_effect=RuntimeError("MIME error")))
    res_init_err = verifier.verify(msg)
    assert len(res_init_err) == 1
    assert res_init_err[0].status == "permerror"

    # 3. Key format error inside verify
    mock_dkim_obj = MagicMock()
    mock_dkim_obj.verify.side_effect = dkim.KeyFormatError("Corrupt ASN.1 public key")
    monkeypatch.setattr(dkim, "DKIM", MagicMock(return_value=mock_dkim_obj))
    # Give it a DNS record so it proceeds to verify
    resolver.records_map[("s1._domainkey.example.com", "TXT")] = ["v=DKIM1; p=corrupt"]
    res_key_err = verifier.verify(msg)
    assert len(res_key_err) == 1
    assert res_key_err[0].status == "permerror"
    assert "public key format error" in (res_key_err[0].error_or_limitation or "").lower()
