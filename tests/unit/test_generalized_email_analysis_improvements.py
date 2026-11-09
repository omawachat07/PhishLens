"""
Generalized application-wide email analysis improvements regression test suite.

Validates:
1. General-purpose header URL extraction (List-Unsubscribe, Archived-At, List-Help, etc.).
2. Contextual link classification (account action, unsubscribe, tracking, navigation).
3. Malformed RFC 5322 email recovery (preambles, missing colons, orphan lines).
4. Malformed / unseparated multipart boundary recovery.
5. Independent multi-gateway Authentication-Results handling (configured vs unconfigured).
6. Evidence deduplication, occurrence counting, and source location tracking.
7. End-to-end consistency across MIME formats and ingestion methods.
"""

import hashlib
import json
from unittest import mock

import pytest

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.exports.casetrace import export_casetrace_record
from phishlens.exports.intelgraph import export_intelgraph_indicators
from phishlens.exports.soc_handoff import export_soc_handoff
from phishlens.parsers.auth_results import AuthResultsParser
from phishlens.parsers.email_parser import EmailParser
from phishlens.parsers.url_extractor import URLExtractor, classify_url_context
from phishlens.reporting.finding_model import AssessmentVerdict
from phishlens.storage.database import InvestigationDatabase

# ==============================================================================
# 1. Header URL Extraction & Contextual Classification
# ==============================================================================


def test_header_url_extraction_standard_and_custom_headers():
    """
    Verify URLExtractor extracts URLs from List-Unsubscribe, Archived-At, List-Help,
    and generic headers containing URL values, preserving exact source location.
    """
    raw_email = (
        b'From: "Mailing List" <newsletter@marketing-sender.example>\r\n'
        b"To: <subscriber@destination.example>\r\n"
        b"Subject: Monthly Security Digest\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <digest-101@marketing-sender.example>\r\n"
        b"List-Unsubscribe: <mailto:unsub@marketing-sender.example>, "
        b"<https://marketing-sender.example/unsub?id=99281>\r\n"
        b"List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
        b"List-Help: <https://marketing-sender.example/help-faq>\r\n"
        b"List-Archive: <https://archives.marketing-sender.example/2026/>\r\n"
        b"Archived-At: <https://mail-archive.example.org/msg/20261109001>\r\n"
        b"X-Report-Abuse: https://marketing-sender.example/abuse-report\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Please read our digest online: https://marketing-sender.example/digest/nov2026\r\n"
    )

    parsed = EmailParser().parse(raw_email)
    extractor = URLExtractor()
    extracted = extractor.extract_from_email(parsed)

    # 1. URLs extracted from headers and body
    raw_urls = [u.raw_url for u in extracted]
    locations = [u.source_location for u in extracted]

    # Verify List-Unsubscribe HTTP link was extracted, mailto was ignored
    assert "https://marketing-sender.example/unsub?id=99281" in raw_urls
    assert not any("mailto:" in u for u in raw_urls)
    assert "header:list-unsubscribe" in locations

    # Verify List-Help, List-Archive, Archived-At, X-Report-Abuse
    assert "https://marketing-sender.example/help-faq" in raw_urls
    assert "header:list-help" in locations

    assert "https://archives.marketing-sender.example/2026/" in raw_urls
    assert "header:list-archive" in locations

    assert "https://mail-archive.example.org/msg/20261109001" in raw_urls
    assert "header:archived-at" in locations

    assert "https://marketing-sender.example/abuse-report" in raw_urls
    assert "header:x-report-abuse" in locations

    # Verify body URL
    assert "https://marketing-sender.example/digest/nov2026" in raw_urls
    assert "plain_text" in locations


def test_contextual_link_classification_distinct():
    """
    Verify classify_url_context contextually categorizes links into:
    - unsubscribe
    - tracking
    - account_action
    - navigation
    - general
    without making live network requests.
    """
    # 1. Unsubscribe
    assert (
        classify_url_context(
            "https://mail.test/unsub?user=1", "html_anchor_href", "Unsubscribe from alerts"
        )
        == "unsubscribe"
    )
    assert (
        classify_url_context(
            "https://mail.test/manage-preferences", "html_anchor_href", "Manage Email Preferences"
        )
        == "unsubscribe"
    )
    assert (
        classify_url_context("https://mail.test/opt-out", "header:list-unsubscribe", None)
        == "unsubscribe"
    )

    # 2. Tracking
    assert (
        classify_url_context("https://track.test/open/pixel.gif", "html_img_src", None)
        == "tracking"
    )
    assert (
        classify_url_context("https://esp.test/c/xyz123", "html_anchor_href", "Click here to view")
        == "tracking"
    )

    # 3. Account-action
    assert (
        classify_url_context(
            "https://portal.test/auth", "html_anchor_href", "Update Your Digital Token"
        )
        == "account_action"
    )
    assert (
        classify_url_context(
            "https://login.test/pwd", "html_anchor_href", "Reset Your Password Immediately"
        )
        == "account_action"
    )
    assert (
        classify_url_context("https://verify.test/acc", "html_anchor_href", "Verify Your Identity")
        == "account_action"
    )

    # 4. Navigation
    assert (
        classify_url_context("https://portal.test/terms", "html_anchor_href", "Terms of Service")
        == "navigation"
    )
    assert (
        classify_url_context("https://portal.test/privacy", "html_anchor_href", "Privacy Policy")
        == "navigation"
    )

    # 5. General
    assert (
        classify_url_context(
            "https://portal.test/blog/post-1", "html_anchor_href", "Read our latest announcement"
        )
        == "general"
    )


def test_unsubscribe_links_never_trigger_cta_mismatch():
    """
    Verify legitimate unsubscribe links (in headers or body) do not trigger
    URL-CTA-001 (CTA destination mismatch), even when mentioning a target brand.
    """
    email_with_unsub = (
        b'From: "PayPal Notifications" <service@paypal.com>\r\n'
        b"To: <customer@destination.example>\r\n"
        b"Subject: Your Monthly Activity Summary\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <pp-summary-2026@paypal.com>\r\n"
        b"List-Unsubscribe: <https://mail-preferences.external-service.test/unsub?id=42>\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\r\n"
        b'<p><a href="https://paypal.com/myaccount/home">View Your Account</a></p>\r\n'
        b'<p><a href="https://mail-preferences.external-service.test/unsub?id=42">'
        b"Unsubscribe from PayPal Notifications</a></p>\r\n"
        b"</body></html>\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(email_with_unsub, save=False, source_type="uploaded_eml")

    fids = [f.finding_id for f in report.findings]
    # URL-CTA-001 must NOT fire for the external unsubscribe link
    assert "URL-CTA-001" not in fids


# ==============================================================================
# 2. General-Purpose Malformed Email Recovery
# ==============================================================================


def test_malformed_email_recovery_preamble_and_unfolded_headers():
    """
    Verify RFC 5322 parsing recovers from preambles, unfolded continuation lines,
    and preserves unparsed preamble text accessible in headers.unparsed_preamble.
    """
    malformed_email = (
        b"--- BEGIN LOG EXCERPT ---\n"
        b"Received by corporate gateway relay\n"
        b"--- END LOG EXCERPT ---\n"
        b"From: Sender With Folding <sender@clean-domain.example>\r\n"
        b"To: Recipient <recipient@destination.example>\r\n"
        b"Subject: Multi-line Folded\r\n"
        b"    Subject Header Continues Here\r\n"
        b"    And Even Further Here\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"X-Malformed-No-Colon This line lacks a colon separator\r\n"
        b"Message-ID: <clean-msg-id@clean-domain.example>\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Body line 1\r\n"
    )

    parsed = EmailParser().parse(malformed_email)

    # 1. Preamble is preserved and accessible
    assert parsed.headers.unparsed_preamble is not None
    assert "BEGIN LOG EXCERPT" in parsed.headers.unparsed_preamble

    # 2. Header parsing commenced at first valid header
    assert parsed.metadata.from_header == "Sender With Folding <sender@clean-domain.example>"

    # 3. Multiline folded subject unfolded cleanly
    expected_subj = "Multi-line Folded Subject Header Continues Here And Even Further Here"
    assert parsed.metadata.subject == expected_subj

    # 4. Malformed line lacking colon is preserved in HeaderCollection
    malformed_fields = [h for h in parsed.headers.fields if h.is_malformed]
    assert len(malformed_fields) >= 1
    assert "X-Malformed-Header" in malformed_fields[0].name
    assert "This line lacks a colon separator" in malformed_fields[0].raw_value

    # 5. Warning was recorded for non-RFC preamble
    assert any("preamble" in w.message.lower() for w in parsed.warnings)


def test_malformed_unseparated_multipart_boundary_recovery():
    """
    Verify MIMEParser recovers from declared multipart headers where the body
    lacks boundary separators or is truncated, extracting the payload as text/html.
    """
    broken_multipart = (
        b'From: "Alert Center" <alerts@service.example>\r\n'
        b"To: <user@destination.example>\r\n"
        b"Subject: Account Action Required\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <boundary-missing-2026@service.example>\r\n"
        b'Content-Type: multipart/alternative; boundary="boundary-delimiter-xyz"\r\n'
        b"\r\n"
        b"<html><body>\r\n"
        b"<p>Dear Customer, your service requires review.</p>\r\n"
        b'<p><a href="https://recovery-endpoint.example/review">Review Service</a></p>\r\n'
        b"</body></html>\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(broken_multipart, save=False, source_type="pasted_rfc5322")

    # 1. Engine did not crash
    assert report.summary.verdict is not None

    # 2. Warning about missing boundary was recorded
    assert any("boundary" in w.message.lower() for w in report.email.warnings)

    # 3. Payload was recovered as HTML and URL was extracted
    extracted_urls = [u.raw_url for u in report.url_report.extracted_urls]
    assert "https://recovery-endpoint.example/review" in extracted_urls


# ==============================================================================
# 3. Generalized Trusted Gateway Handling
# ==============================================================================


def test_multiple_authentication_results_trusted_and_untrusted():
    """
    Verify PhishLens handles multiple Authentication-Results headers independently:
    - Exactly matches configured trusted gateway hostname (stripped of trailing dots/quotes).
    - Trusted gateway suppresses HDR-AUTH-002 and promotes failure severity to MEDIUM.
    - Untrusted gateway triggers HDR-AUTH-002 and treats failure with LOW severity.
    """
    email_multi_auth = (
        b'From: "Corporate IT" <it-support@trusted-org.example>\r\n'
        b"To: <analyst@trusted-org.example>\r\n"
        b"Subject: Service Ticket Notification\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <ticket-991@trusted-org.example>\r\n"
        b"Authentication-Results: border-gw.trusted-org.example.;\r\n"
        b"    spf=pass smtp.mailfrom=it-support@trusted-org.example;\r\n"
        b"    dkim=pass header.d=trusted-org.example;\r\n"
        b"    dmarc=pass action=none header.from=trusted-org.example\r\n"
        b"Authentication-Results: untrusted-external-relay.rogue.test;\r\n"
        b"    spf=fail smtp.mailfrom=attacker@rogue.test;\r\n"
        b"    dmarc=fail action=none header.from=rogue.test\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Internal IT notification message body.\r\n"
    )

    # Configure only the internal border gateway (test trailing dot normalization)
    configured_gateways = ["border-gw.trusted-org.example"]
    engine = PhishLensEngine(trusted_gateways=configured_gateways, offline_mode=True)
    report = engine.analyze(email_multi_auth, save=False, source_type="uploaded_eml")

    # 1. Both Authentication-Results headers were parsed
    auth_headers = report.header_report.auth_headers
    assert len(auth_headers) == 2

    # First header is trusted border gateway
    h_trusted = next(h for h in auth_headers if "border-gw" in (h.authserv_id or ""))
    assert h_trusted.is_trusted_gateway is True
    assert "matches a configured trusted border gateway" in h_trusted.trust_decision_reason

    # Second header is untrusted external relay
    h_untrusted = next(h for h in auth_headers if "untrusted-external" in (h.authserv_id or ""))
    assert h_untrusted.is_trusted_gateway is False
    assert "UNTRUSTED" in h_untrusted.trust_decision_reason

    # 2. HDR-AUTH-002 (Untrusted Gateway) is generated for the untrusted header
    untrusted_findings = [f for f in report.findings if f.finding_id == "HDR-AUTH-002"]
    assert len(untrusted_findings) == 1
    assert "untrusted-external-relay.rogue.test" in untrusted_findings[0].description


def test_gateway_trust_isolated_from_defaults():
    """Verify gateways are never trusted by default when unconfigured."""
    raw_auth = "Authentication-Results: arbitrary-mta.some-relay.test; spf=pass"
    parser_default = AuthResultsParser()
    res_default = parser_default.parse_single_header(raw_auth)
    assert res_default.is_trusted_gateway is False
    assert "no trusted gateways are configured" in res_default.trust_decision_reason

    parser_configured = AuthResultsParser(trusted_gateways=["arbitrary-mta.some-relay.test"])
    res_conf = parser_configured.parse_single_header(raw_auth)
    assert res_conf.is_trusted_gateway is True


# ==============================================================================
# 4. Generalized Evidence Deduplication
# ==============================================================================


def test_evidence_deduplication_and_occurrence_aggregation():
    """
    Verify that when the same observable triggers the same rule in multiple locations
    (e.g., plain text, HTML anchor, and HTML img src):
    - Every occurrence is preserved in extracted_urls.
    - The primary finding tracks occurrence_count and unique source_locations.
    - Scoring contribution is applied once (duplicates contribute 0.0).
    - Supporting evidence dossier combines occurrences without repeating finding cards.
    """
    phish_multi_loc = (
        b'From: "Bank Security" <alerts@micros0ft365-verify.invalid>\r\n'
        b"To: <victim@destination.example>\r\n"
        b"Subject: Immediate Account Verification\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <dup-test-01@micros0ft365-verify.invalid>\r\n"
        b'Content-Type: multipart/alternative; boundary="dup-boundary-01"\r\n'
        b"\r\n"
        b"--dup-boundary-01\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Please verify at https://micros0ft365-verify.invalid/login\r\n"
        b"\r\n"
        b"--dup-boundary-01\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\r\n"
        b'<p><a href="https://micros0ft365-verify.invalid/login">Verify Account</a></p>\r\n'
        b'<p><img src="https://micros0ft365-verify.invalid/tracker.png" alt="logo"></p>\r\n'
        b"</body></html>\r\n"
        b"--dup-boundary-01--\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(phish_multi_loc, save=False, source_type="uploaded_eml")

    # 1. All 3 URL occurrences preserved in extracted_urls
    extracted = report.url_report.extracted_urls
    assert len(extracted) == 3
    sources = [u.source_location for u in extracted]
    assert "plain_text" in sources
    assert "html_anchor_href" in sources
    assert "html_img_src" in sources

    # 2. Lookalike rule fires and tracks aggregated occurrences
    lookalike_findings = [f for f in report.findings if f.finding_id == "URL-LOOKALIKE-004"]
    assert len(lookalike_findings) >= 1
    primary_lk = lookalike_findings[0]
    assert primary_lk.occurrence_count >= 2
    assert (
        "html_anchor_href" in primary_lk.source_locations
        or "plain_text" in primary_lk.source_locations
    )

    # 3. Score contribution was NOT multiplied
    # Score impact of primary finding is capped/singular
    assert primary_lk.score_impact == 25.0
    duplicate_instances = [f for f in lookalike_findings if f.score_impact == 0.0]
    for dup in duplicate_instances:
        assert "duplicate" in (dup.correlation_key or "")

    # 4. Supporting evidence in dossier groups occurrences
    sup_ev = report.summary.supporting_evidence
    lk_ev = next(e for e in sup_ev if e["finding_id"] == "URL-LOOKALIKE-004")
    assert lk_ev.get("occurrence_count", 1) >= 2


# ==============================================================================
# 5. Ingestion Paths & Input Format Compatibility
# ==============================================================================


@pytest.mark.parametrize(
    "source_type",
    ["uploaded_eml", "pasted_rfc5322", "direct_api"],
)
def test_ingestion_path_consistency(source_type: str):
    """
    Verify identical findings, scores, and verdicts are produced regardless
    of ingestion entry point (uploaded_eml vs pasted_rfc5322 vs direct_api).
    """
    raw_sample = (
        b'From: "Test Notification" <notice@sender.example>\r\n'
        b"To: <user@destination.example>\r\n"
        b"Subject: Test Ingestion Consistency\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <consistent-ingest@sender.example>\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Notice body text.\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_sample, save=False, source_type=source_type)

    assert report.source_type == source_type
    assert report.email.sha256 == hashlib.sha256(raw_sample).hexdigest()
    assert report.email.size_bytes == len(raw_sample)
    assert report.summary.risk_score == 0.0
    assert report.summary.verdict == AssessmentVerdict.INCONCLUSIVE


# ==============================================================================
# 6. Final Audit Gap Closures: Provenance, Trust Security & Workflow Consistency
# ==============================================================================


def test_mime_recovery_provenance_and_export_traceability():
    """
    Verify synthesized MIME parts are:
    1. Explicitly marked as recovered (is_recovered=True, recovery_source='...').
    2. Distinguishable from normally parsed parts.
    3. Traceable to original input bytes with matching SHA-256 digests.
    4. Propagated with provenance to to_dict(), to_markdown(), SOC handoff, and CaseTrace.
    """
    raw_payload_body = (
        b"<html><body><p>Recovered body content "
        b'<a href="https://phish.example/login">Click</a></p></body></html>'
    )
    raw_malformed_multipart = (
        b'From: "Alerts" <alerts@service.example>\r\n'
        b"To: <user@victim.example>\r\n"
        b"Subject: Boundary Deficient Notification\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <boundary-prov-01@service.example>\r\n"
        b'Content-Type: multipart/alternative; boundary="missing-delim-boundary"\r\n'
        b"\r\n" + raw_payload_body
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_malformed_multipart, save=False, source_type="uploaded_eml")

    # 1. Distinguishable parts: container part vs recovered synthesized part
    assert len(report.email.parts) == 2
    part0 = report.email.parts[0]
    part1 = report.email.parts[1]

    # Part 0 is normal container
    assert part0.is_recovered is False
    assert part0.recovery_source is None

    # Part 1 is explicitly marked as recovered
    assert part1.is_recovered is True
    assert part1.recovery_source == "unseparated_multipart_payload"
    assert part1.content_type == "text/html"
    assert part1.sha256 == hashlib.sha256(raw_payload_body).hexdigest()
    assert part1.recovery_note is not None
    assert "Synthesized text/html" in part1.recovery_note

    # 2. Traceability in JSON export (to_dict)
    d = report.to_dict()
    assert "mime_parts" in d
    assert len(d["mime_parts"]) == 2
    p1_dict = d["mime_parts"][1]
    assert p1_dict["is_recovered"] is True
    assert p1_dict["recovery_source"] == "unseparated_multipart_payload"
    assert p1_dict["sha256"] == part1.sha256

    # 3. Traceability in Markdown report
    md = report.to_markdown()
    assert "MIME Structure & Provenance" in md
    assert "[RECOVERED]" in md
    assert "unseparated_multipart_payload" in md

    # 4. Traceability in SOC Handoff export
    soc = export_soc_handoff(report)
    assert "mime_triage" in soc
    assert soc["mime_triage"]["recovered_parts_count"] == 1
    assert soc["mime_triage"]["total_parts"] == 2
    rec_part = next(p for p in soc["mime_triage"]["parts"] if p["is_recovered"])
    assert rec_part["recovery_source"] == "unseparated_multipart_payload"

    # 5. Traceability in CaseTrace legal custody record
    casetrace = export_casetrace_record(report)
    assert "mime_integrity" in casetrace
    assert casetrace["mime_integrity"]["contains_recovered_parts"] is True
    assert casetrace["mime_integrity"]["recovered_parts_count"] == 1


def test_gateway_trust_security_negative_lookalikes_and_normalization():
    """
    Rigorously test trusted gateway allowlist security:
    - Suffix lookalikes (evil-trusted-mta, attacker.com suffix) -> UNTRUSTED
    - Hostname prefix confusion (sub.trusted-mta.example.com, example.com) -> UNTRUSTED
    - Unrelated domains (mx.google.com, rogue-server.net) -> UNTRUSTED
    - Trailing dots (trusted-mta.example.com.) -> MATCHES TRUSTED
    - Quoted identifiers ("trusted-mta.example.com", 'trusted-mta.example.com') -> MATCHES TRUSTED
    - Case normalisation (TRUSTED-MTA.EXAMPLE.COM) -> MATCHES TRUSTED
    - Suffix lookalike with trailing dot (evil-trusted-mta.example.com.) -> UNTRUSTED
    - Empty or malformed tokens -> UNTRUSTED
    """
    trusted_list = ["trusted-mta.example.com", "border-filter.corp.example"]
    parser = AuthResultsParser(trusted_gateways=trusted_list)

    # 1. Exact match
    res = parser.parse_single_header("Authentication-Results: trusted-mta.example.com; spf=pass")
    assert res.is_trusted_gateway is True
    assert res.authserv_id == "trusted-mta.example.com"

    # 2. Case normalisation
    res = parser.parse_single_header("Authentication-Results: TRUSTED-MTA.EXAMPLE.COM; spf=pass")
    assert res.is_trusted_gateway is True

    # 3. Quoted identifiers (double and single quotes)
    res = parser.parse_single_header('Authentication-Results: "trusted-mta.example.com"; spf=pass')
    assert res.is_trusted_gateway is True
    res = parser.parse_single_header("Authentication-Results: 'trusted-mta.example.com'; spf=pass")
    assert res.is_trusted_gateway is True

    # 4. Trailing dot in header
    res = parser.parse_single_header("Authentication-Results: trusted-mta.example.com.; spf=pass")
    assert res.is_trusted_gateway is True

    # 5. Suffix lookalike: evil-trusted-mta.example.com
    res = parser.parse_single_header(
        "Authentication-Results: evil-trusted-mta.example.com; spf=pass"
    )
    assert res.is_trusted_gateway is False
    assert "UNTRUSTED" in res.trust_decision_reason

    # 6. Suffix lookalike: trusted-mta.example.com.attacker.com
    res = parser.parse_single_header(
        "Authentication-Results: trusted-mta.example.com.attacker.com; spf=pass"
    )
    assert res.is_trusted_gateway is False
    assert "UNTRUSTED" in res.trust_decision_reason

    # 7. Hostname prefix confusion: sub.trusted-mta.example.com
    res = parser.parse_single_header(
        "Authentication-Results: sub.trusted-mta.example.com; spf=pass"
    )
    assert res.is_trusted_gateway is False
    assert "UNTRUSTED" in res.trust_decision_reason

    # 8. Hostname prefix confusion: example.com (parent domain without host)
    res = parser.parse_single_header("Authentication-Results: example.com; spf=pass")
    assert res.is_trusted_gateway is False
    assert "UNTRUSTED" in res.trust_decision_reason

    # 9. Unrelated domain
    res = parser.parse_single_header("Authentication-Results: mx.google.com; spf=pass")
    assert res.is_trusted_gateway is False
    assert "UNTRUSTED" in res.trust_decision_reason

    # 10. Suffix lookalike with trailing dot
    res = parser.parse_single_header(
        "Authentication-Results: evil-trusted-mta.example.com.; spf=pass"
    )
    assert res.is_trusted_gateway is False

    # 11. Header starting with method result (omitted authserv-id)
    res = parser.parse_single_header("Authentication-Results: spf=pass")
    assert res.is_trusted_gateway is False

    # 12. Configured gateway allowlist with trailing dots and uppercase
    parser_with_dots = AuthResultsParser(trusted_gateways=["TRUSTED-MTA.EXAMPLE.COM."])
    res = parser_with_dots.parse_single_header(
        "Authentication-Results: trusted-mta.example.com; spf=pass"
    )
    assert res.is_trusted_gateway is True


def test_evidence_correlation_bounded_repetition_vs_independent_indicators():
    """
    Test that repeated observations of the same underlying indicator do not inflate
    scoring, while genuinely independent indicators remain separately represented and scored.
    """
    # Indicator 1: micros0ft-login.invalid (repeated across text, HTML links, image)
    # Indicator 2: independent domain evil-c2-payload.invalid
    raw_email = (
        b'From: "Alert Service" <alerts@micros0ft-login.invalid>\r\n'
        b"To: <user@victim.example>\r\n"
        b"Subject: Security Alert - Review Activity\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <corr-test-01@micros0ft-login.invalid>\r\n"
        b'Content-Type: multipart/alternative; boundary="corr-boundary"\r\n'
        b"\r\n"
        b"--corr-boundary\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Verify at https://micros0ft-login.invalid/verify\r\n"
        b"Also check https://evil-c2-payload.invalid/beacon\r\n"
        b"\r\n"
        b"--corr-boundary\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\r\n"
        b'<a href="https://micros0ft-login.invalid/verify">Sign In</a>\r\n'
        b'<a href="https://micros0ft-login.invalid/account">Account Details</a>\r\n'
        b'<img src="https://micros0ft-login.invalid/pixel.gif" alt="dot">\r\n'
        b'<a href="https://evil-c2-payload.invalid/beacon">Download Update</a>\r\n'
        b"</body></html>\r\n"
        b"--corr-boundary--\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_email, save=False, source_type="uploaded_eml")

    # 1. Indicator 1: micros0ft-login.invalid is observed across multiple locations
    url_lookalikes = [f for f in report.findings if f.finding_id == "URL-LOOKALIKE-004"]
    assert len(url_lookalikes) >= 1
    primary_url_lk = url_lookalikes[0]
    assert primary_url_lk.occurrence_count >= 2
    for dup in url_lookalikes[1:]:
        assert dup.score_impact == 0.0
        assert "duplicate" in (dup.correlation_key or "")

    # Cross-subsystem observation (Header From domain vs URL domain) is discounted
    hdr_brand = next(f for f in report.findings if f.finding_id == "HDR-BRAND-001")
    assert "cross_subsystem" in (hdr_brand.correlation_key or "")
    assert hdr_brand.score_impact < hdr_brand.raw_score_impact

    # 2. Indicator 2: evil-c2-payload.invalid is independent and retains separate representation
    c2_urls = [
        u for u in report.url_report.extracted_urls if "evil-c2-payload.invalid" in u.raw_url
    ]
    assert len(c2_urls) == 2  # plain_text and html_anchor_href

    # 3. Total score is bounded and does not overflow to 100 purely from repeated links
    assert report.summary.risk_score <= 85.0


def test_workflow_consistency_across_views_and_exports():
    """
    Run representative message through analysis and verify that:
    1. In-memory engine report
    2. Database persistence record (Investigation Deep-Dive / Case History view)
    3. Database summary record (Security Overview / Dashboard)
    4. Full JSON export
    5. SOC Handoff export
    6. CaseTrace legal custody export
    7. IntelGraph observable IOC export
    all retain 100% consistent underlying evidence, verdict, and score data.
    """
    raw_sample = (
        b'From: "IT Support" <helpdesk@corporate-security.invalid>\r\n'
        b"To: <user@victim.example>\r\n"
        b"Subject: Urgent Password Expiration\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <consistency-01@corporate-security.invalid>\r\n"
        b'Content-Type: multipart/alternative; boundary="cons-bound"\r\n'
        b"\r\n"
        b"--cons-bound\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Reset password here: https://corporate-security.invalid/reset\r\n"
        b"\r\n"
        b"--cons-bound\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b'<html><body><a href="https://corporate-security.invalid/reset">Reset</a></body></html>\r\n'
        b"--cons-bound--\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_sample, save=False, source_type="uploaded_eml")

    # 1. Database persistence
    db = InvestigationDatabase(":memory:")
    db.save_investigation(report)

    inv = db.get_investigation_by_case_id(report.case_id)
    assert inv is not None
    case_db = inv["report"]
    summary_list = db.list_investigations(limit=1)
    assert len(summary_list) == 1
    summary_db = summary_list[0]

    # 2. Consistent Verdict, Risk Score, and Confidence across Engine, DB, and DB Summary
    assert report.summary.verdict.value == case_db["assessment"]["verdict"]
    assert report.summary.verdict.value == summary_db["verdict"]
    assert report.summary.risk_score == case_db["assessment"]["risk_score"]
    assert report.summary.risk_score == summary_db["risk_score"]
    assert report.summary.confidence.value == case_db["assessment"]["confidence"]

    # 3. Consistent Findings Count and Observables
    assert len(report.findings) == len(case_db["findings"])
    assert report.email.sha256 == case_db["target_sha256"]
    assert report.email.size_bytes == case_db["raw_size_bytes"]

    # 4. JSON Export Consistency
    json_export = report.to_json()
    parsed_json = json.loads(json_export)
    assert parsed_json["case_id"] == report.case_id
    assert parsed_json["assessment"]["verdict"] == report.summary.verdict.value
    assert parsed_json["assessment"]["risk_score"] == report.summary.risk_score

    # 5. SOC Handoff Export Consistency
    soc = export_soc_handoff(report)
    assert soc["case_id"] == report.case_id
    assert soc["verdict_and_assessment"]["verdict"] == report.summary.verdict.value
    assert soc["verdict_and_assessment"]["risk_score"] == report.summary.risk_score
    assert soc["email_metadata"]["target_sha256"] == report.email.sha256

    # 6. CaseTrace Record Consistency
    casetrace = export_casetrace_record(report)
    assert casetrace["case_id"] == report.case_id
    assert casetrace["raw_email_sha256"] == report.email.sha256

    # 7. IntelGraph Export Consistency
    intel = export_intelgraph_indicators(report)
    assert intel["case_id"] == report.case_id
    assert intel["target_sha256"] == report.email.sha256
    assert intel["total_observables"] == len(intel["observables"])


def test_strict_offline_exhaustive_interception_and_call_count():
    """
    Prove zero external network calls occur when strict offline mode is active.
    Exercises parsing, URL extraction, classification, authentication, scoring,
    reporting and all export pathways with socket, urllib, http.client, and DNS
    interception active. Confirms call count is exactly 0.
    """
    intercepted_calls = []

    def mock_net(op_name):
        def _interceptor(*args, **kwargs):
            intercepted_calls.append((op_name, args))
            raise AssertionError(f"Intercepted unexpected external call: {op_name}")

        return _interceptor

    raw_sample = (
        b'From: "Bank Support" <security@micros0ft365.invalid>\r\n'
        b"To: <user@victim.example>\r\n"
        b"Subject: Verify Account\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <offline-verify-01@micros0ft365.invalid>\r\n"
        b"Authentication-Results: mx.google.com; spf=pass\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b'<html><body><a href="https://micros0ft365.invalid/login">Verify</a></body></html>\r\n'
    )

    with (
        mock.patch("socket.socket.connect", mock_net("socket.connect")),
        mock.patch("socket.socket.connect_ex", mock_net("socket.connect_ex")),
        mock.patch("socket.socket.send", mock_net("socket.send")),
        mock.patch("socket.socket.sendall", mock_net("socket.sendall")),
        mock.patch("socket.socket.sendto", mock_net("socket.sendto")),
        mock.patch("socket.create_connection", mock_net("socket.create_connection")),
        mock.patch("socket.getaddrinfo", mock_net("socket.getaddrinfo")),
        mock.patch("socket.gethostbyname", mock_net("socket.gethostbyname")),
        mock.patch("urllib.request.urlopen", mock_net("urllib.urlopen")),
        mock.patch("http.client.HTTPConnection.connect", mock_net("http.connect")),
        mock.patch("http.client.HTTPSConnection.connect", mock_net("https.connect")),
    ):
        engine = PhishLensEngine(offline_mode=True)
        report = engine.analyze(raw_sample, save=False, source_type="pasted_rfc5322")

        # Exercise all reporting and exports
        _ = report.to_dict()
        _ = report.to_json()
        _ = report.to_markdown()
        _ = report.to_html()
        _ = export_soc_handoff(report)
        _ = export_casetrace_record(report)
        _ = export_intelgraph_indicators(report)

    # Assert exact intercepted call count is zero
    assert len(intercepted_calls) == 0, f"External network calls occurred: {intercepted_calls}"


def test_nested_mime_hierarchy_parent_part_id_and_inline_tracking():
    """
    Test nested MIME structure (multipart/mixed wrapping multipart/alternative and an inline image):
    - Verify parent_part_id tracks nested containment hierarchy.
    - Verify content_id and is_inline are tracked for inline resources.
    - Verify serialization into to_dict() and reports.
    """
    nested_eml = (
        b'From: "Marketing" <marketing@company.example>\r\n'
        b"To: <client@destination.example>\r\n"
        b"Subject: Quarterly Update With Nested Resources\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Message-ID: <nested-mime-01@company.example>\r\n"
        b'Content-Type: multipart/mixed; boundary="mixed-bound-1"\r\n'
        b"\r\n"
        b"--mixed-bound-1\r\n"
        b'Content-Type: multipart/alternative; boundary="alt-bound-2"\r\n'
        b"\r\n"
        b"--alt-bound-2\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Plain text version of newsletter.\r\n"
        b"--alt-bound-2\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b'<html><body><p>HTML version with <img src="cid:logo.png@01"></p></body></html>\r\n'
        b"--alt-bound-2--\r\n"
        b"--mixed-bound-1\r\n"
        b"Content-Type: image/png\r\n"
        b"Content-ID: <logo.png@01>\r\n"
        b'Content-Disposition: inline; filename="logo.png"\r\n'
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=\r\n"
        b"--mixed-bound-1--\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(nested_eml, save=False, source_type="uploaded_eml")

    parts = report.email.parts
    assert len(parts) == 5

    assert parts[0].content_type == "multipart/mixed"
    assert parts[0].parent_part_id is None

    assert parts[1].content_type == "multipart/alternative"
    assert parts[1].parent_part_id == 0

    assert parts[2].content_type == "text/plain"
    assert parts[2].parent_part_id == 1

    assert parts[3].content_type == "text/html"
    assert parts[3].parent_part_id == 1

    assert parts[4].content_type == "image/png"
    assert parts[4].parent_part_id == 0
    assert parts[4].is_inline is True
    assert parts[4].content_id == "logo.png@01"

    # Export serialization contains the parent-child relationship
    d = report.to_dict()
    assert len(d["mime_parts"]) == 5
    assert d["mime_parts"][2]["parent_part_id"] == 1
    assert d["mime_parts"][4]["is_inline"] is True
    assert d["mime_parts"][4]["content_id"] == "logo.png@01"


def test_duplicate_headers_detection_and_warning():
    """
    Test that duplicate singleton headers (violating RFC 5322 section 3.6)
    are retained, ordered, and generate diagnostic parsing warnings.
    """
    raw_dup_headers = (
        b'From: "Sender One" <sender1@legit.example>\r\n'
        b'From: "Sender Two" <sender2@spoofed.example>\r\n'
        b"Subject: Initial Subject\r\n"
        b"Subject: Injected Duplicate Subject\r\n"
        b"Date: Mon, 9 Nov 2026 10:00:00 +0000\r\n"
        b"Date: Tue, 10 Nov 2026 10:00:00 +0000\r\n"
        b"To: <user@victim.example>\r\n"
        b"Message-ID: <msg-01@legit.example>\r\n"
        b"Message-ID: <msg-02@spoofed.example>\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Body content here.\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_dup_headers, save=False, source_type="pasted_rfc5322")

    from_headers = report.email.headers.get_all("From")
    assert len(from_headers) == 2
    subject_headers = report.email.headers.get_all("Subject")
    assert len(subject_headers) == 2
    date_headers = report.email.headers.get_all("Date")
    assert len(date_headers) == 2
    msg_id_headers = report.email.headers.get_all("Message-ID")
    assert len(msg_id_headers) == 2

    dup_warnings = [w for w in report.email.warnings if "Duplicate RFC 5322" in w.message]
    assert len(dup_warnings) >= 3
    warn_fields = {w.field_name for w in dup_warnings}
    assert "From" in warn_fields
    assert "Subject" in warn_fields
    assert "Date" in warn_fields


def test_header_only_message_missing_separator_warning():
    """
    Test message lacking a header/body separator delimiter is handled safely without crashing,
    preserves all headers, and emits a diagnostic parsing warning.
    """
    raw_header_only = (
        b'From: "Notice" <notice@service.example>\r\n'
        b"To: <user@destination.example>\r\n"
        b"Subject: Truncated Notification Only"
    )

    engine = PhishLensEngine(offline_mode=True)
    report = engine.analyze(raw_header_only, save=False, source_type="pasted_rfc5322")

    assert "notice@service.example" in (report.email.metadata.from_header or "")
    assert report.email.metadata.subject == "Truncated Notification Only"
    assert any(
        "No RFC 5322 header/body delimiter found" in w.message for w in report.email.warnings
    )


def test_multiple_authentication_results_and_finding_count_reconciliation():
    """
    Closure Audit Section 1:
    - Reproduce multiple Authentication-Results scenario with distinct and duplicate gateways.
    - Reconcile findings_count, severity counts, supporting evidence and actual findings.
    - Verify summaries are derived from one authoritative findings collection.
    - Verify gateway observables, exact occurrences, and zero duplicate score inflation.
    """
    raw_multi_auth = (
        b'From: "Operations Alert" <ops@service.invalid>\r\n'
        b"To: <user@victim.example>\r\n"
        b"Subject: Gateway Verification Multi-Hop\r\n"
        b"Date: Tue, 10 Nov 2026 12:00:00 +0000\r\n"
        b"Message-ID: <multi-auth-01@service.invalid>\r\n"
        b"Authentication-Results: trusted-border.example.com; spf=pass;\r\n"
        b"Authentication-Results: untrusted-relay1.net; spf=fail;\r\n"
        b"Authentication-Results: untrusted-relay2.org; dkim=pass;\r\n"
        b"Authentication-Results: untrusted-relay1.net; dkim=fail;\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Test message body.\r\n"
    )

    engine = PhishLensEngine(
        trusted_gateways=["trusted-border.example.com"],
        offline_mode=True,
    )
    report = engine.analyze(raw_multi_auth, save=False, source_type="uploaded_eml")

    # 1. Authoritative findings collection reconciliation
    unified = report.findings
    summary = report.summary

    assert len(unified) == report.to_dict()["findings_count"]
    assert summary.findings_count == len(unified)

    # Reconcile exact severity counts with findings_count
    total_severities = (
        summary.critical_findings_count
        + summary.high_findings_count
        + summary.medium_findings_count
        + summary.low_findings_count
        + summary.info_findings_count
    )
    assert total_severities == summary.findings_count
    assert total_severities == len(unified)

    # 2. Verify untrusted gateway findings and observable IDs
    untrusted_findings = [f for f in unified if f.finding_id == "HDR-AUTH-002"]
    # relay1 (seen twice) + relay2 (seen once) = 3 total untrusted gateway findings
    assert len(untrusted_findings) == 3

    # Primary finding for relay1 has occurrence_count = 2 and full score
    relay1_primary = next(
        f
        for f in untrusted_findings
        if f.observable_id == "gateway:untrusted-relay1.net" and f.score_impact > 0.0
    )
    assert relay1_primary.occurrence_count == 2
    assert relay1_primary.score_impact == 3.0

    # Duplicate finding for relay1 has score_impact = 0.0
    relay1_dup = next(
        f
        for f in untrusted_findings
        if f.observable_id == "gateway:untrusted-relay1.net" and f.score_impact == 0.0
    )
    assert "duplicate" in (relay1_dup.correlation_key or "")

    # Distinct finding for relay2 is independent and retains full score
    relay2_finding = next(
        f for f in untrusted_findings if f.observable_id == "gateway:untrusted-relay2.org"
    )
    assert relay2_finding.score_impact == 3.0
    assert relay2_finding.occurrence_count == 1

    # 3. Supporting evidence reconciliation
    supp_ev = summary.supporting_evidence
    # In supporting evidence, duplicate relay1 is collapsed into 1 entry with occurrence_count = 2
    relay1_supp = next(
        item for item in supp_ev if item.get("observable") == "gateway:untrusted-relay1.net"
    )
    assert relay1_supp["occurrence_count"] == 2
    assert relay1_supp["severity"] == "LOW"

    relay2_supp = next(
        item for item in supp_ev if item.get("observable") == "gateway:untrusted-relay2.org"
    )
    assert relay2_supp["occurrence_count"] == 1


def test_exact_occurrence_semantics_and_byte_provenance_contract():
    """
    Closure Audit Section 2 & Section 3:
    - Test repeated indicator across plain text, HTML links, HTML images and different MIME parts.
    - Assert exact occurrence counts and exact source locations.
    - Preserve independent indicators.
    - Verify duplicate observations do not add duplicate risk.
    - Document and verify byte provenance contract across uploaded_eml, pasted_rfc5322, direct_api.
    """
    # Indicator 1: repeated link across plain text, HTML link, HTML image
    # Indicator 2: independent link in HTML
    raw_email_multi_part = (
        b'From: "Billing Security" <billing@auth-verify.invalid>\r\n'
        b"To: <user@victim.example>\r\n"
        b"Subject: Overdue Invoice and Account Action Required\r\n"
        b"Date: Tue, 10 Nov 2026 12:00:00 +0000\r\n"
        b"Message-ID: <occ-test-01@auth-verify.invalid>\r\n"
        b'Content-Type: multipart/alternative; boundary="boundary-occ-123"\r\n'
        b"\r\n"
        b"--boundary-occ-123\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Review invoice: https://micros0ft-login.invalid/action/invoice\r\n"
        b"\r\n"
        b"--boundary-occ-123\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>\r\n"
        b'<a href="https://micros0ft-login.invalid/action/invoice">View Invoice</a>\r\n'
        b'<img src="https://micros0ft-login.invalid/action/invoice" alt="badge">\r\n'
        b'<a href="http://198.51.100.22:8088/payload">Direct IP Download</a>\r\n'
        b"</body></html>\r\n"
        b"--boundary-occ-123--\r\n"
    )

    engine = PhishLensEngine(offline_mode=True)

    # Ingestion 1: Uploaded EML bytes
    report_uploaded = engine.analyze(raw_email_multi_part, save=False, source_type="uploaded_eml")
    d_up = report_uploaded.to_dict()
    assert d_up["metadata"]["source_type"] == "uploaded_eml"
    assert d_up["metadata"]["byte_provenance"] == "original_wire_bytes"
    assert d_up["metadata"]["encoding_basis"] == "raw_binary"
    assert d_up["metadata"]["hash_basis"] == "sha256_over_raw_bytes"
    assert report_uploaded.email.sha256 == hashlib.sha256(raw_email_multi_part).hexdigest()

    # Ingestion 2: Pasted RFC 5322 text
    text_input = raw_email_multi_part.decode("utf-8")
    report_pasted = engine.analyze(text_input, save=False, source_type="pasted_rfc5322")
    d_paste = report_pasted.to_dict()
    assert d_paste["metadata"]["source_type"] == "pasted_rfc5322"
    assert d_paste["metadata"]["byte_provenance"] == "reconstructed_utf8_text_bytes"
    assert d_paste["metadata"]["encoding_basis"] == "utf-8"
    assert d_paste["metadata"]["hash_basis"] == "sha256_over_raw_bytes"

    # Ingestion 3: Direct API
    report_api = engine.analyze(raw_email_multi_part, save=False, source_type="direct_api")
    d_api = report_api.to_dict()
    assert d_api["metadata"]["source_type"] == "direct_api"
    assert d_api["metadata"]["byte_provenance"] == "reconstructed_utf8_text_bytes"

    # 4. Assert exact occurrence counts and source locations on repeated indicator
    # Extracted URLs for micros0ft-login.invalid must be 3 observations
    billing_urls = [
        u
        for u in report_uploaded.url_report.extracted_urls
        if "micros0ft-login.invalid" in u.raw_url
    ]
    assert len(billing_urls) == 3
    billing_locations = {u.source_location for u in billing_urls}
    assert "plain_text" in billing_locations
    assert "html_anchor_href" in billing_locations
    assert "html_img_src" in billing_locations

    # Extracted URL for 198.51.100.22 must be 1 observation
    ip_urls = [u for u in report_uploaded.url_report.extracted_urls if "198.51.100.22" in u.raw_url]
    assert len(ip_urls) == 1
    assert ip_urls[0].source_location == "html_anchor_href"

    # Correlated findings:
    # Primary finding on micros0ft-login.invalid has occurrence_count == 3
    # Duplicate occurrences do not add duplicate risk (score_impact == 0.0)
    primary_finding = next(
        f
        for f in report_uploaded.findings
        if f.observable_id == "domain:micros0ft-login.invalid" and f.score_impact > 0.0
    )
    assert primary_finding.occurrence_count == 3
    dup_findings = [
        f
        for f in report_uploaded.findings
        if f.observable_id == "domain:micros0ft-login.invalid" and f.score_impact == 0.0
    ]
    assert len(dup_findings) == 2
    for df in dup_findings:
        assert "duplicate" in (df.correlation_key or "")

    # Independent indicator 198.51.100.22 is preserved with independent weight
    ip_finding = next(f for f in report_uploaded.findings if f.finding_id == "URL-IP-001")
    assert ip_finding.score_impact > 0.0
    assert "duplicate" not in (ip_finding.correlation_key or "")
