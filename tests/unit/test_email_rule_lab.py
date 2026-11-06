"""Regression tests for the email-only detection engineering lab."""

from phishlens.detectors.email_rule_lab import (
    EmailDetectionEngine,
    EmailSignalContext,
    evaluate_scenarios,
    load_builtin_scenarios,
)


def test_rule_engine_explains_reply_to_domain_mismatch():
    result = EmailDetectionEngine().evaluate(
        EmailSignalContext(from_domain="sender.example", reply_to_domain="reply.example")
    )
    assert [match.rule_id for match in result.matches] == ["PL-EMAIL-001"]
    assert result.risk_points == 25
    assert result.decision == "NO_STRONG_RULE_MATCH"


def test_absent_dmarc_is_not_a_failure():
    result = EmailDetectionEngine().evaluate(EmailSignalContext(dmarc_status="none"))
    assert "PL-EMAIL-003" not in [match.rule_id for match in result.matches]


def test_credential_language_without_link_is_not_enough():
    result = EmailDetectionEngine().evaluate(
        EmailSignalContext(has_credential_language=True, has_embedded_link=False)
    )
    assert result.matches == []
    assert result.risk_points == 0


def test_synthetic_dataset_metrics_have_real_denominators():
    metrics, rows = evaluate_scenarios(load_builtin_scenarios())
    assert metrics.sample_count == 10
    assert metrics.tp == 4
    assert metrics.tn == 5
    assert metrics.fp == 0
    assert metrics.fn == 1
    assert metrics.precision == 1.0
    assert metrics.recall == 0.8
    assert metrics.specificity == 1.0
    assert metrics.false_positive_rate == 0.0
    assert len(rows) == metrics.sample_count


def test_detection_rule_catalog_is_email_specific_and_versioned():
    engine = EmailDetectionEngine()
    assert engine.rules
    assert all(rule.rule_id.startswith("PL-EMAIL-") for rule in engine.rules)
    assert all(rule.version for rule in engine.rules)
    assert all(rule.status in {"DRAFT", "TESTING", "ACTIVE", "DISABLED"} for rule in engine.rules)
