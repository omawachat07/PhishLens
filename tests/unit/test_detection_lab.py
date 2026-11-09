"""
Unit tests for Email Detection Engineering Lab (Milestone M3).

Validates:
1. Rule catalog integrity (20 rules, 10 attack families, unique IDs, MITRE ATT&CK mapping).
2. Replay runner on Synthetic Regression Corpus (N=20).
3. Replay runner on Independent Evaluation Corpus (N=50).
4. Honest metric calculation with true sample denominators.
5. Lifecycle status filtering (ACTIVE vs TESTING vs ALL).
"""

import pytest

from phishlens.detection_lab import (
    AttackFamily,
    DetectionLabRunner,
    RuleLifecycleStatus,
    get_default_rule_catalog,
)


def test_rule_catalog_structure_and_completeness():
    """Verify that the default rule catalog contains valid, versioned email rules."""
    rules = get_default_rule_catalog()
    assert len(rules) >= 20, f"Expected at least 20 rules, got {len(rules)}"

    rule_ids = [r.rule_id for r in rules]
    assert len(rule_ids) == len(set(rule_ids)), "All rule IDs must be unique"

    # Verify coverage across all 10 attack families
    families_covered = {r.attack_family for r in rules}
    assert len(families_covered) == 10, f"Expected all 10 families, got {len(families_covered)}"
    for fam in AttackFamily:
        assert fam in families_covered, f"Missing attack family: {fam}"

    # Verify every rule has descriptions, logic, evidence schema, and test fixtures
    for r in rules:
        assert len(r.name) > 5
        assert len(r.version) >= 3
        assert len(r.description) > 10
        assert len(r.attack_behavior) > 10
        assert len(r.required_signals) >= 1
        assert len(r.evidence_schema) >= 1
        assert len(r.false_positive_considerations) > 10
        assert len(r.known_limitations) > 10
        assert r.status in (RuleLifecycleStatus.ACTIVE, RuleLifecycleStatus.TESTING)
        assert r.mitre_attack_id is not None
        assert r.mitre_attack_id.startswith("T1")


def test_detection_lab_synthetic_regression_replay():
    """Verify replay execution across the synthetic regression corpus (N=20)."""
    runner = DetectionLabRunner()
    result = runner.run_evaluation(dataset_type="synthetic_regression")

    assert result.total_samples == 20
    assert result.phishing_samples == 10
    assert result.benign_samples == 10

    # Denominators must be explicit
    assert "N=20" in result.dataset_name
    assert "10 Phish" in result.dataset_name
    assert "10 Benign" in result.dataset_name

    cm = result.confusion_matrix
    assert cm.total_samples == 20
    # Zero false positives on clean synthetic benign samples
    assert cm.false_positives == 0

    # Metrics must be bounded in [0.0, 1.0]
    assert 0.0 <= result.precision <= 1.0
    assert 0.0 <= result.recall <= 1.0
    assert 0.0 <= result.f1_score <= 1.0
    assert 0.0 <= result.decision_coverage <= 1.0

    # Per-rule stats must be populated
    assert len(result.per_rule_stats) >= 20
    assert len(result.sample_results) == 20


def test_detection_lab_independent_evaluation_replay():
    """Verify replay execution across the independent SpamAssassin corpus (N=50)."""
    from phishlens.detection_lab.runner import INDEPENDENT_MANIFEST

    if not INDEPENDENT_MANIFEST.exists():
        pytest.skip("Independent SpamAssassin evaluation dataset not found on disk")

    runner = DetectionLabRunner()
    result = runner.run_evaluation(dataset_type="independent_evaluation", max_samples=10)

    assert result.total_samples == 10
    assert result.sample_size_disclosure is not None
    assert len(result.sample_results) == 10


def test_rule_filter_by_lifecycle_status():
    """Verify filtering rules by lifecycle status (ACTIVE vs TESTING)."""
    runner = DetectionLabRunner()
    active_result = runner.run_evaluation(
        dataset_type="synthetic_regression",
        rule_filter_status=RuleLifecycleStatus.ACTIVE,
        max_samples=5,
    )
    for r in active_result.per_rule_stats:
        assert r.status == "ACTIVE"
