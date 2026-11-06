"""
Email Detection Engineering Lab Test Runner & Evaluation Engine (Milestone M3).

Executes rule replay and evaluation across:
1. Synthetic Regression Corpus (tests/fixtures/validation_corpus/, N=20).
2. Independent Held-Out Evaluation Corpus (data/independent_validation/, N=50).

Generates defensible, empirical metrics reporting real sample denominators:
- Confusion Matrix (TP, TN, FP, FN, Inconclusive)
- Precision, Recall, F1, Specificity, FPR, Decision Coverage
- Per-rule and per-attack-family trigger distributions
- False positive and false negative investigation dossiers
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.detection_lab.catalog import get_default_rule_catalog
from phishlens.detection_lab.models import (
    ConfusionMatrix,
    DatasetSampleRecord,
    DetectionRule,
    LabEvaluationResult,
    RuleEvaluationStats,
    RuleLifecycleStatus,
)
from phishlens.storage.database import InvestigationDatabase

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
SYNTHETIC_DIR = PROJECT_ROOT / "tests" / "fixtures" / "validation_corpus"
SYNTHETIC_MANIFEST = SYNTHETIC_DIR / "manifest.json"

INDEPENDENT_DIR = PROJECT_ROOT / "data" / "independent_validation"
INDEPENDENT_MANIFEST = INDEPENDENT_DIR / "independent_manifest.json"
INDEPENDENT_SAMPLES_DIR = INDEPENDENT_DIR / "samples"


class DetectionLabRunner:
    """
    Automated replay runner for email detection engineering and regression testing.
    """

    def __init__(self, engine: Optional[PhishLensEngine] = None):
        if engine:
            self.engine = engine
        else:
            mem_db = InvestigationDatabase(":memory:")
            self.engine = PhishLensEngine(database=mem_db, offline_mode=True)

        self.rules: List[DetectionRule] = get_default_rule_catalog()

    def get_dataset_samples(
        self, dataset_type: str = "synthetic_regression"
    ) -> List[DatasetSampleRecord]:
        """Load manifest samples for the specified dataset."""
        samples: List[DatasetSampleRecord] = []

        if dataset_type == "synthetic_regression" and SYNTHETIC_MANIFEST.exists():
            with open(SYNTHETIC_MANIFEST, "r", encoding="utf-8") as f:
                raw_list = json.load(f)
            for item in raw_list:
                file_p = SYNTHETIC_DIR / item.get("file", "")
                samples.append(
                    DatasetSampleRecord(
                        sample_id=item.get("sample_id", ""),
                        filename=item.get("file", ""),
                        category=item.get("category", ""),
                        ground_truth=item.get("ground_truth", "UNKNOWN").upper(),
                        description=item.get("description", ""),
                        provenance=item.get("provenance", "Synthetic test sample"),
                        limitations=item.get("limitations", "Static test fixture"),
                        dataset_type="synthetic_regression",
                        file_path=str(file_p) if file_p.exists() else None,
                    )
                )

        elif dataset_type == "independent_evaluation" and INDEPENDENT_MANIFEST.exists():
            with open(INDEPENDENT_MANIFEST, "r", encoding="utf-8") as f:
                raw_list = json.load(f)
            for item in raw_list:
                fname = item.get(
                    "file_name", item.get("filename", item.get("sample_id", "") + ".eml")
                )
                file_p = INDEPENDENT_SAMPLES_DIR / fname
                samples.append(
                    DatasetSampleRecord(
                        sample_id=item.get("sample_id", ""),
                        filename=fname,
                        category=item.get("category", "Real-World Sample"),
                        ground_truth=item.get("ground_truth", "UNKNOWN").upper(),
                        description=item.get("description", "Apache SpamAssassin authentic sample"),
                        provenance=item.get("provenance", "Apache SpamAssassin Public Corpus"),
                        limitations=item.get("limitations", "Historical real-world email artifact"),
                        dataset_type="independent_evaluation",
                        file_path=str(file_p) if file_p.exists() else None,
                    )
                )

        return samples

    def run_evaluation(
        self,
        dataset_type: str = "synthetic_regression",
        rule_filter_status: Optional[RuleLifecycleStatus] = None,
        max_samples: Optional[int] = None,
    ) -> LabEvaluationResult:
        """
        Execute full detection rule replay across dataset and calculate empirical metrics.
        """
        active_rules = self.rules
        if rule_filter_status:
            active_rules = [r for r in self.rules if r.status == rule_filter_status]

        samples = self.get_dataset_samples(dataset_type)
        if max_samples and max_samples < len(samples):
            samples = samples[:max_samples]

        cm = ConfusionMatrix()
        sample_results: List[Dict[str, Any]] = []
        false_positives: List[Dict[str, Any]] = []
        false_negatives: List[Dict[str, Any]] = []
        inconclusive_cases: List[Dict[str, Any]] = []

        # Rule evaluation tracker: {rule_id: {'phish': count, 'benign': count}}
        rule_triggers: Dict[str, Dict[str, int]] = {
            r.rule_id: {"phish": 0, "benign": 0} for r in active_rules
        }

        # Family evaluation tracker
        family_stats: Dict[str, Dict[str, int]] = {}

        phish_total = sum(1 for s in samples if s.ground_truth == "PHISHING")
        benign_total = sum(1 for s in samples if s.ground_truth == "BENIGN")

        for sample in samples:
            if not sample.file_path or not Path(sample.file_path).exists():
                continue

            try:
                with open(sample.file_path, "rb") as f:
                    raw_bytes = f.read()
                raw_text = raw_bytes.decode("utf-8", errors="replace")
            except Exception:  # noqa: S112
                continue

            # Run engine analysis
            report = self.engine.analyze(raw_text)
            verdict = report.summary.verdict
            score = report.summary.risk_score
            findings = report.findings

            is_phish_ground_truth = sample.ground_truth == "PHISHING"

            # Check matching rules in our catalog
            matched_rules = self._match_catalog_rules(findings, active_rules)

            for r_id in matched_rules:
                if r_id in rule_triggers:
                    if is_phish_ground_truth:
                        rule_triggers[r_id]["phish"] += 1
                    else:
                        rule_triggers[r_id]["benign"] += 1

            # Update family stats
            for r in active_rules:
                if r.rule_id in matched_rules:
                    fam_name = r.attack_family.value
                    if fam_name not in family_stats:
                        family_stats[fam_name] = {"triggers_phish": 0, "triggers_benign": 0}
                    if is_phish_ground_truth:
                        family_stats[fam_name]["triggers_phish"] += 1
                    else:
                        family_stats[fam_name]["triggers_benign"] += 1

            result_entry = {
                "sample_id": sample.sample_id,
                "filename": sample.filename,
                "ground_truth": sample.ground_truth,
                "category": sample.category,
                "verdict": verdict.value if hasattr(verdict, "value") else str(verdict),
                "risk_score": score,
                "findings_count": len(findings),
                "matched_rules": matched_rules,
                "evidence_sufficiency": report.summary.evidence_sufficiency.value
                if hasattr(report.summary.evidence_sufficiency, "value")
                else str(report.summary.evidence_sufficiency),
                "justification": report.summary.justification,
            }
            sample_results.append(result_entry)

            # Confusion Matrix Classification
            v_val = verdict.value if hasattr(verdict, "value") else str(verdict)
            if v_val in ("LIKELY_PHISHING", "SUSPICIOUS"):
                if is_phish_ground_truth:
                    cm.true_positives += 1
                else:
                    cm.false_positives += 1
                    false_positives.append(
                        {
                            **result_entry,
                            "root_cause": (
                                "Benign email triggered high/medium rules "
                                "without verified authentication."
                            ),
                        }
                    )
            elif v_val == "LIKELY_LEGITIMATE":
                if not is_phish_ground_truth:
                    cm.true_negatives += 1
                else:
                    cm.false_negatives += 1
                    false_negatives.append(
                        {
                            **result_entry,
                            "root_cause": (
                                "Phishing email avoided detection rules or had unflagged payload."
                            ),
                        }
                    )
            else:  # INCONCLUSIVE
                if is_phish_ground_truth:
                    cm.inconclusive_phish += 1
                else:
                    cm.inconclusive_benign += 1
                inconclusive_cases.append(
                    {
                        **result_entry,
                        "inconclusive_reason": (
                            "Conservative forensic safety: positive authentication "
                            "or connecting IP absent in offline mode."
                        ),
                    }
                )

        # Calculate Honest Performance Metrics
        decided_count = cm.decided_samples
        precision = (
            round(cm.true_positives / (cm.true_positives + cm.false_positives), 4)
            if (cm.true_positives + cm.false_positives) > 0
            else 0.0
        )
        recall = round(cm.true_positives / phish_total, 4) if phish_total > 0 else 0.0
        f1_score = (
            round(2 * (precision * recall) / (precision + recall), 4)
            if (precision + recall) > 0
            else 0.0
        )
        specificity = round(cm.true_negatives / benign_total, 4) if benign_total > 0 else 0.0
        fpr = round(cm.false_positives / benign_total, 4) if benign_total > 0 else 0.0
        coverage = round(decided_count / len(samples), 4) if len(samples) > 0 else 0.0

        n_s = len(samples)
        if dataset_type == "synthetic_regression":
            dataset_label = (
                f"Synthetic Regression Corpus (N={n_s}: {phish_total} Phish, {benign_total} Benign)"
            )
        else:
            dataset_label = (
                f"Independent Held-Out Corpus (N={n_s}: {phish_total} Phish, {benign_total} Benign)"
            )

        disclosure = (
            f"Evaluated on {len(samples)} total samples. "
            f"Decided: {decided_count}/{len(samples)} ({coverage * 100:.1f}% coverage). "
            f"Inconclusive: {cm.inconclusive_phish + cm.inconclusive_benign}/{len(samples)} "
            f"(Conservative offline containment prevents false safety claims)."
        )

        # Build Per-Rule Evaluation Stats
        per_rule_stats: List[RuleEvaluationStats] = []
        for r in active_rules:
            t_phish = rule_triggers[r.rule_id]["phish"]
            t_benign = rule_triggers[r.rule_id]["benign"]
            r_rate_p = round(t_phish / phish_total, 3) if phish_total > 0 else 0.0
            r_rate_b = round(t_benign / benign_total, 3) if benign_total > 0 else 0.0

            per_rule_stats.append(
                RuleEvaluationStats(
                    rule_id=r.rule_id,
                    rule_name=r.name,
                    attack_family=r.attack_family.value,
                    status=r.status.value,
                    triggers_on_phish=t_phish,
                    triggers_on_benign=t_benign,
                    total_evaluated=len(samples),
                    trigger_rate_phish=r_rate_p,
                    trigger_rate_benign=r_rate_b,
                )
            )

        return LabEvaluationResult(
            dataset_name=dataset_label,
            dataset_type=dataset_type,
            total_samples=len(samples),
            phishing_samples=phish_total,
            benign_samples=benign_total,
            confusion_matrix=cm,
            precision=precision,
            recall=recall,
            f1_score=f1_score,
            specificity=specificity,
            false_positive_rate=fpr,
            decision_coverage=coverage,
            sample_size_disclosure=disclosure,
            per_rule_stats=per_rule_stats,
            per_family_stats=family_stats,
            false_positives=false_positives,
            false_negatives=false_negatives,
            inconclusive_cases=inconclusive_cases,
            sample_results=sample_results,
        )

    def _match_catalog_rules(self, findings: Any, active_rules: List[DetectionRule]) -> List[str]:
        """Map triggered engine findings to matching DetectionLab rule IDs."""
        matched: List[str] = []
        finding_id_set = {
            f.finding_id
            if hasattr(f, "finding_id")
            else (f.get("finding_id", "") if isinstance(f, dict) else "")
            for f in findings
        }

        # Subsystem finding ID to Lab Rule mapping dictionary
        rule_map = {
            # Display name
            "HDR-SPOOF-001": "PL-R-101",
            "HDR-SPOOF-002": "PL-R-101",
            "HDR-BRAND-001": "PL-R-102",
            # Reply-to / return-path
            "HDR-ALIGN-001": "PL-R-201",
            "HDR-ALIGN-002": "PL-R-301",
            # Auth
            "AUTH-DMARC-002": "PL-R-401",
            "AUTH-DMARC-FAIL": "PL-R-401",
            "AUTH-SPF-002": "PL-R-402",
            "AUTH-SPF-FAIL": "PL-R-402",
            "AUTH-DKIM-003": "PL-R-403",
            "AUTH-DKIM-FAIL": "PL-R-403",
            # Lookalikes
            "URL-LOOKALIKE-001": "PL-R-501",
            "URL-LOOKALIKE-002": "PL-R-502",
            "URL-LOOKALIKE-003": "PL-R-503",
            "URL-LOOKALIKE-004": "PL-R-501",
            # Anchors & Links
            "URL-MISMATCH-001": "PL-R-601",
            "URL-IP-001": "PL-R-701",
            "URL-PORT-001": "PL-R-701",
            # Attachments
            "ATT-EXT-001": "PL-R-801",
            "ATT-EXT-002": "PL-R-801",
            "ATT-MACRO-001": "PL-R-802",
            "ATT-TRAVERSAL-001": "PL-R-803",
            # Routing
            "HDR-ROUTE-001": "PL-R-901",
            "HDR-ROUTE-002": "PL-R-902",
        }

        for fid in finding_id_set:
            if fid in rule_map:
                r_id = rule_map[fid]
                if any(r.rule_id == r_id for r in active_rules) and r_id not in matched:
                    matched.append(r_id)

        return matched
