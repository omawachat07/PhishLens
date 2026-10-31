import json
import os
from phishlens.core.orchestrator import PhishLensEngine

corpus_dir = os.path.dirname(__file__)
manifest_file = os.path.join(corpus_dir, "manifest.json")

with open(manifest_file, "r", encoding="utf-8") as f:
    manifest = json.load(f)

engine = PhishLensEngine(offline_mode=True)

results = []

print("=" * 80)
print(
    f"{'ID':<10} | {'Ground Truth':<10} | {'Verdict':<18} | {'Score':<6} | {'Findings':<8} | {'Category'}"
)
print("-" * 80)

for item in manifest:
    sample_id = item["sample_id"]
    filepath = os.path.join(corpus_dir, item["file"])
    with open(filepath, "rb") as f:
        raw_bytes = f.read()

    report = engine.analyze(raw_bytes, save=False)
    verdict_str = report.summary.verdict.value
    score = report.summary.risk_score
    findings_count = len(report.findings)

    finding_summaries = [f"{f.finding_id} ({f.severity.value})" for f in report.findings]

    res = {
        "sample_id": sample_id,
        "ground_truth": item["ground_truth"],
        "verdict": verdict_str,
        "risk_score": score,
        "confidence": report.summary.confidence.value,
        "findings_count": findings_count,
        "findings": finding_summaries,
        "category": item["category"],
    }
    results.append(res)
    print(
        f"{sample_id:<10} | {item['ground_truth']:<10} | {verdict_str:<18} | {score:<6.1f} | {findings_count:<8} | {item['category']}"
    )

print("=" * 80)

# Save evaluation results
out_file = os.path.join(corpus_dir, "evaluation_results.json")
with open(out_file, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2)

print(f"Results saved to {out_file}")
