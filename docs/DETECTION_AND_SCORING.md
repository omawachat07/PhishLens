# Explainable Detection Engine, Assessment, and Reporting (Milestone M7)

## 1. Overview & Forensic Principles

Milestone M7 unifies observations across all forensic subsystems (Headers, Authentication, URLs, Attachments, and Reputation) into a normalized, evidence-grounded assessment model.

### Defensive Safety Rules
1. **Never Declare "SAFE"**: Defensive email analysis is probabilistic. PhishLens strictly outputs `LIKELY_LEGITIMATE`, `INCONCLUSIVE`, `SUSPICIOUS`, or `LIKELY_PHISHING`. An email cannot be declared unconditionally safe because zero-day vectors or dormant payloads cannot be proven absent.
2. **Explainable Deterministic Scoring**: Risk scores are bounded to $[0.0, 100.0]$ and provide categorical breakdowns:
   - Header Risk
   - Authentication Risk
   - URLs & Domains Risk
   - Attachments Risk
   - Reputation Risk
3. **Structured & Sanitized Outputs**: Reports are rendered to JSON, Markdown, and self-contained HTML with **zero active JavaScript** and dark SOC styling.

## 2. Verdict Determination Rules

| Composite Score | Conditions | Verdict | Description |
| :--- | :--- | :--- | :--- |
| **>= 65.0** | Or any `CRITICAL` finding with `HIGH` confidence | `LIKELY_PHISHING` | Elevated probability of malicious intent; automated isolation recommended. |
| **35.0 - 64.9** | Or $\ge 2$ `HIGH` severity findings | `SUSPICIOUS` | Significant anomalies; analyst verification recommended before release. |
| **15.0 - 34.9** | Or 1 `HIGH` severity finding | `INCONCLUSIVE` | Ambiguous indicators or conflicting evidence. |
| **< 15.0** | No `HIGH` or `CRITICAL` findings | `LIKELY_LEGITIMATE` | No significant threats identified under evaluated rules. |

## 3. Normalized Finding Schema (`UnifiedFinding`)

Every finding emitted by any subsystem conforms to `UnifiedFinding`:
- `finding_id`: Unique identifier (e.g., `ATT-RTLO-001`, `AUTH-DMARC-FAIL`, `URL-LOOK-001`)
- `category`: Subsystem domain (`HEADER`, `AUTHENTICATION`, `URL`, `DOMAIN`, `ATTACHMENT`, `REPUTATION`, `STRUCTURAL`)
- `severity`: Standard SOC severity (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
- `confidence`: Analytic confidence (`LOW`, `MEDIUM`, `HIGH`)
- `title`: Concise human-readable finding name
- `description`: Plain-language explanation of what was observed
- `limitations`: Explicit statement of analytical boundaries or blind spots
- `score_impact`: Bounded numerical contribution to composite risk score
- `evidence`: Structured key-value forensic facts grounding the finding
- `subsystem_source`: Milestone provenance identifier
