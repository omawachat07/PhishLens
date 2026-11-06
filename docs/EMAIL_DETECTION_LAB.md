# Email Detection Engineering Lab

## Purpose

The Email Detection Engineering Lab is PhishLens's signature differentiator. It makes email detection logic inspectable and testable rather than presenting an opaque phishing score.

It is intentionally email-only and does not replace the Windows event detection engine in TraceProof.

## Initial rule catalog

| Rule ID | Rule | Severity | Points |
|---|---|---:|---:|
| PL-EMAIL-001 | Sender and Reply-To domain mismatch | HIGH | 25 |
| PL-EMAIL-002 | Displayed link and destination mismatch | HIGH | 30 |
| PL-EMAIL-003 | DMARC authentication failure | MEDIUM | 15 |
| PL-EMAIL-004 | Double-extension attachment name | HIGH | 25 |
| PL-EMAIL-005 | Credential language combined with an embedded link | MEDIUM | 15 |

Rule points are a transparent triage aid, not a probability or accuracy estimate. One weak rule does not independently establish phishing.

## Decision behavior

The lab labels a replay as PHISHING when matched rule points reach 35; otherwise it labels it BENIGN for the purpose of the confusion-matrix exercise. This threshold is an experimental baseline and must not override the primary PhishLens verdict.

The engine returns every matched rule, its evidence explanation, severity and contribution. The catalog records a semantic version and ACTIVE status for each initial rule.

## Synthetic regression dataset

The built-in corpus contains ten synthetic signal scenarios with reserved `.example` domains. It is deliberately small and is only a deterministic regression fixture, not real-world validation.

The corpus includes:
- Deceptive link and credential lure.
- Reply-To divergence with DMARC failure.
- Authentication failure and suspicious attachment naming.
- A multi-signal credential/attachment scenario.
- A low-signal labelled phishing sample that the initial rule set misses.
- Ordinary internal and newsletter messages.
- A forwarded message with no DMARC result.
- An ordinary invoice notification.
- A benign identity-provider reminder.

The initial rule replay is expected to produce 4 TP, 5 TN, 0 FP and 1 FN across ten scenarios. This corresponds to 100% precision (4/4), 80% recall (4/5), 100% specificity (5/5), 0% false-positive rate (0/5) and 100% dataset decision coverage (10/10). The denominators are essential: this dataset is too small and synthetic to support claims about real-world accuracy.

## Extension requirements

Before activating a new or modified rule:
1. Add positive and negative fixtures.
2. Document the input signal and rationale.
3. Record known false-positive conditions.
4. Replay the complete regression corpus.
5. Compare confusion-matrix metrics with the previous rule revision.
6. Retain a regression test for every discovered false positive or false negative.

Unknown, unavailable and absent authentication evidence must remain distinct states. In particular, DMARC `none` or `UNKNOWN` is not a DMARC failure.
