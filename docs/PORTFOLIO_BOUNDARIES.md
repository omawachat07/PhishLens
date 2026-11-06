# PhishLens Portfolio Boundaries

## Product ownership

PhishLens owns email-artifact analysis and email-specific detection engineering.

It is responsible for:
- RFC 5322 and MIME message ingestion.
- Sender identity, Reply-To and Return-Path comparisons.
- SPF, DKIM, DMARC and ARC evaluation.
- Email Received-header transit analysis.
- Static URL extraction and inspection within an email.
- Safe attachment metadata triage.
- Explainable email risk assessment.
- Email detection-rule testing and regression evaluation.
- Email-specific response guidance and handoff exports.

## Explicit non-goals

| Capability | Portfolio owner |
|---|---|
| Windows endpoint telemetry, host detections and SOC alert queue | TraceProof |
| General evidence vault, chain of custody and forensic reconstruction | CaseTrace |
| Terraform posture and AWS CloudTrail security analysis | CloudSentry |
| Deep PE/ELF/Mach-O analysis and reverse engineering | BinaryScope |
| General IOC graph, OSINT source management, lifecycle and STIX | IntelGraph |
| Authorized web application assessment | BountyPilot |
| LLM application security testing and red teaming | ModelGuard |
| Android APK static security assessment | DroidSleuth |

A similar technical primitive may appear in more than one project only when its input, purpose and output are specific to that project's domain. For example, PhishLens may calculate an attachment SHA-256 to preserve an email attachment reference; it does not become a binary reverse-engineering tool.

## Interoperability

PhishLens remains independently installable and usable. It may export:
- Email-derived normalized indicators for optional IntelGraph ingestion.
- Attachment metadata and hashes for optional BinaryScope analysis.
- A concise email investigation handoff for an organization's separate incident workflow.

Exports are documented data contracts. They do not create shared databases, import-time dependencies or automatic cross-project actions.

## Safety boundary

PhishLens does not automatically fetch embedded URLs, follow redirects, detonate attachments, mutate mailboxes or perform general incident orchestration. External reputation checks remain explicit-consent operations restricted to approved public observables.
