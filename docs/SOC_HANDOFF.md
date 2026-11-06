# SOC Incident Response Handoff Specification

**Document Version:** 1.0.0  
**Source Project:** PhishLens (`phishlens.exports.soc_handoff`)  
**Status:** Approved Standard (Milestone M4)

---

## 1. Operational Overview

When an email investigation is completed, Tier 1 and Tier 2 SOC analysts require a comprehensive, structured handoff package for:
1. SIEM and Ticketing ingestion (Jira, ServiceNow Security Incident Response, TheHive).
2. Incident triage and threat hunting across mail server logs.
3. Decisive containment actions with human authorization.

PhishLens provides `export_soc_handoff(report)` to export this structured package.

---

## 2. Package Structure

The package contains:
- `email_metadata`: RFC 5322 metadata, Subject, Sender, Recipients, Message-ID, SHA-256.
- `verdict_and_assessment`: Final verdict (`LIKELY_PHISHING`, `SUSPICIOUS`, `INCONCLUSIVE`, `LIKELY_LEGITIMATE`), risk score (0-100), confidence, evidence sufficiency, forensic rationale.
- `detection_engineering`: Triggered detection rules, notable findings with score impacts, corroborating signals, contradictory evidence.
- `indicators_of_compromise`: Normalized domains, IPs, URLs, and attachment hashes ready for blocklist deployment.
- `attachments_triage`: Filename, SHA-256, detected type, size.
- `analyst_response_guidance`: Actionable defensive checklist for response containment.
- `evidence_limitations`: Missing evidence and confidence boundaries.

---

## 3. Human Confirmation Policy

PhishLens enforces the defensive security invariant:
> **Automated SOAR remediation without human confirmation is strictly forbidden.**

Mailbox quarantine, account password resets, and domain blacklisting recommendations require explicit analyst sign-off.
