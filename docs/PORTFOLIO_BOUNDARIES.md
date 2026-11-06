# PhishLens — Portfolio Boundaries & Responsibilities

**Document Version:** 1.0.0  
**Status:** Approved Architectural Standard (Milestone M0)  
**Project:** PhishLens — Email Threat Detection Engineering & Response Workbench  
**Career Focus:** Blue Team / Security Operations Engineer  

---

## 1. Executive Context & Nine-Project Portfolio Architecture

The portfolio comprises nine specialized, production-grade cybersecurity projects. Each project addresses a distinct operational discipline within enterprise security. To maintain technical depth, credibility, and avoid architectural sprawl, each repository maintains strict operational boundaries.

```mermaid
graph TD
    subgraph EmailOps ["Email Attack Surface (PhishLens)"]
        PL["PhishLens\nEmail Threat Detection Engineering & Response"]
    end

    subgraph EndpointForensics ["Host & Digital Forensics"]
        TP["TraceProof\nWindows Endpoint Telemetry & ATT&CK Detection"]
        CT["CaseTrace\nDigital Evidence Preservation & Chain of Custody"]
        BS["BinaryScope\nStatic Binary Inspection & Malware Reverse Engineering"]
        DS["DroidSleuth\nStatic Android APK Security Assessment"]
    end

    subgraph CloudAppSec ["Cloud, Web & AI Security"]
        CS["CloudSentry\nTerraform Posture & AWS CloudTrail Detection"]
        BP["BountyPilot\nAuthorized Web App Security Testing"]
        MG["ModelGuard\nLLM Application Security & AI Red Teaming"]
    end

    subgraph ThreatIntelligence ["Global Intelligence"]
        IG["IntelGraph\nThreat Intelligence Graph, Confidence & STIX 2.1"]
    end

    PL -.->|"Email Indicators (JSON)"| IG
    PL -.->|"Attachment Metadata & Hashes (JSON)"| BS
    PL -.->|"Raw Email Evidence & SHA-256"| CT
```

---

## 2. Definitive Project Responsibilities

| Project | Primary Domain | Core Responsibilities | What It Owns |
| :--- | :--- | :--- | :--- |
| **TraceProof** | Host Endpoint Security | Windows telemetry, Sysmon, Event Logs, host detection rules, endpoint alert triage. | Endpoint processes, registry, memory, host persistence. |
| **CaseTrace** | Digital Forensics & Integrity | Cryptographic evidence sealing, chain of custody, defensible forensic timeline. | Legal admissibility, raw image hashes, forensic vault. |
| **PhishLens** | **Email Threat Analysis & Detection** | **RFC email parsing, authentication (SPF/DKIM/DMARC/ARC), sender spoofing, link/attachment triage, detection engineering lab, analyst response.** | **Email messages (.eml/.msg), transit hops, email-specific detection rules, triage.** |
| **CloudSentry** | Cloud Posture & Detection | Terraform static security scanning, AWS CloudTrail telemetry analysis. | IAM policies, S3 postures, cloud control-plane anomalies. |
| **BinaryScope** | Malware Triage & Reverse Eng. | PE/ELF/Mach-O parsing, section entropy, imports/exports, disassembly, YARA rules. | Deep binary inspection, opcode analysis, executable triage. |
| **IntelGraph** | Threat Intelligence & Graph | OSINT aggregation, IOC confidence scoring, relationship graph, STIX 2.1 lifecycle. | IOC repository, threat actor mapping, indicator aging. |
| **BountyPilot** | Web Application Security | Dynamic web testing, HTTP request dissection, OWASP Top 10 vulnerabilities. | Web proxies, form exploits, API fuzzing. |
| **ModelGuard** | AI / LLM Security | Prompt injection, model jailbreaks, training data extraction, AI red teaming. | LLM pipelines, prompt security, inference auditing. |
| **DroidSleuth** | Mobile Application Security | Static Android APK analysis, manifest permissions, smali bytecode audit. | Mobile attack vectors, Android intents, APK signing. |

---

## 3. What PhishLens Strictly Owns

PhishLens focuses on the **inbound email threat attack surface**. Its scope encompasses:

1. **RFC 5322 & MIME Safe Parsing:**
   - Byte-level parsing of RFC 5322 headers, multipart boundaries, transfer encodings, and international charsets.
   - Preserves raw byte integrity and records duplicate header anomalies.

2. **Email Authentication Forensics:**
   - Independent verification and evaluation of **SPF** (RFC 7208), **DKIM** (RFC 6376), **DMARC** (RFC 9989), and **ARC** (RFC 8617).
   - Strict separation between *upstream reported headers* (`Authentication-Results`) and *locally verified evidence*.
   - Explicit evaluation states: `PASS`, `FAIL`, `NONE`, `NOT_EVALUATED`, `UNAVAILABLE`, `TEMPORARY_ERROR`, `UNKNOWN`.

3. **Sender Identity & Impersonation Forensics:**
   - Header alignment across RFC 5322 `From`, `Sender`, `Reply-To`, and RFC 5321 `Return-Path`.
   - Detection of display-name spoofing, freemail provider masquerading, and domain typosquatting / combosquatting.

4. **Email Transit-Hop Reconstruction:**
   - Chronological parsing of `Received` header chains.
   - Transit latency anomaly detection ($\Delta t < -60\text{ s}$ clock skews, extended routing delays).
   - Strict forensic acknowledgment that unsealed upstream hops can be fabricated by intermediate adversaries.

5. **Email-Derived URL & Indicator Analysis:**
   - Passive URL extraction from plain-text, HTML `href`, anchor display text, and MIME bodies.
   - URL defanging, lexical analysis, homoglyph detection (IDN Punycode), IP literal hosts, and anchor destination mismatches.
   - **Zero active detonation:** Never fetches remote URLs, resolves redirects, or opens landing pages.

6. **Safe Attachment Metadata Triage:**
   - In-memory inspection of declared vs magic-byte MIME types, SHA-256 hashing, double extensions, and macro indicators in OOXML containers.
   - **Zero execution:** Never unpacks nested archives beyond bounded resource ceilings or executes code.

7. **Email Detection Engineering Lab (Signature Differentiator):**
   - Versioned, email-specific detection rule catalog with structured metadata and MITRE ATT&CK mappings.
   - Replay test runner evaluating rules against labeled synthetic regression datasets.
   - Transparent performance metrics: Precision, Recall, F1, Specificity, FPR, and Decision Coverage with explicit sample denominators ($N$).

8. **SOC Response Recommendations:**
   - Concrete, defensive response guidance for Tier 1/Tier 2 analysts (quarantine suggestions, recipient blast-radius identification, out-of-band sender verification).

---

## 4. Prohibited Scope Expansions

To ensure PhishLens remains clean and credible, the following capabilities are **explicitly forbidden**:

* **NOT a General SIEM:** Does not ingest generic Syslog, Windows Event Logs, firewall logs, or network PCAPs.
* **NOT a Host Endpoint Agent:** Does not install sensor services, inspect running processes, or monitor endpoint registries (owned by **TraceProof**).
* **NOT a Digital Forensics Case Vault:** Does not manage legal evidence custody, physical disk images, or courtroom forensic reporting (owned by **CaseTrace**).
* **NOT a Threat Intelligence Graph:** Does not build global indicator relationships, calculate community reputation aging, or manage STIX 2.1 databases (owned by **IntelGraph**).
* **NOT an Active URL Scanner / Web Crawler:** Does not render web pages, execute client-side JavaScript, or follow multi-hop HTTP redirects.
* **NOT a Deep Binary Disassembler:** Does not decompile PE/ELF binaries, inspect machine opcodes, or run dynamic sandboxing (owned by **BinaryScope**).
* **NOT a Full SOAR Automation Platform:** Does not execute unconfirmed automated mailbox deletions or firewall reconfigurations without analyst authorization.

---

## 5. Interoperability & Integration Contracts

PhishLens interacts with sister portfolio projects strictly through **documented, machine-readable JSON exports** without shared database couplings or circular dependencies:

### 5.1 IntelGraph Handoff (`phishlens.exports.intelgraph`)
Exports extracted and normalized email observables:
```json
{
  "export_source": "PhishLens",
  "case_id": "PL-CASE-20261107-001",
  "target_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "timestamp": "2026-11-07T01:30:00Z",
  "observables": [
    {
      "type": "domain",
      "value": "micros0ft-verify.com",
      "context": "extracted_url_domain",
      "is_lookalike": true,
      "matched_brand": "microsoft"
    },
    {
      "type": "ipv4",
      "value": "198.51.100.24",
      "context": "connecting_gateway_ip",
      "classification": "public"
    }
  ]
}
```

### 5.2 BinaryScope Handoff (`phishlens.exports.binaryscope`)
Exports attachment metadata for deep static reverse engineering:
```json
{
  "export_source": "PhishLens",
  "case_id": "PL-CASE-20261107-001",
  "attachment": {
    "filename": "invoice_october.pdf.exe",
    "declared_mime": "application/pdf",
    "detected_mime": "application/x-dosexec",
    "size_bytes": 1048576,
    "sha256": "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
    "has_extension_mismatch": true,
    "has_double_extension": true,
    "handoff_recommendation": "Submit to BinaryScope for PE header disassembly and YARA triage."
  }
}
```

### 5.3 CaseTrace Handoff (`phishlens.exports.casetrace`)
Provides cryptographic preservation evidence:
```json
{
  "export_source": "PhishLens",
  "case_id": "PL-CASE-20261107-001",
  "raw_email_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "ingestion_timestamp": "2026-11-07T01:30:00Z",
  "provenance_chain": "Single MBOX/EML input parsed under offline containment",
  "hash_verification": "SHA-256 byte-match verified pre- and post-analysis"
}
```

---

## 6. Defensive Safety Invariants

Every subsystem within PhishLens enforces these defensive invariants:

1. **Offline-First Execution:** External lookups are strictly opt-in and require explicit user consent.
2. **Zero Detonation:** Never execute attachments, invoke system shells, or download remote URL assets.
3. **Deterministic Reproducibility:** The same input email under identical settings always yields the exact same finding IDs, scores, and verdict.
4. **Transparent Explainability:** Scores never obscure raw evidence; every risk point is mapped directly to a specific forensic indicator and rule.
5. **No Safe Claims:** PhishLens never renders a verdict of `SAFE`—the strongest benign classification is `LIKELY_LEGITIMATE`, and only when evidence completeness is formally verified.
