# PhishLens — Milestone Implementation Plan & Roadmap

**Document Version:** 1.0.0  
**Status:** Approved for Milestone M0  
**Project:** PhishLens (Project 03)  
**Classification:** Defensive Cybersecurity Tooling  

---

## 1. Roadmap Overview

PhishLens is developed iteratively across 11 structured milestones (M0 through M10). Each milestone maintains strict scope boundaries: no future milestone components are implemented before the preceding milestone is fully developed, tested, and accepted.

```mermaid
flowchart LR
    M0["M0: Architecture & Foundation\n(COMPLETED)"] --> M1["M1: Safe Ingestion & Parser"]
    M1 --> M2["M2: Hop Reconstruction"]
    M2 --> M3["M3: Authentication Engine"]
    M3 --> M4["M4: Impersonation Engine"]
    M4 --> M5["M5: Safe URL Analysis"]
    M5 --> M6["M6: Attachment Inspection"]
    M6 --> M7["M7: Enrichment Gateway"]
    M7 --> M8["M8: Scoring & Case Store"]
    M8 --> M9["M9: SOC Hacker UI"]
    M9 --> M10["M10: Release & Hardening"]
```

---

## 2. Milestone Breakdown

---

### Milestone M0: Project Foundation & Architecture (CURRENT)
- **Goal**: Establish the repository, verify environment, define threat models, document architecture, define safety boundaries, and create verification scaffolds.
- **Scope**:
  - Verify Python 3.11+ environment and Git setup.
  - Establish clean folder hierarchy (`src/phishlens`, `config`, `docs`, `tests`).
  - Draft all 9 specification and architecture documents.
  - Create packaging templates (`pyproject.toml`, `requirements.txt`).
  - Setup CI configuration (`.github/workflows/ci.yml`).
  - Baseline pytest verification test (`test_foundation.py`).
- **Exit Criteria**:
  - Repository initialized with git.
  - All 9 documents present and approved.
  - Baseline test passes cleanly.
  - ZERO email parsing, authentication, detection, or UI code implemented.
- **Status**: **COMPLETED**.

---

### Milestone M1: Raw Email Ingestion & Safe Header Parsing
- **Goal**: Ingest raw `.eml` and `.msg` files safely, preserving duplicate headers and raw bytes while enforcing strict resource limits.
- **Deliverables**:
  - `phishlens.parsers.eml_parser`: Safe ingestion using Python `email` module.
  - `phishlens.parsers.limits`: Enforcer for max file size (25 MB), header limits (500 lines), and MIME part count (100 parts).
  - Synthetic test fixtures: `benign_standard.eml`, `nested_mime_bomb.eml`, `oversized.eml`.
  - Comprehensive unit tests: `tests/unit/test_parsers.py`.
- **Exit Criteria**:
  - Clean parsing of standard and multipart MIME messages.
  - Guaranteed error handling for corrupted encodings and bomb payloads without unhandled exceptions.

---

### Milestone M2: Routing-Hop Reconstruction & Header Forensics
- **Goal**: Parse all `Received` headers, compute chronological transit hops, calculate latency delays, and detect forged header injections.
- **Deliverables**:
  - `phishlens.parsers.hops`: Structured hop extractor and timeline builder.
  - Latency analyzer computing inter-hop delay $\Delta t$ and flagging negative delays ($\Delta t < -60\text{ s}$).
  - Trusted perimeter boundary identification.
  - Unit tests: `tests/unit/test_hops.py`.
- **Exit Criteria**:
  - Accurate extraction of client IP, server host, and timestamp across multi-hop delivery chains.
  - Flagging of chronological anomalies and forged headers.

---

### Milestone M3: Independent Email Authentication Engine
- **Goal**: Implement independent cryptographic and policy verification for SPF, DKIM, DMARC, and ARC, separating upstream claims from verified truth.
- **Deliverables**:
  - `phishlens.auth.spf`: RFC 7208 SPF record evaluator.
  - `phishlens.auth.dkim`: RFC 6376 DKIM signature and body hash verifier.
  - `phishlens.auth.dmarc`: RFC 7489 identifier alignment engine (relaxed and strict modes).
  - `phishlens.auth.arc`: RFC 8617 ARC chain validator.
  - Offline DNS mock framework for deterministic testing.
  - Unit tests: `tests/unit/test_auth_*.py`.
- **Exit Criteria**:
  - Reliable differentiation between upstream `Authentication-Results` and verified results.
  - Deterministic evaluation of pass, fail, softfail, and neutral states without fabricating evidence.

---

### Milestone M4: Lookalike Domain & Sender Impersonation Detection
- **Goal**: Detect domain spoofing, Punycode IDN homoglyphs, Levenshtein distance against target brands, and display name masquerading.
- **Deliverables**:
  - `phishlens.detectors.impersonation`: Domain extraction using Public Suffix List (PSL).
  - Homoglyph detector identifying mixed-script Cyrillic/Greek character sets.
  - Levenshtein/Damerau-Levenshtein distance calculator against target brands.
  - Display name extractor and VIP impersonation matcher.
  - Unit tests: `tests/unit/test_impersonation.py`.
- **Exit Criteria**:
  - Correct detection of Punycode IDN attacks and brand typosquatting.

---

### Milestone M5: Safe URL & Body Indicator Extraction
- **Goal**: Extract, defang, and statically analyze all hyperlinks from text and HTML bodies with zero detonation.
- **Deliverables**:
  - `phishlens.detectors.urls`: URL extractor and defanger (`hxxp://`, `[.]`).
  - Lexical analyzer for IP hosts, hex obfuscation, and credential embedding.
  - Open redirect parameter parser and shortener recognizer.
  - Unit tests: `tests/unit/test_urls.py`.
- **Exit Criteria**:
  - Zero automated network requests dispatched to extracted URLs.
  - 100% of URLs defanged in all data outputs.

---

### Milestone M6: Static Attachment Inspection & Hashing
- **Goal**: Fingerprint attachments, verify magic bytes against claimed extensions, detect double extensions and RTLO characters without execution.
- **Deliverables**:
  - `phishlens.detectors.attachments`: Static attachment analyzer.
  - Cryptographic hasher: MD5, SHA-1, SHA-256.
  - File signature / magic byte sniffer for PE, ZIP, PDF, Office formats.
  - Deception detector: Double extensions (`.pdf.exe`) and Unicode RTLO (`U+202E`).
  - Unit tests: `tests/unit/test_attachments.py`.
- **Exit Criteria**:
  - Immediate identification of disguised executables.
  - Zero attachment execution.

---

### Milestone M7: Consent-Controlled External Reputation Gateway
- **Goal**: Build an air-gapped safe threat intelligence gateway supporting optional VirusTotal and AbuseIPDB queries.
- **Deliverables**:
  - `phishlens.enrichment.gateway`: Consent gatekeeper and air-gapped switch.
  - Providers for VirusTotal (hash lookups only) and AbuseIPDB (public IP lookups only).
  - Strict payload upload blocker (hard error if raw bytes or bodies are passed).
  - Unit tests: `tests/unit/test_enrichment.py`.
- **Exit Criteria**:
  - Zero external calls without explicit analyst consent.
  - Inviolable prohibition of raw file or body uploads.

---

### Milestone M8: Explainable Scoring Engine, Case Store & Reporting
- **Goal**: Aggregate all detector findings into a normalized 0–100 threat score, persist cases in SQLite, and render evidence-linked reports.
- **Deliverables**:
  - `phishlens.core.scorer`: Weighted multi-factor scoring model mapped to MITRE ATT&CK.
  - `phishlens.storage.db`: SQLite database manager for cases, hops, and indicators.
  - `phishlens.reporting`: JSON and Markdown report generators.
  - Integration tests: `tests/integration/test_pipeline_*.py`.
- **Exit Criteria**:
  - Transparent evidence trail for every score increment.
  - Full CRUD lifecycle in SQLite database.

---

### Milestone M9: SOC-Aesthetic Hacker UI (Streamlit)
- **Goal**: Implement a specialized, professional SOC-grade visual interface with a dark cyber aesthetic.
- **Deliverables**:
  - Streamlit dashboard with near-black backgrounds, neon green and cyan accents, monospace fonts.
  - Interactive hop transit timeline graph.
  - Detailed investigation panels: Authentication verdicts, Lookalike flags, Defanged URLs, Attachment hashes.
  - Historical case lookup and JSON/Markdown export controls.
- **Exit Criteria**:
  - Responsive, restrained SOC interface with zero premature detonation triggers.

---

### Milestone M10: Packaging, End-to-End Verification & Portfolio Artifacts
- **Goal**: Perform comprehensive verification, security hardening, and portfolio documentation.
- **Deliverables**:
  - Complete synthetic end-to-end test suite execution.
  - CI verification on Python 3.11, 3.12, 3.13.
  - Automated release script and distribution packaging.
  - Portfolio walk-through documentation with sample sanitized incident cases.
- **Exit Criteria**:
  - $\ge 90\%$ test coverage across core engines.
  - Zero critical findings in static analysis and threat review.
