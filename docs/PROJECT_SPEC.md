# PhishLens — Project Specification

**Document Version:** 1.0.0  
**Status:** Approved for Milestone M0  
**Project:** PhishLens (Project 03)  
**Classification:** Defensive Cybersecurity Tooling  

---

## 1. System Overview

PhishLens is an enterprise-grade, defensive email investigation and phishing analysis engine. Its primary mission is to provide Tier 1/Tier 2 Security Operations Center (SOC) analysts and incident responders with rapid, transparent, and reproducible forensic assessments of suspicious email messages.

Unlike traditional email gateways that deliver opaque spam scores or automated security orchestrators that risk accidental payload detonation, PhishLens operates as a local-first, zero-detonation investigative workbench. Every finding is anchored directly to immutable RFC 5322 artifacts, cryptographic signatures, routing hops, or lexical features.

---

## 2. User Personas & Defensive Workflows

### 2.1 Personas
1. **SOC Tier 1 Analyst (Triage Specialist)**
   - *Need*: Quick ingest of suspicious reported emails, instant confirmation of SPF/DKIM/DMARC status, clear explanation of risk flags, and determination of false positives vs. true threats.
   - *Workflow*: Ingest EML $\rightarrow$ Review overall score $\rightarrow$ Inspect highlight flags $\rightarrow$ Close ticket or escalate.
2. **SOC Tier 2 / DFIR Investigator (Deep Dive Analyst)**
   - *Need*: Granular inspection of Received routing hops, timeline latency anomalies, suspicious X-headers, homoglyph domain analysis, and attachment hash extraction.
   - *Workflow*: Ingest EML $\rightarrow$ Audit hop traversal graph $\rightarrow$ Evaluate authentication alignment $\rightarrow$ Inspect defanged URLs & static attachment attributes $\rightarrow$ Generate case report.
3. **Cybersecurity Researcher / Portfolio Evaluator**
   - *Need*: Demonstration of robust RFC comprehension, safe software engineering patterns, defense-in-depth principles, and explainable AI/heuristics without black-box opacity.

---

## 3. Functional Requirements (FR)

### FR-01: Raw Email Ingestion & Safe Header Parsing
- **FR-01.1**: The system MUST ingest raw RFC 5322 `.eml` files and standard Microsoft Outlook `.msg` files.
- **FR-01.2**: Original raw bytes and all header occurrences (including duplicate headers such as multiple `Received`, `X-Forwarded-For`, or `Authentication-Results`) MUST be preserved without truncation or re-ordering.
- **FR-01.3**: Character encodings (UTF-8, Latin-1, Windows-1252, ISO-2022-JP, RFC 2047 encoded words) MUST be safely decoded without crashing or dropping malformed bytes.
- **FR-01.4**: MIME tree parsing MUST safely enumerate all sub-parts, recording Content-Type, Content-Disposition, Transfer-Encoding, filenames, and byte offsets.

### FR-02: Routing Hop Reconstruction & Header Forensic Analysis
- **FR-02.1**: The system MUST parse all `Received` headers in reverse chronological order (from final destination hop to originating client MTA).
- **FR-02.2**: Each hop MUST be unpacked into: Sending Host, Claimed IP, Actual TCP Peer IP (by-clause), Receiving MTA, Protocol (ESMTP, ESMTPS, etc.), TLS cipher suite (if present), and Timestamp.
- **FR-02.3**: The system MUST compute transit delays ($\Delta t$) between consecutive hops and flag anomalies (e.g., negative time shifts, prolonged delays exceeding 3600 seconds).
- **FR-02.4**: The system MUST distinguish trusted border hops from untrusted upstream client hops.
- **FR-02.5**: The system MUST flag forged or synthetic Received headers by cross-referencing IP subnet boundaries against PTR/DNS records.

### FR-03: Email Authentication Evaluation (SPF, DKIM, DMARC, ARC)
- **FR-03.1**: The system MUST extract and parse upstream `Authentication-Results` headers (RFC 8601), recording reported verdicts while maintaining separation from local verification.
- **FR-03.2**: The system MUST execute independent SPF validation (RFC 7208) comparing the connecting IP against the domain's published SPF TXT record (`v=spf1`).
- **FR-03.3**: The system MUST parse DKIM signatures (`DKIM-Signature` headers, RFC 6376), extract public keys from DNS, verify body hash integrity, and validate cryptographic signatures.
- **FR-03.4**: The system MUST evaluate DMARC alignment (RFC 7489) across SPF and DKIM domains relative to the RFC 5322 `From` header (strict and relaxed alignment modes).
- **FR-03.5**: The system MUST evaluate Authenticated Received Chain (ARC, RFC 8617) signatures when messages transit through intermediaries or mailing lists.
- **FR-03.6**: The system MUST NEVER fabricate authentication verdicts when DNS queries timeout or fail; such states MUST be explicitly reported as `DNS_TIMEOUT`, `SERVFAIL`, or `TEMPFAIL`.

### FR-04: Lookalike Domain & Impersonation Detection
- **FR-04.1**: The system MUST extract domains from `From`, `Reply-To`, `Return-Path`, `Sender`, and message body URLs using the Public Suffix List (PSL).
- **FR-04.2**: The system MUST detect Internationalized Domain Name (IDN) homoglyph attacks by converting Punycode (`xn--`) and identifying mixed-script character sets (e.g., Cyrillic 'а' replacing Latin 'a').
- **FR-04.3**: The system MUST compute Levenshtein and Damerau-Levenshtein distances between sender domains and a configurable dictionary of high-profile target brands (e.g., Microsoft, Google, PayPal, Internal Corporate Domains).
- **FR-04.4**: The system MUST flag Display Name Impersonation (e.g., Display Name "CEO Name <attacker@gmail.com>" targeting corporate identity).
- **FR-04.5**: The system MUST detect Mismatched Reply-To attacks where reply traffic is diverted away from the legitimate sender address.

### FR-05: Safe URL & Attachment Inspection
- **FR-05.1**: The system MUST extract all hyperlinks from plain text, HTML, and Markdown bodies.
- **FR-05.2**: Extracted URLs MUST be defanged in all reports and UI views (e.g., `hxxps://evil[.]example[.]com/login`).
- **FR-05.3**: URLs MUST NEVER be requested, resolved via HTTP, or detonated automatically.
- **FR-05.4**: The system MUST detect suspicious URL patterns: raw IP hosts, username embedding (`user:pass@host`), open redirect parameters, excessive subdomains, and URL shortener services.
- **FR-05.5**: The system MUST compute cryptographic digests (MD5, SHA-1, SHA-256) of all attachments directly in memory or temporary isolated buffers.
- **FR-05.6**: Attachments MUST NEVER be executed. The system MUST inspect file headers (magic bytes) to verify claimed MIME types and flag disguised binaries (e.g., an EXE disguised as `.pdf`).
- **FR-05.7**: The system MUST flag high-risk file extensions, double extensions (`invoice.pdf.exe`), and Right-to-Left Override (RTLO) Unicode obfuscation (`\u202E`).

### FR-06: Consent-Controlled External Reputation Enrichment
- **FR-06.1**: External intelligence queries (e.g., VirusTotal, AbuseIPDB) MUST be disabled by default and require explicit analyst opt-in.
- **FR-06.2**: The system MUST support an Air-Gapped Mode where all external network calls are strictly blocked.
- **FR-06.3**: Under no circumstances shall raw email bodies, headers, subject lines, or attachment file contents be uploaded to external services. Queries are strictly limited to file SHA-256 hashes, hostnames, and IP addresses.

### FR-07: Explainable Scoring, Case Store & Reporting
- **FR-07.1**: The system MUST calculate an aggregate risk score (0 to 100) categorized into: `CLEAN` (0–19), `SUSPICIOUS` (20–59), `HIGH_RISK` (60–84), and `MALICIOUS` (85–100).
- **FR-07.2**: Every score increment MUST be accompanied by an auditable `EvidenceItem` referencing the triggering rule, severity, and exact source bytes/header line.
- **FR-07.3**: The system MUST persist investigation cases and evidence in a local SQLite database.
- **FR-07.4**: The system MUST generate exportable reports in JSON (machine-readable) and Markdown/HTML formats.

---

## 4. Non-Functional Requirements (NFR)

### NFR-01: Security & Defense-in-Depth
- Memory-safe parsing: Parser must be resilient against malformed MIME structures, truncated headers, and cyclic references.
- Non-execution guarantee: Attachment extraction modules must drop execute permissions (`chmod 0600`) and disallow shell invocation.
- Defanged outputs: All external indicators displayed in outputs must be defanged by default.

### NFR-02: Resource Limits & DoS Resistance
- **Max Email Size**: 25 MB (configurable). Messages exceeding limit must be rejected with `EmailTooLargeError`.
- **Max Header Lines**: 500 lines. Excessive headers must truncate parsing with an explicit warning indicator.
- **Max MIME Parts**: 100 parts. Protects against recursive multipart nesting bombs (`multipart/mixed` recursion).
- **Max Attachment Size**: 20 MB per file, 50 MB total per email.
- **Processing Timeout**: 30 seconds hard limit per email analysis pipeline.

### NFR-03: Performance
- Header parsing and hop extraction must complete within $\le 500\text{ ms}$ for standard emails ($< 2\text{ MB}$).
- Static attachment hashing and heuristic inspection must complete within $\le 2\text{ s}$ for emails up to 10 MB.
- Local SQLite queries must return within $\le 50\text{ ms}$.

### NFR-04: Portability & Dependencies
- Pure Python 3.11+ architecture running without OS-level native dependencies or root/administrator privileges.
- Compatible with Windows, Linux, and macOS platforms.
- Clear separation between core logic, storage, and presentation layer.

### NFR-05: Maintainability & Code Quality
- Modular architecture with clean protocols/interfaces.
- Comprehensive test coverage ($\ge 90\%$ target on core parsers and detection engines).
- Strict typing with `mypy` and linting with `ruff`.

### NFR-06: Privacy by Design
- Zero phone-home telemetry.
- No analyst activity tracking.
- Optional redaction of PII (names, email addresses) for compliance reporting.

---

## 5. System Boundary & Scope Exclusions

| Feature Area | In-Scope for PhishLens | Out-of-Scope (Strict Exclusions) |
|---|---|---|
| **Payload Analysis** | Static metadata, hashes, MIME verification, magic bytes | Dynamic detonation, sandbox execution, C2 callbacks |
| **URL Analysis** | Extraction, defanging, lexical analysis, shortener detection | Live web crawlers, headless browser screenshots, DOM execution |
| **Authentication** | Cryptographic verification of SPF/DKIM/DMARC/ARC | Authoritative DNS server hosting or MTA routing |
| **Enrichment** | Opt-in hash/IP/domain reputation queries | Automatic payload submission to third-party public repositories |
| **Email Ingestion** | Local EML / MSG file import | Direct IMAP/POP3 daemon listening or exchange transport agents |
| **User Interface** | Interactive Streamlit SOC dashboard (deferred to M9) | Multi-tenant SaaS cloud portals, billing, or enterprise SSO |
