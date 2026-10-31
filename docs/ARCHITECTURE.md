# PhishLens — Architecture & System Design

**Document Version:** 1.0.0  
**Status:** Approved for Milestone M0  
**Project:** PhishLens (Project 03)  
**Classification:** Defensive Cybersecurity Tooling  

---

## 1. System Architecture Overview

PhishLens employs a modular, pipeline-oriented architecture designed around defensiveness, deterministic reproducibility, and zero-detonation forensic safety. The engine isolates untrusted email inputs behind strict validation filters before streaming data through independent analysis modules.

```mermaid
flowchart TD
    subgraph Ingestion ["1. Safe Ingestion & Validation"]
        RawEmail["Raw Email (.eml / .msg)"] --> ResourceLimiter["Resource Limiter\n(Size, MIME Depth, Timeouts)"]
        ResourceLimiter --> SafeParser["RFC 5322 & MIME Safe Parser\n(Preserve Bytes & Duplicates)"]
    end

    subgraph CoreEngine ["2. Analysis & Extraction Pipeline"]
        SafeParser --> HopEngine["Hop Analysis Engine\n(Received Traversal & Delays)"]
        SafeParser --> AuthEngine["Authentication Engine\n(SPF, DKIM, DMARC, ARC)"]
        SafeParser --> ImpersonationEngine["Impersonation Detector\n(Homoglyphs, Levenshtein, PSL)"]
        SafeParser --> URLEngine["URL Extractor\n(Defanging, Lexical, Shorteners)"]
        SafeParser --> AttachmentEngine["Static Attachment Inspector\n(Magic Bytes, Hashes, RTLO)"]
    end

    subgraph EnrichmentGateway ["3. Consent-Gated Enrichment"]
        HopEngine -.-> Gateway["Enrichment Gateway\n(Opt-in / Air-gapped)"]
        URLEngine -.-> Gateway
        AttachmentEngine -.-> Gateway
        Gateway --> ExternalIntel["Threat Intel Providers\n(VirusTotal, AbuseIPDB)"]
    end

    subgraph Synthesizer ["4. Scoring & Evidence Synthesis"]
        HopEngine --> Scorer["Explainable Scoring Engine\n(Weights & MITRE ATT&CK Mapping)"]
        AuthEngine --> Scorer
        ImpersonationEngine --> Scorer
        URLEngine --> Scorer
        AttachmentEngine --> Scorer
        ExternalIntel -.-> Scorer
    end

    subgraph StorageReporting ["5. Persistence & Delivery"]
        Scorer --> CaseStore[("SQLite Case Store\n(Audit Trails & Indicators)")]
        Scorer --> ReportGen["Report Generator\n(JSON, Markdown, SOC Summary)"]
        CaseStore -.-> StreamlitUI["SOC-Aesthetic UI\n(Deferred to Milestone M9)"]
    end
```

---

## 2. Layered Subsystem Responsibilities

### 2.1 Ingestion & Resource Limiter (`phishlens.parsers`)
- **Boundary Responsibility**: Validates that incoming streams do not exceed file size limits (25 MB), header line counts (500 lines), or MIME recursion depth (100 parts).
- **Behavior**: Uses Python's standard-library email policy (`email.policy.default`) augmented with defensive wrapper guards.
- **Inviolable Invariant**: The original raw byte stream is stored uncorrupted to ensure hash integrity and legal forensic defensibility.

### 2.2 Routing-Hop Reconstruction & Header Forensics (`phishlens.parsers.hops`, `identity`, `auth_results`, `header_forensics`)
- **Boundary Responsibility**: Reconstructs transit hops, classifies IP networks, analyzes sender identity fields, and evaluates gateway trust.
- **Forensic Logic**:
  - Traversal maps physical appearance order (top-to-bottom, receiving gateway at index 0) to apparent chronological order (bottom-to-top).
  - Computes inter-hop transit delays ($\Delta t$) and flags negative latency anomalies ($\Delta t < -60\text{ s}$).
  - Extracts and classifies IPv4/IPv6 addresses (public, private, loopback, link-local, reserved) using Python's `ipaddress` library without external network calls.
  - Normalizes and compares sender identity fields (From, Sender, Reply-To, Return-Path) and detects display name deception.
  - Assesses `Authentication-Results` trustworthiness against an explicit gateway allowlist (`authserv-id`).
- **Forensic Principle: Apparent Route vs. Verified Network Provenance**:
  - Reconstructing hops produces an *apparent* route based on prepended MTA records.
  - An adversary controlling an upstream server can inject synthetic, forged `Received` headers.
  - Only hops within the recipient's administrative control or validated by cryptographic seals (e.g. ARC) possess verified network provenance.
  - The earliest visible hop must never be claimed to be the confirmed originating sender.

### 2.3 Authentication Engine (`phishlens.auth`)
- **Boundary Responsibility**: Independently verifies SPF, DKIM, DMARC, and ARC protocols under strict forensic isolation.
- **Subsystem Architecture**:
  - `AuthenticationEngine`: Central coordinator synthesizing all independent verification modules with upstream reported results.
  - `SPFEvaluator`: RFC 7208 evaluator enforcing strict 10-lookup and 2-void-lookup limits, CIDR matching, and loop prevention. Strictly rejects guessing connecting IPs from untrusted Received headers (`status = "unavailable"` if not explicitly supplied).
  - `DKIMVerifier`: RFC 6376 cryptographic engine verifying raw message bytes against public keys fetched via controlled DNS. Supports multiple signatures and distinguishes cryptographic integrity from sender benevolence.
  - `DMARCEvaluator`: RFC 7489 engine executing policy discovery (with PSL-backed organizational domain fallback via `tldextract`), relaxed/strict alignment, and disposition evaluation.
  - `ARCAnalyzer`: RFC 8617 Authenticated Received Chain analyzer verifying contiguous instance numbering ($i=1\dots N$), triplet completeness (Seal, Sig, AAR), and cryptographic seal validity via `dkimpy`.
  - `BaseDNSResolver` / `LiveDNSResolver` / `MockDNSResolver`: Controlled, defensive DNS subsystem with query ceilings (circuit breakers), timeouts, TTL-aware caching, and offline testing mocks.
  - `AuthenticationRulesEngine`: Versioned forensic rule evaluation generating structured `HeaderFinding` records with confidence, severity, and explicit investigative limitations.
- **Forensic Principle: Upstream Observation vs. Independent Verification**:
  - Upstream `Authentication-Results` headers represent what an intermediate MTA claimed to observe at transit time.
  - Independent checks evaluate current cryptographic and DNS evidence directly.
  - PhishLens maintains strict demarcation between upstream reported claims and locally verified findings.

### 2.4 Lookalike & Impersonation Engine (`phishlens.detectors.impersonation`)
- **Boundary Responsibility**: Evaluates domains and display names for deceptive mimicry.
- **Forensic Logic**:
  - Employs Public Suffix List (PSL) segmentation via `tldextract`.
  - Converts IDN Punycode representations (`xn--...`) into Unicode codepoints to detect homoglyphs across scripts (Latin vs. Cyrillic/Greek).
  - Calculates edit distance (Levenshtein) against protected high-profile brands and user-configured corporate domains.
  - Inspects Display Name strings for deceptive embedded email patterns.

### 2.5 Static Attachment Inspector (`phishlens.detectors.attachments`)
- **Boundary Responsibility**: Analyzes email attachments safely without execution.
- **Forensic Logic**:
  - Extracts attachments into in-memory byte buffers or isolated temporary sandboxes with execute permissions removed (`0600`).
  - Calculates cryptographic digests: MD5, SHA-1, SHA-256.
  - Sniffs true file type using magic bytes to detect extension spoofing (e.g., Windows PE executable disguised as `.pdf` or `.xlsx`).
  - Scans filenames for double extensions, trailing whitespace, and Right-to-Left Override (RTLO) Unicode codepoints (`U+202E`).

### 2.6 Static URL & Domain Intelligence (`phishlens.parsers.url_extractor`, `phishlens.detectors`)
- **Boundary Responsibility**: Safely extracts, parses, and evaluates embedded URLs and domain candidates without network detonation.
- **Forensic Logic**:
  - Safe extraction from plain-text and HTML bodies (`html.parser.HTMLParser`) without rendering or loading remote assets.
  - Distinguishes standard (`http`, `https`), unsupported, and dangerous schemes (`javascript:`, `data:`, `file:`, `vbscript:`).
  - Preserves exact raw URL strings as immutable evidence while generating separate defanged (`hxxps://...[.]...`) and privacy-redacted (`***:***@host`, `token=[REDACTED]`) display representations.
  - Domain intelligence: evaluates IP-literal hosts, IDNA/Punycode, mixed-script attacks, confusable homoglyphs, and label structures.
  - Lookalike detection: Damerau-Levenshtein distance, deceptive subdomain brand embedding, homoglyph brand impersonation, and anchor text vs destination mismatches.
  - **Zero Detonation & Zero Network**: Strictly prohibits HTTP/HTTPS requests, socket connections, DNS lookups, and redirect following during static analysis.

### 2.7 Consent-Gated Enrichment Gateway (`phishlens.enrichment`)
- **Boundary Responsibility**: Manages external threat intelligence feeds.
- **Forensic Logic**:
  - Gatekeeper pattern: All outbound network lookups require explicit analyst confirmation or automated flag enabling.
  - Air-gapped fallback: Supports disconnected environments without throwing fatal errors.
  - Payload protection: Only SHA-256 hashes, hostnames, or IP addresses are sent. Raw emails or attachments are never transmitted.

### 2.8 Scoring & Evidence Synthesizer (`phishlens.core.scorer`)
- **Boundary Responsibility**: Compiles findings into an explainable threat assessment.
- **Forensic Logic**:
  - Assigns severity scores (Informational, Low, Medium, High, Critical) with explicit weights.
  - Maps triggered rules to MITRE ATT&CK techniques (e.g., T1566.001 Spearphishing Attachment, T1566.002 Spearphishing Link).
  - Produces an auditable JSON and Markdown output containing the calculation breakdown.

### 2.9 Storage & Persistence Layer (`phishlens.storage`)
- **Boundary Responsibility**: Manages SQLite storage for past investigations, observables, and audit trails.

---

## 3. Data Flow Architecture

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SOC Analyst / CLI / UI
    participant Pipe as Pipeline Orchestrator
    participant Parser as RFC 5322 Parser
    participant Auth as Auth Engine
    participant Hop as Hop Engine
    participant Det as Detection Engines
    participant Intel as Enrichment Gateway
    participant Store as SQLite Store

    Analyst->>Pipe: analyze_email(filepath, consent=False)
    Pipe->>Parser: parse_bytes(raw_bytes)
    Parser-->>Pipe: ParsedEmailObject
    
    par Parallel Subsystem Execution
        Pipe->>Auth: verify_authentication(ParsedEmailObject)
        Auth-->>Pipe: AuthSummaryResult
    and
        Pipe->>Hop: trace_hops(ParsedEmailObject)
        Hop-->>Pipe: HopAnalysisResult
    and
        Pipe->>Det: run_detectors(ParsedEmailObject)
        Det-->>Pipe: List[Finding]
    end

    opt If Consent Granted & Not Air-Gapped
        Pipe->>Intel: enrich_observables(Indicators)
        Intel-->>Pipe: EnrichmentResults
    end

    Pipe->>Pipe: synthesize_score(Findings, AuthResult, HopResult)
    Pipe->>Store: save_case(CaseRecord)
    Store-->>Pipe: case_id
    Pipe-->>Analyst: CaseReport(score, evidence, recommendations)
```

---

## 4. SQLite Storage Schema

The persistence model utilizes SQLite with foreign key enforcement and indexed indicator lookups.

```sql
-- Cases table: Root record for an email investigation
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    message_id TEXT,
    subject TEXT,
    sender TEXT,
    recipient TEXT,
    raw_size_bytes INTEGER,
    sha256_hash TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    verdict TEXT NOT NULL, -- CLEAN, SUSPICIOUS, HIGH_RISK, MALICIOUS
    report_json TEXT NOT NULL
);

-- Hops table: Individual transit hops extracted from Received headers
CREATE TABLE IF NOT EXISTS hops (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    hop_index INTEGER NOT NULL,
    sending_host TEXT,
    client_ip TEXT,
    receiving_host TEXT,
    protocol TEXT,
    timestamp TIMESTAMP,
    delay_seconds REAL,
    is_trusted BOOLEAN DEFAULT FALSE,
    is_anomaly BOOLEAN DEFAULT FALSE
);

-- Authentication table: Records both reported and independently verified auth
CREATE TABLE IF NOT EXISTS authentication_results (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL, -- SPF, DKIM, DMARC, ARC
    reported_verdict TEXT,
    verified_verdict TEXT,
    domain TEXT,
    details TEXT
);

-- Indicators table: Atomic observables extracted from the message
CREATE TABLE IF NOT EXISTS indicators (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    indicator_type TEXT NOT NULL, -- IP, DOMAIN, URL, ATTACHMENT_HASH
    defanged_value TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    finding_description TEXT NOT NULL
);

-- Indexes for rapid indicator correlation across cases
CREATE INDEX IF NOT EXISTS idx_cases_sha256 ON cases(sha256_hash);
CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(defanged_value);
CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(indicator_type);
```

---

## 5. Extensibility & Interface Contracts

All detection rules, enrichment feeds, and report renderers implement standard Python `typing.Protocol` interfaces:

```python
from typing import Protocol, List
from phishlens.core.models import Finding, ParsedEmail


class DetectorPlugin(Protocol):
    """Protocol for pluggable defensive heuristic detectors."""

    name: str
    version: str

    def inspect(self, email: ParsedEmail) -> List[Finding]:
        """Execute static rule checks against the parsed email model."""
        ...


class EnrichmentProvider(Protocol):
    """Protocol for external threat intelligence providers."""

    provider_name: str

    def query_ip(self, ip_address: str) -> dict: ...
    def query_domain(self, domain: str) -> dict: ...
    def query_file_hash(self, sha256_hash: str) -> dict: ...
```
