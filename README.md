# PhishLens — Email & Threat Intelligence Workbench

```
 ▄███████▄    ▄█    █▄     ▄█     ▄████████    ▄█    █▄       ▄████████  ▄██████▄  
███    ███   ███    ███   ███    ███    ███   ███    ███     ███    ███ ███    ███ 
███    ███   ███    ███   ███▌   ███    █▀    ███    ███     ███    █▀  ███    ███ 
███    ███  ▄███▄▄▄▄███▄▄ ███▌   ███         ▄███▄▄▄▄███▄▄  ▄███▄▄▄     ███    ███ 
▀█████████▀ ▀▀███▀▀▀▀███▀  ███▌ ▀███████████ ▀▀███▀▀▀▀███▀  ▀▀███▀▀▀     ███    ███ 
███          ███    ███   ███           ███   ███    ███     ███    █▄   ███    ███ 
███          ███    ███   ███     ▄█    ███   ███    ███     ███    ███  ███    ███ 
▄████▀       ▄███    ███▄  █▀    ▄████████▀   ▄███    ███▄    ██████████   ▀██████▀  
```

> **Investigate suspicious emails. Analyse threats. Understand the evidence.**<br>
> *Defensive Email Security, Forensic Triage & Threat Intelligence Workbench*

> [!WARNING]
> **Shared Multi-User Public Deployment: NOT READY**
> PhishLens is engineered for single-analyst local workstation triage and air-gapped forensic analysis. Shared multi-tenant public web deployment (where untrusted visitors concurrently share a single server instance) is **NOT READY**. The default SQLite database does not provide multi-tenant isolation, row-level access control, or per-user session encryption. Do not host this application as an open multi-user public service.

---

## 1. Executive Summary

**PhishLens** is an open-source defensive cybersecurity workbench for investigating suspicious emails, analyzing URLs and domains, and inspecting file hashes in a safe, offline-first containment sandbox with zero active payload or URL execution.

Unlike opaque black-box machine learning filters, every verdict and risk score computed by PhishLens is backed by an auditable 6-element decision dossier—correlating RFC 5322 header anomalies, independent 4-protocol cryptographic authentication (SPF, DKIM, DMARC, ARC), hop transit latency, lookalike domain intelligence, bounded attachment triage, and versioned detection rules.

### Three Primary Investigation Entry Points
1. **Analyze an Email**: Safe RFC 5322 MIME parsing, transit hop reconstruction, cryptographic authentication (SPF/DKIM/DMARC/ARC), URL extraction, static attachment byte sniffing, and explainable risk scoring.
2. **Analyze a URL or Domain**: Static link decomposition, Damerau-Levenshtein brand lookalike scoring, IDN Punycode homoglyph detection, and open-redirect analysis without HTTP requests.
3. **Check a File Hash**: In-memory cryptographic hashing (MD5, SHA-1, SHA-256), static file-type sniffing (PE/ELF/ZIP/OLE/macros), RTLO detection, and optional opt-in threat intelligence enrichment.

---

## 2. Portfolio Architecture & Demarcation Boundaries

PhishLens is a dedicated component of a 9-project enterprise cybersecurity portfolio. To maintain technical depth and avoid architectural sprawl, each repository enforces strict operational boundaries (see [PORTFOLIO_BOUNDARIES.md](docs/PORTFOLIO_BOUNDARIES.md)):

| Sister Project | Operational Domain | Boundary with PhishLens |
| :--- | :--- | :--- |
| **TraceProof** | Windows Host Telemetry & ATT&CK | TraceProof owns host process trees and registry; PhishLens strictly owns the email perimeter. |
| **CaseTrace** | Digital Forensics & Integrity | CaseTrace manages courtroom chain-of-custody vaults; PhishLens exports cryptographic SHA-256 evidence records. |
| **IntelGraph** | Threat Intelligence Graph | IntelGraph owns IOC aging and STIX 2.1 lifecycle; PhishLens exports normalized email observables via [INTELGRAPH_HANDOFF.md](docs/INTELGRAPH_HANDOFF.md). |
| **BinaryScope** | Malware Reverse Engineering | BinaryScope decompiles PE/ELF binaries; PhishLens performs only static attachment metadata triage via [BINARYSCOPE_HANDOFF.md](docs/BINARYSCOPE_HANDOFF.md). |

### Explicitly Prohibited Capabilities
PhishLens is **NOT** a general SIEM, **NOT** a host endpoint agent, **NOT** a digital forensics courtroom vault, **NOT** an active URL crawler / detonation sandbox, and **NOT** an unconfirmed automated SOAR deletion tool.

---

## 3. Signature Differentiator: Email Detection Engineering Lab

PhishLens features a dedicated **Detection Engineering Lab** enabling defensive engineers to author, benchmark, and version email threat detection rules:

- **20 Versioned Production Rules**: Covering 10 email attack families (Display-Name Spoofing, Reply-To Diversion, Combosquatting Lookalikes, Typosquatting, Deceptive Anchors, IP Literals, Double Extensions, Macro Documents, Transit Anomaly, BEC Wire Fraud).
- **Dual Evaluation Corpora**:
  - *Synthetic Regression Corpus ($N=20$)*: 10 synthetic attack scenarios vs 10 verified benign business formats.
  - *Independent SpamAssassin Held-Out Corpus ($N=50$)*: 25 authentic phishing vs 25 authentic benign emails from the Apache SpamAssassin public benchmark.
- **Empirical Confusion Matrix & Denominators**: True Positives, True Negatives, False Positives, False Negatives, Inconclusive cases, Precision, Recall, F1, Specificity, FPR, and Decision Coverage with real measured denominators ($N$).
- **Transparent Root-Cause Investigation**: Deep-dive triage tabs for false positives, false negatives, and conservative offline inconclusive cases.

---

## 4. Problem Statement

Email remains the predominant entry vector for cyberattacks, encompassing credential theft, ransomware delivery, business email compromise (BEC), and supply chain fraud. Security analysts routinely face:
1. **Opaque verdicts**: Upstream email gateways output binary "SPAM/HAM" tags without explaining transit anomalies, authentication bypasses, or lookalike heuristics.
2. **Analysis hazards**: Detonating untrusted files or resolving phishing links can trigger attacker canaries, invalidate authentication tokens, or infect analyst workstations.
3. **Privacy violations**: Cloud scanning tools frequently upload raw email text, employee names, and confidential attachments to multi-tenant third-party repositories.
4. **Score inflation**: Simple multi-rule engines repeatedly score the same underlying malicious domain across multiple headers and URLs, inflating risk scores artificially.

PhishLens solves these challenges by combining strict offline safety guarantees, deterministic scoring, correlation-aware aggregation, and transparent forensic reporting.

---

## 3. Core Capabilities

- **Safe RFC 5322 Ingestion**: Strictly parses raw `.eml` and `.msg` byte streams, extracting headers, multi-part MIME boundaries, inline images, and attachments with configurable resource limits.
- **Header Forensics & Routing Reconstruction**: Reconstructs the complete chronological transit path across `Received` headers, detecting forged hops, inverted timestamps, gateway impersonation, and internal network traversal.
- **Independent Cryptographic Authentication**:
  - **SPF (RFC 7208)**: Authoritative macro expansion, tree recursion limits ($\le 10$ lookups), and CIDR boundary matching.
  - **DKIM (RFC 6376)**: Cryptographic signature verification, public key DNS retrieval, and canonicalization checking.
  - **DMARC (RFC 7489 / RFC 9989)**: Deterministic DNS Tree Walk organizational-domain discovery, policy selection (`p=`, `sp=`), and test-mode (`t=y`) requested disposition evaluation.
  - **ARC (RFC 8617)**: Authenticated Received Chain validation across validation instances, seal signatures, and chain integrity.
- **URL & Domain Intelligence**:
  - Safe static extraction from plain-text and sanitized HTML bodies.
  - Lookalike analysis: Damerau-Levenshtein typosquatting, hyphen/keyword combosquatting, and Unicode mixed-script homoglyph detection (IDNA2008 / Punycode).
  - Deceptive anchor text mismatch detection (`href` vs link display text).
  - Obfuscation parsing: IP literals, non-standard ports, hex/octal encodings, and nested open redirects.
- **Safe Attachment & Archive Inspection**:
  - Zero-execution in-memory inspection.
  - Static MIME sniffing (magic bytes vs declared extension mismatch).
  - Double extension and Right-to-Left Override (RTLO) disguise detection.
  - OLE2/OOXML macro scanning (`.docm`, `.xlsm`) and PE binary header verification.
  - Defensive archive inspection (ZIP/TAR) enforcing max recursion depth ($\le 3$), compression ratios ($\le 100:1$), and path traversal blocking (`../`).
- **Conservative Public-IP Threat Intelligence (VirusTotal)**:
  - Strict analyst consent gate with per-investigation sign-off.
  - Never uploads email bodies or attachments; only queries public SHA-256 hashes and stripped domains.
  - Rigorous RFC 6890 / IANA special-purpose address filtering excludes documentation (TEST-NET-1/2/3), benchmarking, shared address space (CGNAT), private, and loopback IPs with zero external calls.
- **Correlation-Aware Deterministic Scoring**:
  - Standardized bounded scoring $[0.0, 100.0]$ across 4 explainable verdicts: `LIKELY_PHISHING`, `SUSPICIOUS`, `INCONCLUSIVE`, and `LIKELY_LEGITIMATE` (deliberately never outputs "SAFE").
  - Deduplication prevents double-counting identical indicators.
  - Cross-source corroboration bounds same-domain contributions (50% reduction) while preserving full independent weight for separate observables.
- **SOC Analyst Web Interface**:
  - High-contrast, dark cybersecurity theme built in Streamlit.
  - Views: High-Level SOC Dashboard, New Analysis Intake, Investigation Deep-Dive, Case History Search, and Platform Diagnostics.
  - One-click report deliverables in JSON, Markdown, and sanitized HTML.

---

## 4. Architecture & Technology Stack

```
                   ┌────────────────────────────────────────┐
                   │    Raw Email Ingestion (.eml / .msg)   │
                   └───────────────────┬────────────────────┘
                                       │
                     ┌─────────────────┴─────────────────┐
                     ▼                                   ▼
          ┌─────────────────────┐             ┌─────────────────────┐
          │  Header Forensics   │             │   MIME Extraction   │
          │ & Routing Analyzer  │             │ & Payload Sanitizer │
          └──────────┬──────────┘             └──────────┬──────────┘
                     │                                   │
         ┌───────────┴───────────┐           ┌───────────┴───────────┐
         ▼                       ▼           ▼                       ▼
┌──────────────────┐   ┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐
│  Authentication  │   │   URL & Domain   │ │    Attachment    │ │  Consent-Gated   │
│  (SPF/DKIM/DMARC)│   │   Intelligence   │ │    Inspection    │ │   Threat Intel   │
└────────┬─────────┘   └────────┬─────────┘ └────────┬─────────┘ └────────┬─────────┘
         │                      │                    │                    │
         └──────────────────────┼────────────────────┴────────────────────┘
                                ▼
               ┌──────────────────────────────────┐
               │  Correlation-Aware Scoring Engine │
               │   (Deduplication & Bounded Risk)  │
               └────────────────┬─────────────────┘
                                │
                 ┌──────────────┴──────────────┐
                 ▼                             ▼
       ┌────────────────────┐        ┌────────────────────┐
       │   SQLite Storage   │        │ SOC User Interface │
       │ & Report Generator │        │  (Streamlit / CLI) │
       └────────────────────┘        └────────────────────┘
```

- **Runtime**: Python 3.11+
- **Parsing & RFC Standards**: `email` (standard library), `authres`, `dkimpy`, `dnspython`
- **Domain & Text Analysis**: `idna`, `tldextract`
- **Storage & Reports**: `sqlite3`, `jinja2`, `pyyaml`
- **Frontend Workbench**: `streamlit`, `pandas`
- **Code Quality & CI**: `pytest`, `pytest-cov`, `ruff`, `mypy`, GitHub Actions

---

## 5. Security & Privacy Model

PhishLens is built upon strict defensive invariants:

1. **Passive In-Memory Evaluation**: Payloads are processed purely as static byte streams in memory. Payloads are never executed, passed to system shell interpreters, or rendered as active HTML.
2. **Zero Inbound Web Requests**: Embedded URLs are never fetched, pinged, or followed, preventing token consumption, tracking beacon triggering, or remote exploitation.
3. **Privacy Boundary & Consent Control**: Outbound reputation queries require explicit analyst consent per investigation. Email bodies, employee names, and attachments are never transmitted externally.
4. **RFC 6890 Public IP Filtering**: Conservative IP validation ensures private addresses, loopback, link-local, documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), benchmarking networks (198.18.0.0/15), and CGNAT space (100.64.0.0/10) generate zero outbound provider queries.
5. **Injection Defense**: All SQLite database interactions use parameterized SQL statements. Exported HTML reports sanitize all user-controlled text and contain zero `<script>` tags.

---

## 6. Installation & Configuration

### Prerequisites
- Python 3.11, 3.12, 3.13, or 3.14
- Git

### Setup
```bash
# Clone the repository
git clone https://github.com/omawachat07/PhishLens.git
cd PhishLens

# Create and activate virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# Install core, development, and UI dependencies
pip install -e ".[dev,ui,enrichment]"

# Or for development and UI without enrichment:
# pip install -e ".[dev,ui]"
```

### Configuration
PhishLens works immediately out of the box in strict offline mode. For optional external VirusTotal enrichment:
```bash
# Copy example configuration template
cp config/threat_intel.example.env config/threat_intel.local.env

# Edit with your VirusTotal API key (optional)
# PHISHLENS_VT_API_KEY=your_key_here
```

---

## 7. Usage

### 7.1 Command-Line Interface (CLI)
```bash
# Analyze an email in offline mode
python -m phishlens.cli analyze path/to/sample.eml --offline

# Export comprehensive report deliverable to JSON
python -m phishlens.cli analyze path/to/sample.eml --offline --format json --output report.json

# Review investigation database history
python -m phishlens.cli cases

# View aggregate SOC triage statistics
python -m phishlens.cli stats
```

### 7.2 Interactive Streamlit SOC Interface
```bash
# Launch local investigation workbench
streamlit run src/phishlens/ui/app.py
```
Open your browser to `http://localhost:8501`. Features include:
- **Intake**: Drag-and-drop `.eml` files or paste raw RFC 5322 content.
- **Privacy Controls**: Independent checkboxes for offline enforcement and reputation consent.
- **Deep-Dive**: Interactive tabs for Transit Hops, Cryptographic Authentication, URL Findings, and Attachment Analysis.
- **Export Deliverables**: Export verified cases as JSON, Markdown, or clean HTML.

---

## 8. Verification & Validation Results

PhishLens has undergone rigorous dual-phase validation: synthetic functional verification and independent empirical holdout testing.

### 8.1 Synthetic Regression Corpus (N=20)
Covering 10 specialized attack vectors (credential phishing, lookalike combosquatting, typosquatting, anchor mismatch, direct IP on non-standard port, double extension, macro documents, archive path traversal, display-name BEC spoofing, Cyrillic homoglyphs) and 10 benign operational formats (internal memos, commercial receipts, technical newsletters, PDF quotes, mailing lists, CRM notifications, forwarded messages, multi-recipient threads, ISO-8859-1 accented French text, and clean cron alerts).

- **Benign Traffic Specificity**: **100.0%** (10/10 `LIKELY_LEGITIMATE`, 0 false positives)
- **Phishing Detection**: **90.0%** detected (`LIKELY_PHISHING` or `SUSPICIOUS`, 1 `INCONCLUSIVE`)
- **False Positive Rate**: **0.0%**

### 8.2 Independent Real-World Holdout Evaluation (N=50)
Evaluated against 50 authentic, independently sourced emails from the recognized **Apache SpamAssassin Public Benchmark** (25 authentic phishing/scam samples and 25 authentic benign correspondence samples) in strict offline mode without threshold tuning.

| Metric | Decided Samples ($N=3$) | Full Corpus ($N=50$) | Note |
|---|---|---|---|
| **Decision Coverage** | 100.0% ($3 / 3$) | **6.0%** ($3 / 50$) | 47 / 50 samples conservatively held as INCONCLUSIVE |
| **Precision** | **100.0%** ($3 / 3$) | Conditional | Zero false positives across all 50 samples |
| **Recall (Decided)** | **100.0%** ($3 / 3$) | — | 100% on samples with decisive signals |
| **Recall (All Phishing)** | — | **12.0%** ($3 / 25$) | 22 phishing samples lacked modern offline indicators |
| **False Positive Rate** | **0.0%** ($0 / 25$) | **0.0%** ($0 / 25$) | Zero legitimate messages flagged as malicious |
| **True Positives (TP)** | 3 | 3 | Confirmed phishing with lookalike/anchor findings |
| **True Negatives (TN)** | 0 | 0 | Benign samples held as INCONCLUSIVE offline |
| **False Positives (FP)** | **0** | **0** | No benign emails misclassified as phishing |
| **False Negatives (FN)** | **0** | **0** | No phishing emails misclassified as benign |
| **Inconclusive (Phishing)** | — | 22 | Offline mode holds unverified phishing as inconclusive |
| **Inconclusive (Benign)** | — | 25 | Historical plain-text emails lack DKIM/DMARC |

#### Analytical Root-Cause Observations:
1. **6.0% Decision Coverage Explained**: In strict offline containment mode with zero live DNS queries and zero external threat intelligence queries, PhishLens operates conservatively. An email with zero findings and absent/unverified cryptographic authentication is classified as `INCONCLUSIVE` (rather than guessing or fabricating legitimacy). Because the SpamAssassin benchmark consists of historical samples predating SPF/DKIM/DMARC, 25/25 benign samples and 22/25 phishing samples legitimately score as `INCONCLUSIVE`.
2. **Conditional Precision (100%)**: When PhishLens reaches a definitive malicious verdict (`LIKELY_PHISHING`), it is 100% precise ($3 / 3$). No benign emails were ever misclassified as phishing ($FP = 0$).
3. **Authentication Defense Principle**: Passing SPF/DKIM/DMARC alone does NOT certify an email as benign. If threat indicators (lookalike URLs, disguised executables, macro documents) are detected, PhishLens overrides authentication and triggers elevated risk scoring.

---

## 9. Limitations & Operating Scope

1. **Static Analysis Boundary**: PhishLens never follows redirects or executes live HTTP requests in offline mode. Direct IP links without brand claims or known threat intelligence remain `INCONCLUSIVE` pending analyst triage.
2. **Encrypted Archives**: Password-protected ZIP or 7z archives cannot be inspected without keys. PhishLens flags password protection as an evasion finding (`ATT-ARCH-002`) rather than attempting cracking.
3. **Curated Brand Scope**: Lookalike and combosquatting detectors prioritize high-value targets (PayPal, Microsoft, Google, Apple, Chase, etc.). Attacks targeting unlisted regional brands require adding targets to `phishlens.default.yaml`.
4. **Analyst Workbench, Not Gateway**: PhishLens is designed as a deep forensic investigation workbench for security analysts, not a high-throughput inline SMTP filtering gateway.

---

## 10. Development & Testing

```bash
# Run complete test suite (242 tests)
pytest

# Run tests with coverage report (91% overall coverage)
pytest --cov=phishlens

# Linting with Ruff
ruff check src tests scripts

# Type checking with Mypy
mypy src

# Re-run independent validation evaluation
python scripts/fetch_and_evaluate_independent_corpus.py
```

---

## 11. License

Apache License 2.0. See [LICENSE](LICENSE) for details.
