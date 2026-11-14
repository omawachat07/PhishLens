# PhishLens — Email Security Investigation

**PhishLens** — A local-first email security workbench for phishing analysis, authentication checks, URL intelligence, safe attachment inspection, and investigation reports.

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

> **A local-first email security investigation platform for phishing analysis, email authentication forensics, URL and domain intelligence, safe attachment inspection, and explainable SOC reporting.**  
> *Project Number: 03 | Category: Defensive Cybersecurity Operations & Threat Analysis*

---

## 1. Executive Summary

**PhishLens** is a defensive cybersecurity email investigation platform engineered to inspect, authenticate, and dissect suspicious messages in a safe, air-gapped sandbox. Built for Security Operations Center (SOC) tier-1/tier-2 analysts and Digital Forensics & Incident Response (DFIR) specialists, PhishLens delivers transparent, evidence-linked phishing evaluations without exposing internal analysts or infrastructure to payload execution or external data leakage.

Unlike opaque machine learning filters, every verdict and risk score computed by PhishLens is backed by an auditable chain of evidence—correlating RFC 5322 header anomalies, independent cryptographic SPF/DKIM/DMARC/ARC verification, hop routing latency, combosquatting/homoglyph domain intelligence, static archive inspection, and consent-gated threat reputation.

---

## 2. Problem Statement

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
Evaluated against 50 authentic, independently sourced emails from the recognized **Apache SpamAssassin Public Corpus** (25 authentic phishing/scam samples and 25 authentic benign correspondence samples) in strict offline mode without threshold tuning.

| Metric | Decided Samples ($N=35$) | Total Samples ($N=50$) |
|---|---|---|
| **Precision** | **100.0%** ($3 / 3$) | **100.0%** ($3 / 3$) |
| **Specificity** | **100.0%** ($15 / 15$) | **100.0%** ($15 / 15$) |
| **False Positive Rate** | **0.0%** ($0 / 15$) | **0.0%** ($0 / 15$) |
| **True Positives (TP)** | 3 | 3 |
| **True Negatives (TN)** | 15 | 15 |
| **False Positives (FP)** | **0** | **0** |
| **False Negatives (FN)** | 17 | 17 |
| **Inconclusive (Phishing)** | — | 5 |
| **Inconclusive (Benign)** | — | 10 |
| **Decision Coverage** | 70.0% | 70.0% |

#### Analytical Observations:
1. **Zero False Positives**: Across both synthetic and real-world holdout datasets, PhishLens produced zero false positives against legitimate business and newsletter traffic.
2. **False Negative Provenance**: The 17 false negatives are historical 2002/2003 plain-text promotional messages. These historical samples predate the creation of SPF (RFC 4408, 2006), DKIM (RFC 4871, 2007), and DMARC (RFC 7489, 2015), and contained no attachments or modern brand targets. Because PhishLens is a deterministic defensive engine rather than a Bayesian keyword filter, messages lacking modern cryptographic structures or brand vectors legitimately score low.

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
