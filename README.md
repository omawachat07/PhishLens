# PhishLens

```
 ▄███████▄    ▄█    █▄     ▄█     ▄████████    ▄█    █▄       ▄████████ █销售   ▄██████▄  
███    ███   ███    ███   ███    ███    ███   ███    ███     ███    ███ █   █  ███    ███ 
███    ███   ███    ███   ███▌   ███    █▀    ███    ███     ███    █▀  █      ███    ███ 
███    ███  ▄███▄▄▄▄███▄▄ ███▌   ███         ▄███▄▄▄▄███▄▄  ▄███▄▄▄     ██████ ▀▀██████▀  
▀█████████▀ ▀▀███▀▀▀▀███▀  ███▌ ▀███████████ ▀▀███▀▀▀▀███▀  ▀▀███▀▀▀           ▄███▀▀██   
███          ███    ███   ███           ███   ███    ███     ███    █▄        ███▀   ██   
███          ███    ███   ███     ▄█    ███   ███    ███     ███    ███       ███    ██   
▄████▀       ▄███    ███▄  █▀    ▄████████▀   ▄███    ███▄    ██████████       ▀██████▀   
```

> **Defensive Email Investigation & Phishing Analysis Platform**  
> *Project Number: 03 | Category: Defensive Cybersecurity Operations & Threat Analysis*

---

## 1. Executive Summary

**PhishLens** is a defensive cybersecurity email investigation platform engineered to inspect, authenticate, and dissect suspicious messages in a high-security sandbox. It equips Security Operations Center (SOC) analysts and Digital Forensics & Incident Response (DFIR) specialists with transparent, evidence-linked phishing evaluations without exposing internal analysts or systems to malware detonation or data leakage.

PhishLens bridges the gap between opaque black-box spam filters and tedious manual header forensics. Every risk score computed by PhishLens is backed by an auditable chain of evidence—connecting parsed RFC 5322 headers, cryptographic SPF/DKIM/DMARC verdicts, transit hops, homoglyph domain models, and sanitized attachment fingerprints.

---

## 2. Core Capabilities

1. **Deterministic Header Parsing & Hop Traversal**: Safe, recursive inspection of RFC 5322/MIME emails preserving raw byte streams and duplicate headers while validating chronological routing hops and transit delays.
2. **Independent Cryptographic Authentication**: In-depth verification of SPF (RFC 7208), DKIM (RFC 6376), DMARC (RFC 7489), and ARC (RFC 8617), strictly differentiating upstream reported results from locally verified verdicts.
3. **Impersonation & Lookalike Detection**: Levenshtein distance calculations, Cyrillic/Greek homoglyph hunting, Punycode IDN decoding, and display-name masquerading heuristics against high-value targets.
4. **Zero-Detonation URL & Attachment Inspection**: Static structural extraction of embedded URLs, domain reputation checks, and attachment fingerprinting (SHA-256, MIME sniffing, double extensions, RTLO detection) without executing or visiting payloads.
5. **Consent-Gated Intelligence Enrichment**: Optional, opt-in integration with external threat intelligence APIs (e.g., VirusTotal, AbuseIPDB) that never uploads file contents or sensitive message text.
6. **SOC-Ready Explainable Reporting**: Actionable threat scores (0–100) mapped to MITRE ATT&CK techniques, generating verifiable case records stored locally in SQLite.

---

## 3. Strict Defensive Security Tenets

PhishLens adheres to inviolable defensive design principles:

- **Zero Detonation**: Attachments are **NEVER executed**. Parsing is purely static and sandboxed.
- **No Automatic Web Requests**: URLs extracted from emails are **NEVER automatically visited** or previewed (preventing beacon triggering, token invalidation, or canary tripping).
- **Zero Raw Data Uploads**: Raw emails and attachments are **NEVER sent to third-party APIs**. Only cryptographic hashes (SHA-256) or isolated domains are queried, and only with explicit analyst consent.
- **Forensic Truthfulness**: PhishLens **NEVER invents or hallucinates missing evidence**. Missing headers, failed DNS queries, or unverified records are logged explicitly as `UNKNOWN` or `UNVERIFIED`.
- **Resource Denial-of-Service Defense**: Strict, hard limits on file sizes, MIME depth, header lengths, and archive inspection limits prevent decompression bombs and memory exhaustion.
- **Privacy First**: Sensitive employee and personal identifiers (PII) are excluded from standard logging and can be redacted upon report export.

---

## 4. Current Milestone Status: M0 Complete

PhishLens is currently at **Milestone M0: Project Foundation and Architecture**.

| Milestone | Title | Status | Scope |
|---|---|---|---|
| **M0** | **Project Foundation & Architecture** | **COMPLETED** | Repository structure, threat model, architecture, safety policies, test strategy |
| M1 | Safe Ingestion & RFC 5322 Parser | Scheduled | Ingest EML/MSG, header extraction, MIME part mapping, resource limiting |
| M2 | Routing-Hop Reconstruction | Scheduled | Chronological hop graph, transit delay computation, forged header detection |
| M3 | Email Authentication Engine | Scheduled | Independent SPF, DKIM, DMARC, ARC verification with DNS boundary control |
| M4 | Lookalike & Impersonation Engine | Scheduled | Punycode IDN analysis, Levenshtein distance, display name masquerade |
| M5 | Static URL Extraction & Analysis | Scheduled | Defanged URL extraction, redirection analysis, shortener detection |
| M6 | Attachment Inspection & Hashing | Scheduled | Static inspection, SHA-256/SSDEEP, magic bytes, RTLO and double extension |
| M7 | Consent-Controlled Enrichment | Scheduled | Air-gapped safe external reputation lookups (VirusTotal, AbuseIPDB) |
| M8 | Explainable Scoring & Case Store | Scheduled | Multi-factor weighted scoring, SQLite persistence, report generation |
| M9 | SOC-Aesthetic Hacker UI | Scheduled | Streamlit dark cybersecurity interface (neon green/cyan, cyber SOC vibe) |
| M10 | Hardening, Verification & Release | Scheduled | Synthetic verification suite, portfolio documentation, release distribution |

---

## 5. Architectural Directory Layout

```
C:\PhishLens Project\
├── .github/
│   └── workflows/
│       └── ci.yml               # Automated CI matrix (Python 3.11 - 3.14)
├── config/
│   ├── phishlens.default.yaml   # Canonical defensive safety limits & engine configuration
│   └── threat_intel.example.env # Opt-in API credential template
├── docs/
│   ├── ACCEPTANCE_TESTS.md      # Acceptance criteria, synthetic fixtures, verification plan
│   ├── ARCHITECTURE.md          # System architecture, module boundaries, dataflow
│   ├── DETECTION_RULES.md       # Rule taxonomy, scoring matrix, evidence links
│   ├── EMAIL_AUTHENTICATION.md  # Deep RFC specification (SPF, DKIM, DMARC, ARC, hops)
│   ├── IMPLEMENTATION_PLAN.md   # Milestone-by-milestone roadmap (M0-M10)
│   ├── PRIVACY.md               # PII sanitization, external API privacy, audit policies
│   ├── PROJECT_SPEC.md          # Full functional and non-functional specifications
│   └── THREAT_MODEL.md          # STRIDE analysis, attack vectors, mitigations
├── src/
│   └── phishlens/
│       ├── __init__.py          # Package metadata and version info
│       ├── auth/                # Subsystem: SPF/DKIM/DMARC/ARC verification
│       ├── core/                # Subsystem: Data models, orchestrator, config loader
│       ├── detectors/           # Subsystem: Lookalike, anomaly, URL, attachment rules
│       ├── enrichment/          # Subsystem: Consent-controlled external reputation
│       ├── parsers/             # Subsystem: Safe RFC 5322 & MIME ingestion
│       ├── reporting/           # Subsystem: Evidence-linked report generator
│       └── storage/             # Subsystem: SQLite case database
├── tests/
│   ├── fixtures/
│   │   └── synthetic/           # Harmless, synthetic RFC-compliant test fixtures
│   ├── unit/
│   │   └── test_foundation.py   # M0 baseline validation test
│   └── conftest.py              # Pytest configuration and fixtures
├── .gitignore
├── pyproject.toml               # PEP 621 packaging and tool configuration
├── requirements.txt             # Evaluated runtime dependencies
├── requirements-dev.txt         # Development, linting, and testing dependencies
└── README.md                    # Project landing documentation
```

---

## 6. Development Environment & Quickstart

### Prerequisites
- **Python**: 3.11+ (Validated on Python 3.14.8 AMD64)
- **Git**: 2.30+ (Validated on Git 2.52.0)
- **Platform**: Windows, Linux, macOS

### Initialization
```powershell
# Clone or navigate to the project directory
cd "C:\PhishLens Project"

# Create a dedicated virtual environment
python -m venv .venv

# Activate virtual environment (PowerShell)
.\.venv\Scripts\Activate.ps1

# Upgrade pip and install in editable development mode
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

### Running M0 Baseline Verification
```powershell
# Execute pytest suite
pytest -v

# Run linting and static analysis checks
ruff check .
```

---

## 7. Security & Licensing

PhishLens is released under the **Apache-2.0 License**.  
All third-party dependencies are screened for security, active maintenance, and permissive licensing (BSD/ISC/MIT/Apache).
