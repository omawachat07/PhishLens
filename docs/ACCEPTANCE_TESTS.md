# PhishLens — Acceptance Testing & Verification Strategy

**Document Version:** 1.0.0  
**Status:** Approved for Milestone M0  
**Project:** PhishLens (Project 03)  
**Classification:** Defensive Cybersecurity Tooling  

---

## 1. Testing Philosophy & Defensive Safety Mandates

PhishLens is a defensive security platform. Testing must never endanger the testing environment, CI runners, or developer workstations.

### Inviolable Testing Guardrails
1. **100% Synthetic Datasets**: All test emails, headers, and simulated attacks must be strictly synthetic. No real employee, customer, or live production phishing samples containing un-neutered active exploits may be stored in the repository.
2. **RFC 2606 Reserved Names**: Domains used in tests must utilize reserved TLDs (`.example`, `.test`, `.invalid`, `.localhost`) or RFC 2606 second-level domains (`example.com`, `example.org`, `example.net`), with synthetic typosquat variations (e.g., `examp1e.com`).
3. **Zero Active Payloads**: Attachments in fixtures are harmless mock files (e.g., standard ASCII text, empty zero-filled buffers, or test EICAR strings where explicitly mocked).
4. **Deterministic Mocking**: All network operations (DNS resolution, external API queries) must have offline mock fixtures for unit and integration testing.

---

## 2. Test Taxonomy

```
tests/
├── conftest.py                   # Global fixtures (temp dirs, synthetic email loaders)
├── unit/                         # Isolated component tests (no IO, mocked DNS)
│   ├── test_foundation.py        # M0 structure and package metadata
│   ├── test_parsers.py           # M1 RFC 5322 & MIME parsing
│   ├── test_hops.py              # M2 Received header traversal & delay calculation
│   ├── test_auth_spf.py          # M3 SPF evaluation logic
│   ├── test_auth_dkim.py         # M3 DKIM signature verification
│   ├── test_auth_dmarc.py        # M3 DMARC alignment logic
│   ├── test_impersonation.py     # M4 Lookalike & homoglyph detection
│   ├── test_urls.py              # M5 URL extraction, defanging, and lexical rules
│   ├── test_attachments.py       # M6 Attachment inspection, hashes, and magic bytes
│   ├── test_enrichment.py        # M7 Gateway consent and air-gapped fallback
│   ├── test_scorer.py            # M8 Explainable scoring engine
│   └── test_storage.py           # M8 SQLite persistence and case querying
├── integration/                  # End-to-end pipeline tests
│   ├── test_pipeline_clean.py    # Clean legitimate email scenario
│   ├── test_pipeline_phish.py    # Multi-vector weaponized phishing scenario
│   └── test_resource_limits.py   # MIME bomb & oversized payload defense
└── fixtures/
    └── synthetic/                # Harmless, version-controlled .eml test files
        ├── benign_standard.eml
        ├── auth_spf_fail.eml
        ├── auth_dkim_tampered.eml
        ├── auth_dmarc_reject.eml
        ├── lookalike_homoglyph.eml
        ├── suspicious_urls.eml
        ├── disguised_attachment.eml
        └── nested_mime_bomb.eml
```

---

## 3. Milestone-by-Milestone Acceptance Criteria

### Milestone M0: Project Foundation & Architecture (Current)
- [x] Dedicated project directory `C:\PhishLens Project` verified and initialized with Git.
- [x] Python 3.11+ environment verified (Python 3.14.8 AMD64).
- [x] Clean directory layout established (`src/phishlens/`, `config/`, `docs/`, `tests/`).
- [x] All 9 comprehensive architectural and specification documents generated.
- [x] Package metadata and configuration templates created (`pyproject.toml`, `requirements.txt`).
- [x] Baseline test suite passes with 0 failures (`pytest -v`).
- [x] Zero business logic for M1+ implemented (strict milestone boundary preserved).

### Milestone M1: Raw Email Ingestion & Safe Header Parsing
- [ ] Safe ingestion of `.eml` (RFC 5322) and `.msg` formats.
- [ ] Preservation of duplicate headers without overwriting.
- [ ] Enforcement of resource limits: rejection of emails $> 25\text{ MB}$, header truncation warning at $> 500$ lines, recursion abort at $> 100$ MIME parts.
- [ ] Successful extraction of body text (plain and HTML) with safe encoding fallback.

### Milestone M2: Routing-Hop Reconstruction
- [ ] Traversal of `Received` headers from originating host to receiving gateway.
- [ ] Accurate calculation of hop transit latency ($\Delta t$).
- [ ] Identification and flagging of negative transit delays ($< -60\text{ s}$).
- [ ] Extraction of client IP, reverse DNS (PTR), and TLS ciphers per hop.

### Milestone M3: Independent Email Authentication Engine
- [ ] Independent evaluation of SPF against mock DNS TXT records.
- [ ] Cryptographic verification of DKIM body hash and RSA/Ed25519 signature.
- [ ] Evaluation of DMARC strict and relaxed alignment across SPF and DKIM.
- [ ] Explicit differentiation between upstream `Authentication-Results` and verified results.
- [ ] Graceful handling of DNS timeouts without fabricating records (`TEMPFAIL`).

### Milestone M4: Lookalike Domain & Sender Impersonation
- [ ] Identification of IDN Punycode homoglyphs (e.g., Cyrillic characters in domain names).
- [ ] Calculation of Levenshtein edit distance $\le 2$ against protected brand dictionaries.
- [ ] Detection of Display Name spoofing (display name containing corporate identity with external sender address).
- [ ] Detection of Reply-To diversion attacks.

### Milestone M5: Safe URL & Body Indicator Extraction
- [ ] Extraction of all hyperlinks from plain text and HTML bodies.
- [ ] Automatic defanging of all extracted URLs in memory and outputs (`hxxp://`, `[.]`).
- [ ] Detection of raw IP URLs, open redirect parameters, and URL shorteners.
- [ ] Zero automated HTTP requests dispatched to extracted URLs.

### Milestone M6: Static Attachment Inspection & Hashing
- [ ] Static extraction and MD5, SHA-1, SHA-256 fingerprinting.
- [ ] Magic byte inspection detecting mismatched extensions (e.g., Windows PE disguised as `.pdf`).
- [ ] Detection of double extensions (`.pdf.exe`) and Unicode RTLO characters (`U+202E`).
- [ ] Zero attachment detonation or execution.

### Milestone M7: Consent-Controlled External Reputation Gateway
- [ ] Outbound intelligence queries disabled by default.
- [ ] Queries permitted ONLY with explicit consent flag.
- [ ] Transmission strictly limited to SHA-256 hashes, hostnames, or IPs (zero payload uploads).
- [ ] Air-Gapped mode completely disables outbound sockets.

### Milestone M8: Explainable Scoring, Case Store & Reporting
- [ ] Aggregation of rule findings into a 0–100 Threat Score.
- [ ] Full evidence linkage: every score increment points to rule ID, description, and source evidence.
- [ ] Case persistence and indexing in SQLite (`cases`, `hops`, `indicators`).
- [ ] Generation of standardized JSON and Markdown reports.

### Milestone M9: SOC-Aesthetic Hacker UI (Streamlit)
- [ ] Dark cybersecurity visual theme (near-black, neon green, cyan accents, monospace fonts).
- [ ] Interactive timeline graph for routing hops.
- [ ] Investigation panels for authentication alignment, defanged URLs, and attachments.
- [ ] Case history search and report export interface.

### Milestone M10: Packaging, End-to-End Verification & Release
- [ ] 100% pass rate across the full synthetic test suite.
- [ ] Test coverage $\ge 90\%$ on core detection modules.
- [ ] Clean linting and typing verification (`ruff check`, `mypy src`).
- [ ] Production-ready documentation and portfolio artifacts.

---

## 4. Automated CI Execution Specification

The automated CI workflow (`.github/workflows/ci.yml`) runs on GitHub Actions upon every pull request and push to `main`:
1. **Matrix**: Python 3.11, 3.12, 3.13.
2. **Linter**: `ruff check .` (enforces PEP 8, import sorting, bugbear security rules).
3. **Type Checker**: `mypy src --strict` (prevents runtime type errors).
4. **Test Suite**: `pytest -v --cov=phishlens --cov-report=term-missing` (enforces test coverage thresholds).
