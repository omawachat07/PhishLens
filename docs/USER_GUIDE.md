# PhishLens — User Guide & Investigation Manual

## 1. Prerequisites & Installation

Ensure PhishLens is installed with UI support:
```bash
# Install with UI dependencies
pip install -e ".[ui]"

# Or install all development and UI dependencies
pip install -e ".[dev,ui,enrichment]"
```

## 2. Launching the Web Application

To launch the PhishLens Streamlit interface:
```bash
streamlit run src/phishlens/ui/app.py
```
By default, the server listens at `http://localhost:8501`.

## 3. Navigating the Interface

### 🛡️ Security Overview
- High-level KPIs: Total Analysed, Mean Risk Score (without misleading verdict badges), Likely Phishing, Suspicious, Inconclusive, and Likely Legitimate.
- Clear denominators on every card (e.g., `N = 10 verified cases`, `3/10 (30.0%)`).
- Real-time recent activity table with one-click case inspection.

### 🔬 Email Investigation
- **Ingestion**:
  - Drag and drop `.eml`, `.txt`, or `.msg` files.
  - Paste raw RFC 5322 text.
  - Explore pre-configured **Synthetic Demonstration Scenarios** in an isolated, ephemeral sandbox that never contaminates production case history.
- **Privacy Controls**:
  - `Force Strict Offline Mode`: Locks out all network activity and uses local synthetic DNS resolvers.
  - `Grant Consent for External Threat Intelligence`: Authorizes queries to VirusTotal/reputation feeds. Only public SHA-256 digests and stripped domains are queried; raw email bodies and attachments are **never** uploaded.

### 🔗 URL & Domain Analysis
- Analyze standalone URLs, hostnames, and IP literals safely without sandbox detonation.
- Detects token combosquatting, Damerau-Levenshtein edit distances, and IDN Punycode homoglyphs.

### 🔑 File Hash Lookup
- Paste MD5, SHA-1, or SHA-256 hashes to verify threat indicators.
- Local in-memory file hasher calculates hashes and detects file signatures (PE, ELF, ZIP, macros) without uploading file bytes.
- Optional opt-in threat intelligence lookup for cryptographic digests.

### 🔍 Investigation Deep-Dive
- Comprehensive breakdown across 10 forensic sections:
  1. **Overview**: Executive summary, risk score meter, and categorical distribution.
  2. **Routing & Headers**: Transit hops, claimed vs peer IPs, routing latency, and identity spoofing indicators.
  3. **Authentication**: SPF, DKIM, and DMARC (RFC 9989 compliant).
  4. **URLs & Domains**: Extracted links, defanged representations, and lookalike impersonation alerts with Floating UI detail popovers.
  5. **Attachments**: Passive sniffed file signatures, macro/active content detection, and bounded archive trees.
  6. **Reputation**: Threat intelligence engine scores (if consent was granted).
  7. **Findings**: Full forensic findings inventory with confidence ratings and explicit investigative limitations.
  8. **Deliverables**: One-click downloads for JSON, Markdown, and sanitized HTML reports.
  9. **Forensic Timeline**: Chronological event trace from transmission to analysis.

### 🧪 Detection Engineering Lab
- Benchmark versioned detection rules across synthetic and real-world corpora.
- Confusion matrix analytics with real measured denominators ($N$).

### 🗄️ Case History & Search
- Full-text search by Case ID, Subject keyword, or SHA-256 hash.
- Filter by verdict (`LIKELY_PHISHING`, `SUSPICIOUS`, `INCONCLUSIVE`, `LIKELY_LEGITIMATE`).
- Permanent case record deletion.

### 📦 Exports & Integrations
- Export 6 standardized, verifiable artifacts:
  1. **Full JSON Investigation Report**: Complete structured forensic case record.
  2. **Markdown Investigation Summary**: Human-readable brief for ticketing or case notes.
  3. **SOC Incident Handoff**: Tier 1/2 response checklist and ticketing export.
  4. **Threat Indicators (STIX 2.1)**: Normalized observables (domains, IPs, URLs, hashes).
  5. **Attachment Hash Report**: Static attachment triage and MIME signatures.
  6. **Evidence Integrity Manifest**: Cryptographic evidence preservation record and hash seal.

### 🛡️ Threat Intelligence & Observables
- Monitored brand watchlist and suspicious TLD lists (locally bundled static heuristic dictionaries).
- Local in-memory reputation cache telemetry.

### ⚙️ Privacy & Defensive Safety
- Complete review of zero-execution guarantees, decompression bounding, and SQL injection defenses.
- Deployment notice: Shared public multi-user deployment is **NOT READY**; single-analyst local workstation deployment is supported.
