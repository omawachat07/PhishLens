# PhishLens SOC Web Interface User Guide (Milestone M9)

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

### 📊 Operations Dashboard
- High-level KPIs: Total investigations, malicious phishing detections, suspicious alerts, and average risk score.
- Real-time recent activity table with one-click case inspection.

### 🔬 New Email Investigation
- **Ingestion**: Drag and drop `.eml` files or paste raw RFC 5322 text.
- **Privacy Controls**:
  - `Force Strict Offline Mode`: Locks out all network activity and uses local synthetic DNS resolvers.
  - `Grant Consent for External Threat Intelligence`: Authorizes queries to VirusTotal/reputation feeds. Only public SHA-256 hashes and stripped domains are queried; raw email bodies and attachments are **never** uploaded.

### 🔍 Case Investigation Deep-Dive
- Multi-tab breakdown for in-depth analyst triage:
  1. **Overview**: Executive summary, risk score meter, and categorical distribution.
  2. **Routing & Headers**: Transit hops, claimed vs peer IPs, routing latency, and identity spoofing indicators.
  3. **Authentication**: SPF, DKIM, and DMARC (RFC 9989 compliant).
  4. **URLs & Domains**: Extracted links, defanged representations, and lookalike impersonation alerts.
  5. **Attachments**: Passive sniffed file signatures, macro/active content detection, and bounded archive trees.
  6. **Reputation**: Threat intelligence engine scores (if consent was granted).
  7. **Findings**: Full forensic findings inventory with confidence ratings and explicit investigative limitations.
  8. **Deliverables**: One-click downloads for JSON, Markdown, and sanitized HTML reports.

### 🗄️ Case History & Search
- Full-text search by Case ID, Subject keyword, or SHA-256 hash.
- Filter by SOC verdict (`LIKELY_PHISHING`, `SUSPICIOUS`, `INCONCLUSIVE`, `LIKELY_LEGITIMATE`).
- Permanent case record deletion.

### ⚙️ Platform Diagnostics
- Real-time environment telemetry, database paths, and trusted gateway allowlist status.
