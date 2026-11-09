# PhishLens — Privacy, PII Protection & Data Governance Policy

**Document Version:** 1.0.0  
**Status:** Approved for Milestone M0  
**Project:** PhishLens (Project 03)  
**Classification:** Defensive Cybersecurity Tooling  

---

## 1. Core Privacy Architecture & Tenets

PhishLens is built upon **Local-First, Zero-Telemetry** engineering principles. Defensive cybersecurity tools must respect confidentiality; analysts often triage emails containing highly sensitive commercial secrets, legal correspondence, financial records, and Personally Identifiable Information (PII).

### Inviolable Privacy Principles
1. **Zero Phone-Home Telemetry**: PhishLens contains no usage analytics, no crash beacons, no cloud registration pings, and no telemetry libraries.
2. **Local Storage Only**: All investigation records, extracted metadata, and SQLite databases reside exclusively on the analyst's local workstation or internal enterprise infrastructure.
3. **Strict Separation of Hashes from Content**: External reputation queries transmit strictly one-way cryptographic digests (SHA-256) or isolated network artifacts (IP addresses, domain names). Message bodies, attachments, headers, and subjects are NEVER transmitted to cloud APIs.
4. **Analyst Consent Gate**: External network lookups are disabled by default and require explicit confirmation (`--consent` CLI flag or UI toggle).
5. **Air-Gapped Isolation Support**: Full offline operation is supported out of the box, disabling all outbound socket connections.

---

## 2. Personally Identifiable Information (PII) Protection

### 2.1 PII Logging Prohibition
Application logs (`phishlens.log` or stdout) are strictly prohibited from recording:
- Plaintext email recipient lists (`To:`, `Cc:`, `Bcc:`).
- User email bodies or subject lines.
- Authentication credentials, passwords, or session cookies found in phishing lures.
- API keys or credentials configured for external threat intelligence providers.

Logs record only operational metrics: Case IDs, module execution durations, counts of extracted indicators, and internal error tracebacks with sanitized arguments.

### 2.2 Optional PII Redaction in Exported Reports
When exporting reports for portfolio demonstration or external disclosure, PhishLens provides a `--sanitize-pii` flag:
- Email addresses are masked: `john.doe@company.com` $\rightarrow$ `j***e@c*****y.com`.
- Target names in Display Names are scrubbed: `John Doe <CEO>` $\rightarrow$ `[REDACTED_USER] <CEO>`.
- Internal IPv4 addresses in the 10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16 subnets are masked as `10.x.x.x` or `192.168.x.x`.

---

## 3. External Intelligence Reputation Policy

External reputation providers (e.g., VirusTotal, AbuseIPDB) are invaluable for threat verification, but public API submissions can inadvertently leak sensitive documents to multi-tenant intelligence pools.

```
+-------------------------------------------------------------------------+
|                    DATA PERMISSION BOUNDARY MATRIX                     |
+-------------------------------------------------------------------------+
| Data Attribute                  | Permitted to External API?            |
+---------------------------------+---------------------------------------+
| Attachment SHA-256 Hash         | YES (With Analyst Consent)            |
| Originating Client Public IP    | YES (With Analyst Consent)            |
| Extracted URL Domain Name       | YES (With Analyst Consent)            |
| Full Raw Email File (.eml)      | NEVER (Hardcoded Inviolable Ban)      |
| Attachment File Bytes           | NEVER (Hardcoded Inviolable Ban)      |
| Message Subject Line            | NEVER (Hardcoded Inviolable Ban)      |
| Email Body (Plain/HTML)         | NEVER (Hardcoded Inviolable Ban)      |
| Internal RFC 1918 IP Addresses  | NEVER (Filtered prior to lookup)      |
+---------------------------------+---------------------------------------+
```

---

## 4. Database Retention & Purge Procedures

### 4.1 Local SQLite Retention
By default, PhishLens retains investigation cases in `phishlens.db` on the local filesystem.
- Analysts have full sovereignty over the SQLite database file.
- Individual cases can be permanently purged using the UI or CLI:
  ```powershell
  phishlens cases delete --case-id <ID>
  ```
- All stored cases can be expunged:
  ```powershell
  phishlens cases purge --all
  ```

### 4.2 Shared Public Deployment Restriction (NOT READY)
> [!WARNING]
> **Multi-User Public Deployment: NOT READY**
> PhishLens does not provide multi-tenant isolation, user authentication, or row-level access control in its SQLite database layer. If deployed on a shared public server, all visitors share the same local database and could view one another's case history. PhishLens is strictly supported for single-analyst local workstations and air-gapped forensic laboratories. Do not deploy as an unauthenticated multi-user public web application.

### 4.3 Raw Artifact Storage Controls
- Configuration option `storage.store_raw_eml`:
  - When set to `false`, PhishLens parses and indexes forensic indicators in SQLite, but immediately drops and does not persist the raw `.eml` bytes.
  - When set to `true`, the raw bytes are stored locally for immutable forensic audit trails.
