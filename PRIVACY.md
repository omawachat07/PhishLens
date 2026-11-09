# PhishLens — Privacy, PII Protection & Data Governance Policy

**Project:** PhishLens  
**Classification:** Defensive Cybersecurity Tooling  
**Reference Document:** See [docs/PRIVACY.md](docs/PRIVACY.md) for the full policy specification.

---

## 1. Core Privacy Architecture & Tenets

PhishLens is built upon **Local-First, Zero-Telemetry** engineering principles. Defensive cybersecurity tools must respect confidentiality; analysts often triage emails containing highly sensitive commercial correspondence, financial records, and Personally Identifiable Information (PII).

### Inviolable Privacy Principles
1. **Zero Phone-Home Telemetry**: PhishLens contains no usage analytics, no crash beacons, no cloud registration pings, and no telemetry libraries.
2. **Local Storage Only**: All investigation records, extracted metadata, and SQLite databases reside exclusively on the analyst's local workstation or internal enterprise infrastructure.
3. **Strict Separation of Hashes from Content**: External reputation queries transmit strictly one-way cryptographic digests (SHA-256) or isolated network artifacts (IP addresses, domain names). Message bodies, attachments, headers, and subjects are NEVER transmitted to cloud APIs.
4. **Analyst Consent Gate**: External network lookups are disabled by default and require explicit confirmation (UI toggle or `--consent` CLI flag).
5. **Air-Gapped Isolation Support**: Full offline operation is supported out of the box, disabling all outbound socket connections.

---

## 2. Multi-User Public Deployment Restriction

> [!WARNING]
> **Shared Multi-Tenant Public Deployment: NOT READY**  
> PhishLens is engineered for **single-analyst local workstation triage** and air-gapped forensic analysis. Shared public web deployment (where untrusted visitors concurrently share a single server instance) is **NOT READY**.
> The default SQLite database (`phishlens.db`) does not provide multi-tenant isolation, row-level access control, or per-user session encryption. Do not host this application as an open multi-user public service without an external authentication proxy, per-user database partitioning, or containerized sandboxing per visitor.

---

## 3. Data Permission Boundary Matrix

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

## 4. Local Retention & Deletion

By default, PhishLens stores cases in `phishlens.db` on your local filesystem.
- Individual cases can be permanently purged using the UI or CLI: `phishlens cases delete --case-id <ID>`.
- All stored cases can be purged: `phishlens cases purge --all`.
