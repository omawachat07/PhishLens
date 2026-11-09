# Security Policy & Defensive Architecture

## 1. Threat Model & Design Guarantees

PhishLens is a defensive email forensics platform engineered to inspect potentially weaponized payloads safely in a local environment.
The platform operates under the following strict guarantees:

1. **Passive In-Memory Inspection**:
   - Payloads are inspected as passive byte arrays in memory.
   - Attachments are never executed, spawned as system processes, or associated with host operating system file viewers.
   - HTML bodies are statically parsed for structure and links; they are never rendered in a web browser context.
2. **Defensive Decompression Bounding**:
   - Decompression of archives (ZIP, TAR) enforces strict limits on recursion depth ($\le 3$), member count ($\le 100$), individual entry size ($\le 20$ MB), cumulative uncompressed size ($\le 50$ MB), and compression ratios ($\le 100:1$).
   - Directory traversal attempts (`../`), absolute paths, and symbolic links are detected and neutralized without file extraction to disk.
3. **Analyst Consent Gate for External Threat Intelligence**:
   - Outbound queries to external threat intelligence providers (e.g. VirusTotal) require explicit prior analyst consent.
   - Zero raw email content, bodies, employee names, or attachments are ever uploaded externally.
   - URL query parameters and confidential paths are stripped prior to external domain queries.
   - Private (RFC 1918), loopback, link-local, documentation (TEST-NET-1/2/3, 2001:db8::), benchmarking (198.18.0.0/15), and shared address space (100.64.0.0/10) IP ranges are filtered locally and never sent across the network.
4. **Correlation-Aware Scoring**:
   - The engine prevents artificial risk score inflation by suppressing duplicate findings and bounding cross-source corroboration on the same underlying domain.
5. **Injection Defenses**:
   - Database operations use parameterized queries exclusively.
   - HTML reports sanitize all user-controlled text and contain zero active script elements (`<script>`).

---

## 2. Reporting a Vulnerability

If you discover a security vulnerability or boundary defect within PhishLens, please report it responsibly:

- **Private Reporting**: Open a private advisory via GitHub Security Advisories at [https://github.com/omawachat07/PhishLens/security/advisories/new](https://github.com/omawachat07/PhishLens/security/advisories/new).
- **Security Contact**: Alternatively, contact the maintainer directly via GitHub or at `omawachat07@gmail.com`.
- Please provide a detailed description of the vulnerability, reproduction steps, affected versions, and a proof of concept if applicable.
- We will acknowledge receipt within 48 hours and coordinate a coordinated disclosure timeline.
- Please do not publicly disclose vulnerabilities until a patch has been released.
