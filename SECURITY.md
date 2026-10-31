# Security Policy & Defensive Architecture

## 1. Threat Model & Design Guarantees

PhishLens is a defensive email forensics platform designed to inspect potentially weaponized payloads safely.
The platform operates under the following non-negotiable guarantees:

1. **Passive In-Memory Inspection**:
   - Payloads are inspected as passive byte arrays.
   - Attachments are never executed, spawned as processes, or associated with host file viewers.
2. **Defensive Decompression Bounding**:
   - Decompression of archives (ZIP, TAR) enforces strict limits on recursion depth ($\le 3$), member count ($\le 100$), individual entry size ($\le 20$ MB), cumulative size ($\le 50$ MB), and compression ratios ($\le 100:1$).
   - Directory traversal attempts (`../`) are detected and neutralized.
3. **Analyst Consent Gate for External Intelligence**:
   - Outbound queries to external threat intelligence providers (e.g. VirusTotal) require explicit prior analyst consent.
   - Zero raw email content, bodies, headers, or attachments are ever uploaded externally.
   - URL query parameters and confidential paths are stripped prior to external query.
   - Private, link-local, loopback, and reserved IP ranges are filtered locally and never sent across the network.
4. **Injection Defenses**:
   - Database operations use parameterized queries exclusively.
   - HTML reports sanitize all user-controlled text and contain zero active script elements (`<script>`).
