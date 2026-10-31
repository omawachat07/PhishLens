# Consent-Gated Reputation Enrichment (Milestone M6)

## 1. Overview & Privacy Principles

External threat intelligence lookups introduce severe operational and privacy hazards if handled carelessly:
- Sending full raw email content, headers, or recipient addresses externally leaks confidential enterprise intelligence.
- Querying full URLs with embedded session tokens or user parameters leaks access credentials.
- Automating external lookups without operator knowledge can trigger vendor tracking or tip off adversaries.

To address these risks, PhishLens adheres strictly to the following principles:

1. **Mandatory Explicit Analyst Consent**: No outbound network requests are performed unless an analyst explicitly supplies a valid `ConsentRecord(granted=True)`. If consent is omitted or declined, the platform operates in 100% offline mode.
2. **Zero Raw Payload Leakage**: Raw email bodies, headers, and attachments are **never** uploaded or sent across the network.
3. **Observables Only**:
   - **Attachments**: Only the SHA-256 cryptographic digest is queried.
   - **URLs**: Query parameters, fragments, userinfo, and port numbers are strictly stripped; only the bare domain or host is queried.
   - **IP Addresses**: Local, private (RFC 1918), loopback (`127.0.0.1`), link-local, and reserved IP ranges are detected locally and **never** queried externally.
4. **Local In-Memory Caching**: Identical observables queried during an analysis session are served from memory to minimize API consumption and avoid unnecessary network calls.
5. **Fail-Safe Offline Operation & Precise Response Semantics**:
   - **HTTP 404 (`NotFoundError`)**: Signifies an observable is *unknown* or has never been analyzed by the provider. It is explicitly represented as `status="not_found"`, `is_known=False`, and is **never** interpreted as proof that an indicator is clean or safe.
   - **HTTP 401/403**: Represents authentication or authorization failure (`status="auth_failure"`, `is_known=False`).
   - **HTTP 429**: Represents provider rate-limiting (`status="rate_limited"`, `is_known=False`).
   - **Zero Detections (HTTP 200)**: Accurately recorded as `status="success"`, `is_known=True`, with 0 malicious engines out of N scanned. This represents the provider's current scanning coverage, **not** a certificate of unconditional safety.
   - **Provider Errors Never Lower Risk**: Provider outages, rate limits, or missing entries never subtract from risk scores or convert suspicious indicators into `LIKELY_LEGITIMATE`. All score impacts are non-negative.

## 2. Architecture & Extensibility

```
                   [ Observables from M2, M4, M5 ]
                     (Public IPs, Domains, Hashes)
                                   │
                                   ▼
                       [ Consent Gatekeeper ]
                       (ConsentRecord.granted == True?)
                                   │
                    ┌──────────────┴──────────────┐
                   YES                            NO
                    │                              │
                    ▼                              ▼
          [ Privacy Filter ]               [ Offline Mode ]
        (Filter RFC 1918 IPs,             (Skip Lookups,
        Strip URL Query Params)            Status: NO_CONSENT)
                    │
                    ▼
          [ Local Cache Check ]
                    │
        ┌───────────┴───────────┐
     Cache Hit              Cache Miss
        │                       │
        ▼                       ▼
  [ Return Cached ]    [ Provider Dispatch ]
                        - VirusTotalProvider
                        - MockReputationProvider
                                │
                                ▼
                    [ ReputationReport ]
                    - Evidence-grounded findings
                    - Engine detection counts
                    - Explicit analytical limitations
```

## 3. Finding Definitions

| Finding ID | Category | Severity | Description |
| :--- | :--- | :--- | :--- |
| `REP-HASH-001` | `REPUTATION` | `CRITICAL` | Attachment SHA-256 hash flagged malicious by multiple antivirus/threat intelligence engines |
| `REP-DOM-001` | `REPUTATION` | `HIGH` | Domain hostname flagged malicious by threat intelligence providers |
| `REP-IP-001` | `REPUTATION` | `HIGH` | Connecting public IP address flagged malicious by threat intelligence feeds |
