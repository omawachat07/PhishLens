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
5. **Fail-Safe Offline Operation**: If external reputation providers timeout, return rate limits (HTTP 429), or encounter authentication errors, PhishLens logs structured diagnostic notes and completes local analysis without crashing.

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
