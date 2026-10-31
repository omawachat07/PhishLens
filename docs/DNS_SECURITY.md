# DNS Security & Resolver Architecture

## 1. Overview & Threat Context

In email security analysis, Domain Name System (DNS) resolution is required to retrieve SPF TXT records, DKIM public keys, DMARC policy records, and MX host configurations.

However, resolving DNS records in adversarial contexts involves significant operational risks:
1. **DNS Amplification & DoS**: Maliciously crafted SPF records or loops can force an analyzer into endless recursive queries or resource exhaustion.
2. **Resolver Fingerprinting & Tracking**: Attackers can embed unique subdomains in SPF `exists:` mechanisms or DKIM selectors to detect when and where an email is analyzed.
3. **Non-Deterministic Testing**: Relying on live DNS in test suites leads to flaky tests, network dependencies, and unpredictable build environments.

To address these risks, PhishLens implements a strictly controlled, sandboxed DNS architecture.

---

## 2. Resolver Architecture

PhishLens defines a modular resolver hierarchy in `src/phishlens/auth/dns_resolver.py`:

```
               +----------------------+
               |   BaseDNSResolver    |
               +----------------------+
                          ^
                          |
            +-------------+-------------+
            |                           |
+----------------------+     +----------------------+
|   LiveDNSResolver    |     |    MockDNSResolver   |
+----------------------+     +----------------------+
 (Production / dnspython)     (Offline Testing / CI)
```

### 1. `BaseDNSResolver`
Abstract base class defining standard asynchronous/synchronous lookup methods:
- `resolve_txt(qname) -> Tuple[List[str], DNSObservation]`
- `resolve_a(qname) -> Tuple[List[str], DNSObservation]`
- `resolve_aaaa(qname) -> Tuple[List[str], DNSObservation]`
- `resolve_mx(qname) -> Tuple[List[Tuple[int, str]], DNSObservation]`
- `get_observations() -> List[DNSObservation]`

### 2. `LiveDNSResolver`
Production-grade resolver utilizing `dnspython` configured with defensive constraints:
- **Session Query Ceiling**: Enforces a strict maximum query limit per email analysis session (default `30`). Exceeding the ceiling immediately triggers an `ERROR` status, halting potential infinite loops.
- **Strict Timeouts**: Configurable query lifetime (default `5.0` seconds) to prevent slow-down attacks.
- **TTL-Aware Caching**: In-memory response cache respecting record TTLs (capped at 3600s), ensuring identical queries within a session do not generate duplicate network traffic.

### 3. `MockDNSResolver`
In-memory dictionary-backed resolver for offline execution:
- Completely decouples unit tests and CI pipelines from external network availability.
- Allows deterministic simulation of DNS timeouts, `NXDOMAIN`, `NO_RECORDS`, multiple records, and truncated payloads.

---

## 3. Telemetry & Observation Logging

Every query executed by any resolver implementation generates an immutable `DNSObservation` record:

```python
@dataclass
class DNSObservation:
    query_name: str
    query_type: str
    status: str  # 'SUCCESS', 'NXDOMAIN', 'NO_RECORDS', 'TIMEOUT', 'ERROR'
    records: List[str]
    error_message: Optional[str] = None
    ttl: Optional[int] = None
    timestamp: datetime = field(default_factory=datetime.now)
```

Observations are collected in the parent `AuthenticationReport`, providing complete forensic transparency into every DNS interaction executed during message evaluation.
