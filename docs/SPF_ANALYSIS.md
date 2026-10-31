# Sender Policy Framework (SPF) Analysis

## 1. Overview & Standard

PhishLens implements an independent evaluation engine for the **Sender Policy Framework (SPF)** according to **RFC 7208**.

SPF allows domain owners to publish authorized mail servers (by IP address or hostnames) in DNS TXT records. During SMTP ingestion, receiving Mail Transfer Agents (MTAs) verify whether the connecting client IP is authorized to transmit email on behalf of the envelope sender domain (`RFC 5321 MAIL FROM` or SMTP `HELO`/`EHLO`).

---

## 2. Security Boundaries & The Connecting IP Principle

### Strict Connecting IP Requirement
> [!IMPORTANT]
> **PhishLens never guesses connecting IPs from untrusted `Received` headers.**
> An arbitrary intermediate or spoofed email can contain synthetic `Received:` headers indicating fake source IP addresses. Evaluating SPF against an IP extracted from untrusted headers creates severe security vulnerabilities:
> 1. False negatives: Spoofed emails may appear to pass SPF if an analyst or system extracts an IP from a fabricated internal hop.
> 2. False positives: Legitimate forwarded emails may appear to fail SPF if evaluated against downstream forwarder IPs without proper boundary context.

### The `unavailable` Status
When an email is analyzed in PhishLens:
- If a verified perimeter gateway connecting IP is explicitly supplied via configuration or analyst input, `SPFEvaluator` performs independent RFC 7208 evaluation.
- If no verified connecting IP is supplied, PhishLens records `SPFResult.status = "unavailable"`, clearly documenting that independent verification could not be executed without guessing.
- Any upstream authentication results recorded in `Authentication-Results` or `Received-SPF` headers are preserved as **upstream observations** and clearly demarcated from independent verification.

---

## 3. RFC 7208 Mechanics & Limitations

### 1. DNS Lookup Limit (RFC 7208 §4.6.4)
To prevent DNS amplification and Denial of Service (DoS) attacks, RFC 7208 dictates that the total number of mechanisms and modifiers that do DNS lookups must not exceed **10**.
- Mechanisms counting toward the limit: `include`, `a`, `mx`, `ptr`, `exists`, and `redirect`.
- Mechanisms NOT counting: `all`, `ip4`, `ip6`.
- If the lookup count exceeds 10 at any point during evaluation, PhishLens terminates evaluation immediately and returns `permerror`.

### 2. Void Lookup Limit (RFC 7208 §4.6.4)
A void lookup is a DNS query that returns `NXDOMAIN` (RCODE 3) or `NO_RECORDS` (NODATA).
- RFC 7208 specifies that an SPF evaluator MUST limit void lookups to no more than **2**.
- If a third void query is encountered across any mechanism, evaluation terminates and returns `permerror`.

### 3. Loop & Recursion Protection
- Recursive `include:` or `redirect=` statements are detected by maintaining a set of `visited_domains`.
- If an included domain has already been visited in the current evaluation chain, a `permerror` is raised immediately.

---

## 4. Evaluated Mechanisms & Modifiers

| Mechanism / Modifier | Syntax | Evaluation Logic | Lookup Count |
| :--- | :--- | :--- | :--- |
| `ip4` | `ip4:<network>/<prefix>` | Matches connecting IPv4 against CIDR | 0 |
| `ip6` | `ip6:<network>/<prefix>` | Matches connecting IPv6 against CIDR | 0 |
| `a` | `a[:domain][/<prefix>]` | Resolves A/AAAA records for domain, matches client IP | 1 |
| `mx` | `mx[:domain][/<prefix>]` | Resolves MX records, then A/AAAA of MX hosts | 1 + MX count |
| `include` | `include:<domain>` | Recursively evaluates SPF record of target domain | 1 |
| `exists` | `exists:<domain>` | Tests if A record exists for constructed domain | 1 |
| `all` | `[qualifier]all` | Catch-all mechanism matching any client IP | 0 |
| `redirect=` | `redirect=<domain>` | Replaces current policy evaluation with target | 1 |
| `exp=` | `exp=<domain>` | Explanation string pointer (ignored for verdicts) | 0 |

### Qualifiers
- `+` (Pass): Client IP authorized (default if qualifier omitted).
- `-` (Fail): Client IP explicitly unauthorized (hard fail).
- `~` (SoftFail): Client IP not authorized, but domain advises acceptance with tagging.
- `?` (Neutral): Domain makes no assertion regarding authorization.

---

## 5. Result Model

Independent SPF evaluations produce an `SPFResult` dataclass instance containing:
- `status`: One of `pass`, `fail`, `softfail`, `neutral`, `none`, `temperror`, `permerror`, `unavailable`.
- `relevant_domain`: Evaluated sender domain.
- `client_ip`: Explicit connecting client IP.
- `sender`: RFC 5321 envelope sender address.
- `record`: The raw TXT SPF record selected for evaluation.
- `dns_lookups_count`: Total DNS lookups performed (max 10).
- `void_lookups_count`: Total void lookups performed (max 2).
- `mechanisms_evaluated`: Sequence of mechanisms processed.
- `error_or_limitation`: Detailed explanation if an error or boundary condition occurred.
- `evidence`: Structured forensic key-value observations.
