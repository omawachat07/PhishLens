# DMARC Policy Evaluation & Identifier Alignment

## 1. Overview & Standard

PhishLens evaluates domain policies and alignment under **RFC 7489 (Domain-based Message Authentication, Reporting, and Conformance - DMARC)**.

DMARC binds the results of SPF (RFC 7208) and DKIM (RFC 6376) to the domain displayed in the visible RFC 5322 `From:` header. It allows domain owners to specify how receivers should handle messages claiming to originate from their domain when authentication fails.

---

## 2. Policy Discovery & Organizational Domain Fallback

### 1. Direct Domain Policy Query
The evaluator extracts the domain from the visible RFC 5322 `From:` header and issues a DNS TXT query for:
`_dmarc.<from_domain>`

### 2. Organizational Domain Fallback
If no DMARC record exists at the direct domain name and the domain is a subdomain, RFC 7489 mandates querying the **Organizational Domain**:
1. PhishLens isolates the organizational domain using the Public Suffix List via `tldextract` (e.g., `sub.corp.example.co.uk` -> organizational domain `example.co.uk`).
2. The evaluator issues a second query for `_dmarc.<org_domain>`.
3. If found, the subdomain inherits the organizational policy or applies the subdomain policy tag `sp=` if specified.

---

## 3. Identifier Alignment Mechanics

DMARC requires that at least one underlying authentication mechanism (SPF or DKIM) passes **and** aligns with the visible `From:` header domain.

### 1. SPF Alignment
- **Relaxed Alignment (`aspf=r`, default)**: The RFC 5321 `MAIL FROM` envelope domain and the RFC 5322 `From:` header domain must share the same organizational domain.
- **Strict Alignment (`aspf=s`)**: The `MAIL FROM` domain and the `From:` header domain must match identically.

### 2. DKIM Alignment
- **Relaxed Alignment (`adkim=r`, default)**: The DKIM signing domain (`d=` tag) and the visible `From:` header domain must share the same organizational domain.
- **Strict Alignment (`adkim=s`)**: The DKIM signing domain (`d=` tag) and the visible `From:` header domain must match identically.

---

## 4. Policy Enforcement & Dispositions

When neither SPF nor DKIM achieves both a passing result and identifier alignment, DMARC evaluation fails. The published domain policy determines the required disposition:

| Policy (`p=`) | Meaning | Receiver Action |
| :--- | :--- | :--- |
| `none` | Monitoring only | Deliver normally; generate aggregate report. |
| `quarantine` | Suspicious | Deliver to spam/junk folder or quarantine queue. |
| `reject` | Unauthorized | Reject message during SMTP transaction. |

### Subdomain Policy (`sp=`)
Domain owners can publish `sp=reject` at the organizational domain while retaining `p=none` for the root, enforcing strict controls over unmanaged subdomains.

### Percentage Sampling (`pct=`)
The `pct=` tag specifies the percentage of failing messages to which the policy should apply (default 100). If `pct < 100`, messages outside the sample fall back to the next weaker disposition (e.g. `quarantine` drops to `none`).

---

## 5. Result Model

DMARC evaluations produce a `DMARCResult` dataclass:
- `status`: `pass`, `fail`, `none`, `temperror`, or `permerror`.
- `from_domain`: Extracted visible `From` domain.
- `policy_domain`: Domain where the DMARC record was discovered.
- `policy`: Published policy (`none`, `quarantine`, `reject`).
- `subdomain_policy`: Published `sp` tag if present.
- `disposition`: Effective disposition (`none`, `quarantine`, `reject`).
- `spf_aligned`: Boolean indicating if SPF passed and aligned.
- `dkim_aligned`: Boolean indicating if at least one DKIM signature passed and aligned.
- `spf_mode`: Alignment mode (`relaxed` or `strict`).
- `dkim_mode`: Alignment mode (`relaxed` or `strict`).
- `percentage`: Value of the `pct` tag.
- `record`: Raw discovered DMARC TXT record.
