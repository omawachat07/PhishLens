# DMARC Policy Evaluation & Identifier Alignment (RFC 9989)

## 1. Overview & Standard Evolution

PhishLens evaluates domain policies and alignment under **RFC 9989 (Domain-based Message Authentication, Reporting, and Conformance - DMARC)** published in **May 2026**.

RFC 9989 elevates DMARC to an official IETF **Proposed Standard**, obsoleting the legacy Informational specifications **RFC 7489** and **RFC 9091**.

DMARC binds the results of SPF (RFC 7208) and DKIM (RFC 6376) to the domain displayed in the visible RFC 5322 `From:` header. It allows domain owners to publish policy instructions dictating how receivers should handle messages asserting their domain when authentication fails.

---

## 2. Policy Discovery: The RFC 9989 DNS Tree Walk

### 1. Shift from Public Suffix List to DNS Tree Walk
Under legacy RFC 7489, receivers relied on an externally maintained, static Public Suffix List (PSL) to infer an organization's boundary (e.g. separating `example.co.uk` from `co.uk`), issuing at most two queries (`_dmarc.<from_domain>` and `_dmarc.<org_domain>`).

RFC 9989 eliminates mandatory reliance on external flat files in favor of native DNS discovery using the **DNS Tree Walk algorithm**:
1. The evaluator queries `_dmarc.<from_domain>`.
2. If no valid `v=DMARC1` record is found, the evaluator climbs the DNS hierarchy label-by-label toward the root (e.g., `_dmarc.sub.corp.example.com` $\rightarrow$ `_dmarc.corp.example.com` $\rightarrow$ `_dmarc.example.com`).
3. The domain where the valid policy record is located establishes the policy configuration and defines the Organizational Domain boundary.

### 2. Query Caps & Denial-of-Service Defense
To prevent DNS amplification and resource exhaustion from deeply nested spoofed subdomains:
- **Maximum 8 DNS Queries**: RFC 9989 caps the tree walk at a strict ceiling of **8 queries**. If no record is found after 8 lookups, the walk terminates and returns `status="none"`.
- **7-Label Truncation Rule (RFC 9989 §4.8)**: If the initial Author Domain possesses $\ge 8$ labels (e.g. `l1.l2.l3.l4.l5.l6.l7.corp.example.com`), the receiver immediately truncates the leftmost labels down to 7 labels before querying parent nodes.

### 3. Standards-Based Justification for Retaining PSL
While RFC 9989 establishes the DNS Tree Walk as the primary policy discovery mechanism, PhishLens retains the **Public Suffix List (via `tldextract`)** as a secondary safety boundary and alignment fallback:
1. **Safety Boundary**: Prevents the tree walk from climbing into public registries (e.g. `_dmarc.co.uk` or `_dmarc.com`) in the absence of explicit `psd=y` signals.
2. **Alignment Fallback**: When evaluating relaxed SPF/DKIM identifier alignment for domains where no DMARC record is published across the tree walk, PSL determines the organizational boundary.

---

## 3. RFC 9989 Tag Specification & Syntax Updates

| Tag | Status in RFC 9989 | Description & Semantics |
| :--- | :--- | :--- |
| `v=` | **Mandatory** | Must be `DMARC1` and must appear first. |
| `p=` | **Mandatory** | Policy for author domain: `none`, `quarantine`, `reject`. |
| `sp=` | **Optional** | Subdomain policy. Inherited by subdomains if discovered at ancestor node. |
| `np=` | **New (RFC 9989)** | Non-existent subdomain policy (`none`, `quarantine`, `reject`). Governs subdomains that return `NXDOMAIN`. |
| `psd=` | **New (RFC 9989)** | Public Suffix Domain flag: `y` (is PSD), `n` (is Org Domain), `u` (unknown/default). Stops tree walk when `psd=y` is encountered at an ancestor level. |
| `t=` | **New (RFC 9989)** | Testing mode flag: `y` (testing mode enabled), `n` (inactive). |
| `pct=` | **Obsolete / Removed** | Percentage sampling tag has been **removed** from RFC 9989. Conforming receivers MUST apply policy to 100% of messages. Legacy records with `pct` are logged for forensic evidence but enforced at 100%. |
| `aspf=` | **Optional** | SPF alignment mode: `r` (relaxed, default), `s` (strict). |
| `adkim=` | **Optional** | DKIM alignment mode: `r` (relaxed, default), `s` (strict). |

---

## 4. Identifier Alignment Mechanics

DMARC requires that at least one underlying authentication mechanism (SPF or DKIM) passes **and** aligns with the visible `From:` header domain.

### 1. SPF Alignment
- **Relaxed Alignment (`aspf=r`, default)**: The RFC 5321 `MAIL FROM` envelope domain and the RFC 5322 `From:` header domain must share the same organizational domain (discovered via Tree Walk or PSL).
- **Strict Alignment (`aspf=s`)**: The `MAIL FROM` domain and the `From:` header domain must match identically.

### 2. DKIM Alignment
- **Relaxed Alignment (`adkim=r`, default)**: The DKIM signing domain (`d=` tag) and the visible `From:` header domain must share the same organizational domain.
- **Strict Alignment (`adkim=s`)**: The DKIM signing domain (`d=` tag) and the visible `From:` header domain must match identically.

---

## 5. Result Model

DMARC evaluations produce a `DMARCResult` dataclass:
- `status`: `pass`, `fail`, `none`, `temperror`, or `permerror`.
- `from_domain`: Extracted visible `From` domain.
- `policy_domain`: Domain where the DMARC record was discovered via Tree Walk.
- `organizational_domain`: Effective organizational boundary domain.
- `policy`: Published policy (`none`, `quarantine`, `reject`).
- `subdomain_policy`: Published `sp` tag if present.
- `np_policy`: RFC 9989 non-existent subdomain policy if present.
- `psd_tag`: Discovered `psd` tag (`y`, `n`, `u`).
- `tree_walk_queries`: Ordered list of all DNS queries executed during discovery.
- `percentage`: Fixed at 100 per RFC 9989.
- `disposition`: Effective disposition (`none`, `quarantine`, `reject`).
- `spf_aligned`: Boolean indicating if SPF passed and aligned.
- `dkim_aligned`: Boolean indicating if at least one DKIM signature passed and aligned.
