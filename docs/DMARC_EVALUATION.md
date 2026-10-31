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
- **Maximum 8 DNS Queries**: RFC 9989 §4.10 caps the tree walk at a strict ceiling of **8 queries** total across the Author Domain and parent domains. If no record is found within 8 lookups, the walk terminates and returns `status="none"`.
- **7-Label Truncation Rule (RFC 9989 §4.10)**: If the initial Author Domain possesses $> 8$ labels (e.g. `l1.l2.l3.l4.l5.l6.l7.corp.example.com`), query 1 checks the Author Domain, and query 2 immediately jumps to the domain formed by the rightmost 7 labels before proceeding upward label-by-label.

### 3. Elimination of Public Suffix List Fallback
Under RFC 9989, the DNS Tree Walk is fully authoritative for discovering the Organizational Domain and evaluating relaxed SPF and DKIM identifier alignment. The Public Suffix List (PSL) has been completely removed from the DMARC evaluation path and cannot override or substitute for Tree Walk results.

---

## 3. RFC 9989 Tag Specification & Syntax Updates

| Tag | Status in RFC 9989 | Description & Semantics |
| :--- | :--- | :--- |
| `v=` | **Mandatory** | Must be `DMARC1` and must appear first. |
| `p=` | **Mandatory** | Policy for author domain: `none`, `quarantine`, `reject`. |
| `sp=` | **Optional** | Subdomain policy. Inherited by subdomains if discovered at ancestor node. |
| `np=` | **New (RFC 9989 §4.7)** | Non-existent subdomain policy (`none`, `quarantine`, `reject`). Governs subdomains that return `NXDOMAIN`. Does not apply to the root Organizational Domain itself. |
| `psd=` | **New (RFC 9989 §4.8)** | Public Suffix Domain flag: `y` (is PSD), `n` (is Org Domain), `u` (unknown/default). Stops tree walk when `psd=y` is encountered at an ancestor level. |
| `t=` | **New (RFC 9989 §4.7)** | Policy test mode tag (`y`, `n`). Default is `n`. Valid values are `y` and `n`. Invalid values default to `n` and do not activate test mode. |
| `pct=` | **Obsolete / Removed** | Percentage sampling tag has been **removed** from RFC 9989. Conforming receivers MUST apply policy to 100% of messages. Legacy records with `pct` are logged for forensic evidence but enforced at 100%. |
| `aspf=` | **Optional** | SPF alignment mode: `r` (relaxed, default), `s` (strict). |
| `adkim=` | **Optional** | DKIM alignment mode: `r` (relaxed, default), `s` (strict). |

### Policy Test-Mode Semantics (`t=`, RFC 9989 §4.7)
The `t=` tag signals whether the published policy is operating in test mode:
- **Default Value**: `n`. If the `t` tag is absent or malformed (e.g. `t=invalid`, `t=testing`), it defaults strictly to `n` without activating test mode.
- **Graduation Effect (`t=y`)**: For failing messages, `t=y` requests receivers apply a policy graduated one level lower:
  - `reject` $\rightarrow$ `quarantine`
  - `quarantine` $\rightarrow$ `none`
  - `none` $\rightarrow$ `none`
- **Active Enforcement (`t=n` or absent)**: The published policy is applied directly as the requested disposition.
- **Analyzer vs. Receiver Distinction**: PhishLens is analyzing and investigating email messages forensically, not executing actual SMTP boundary delivery or rejection. It therefore preserves the original published policy separately from the requested disposition, documenting both along with the test-mode status in the forensic evidence.

---

## 4. Identifier Alignment Mechanics

DMARC requires that at least one underlying authentication mechanism (SPF or DKIM) passes **and** aligns with the visible `From:` header domain.

### 1. SPF Alignment
- **Relaxed Alignment (`aspf=r`, default)**: The RFC 5321 `MAIL FROM` envelope domain and the RFC 5322 `From:` header domain must share the same organizational domain (discovered via Tree Walk).
- **Strict Alignment (`aspf=s`)**: The `MAIL FROM` domain and the `From:` header domain must match identically.

### 2. DKIM Alignment
- **Relaxed Alignment (`adkim=r`, default)**: The DKIM signing domain (`d=` tag) and the visible `From:` header domain must share the same organizational domain (discovered via Tree Walk).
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
- `effective_policy`: RFC 9989 effective policy before test-mode graduation (`p`, `sp`, or `np`).
- `np_policy`: RFC 9989 non-existent subdomain policy if present.
- `psd_tag`: Discovered `psd` tag (`y`, `n`, `u`).
- `tree_walk_queries`: Ordered list of all DNS queries executed during discovery.
- `percentage`: Fixed at 100 per RFC 9989.
- `disposition`: Effective disposition (`none`, `quarantine`, `reject`).
- `spf_aligned`: Boolean indicating if SPF passed and aligned.
- `dkim_aligned`: Boolean indicating if at least one DKIM signature passed and aligned.
