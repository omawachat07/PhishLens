# Static URL & Domain Intelligence (Milestone M4)

## 1. Overview & Defensive Objective

PhishLens implements a static, deterministic URL and domain intelligence engine for analyzing URLs embedded in email messages.

> [!CAUTION]
> **Strict Static Security Boundary**:
> - **Zero Network Activity**: PhishLens never makes HTTP/HTTPS requests, socket connections, or DNS queries during URL analysis.
> - **No Detonation or Redirect Following**: URLs are never detonated, resolved, or followed through redirects.
> - **No Active Content Execution**: JavaScript, iframes, and active media elements are never executed or interpreted.
> - **Static Investigation**: Static analysis investigates the structural composition, linguistic properties, and deception indicators of a URL. It does **not** determine whether a URL is currently live, reachable, or benign.

---

## 2. Safe URL Extraction

### 1. Plain-Text Extraction
- Regular expression parsing scans plain-text email bodies (`text/plain` parts) for scheme-prefixed URLs (`http://`, `https://`, `ftp://`, `sftp://`).
- Recognizes pre-defanged URLs (`hxxp://`, `hxxps://`, `fxp://`, `example[.]com`, `192[.]168[.]1[.]1`).
- Strips trailing sentence punctuation without altering query strings or path parameters.

### 2. Static HTML Extraction
- HTML bodies (`text/html` parts) are parsed using Python's standard `html.parser.HTMLParser` without rendering.
- Attributes analyzed:
  - `<a href="...">`: link target and visible anchor display text.
  - `<form action="...">`: form destination.
  - `<iframe src="...">`, `<embed src="...">`, `<object data="...">`: embedded containers.
  - `<area href="...">`, `<link href="...">`: image maps and links.
  - `<img src="...">`: image source target (strictly recorded without fetching the image asset).
- Unclosed tags, unquoted attributes, and nested anchors are handled safely through graceful attribute scanning.

### 3. Resource & DoS Limits
- **Max URLs Per Message**: Capped at 150 URLs (configurable via `max_urls_per_message`).
- **Max URL Length**: Capped at 4096 characters (configurable via `max_url_length`).

---

## 3. Structural Parsing, Defanging & Privacy Redaction

### 1. Forensic Evidence Preservation
- The exact original raw URL string is preserved verbatim as immutable evidence in `ExtractedURL.raw_url` and `ParsedURL.raw_url`.
- Defanging and privacy redaction produce separate safe display representations without mutating original forensic data.

### 2. Safe Defanging
Defanged representations prevent accidental link clicking in reports and logs:
- `http://` $\rightarrow$ `hxxp://`
- `https://` $\rightarrow$ `hxxps://`
- `ftp://` $\rightarrow$ `fxp://`
- `.` in hostnames $\rightarrow$ `[.]`
- `:` before ports $\rightarrow$ `[:]` (e.g. `hxxps://evil[.]com[:]8080/path`)

### 3. Privacy Redaction
To protect sensitive credentials and PII:
- **Userinfo / Credentials**: `https://user:password@host` $\rightarrow$ `https://***:***@host`.
- **Sensitive Query Parameters**: Tokens, passwords, and session identifiers (`token=...`, `key=...`, `auth=...`, `session_id=...`) are replaced with `[REDACTED]`.
- **Fragments**: OAuth access tokens and credentials in URL fragments (`#access_token=...`) are replaced with `#[REDACTED]`.

---

## 4. Domain Intelligence & IDN Analysis

### 1. Hostname Classification
- **IP-Literal Hosts**: Hostnames formatted as IPv4 or IPv6 literals are classified as `public`, `private`, `loopback`, or `reserved` via Python's standard `ipaddress` module. Direct IP URLs are highlighted due to their frequent use in phishing campaigns to bypass domain reputation.
- **Label Structure**: Hostnames are analyzed for RFC 1035 compliance (max 63 characters per label, max 253 total characters). Abnormal label structures (leading/trailing hyphens, consecutive hyphens) are flagged.
- **Subdomain Depth**: Domains exceeding 5 subdomain labels are flagged as potential defensive evasion attempts.

### 2. IDNA & Punycode Analysis
- Evaluates Internationalized Domain Names (IDNs) and Punycode (`xn--`) using `idna`.
- Converts between ASCII-compatible Punycode and Unicode representations deterministically.
- Malformed IDNA sequences are captured as parsing anomalies without raising uncaught exceptions.

### 3. Mixed-Script & Homoglyph Detection
- Identifies domains containing characters from multiple distinct Unicode script families (e.g., Latin mixed with Cyrillic or Greek letters).
- Maps confusable homoglyphs (e.g., Cyrillic `а` U+0430, `е` U+0435, `о` U+043E, `р` U+0440, Greek `ο` U+03BF) to their visually identical Latin equivalents.

### 4. Offline Public Suffix List Snapshot
- Registrable domain boundaries (`domain.tld`) are determined using an offline, bundled snapshot via `tldextract` configured with `suffix_list_urls=()`.
- Guarantees zero network calls or background suffix list updates.
- Note: Public Suffix List analysis is strictly restricted to URL and domain intelligence; it is never consulted in M3 DMARC policy discovery or alignment.

---

## 5. Lookalike & Brand Impersonation Detection

### 1. Damerau-Levenshtein Distance Heuristic
Computes the minimum edit operations (insertions, deletions, substitutions, and transpositions of adjacent characters) between a candidate domain label and a configured brand watchlist:
- **Exact Brand Domain**: If the registrable domain matches a brand exactly (e.g., `paypal.com` for brand `paypal`), it is recognized as legitimate brand ownership (`is_impersonation_suspect=False`).
- **Typosquatting Substitution**: Small character swaps (e.g., `paypa1.com`, `micros0ft.com`).
- **Insertion / Deletion**: Missing or duplicated characters (e.g., `paypall.com`, `amzon.com`).
- **Transposition**: Swapped adjacent characters (e.g., `goolge.com`, `paypla.com`).
- **Homoglyph Impersonation**: Visually confusable Unicode domain resolving to a brand name (e.g., `pаypal.com` with Cyrillic `а`).
- **Deceptive Subdomain Embedding**: Brand names or brand domains embedded in subdomains under an unrelated registrable domain (e.g., `paypal.com.attacker.example`, `login-microsoft.evil.com`).
- **Path / Query Exclusion**: If a brand name appears strictly within a URL path (e.g., `https://legit.org/paypal/pay`) or query parameter (`https://legit.org/?service=paypal`), it is explicitly excluded from domain impersonation findings.

---

## 6. Detection Rules Reference

| Rule ID | Category | Severity | Confidence | Description |
| :--- | :--- | :--- | :--- | :--- |
| `URL-SCHEME-001` | `URL_SCHEME` | `HIGH` | `HIGH` | Dangerous scheme (`javascript:`, `data:`, `file:`, `vbscript:`, `blob:`). |
| `URL-SCHEME-002` | `URL_SCHEME` | `MEDIUM` | `MEDIUM` | Unsupported or non-standard URL scheme. |
| `URL-CRED-001` | `URL_STRUCTURE` | `HIGH` | `HIGH` | Userinfo or plaintext credentials embedded in URL netloc. |
| `URL-PORT-001` | `URL_STRUCTURE` | `LOW` | `HIGH` | Non-standard port for HTTP (not 80) or HTTPS (not 443). |
| `URL-IP-001` | `URL_STRUCTURE` | `HIGH`/`MED` | `HIGH` | URL points directly to an IP-literal host. |
| `URL-ENCODING-001` | `URL_STRUCTURE` | `MEDIUM` | `MEDIUM` | Suspicious percent-encoded path or separator characters (`%2f`, `%5c`, `%40`). |
| `URL-REDIRECT-001` | `URL_STRUCTURE` | `LOW` | `MEDIUM` | Secondary nested URL detected in redirector query parameters. |
| `URL-IDN-001` | `DOMAIN_INTELLIGENCE` | `INFO` | `HIGH` | Hostname uses Internationalized Domain Name (IDN) or Punycode. |
| `URL-IDN-002` | `DOMAIN_INTELLIGENCE` | `HIGH` | `HIGH` | Hostname contains characters mixed across multiple Unicode script families. |
| `URL-HOMOGLYPH-001` | `DOMAIN_INTELLIGENCE` | `HIGH` | `HIGH` | Hostname contains confusable characters visually mimicking Latin letters. |
| `URL-STRUCT-001` | `DOMAIN_INTELLIGENCE` | `LOW` | `MEDIUM` | Hostname exceeds standard subdomain label depth (> 5 labels). |
| `URL-TLD-001` | `DOMAIN_INTELLIGENCE` | `LOW` | `MEDIUM` | URL uses a top-level domain flagged for elevated abuse in configuration. |
| `URL-LOOKALIKE-001` | `LOOKALIKE_IMPERSONATION` | `HIGH` | `HIGH` | Registrable domain is a typosquatting lookalike of a watched brand. |
| `URL-LOOKALIKE-002` | `LOOKALIKE_IMPERSONATION` | `HIGH` | `HIGH` | Watched brand is deceptively embedded in a subdomain of an unrelated domain. |
| `URL-LOOKALIKE-003` | `LOOKALIKE_IMPERSONATION` | `CRITICAL` | `HIGH` | Hostname uses confusable homoglyphs resolving to a watched brand. |
| `URL-MISMATCH-001` | `DISPLAY_MISMATCH` | `HIGH` | `HIGH` | Anchor text displays a URL/domain differing from the actual link destination. |

---

## 7. Configuration Reference

```yaml
url_intelligence:
  max_urls_per_message: 150
  max_url_length: 4096
  max_hostname_length: 253
  max_label_length: 63
  max_subdomain_labels: 5
  levenshtein_threshold: 2
  target_brands:
    - "google"
    - "microsoft"
    - "apple"
    - "amazon"
    - "paypal"
    - "chase"
    - "bankofamerica"
    - "wellsfargo"
    - "dhl"
    - "fedex"
    - "irs"
  suspicious_tlds:
    - ".zip"
    - ".mov"
    - ".top"
    - ".xyz"
    - ".work"
    - ".cam"
```

---

## 8. False Positive Considerations & Limitations

1. **Brand Name Collision**: Benign domains may share string similarity with brand names by coincidence (e.g., `amazonia.org` vs `amazon`). Findings must be presented with similarity distance and candidate labels rather than definitive verdicts.
2. **Deep Subdomains in Enterprises**: Complex cloud and CDN infrastructures (e.g. AWS, Azure, Akamai) legitimately use deep subdomain chains.
3. **Open Redirectors in Marketing**: Legitimate marketing and transactional email systems use redirector and tracking links (`url=https%3A%2F%2F...`).
4. **Static Reachability Boundary**: URL intelligence operates strictly offline; it does not determine whether an extracted URL is currently operational, defunct, or serving malicious payloads.
