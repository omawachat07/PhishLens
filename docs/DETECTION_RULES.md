# PhishLens — Detection Rules & Scoring Taxonomy

**Document Version:** 1.0.0  
**Status:** Approved for Milestone M0  
**Project:** PhishLens (Project 03)  
**Classification:** Defensive Cybersecurity Tooling  

---

## 1. Rule Engine Architecture & Philosophy

PhishLens employs an **explainable, evidence-linked rule engine**. Every heuristic check emits a structured `Finding` object that carries:
1. **Rule Identifier (`rule_id`)**: A unique, persistent identifier (e.g., `RULE-HDR-001`).
2. **Category**: One of `HEADER`, `AUTH`, `IMPERSONATION`, `URL`, `ATTACHMENT`, or `REPUTATION`.
3. **Severity**: `INFO` (0 pts), `LOW` (10 pts), `MEDIUM` (25 pts), `HIGH` (45 pts), or `CRITICAL` (70 pts).
4. **MITRE ATT&CK Mapping**: Reference to enterprise techniques (e.g., `T1566.002`).
5. **Evidence String**: The exact header, string, or byte offset that triggered the violation.
6. **Defensive Rationale**: Plain-text explanation for Tier 1 SOC analysts explaining why this is suspicious.

---

## 2. Severity & Scoring Model

The final Threat Score is a normalized value between **0 and 100**, calculated using a saturating non-linear accumulation formula with severity ceilings:

$$\text{RawScore} = \sum_{i} \text{Weight}(\text{Finding}_i)$$
$$\text{ThreatScore} = \min(100, \text{RawScore})$$

### Risk Verdict Bands
- **CLEAN (0 – 19)**: Legitimate email with intact authentication, aligned domains, and benign content.
- **SUSPICIOUS (20 – 59)**: Minor authentication flaws, unusual transit latency, or marketing tracking anomalies requiring analyst inspection.
- **HIGH RISK (60 – 84)**: Strong indicators of credential harvesting, lookalike domains, or failed DMARC enforcement.
- **MALICIOUS (85 – 100)**: Definitive weaponized attributes (e.g., executable attachment disguised as PDF, confirmed homoglyph domain, or confirmed phishing URL).

---

## 3. Catalog of Detection Rules

### 3.1 Header Anomaly Rules (`RULE-HDR-xxx`)

| Rule ID | Severity | Weight | Description | MITRE Mapping |
|---|---|---|---|---|
| `RULE-HDR-001` | **HIGH** | 45 | **Return-Path and From Domain Mismatch**: RFC 5321 Return-Path does not share an organizational domain with RFC 5322 From, and DMARC alignment fails. | T1566.002 |
| `RULE-HDR-002` | **MEDIUM** | 25 | **Reply-To Diversion**: Reply-To domain differs from From domain, diverting potential victim responses to a third-party inbox. | T1566 |
| `RULE-HDR-003` | **MEDIUM** | 20 | **Missing Mandatory RFC 5322 Headers**: Email lacks `Date`, `From`, or `Message-ID`. Common in automated spam generation scripts. | T1036 |
| `RULE-HDR-004` | **LOW** | 10 | **Suspicious User-Agent / X-Mailer**: User-Agent indicates bulk mailing software, mass-mailer script, or outdated PHPMailer. | T1588.002 |
| `RULE-HDR-005` | **MEDIUM** | 25 | **Negative Transit Delay**: Clock timestamp in later Received hop is earlier than previous hop ($\Delta t < -60\text{ s}$). Indicates forged headers. | T1036 |
| `RULE-HDR-006` | **LOW** | 10 | **Excessive Transit Delay**: Transit delay between intermediate MTAs exceeds 24 hours without greylisting indicators. | T1071.003 |

### 3.2 Authentication Rules (`RULE-AUTH-xxx`)

| Rule ID | Severity | Weight | Description | MITRE Mapping |
|---|---|---|---|---|
| `RULE-AUTH-001` | **CRITICAL** | 70 | **DMARC Enforcement Reject**: DMARC evaluated to `fail` with an active domain policy of `p=reject`. Message should have been blocked. | T1566 |
| `RULE-AUTH-002` | **HIGH** | 45 | **DMARC Enforcement Quarantine**: DMARC evaluated to `fail` with a domain policy of `p=quarantine`. | T1566 |
| `RULE-AUTH-003` | **HIGH** | 40 | **SPF Hard Fail (`-all`)**: Originating IP is explicitly forbidden by the sender domain's SPF record. | T1566 |
| `RULE-AUTH-004` | **MEDIUM** | 20 | **SPF SoftFail (`~all`)**: Originating IP is discouraged by domain's SPF record. | T1566 |
| `RULE-AUTH-005` | **HIGH** | 40 | **DKIM Cryptographic Signature Mismatch**: Body hash (`bh`) or RSA signature (`b`) verification failed; body was altered in transit. | T1565.002 |
| `RULE-AUTH-006` | **HIGH** | 50 | **Spoofed Upstream Authentication-Results**: Upstream header claims `pass`, but local independent verification produces `fail`. | T1036 |

### 3.3 Domain & Impersonation Rules (`RULE-IMP-xxx`)

| Rule ID | Severity | Weight | Description | MITRE Mapping |
|---|---|---|---|---|
| `RULE-IMP-001` | **CRITICAL** | 75 | **Punycode IDN Homoglyph Detected**: Sender or URL domain uses mixed-script Unicode substitution (e.g., Cyrillic 'а' in `pаypal.com`). | T1036.005 |
| `RULE-IMP-002` | **HIGH** | 50 | **Brand Typosquatting (Levenshtein $\le 2$)**: Domain is 1–2 edits away from a protected brand (e.g., `micros0ft.com`, `amaz0n-support.net`). | T1036.005 |
| `RULE-IMP-003` | **HIGH** | 45 | **Display Name Spoofing**: Display Name contains an email address or protected VIP executive name while actual sender is a free webmail address. | T1566.002 |
| `RULE-IMP-004` | **MEDIUM** | 25 | **Suspicious TLD Usage**: Domain registered under high-abuse TLDs (`.zip`, `.top`, `.xyz`, `.cam`, `.work`). | T1583.001 |

### 3.4 URL & Body Rules (`RULE-URL-xxx`)

| Rule ID | Severity | Weight | Description | MITRE Mapping |
|---|---|---|---|---|
| `RULE-URL-001` | **HIGH** | 45 | **IP-Host URL**: Hyperlink points directly to a raw numerical IPv4/IPv6 address instead of a domain name. | T1566.002 |
| `RULE-URL-002` | **HIGH** | 40 | **Anchor Text Domain Mismatch**: Display text says `https://chase.com` but underlying hyperlink `href` points to `http://evil-phish.net`. | T1566.002 |
| `RULE-URL-003` | **MEDIUM** | 25 | **Open Redirect Parameter**: URL contains common redirect query parameters (`?next=`, `?url=`, `?dest=`, `?redir=`). | T1566.002 |
| `RULE-URL-004` | **LOW** | 15 | **URL Shortener Used**: Hyperlink utilizes known shortening service (e.g., `bit.ly`, `tinyurl.com`, `t.co`) masking final destination. | T1027 |
| `RULE-URL-005` | **MEDIUM** | 20 | **Hex/Percent Obfuscated Hostname**: Hostname uses octal, hexadecimal, or excessive percent-encoding tricks to evade gateway filters. | T1027 |

### 3.5 Attachment Rules (`RULE-ATT-xxx`)

| Rule ID | Severity | Weight | Description | MITRE Mapping |
|---|---|---|---|---|
| `RULE-ATT-001` | **CRITICAL** | 80 | **Disguised Executable (MIME Mismatch)**: File extension claims safe document (`.pdf`, `.jpg`, `.docx`), but magic bytes reveal Windows PE (`MZ`). | T1036.001 |
| `RULE-ATT-002` | **CRITICAL** | 75 | **High-Risk Executable Extension**: Attachment has dangerous executable extension (`.exe`, `.scr`, `.vbs`, `.hta`, `.iso`, `.img`, `.bat`). | T1566.001 |
| `RULE-ATT-003` | **HIGH** | 50 | **Double Extension Detected**: Attachment uses deception pattern like `statement.pdf.exe` or `contract.docx.vbs`. | T1036.007 |
| `RULE-ATT-004` | **CRITICAL** | 80 | **Right-to-Left Override (RTLO)**: Filename contains Unicode `U+202E` character to reverse displayed extension (e.g., `doc[U+202E]cod.exe` $\rightarrow$ `docexe.doc`). | T1036.002 |
| `RULE-ATT-005` | **HIGH** | 45 | **Macro-Enabled Document**: Office document with macro capability (`.docm`, `.xlsm`, `.pptm`) or internal VBA stream structure. | T1566.001 |
| `RULE-ATT-006` | **MEDIUM** | 30 | **Password-Protected Archive**: Encrypted ZIP/RAR payload preventing static content inspection. | T1027 |
