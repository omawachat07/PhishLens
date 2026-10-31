# DomainKeys Identified Mail (DKIM) Verification

## 1. Overview & Standard

PhishLens verifies digital signatures according to **RFC 6376 (DomainKeys Identified Mail - DKIM)**.

DKIM provides cryptographic authentication of email messages. A signing domain attaches a digital signature (`DKIM-Signature` header) computed over designated header fields and the message body hash using an asymmetric private key. The recipient retrieves the corresponding public key from DNS to verify:
1. That the message content (specified headers and body) was not altered in transit.
2. That the signing domain (`d=` tag) claims responsibility for the message.

---

## 2. Cryptographic Validity vs. Organizational Safety

> [!WARNING]
> **A valid DKIM signature does NOT guarantee that an email is legitimate or benign.**
> - Attackers routinely register lookalike domains (e.g., `paypal-security-update.com`) and configure valid DKIM signatures to bypass basic spam filters.
> - Compromised legitimate accounts or open relays can generate cryptographically valid signatures on phishing campaigns.
> - A valid signature only proves that the private key holder of `d=<domain>` signed the message and that it was not tampered with post-signing.

Conversely:
> [!NOTE]
> **A failed DKIM signature does NOT automatically prove a phishing attempt.**
> Intermediary mail handlers (mailing lists, enterprise antivirus scanners, message disclaimers, character set re-encoders) frequently modify body whitespace or append text, invalidating DKIM signatures on legitimate correspondence.

---

## 3. Implementation Architecture

PhishLens uses `DKIMVerifier` (`src/phishlens/auth/dkim.py`), backed by `dkimpy` and custom DNS routing:

### 1. Forensic Byte Preservation
- DKIM verification is strictly executed against the original, unmodified RFC 5322 raw bytes preserved by `EmailParser`.
- No header re-ordering, decoding, or newline normalization is performed on the raw bytes before verification.

### 2. Controlled DNS Resolution
- Public keys are fetched from `<selector>._domainkey.<domain>` via the PhishLens `BaseDNSResolver`.
- All DNS queries are bounded by configurable timeouts, cached by TTL, and logged to `DNSObservation` records.
- Queries never escape the sandboxed resolver.

### 3. Multiple DKIM Signatures
- RFC 6376 explicitly allows messages to carry multiple `DKIM-Signature` headers (e.g., an ESP signature `d=sendgrid.net` and an author domain signature `d=company.com`).
- `DKIMVerifier` parses and verifies every signature independently, returning a list of `DKIMResult` objects.

---

## 4. Key Tag Specification & Verification Mechanics

Each `DKIM-Signature` header is parsed for standard RFC 6376 tags:
- `v=`: Version (must be `1`).
- `a=`: Algorithm (e.g., `rsa-sha256`, `ed25519-sha256`).
- `d=`: Signing domain claiming responsibility.
- `s=`: Selector identifying the public key record in DNS.
- `c=`: Canonicalization algorithm for headers and body (e.g., `relaxed/relaxed`, `relaxed/simple`).
- `h=`: List of signed header field names.
- `bh=`: Cryptographic hash of the canonicalized message body.
- `b=`: The digital signature over canonicalized headers and body hash.

---

## 5. Verification Status Dispositions

| Status | Definition | Investigative Implication |
| :--- | :--- | :--- |
| `pass` | Cryptographic signature and body hash verified successfully. | Body and signed headers intact; signing domain verified. |
| `fail` | Body hash mismatch or cryptographic signature failure. | Message was altered in transit, or signature was forged. |
| `none` | No `DKIM-Signature` headers found in message. | Domain does not sign mail, or signatures were stripped. |
| `temperror` | DNS resolution timed out while fetching public key. | Transient DNS failure; analyst should retry. |
| `permerror` | Malformed signature tags, unparsable key, or syntax error. | Domain misconfiguration or deliberate tag corruption. |
