# PhishLens — Email Authentication & Routing Forensics Guide

**Document Version:** 1.0.0  
**Status:** Approved for Milestone M0  
**Project:** PhishLens (Project 03)  
**Classification:** Defensive Cybersecurity Tooling  

---

## 1. Applicable RFC Standards

PhishLens implements forensic validation adhering strictly to the following Internet Engineering Task Force (IETF) Request for Comments (RFC) standards:

- **RFC 5321**: Simple Mail Transfer Protocol (SMTP envelope syntax, `MAIL FROM`, `RCPT TO`).
- **RFC 5322**: Internet Message Format (Header fields, `From:`, `Sender:`, `Reply-To:`, `Message-ID:`).
- **RFC 7208**: Sender Policy Framework (SPF) for Authorizing Use of Domains in Email.
- **RFC 6376**: DomainKeys Identified Mail (DKIM) Signatures.
- **RFC 7489**: Domain-based Message Authentication, Reporting, and Conformance (DMARC).
- **RFC 8601**: Message Header Field for Indicating Message Authentication Status (`Authentication-Results`).
- **RFC 8617**: The Authenticated Received Chain (ARC) Protocol.

---

## 2. Reported vs. Verified Authentication

A critical failure in basic email analysis tools is naively trusting the `Authentication-Results` header present in the raw email. An attacker who controls their originating server can easily insert a forged header into the message body:

```http
Authentication-Results: spf=pass (sender IP is 1.2.3.4) smtp.mailfrom=paypal.com;
 dkim=pass (signature was verified) header.d=paypal.com;
 dmarc=pass action=none header.from=paypal.com
```

### Forensic Rule: The Authentication Boundary
PhishLens maintains a strict distinction:
1. **Reported Authentication (`Authentication-Results` / `ARC-Authentication-Results`)**:
   - Represents what an intermediate or receiving MTA *claimed* happened.
   - Only trustworthy if the `authserv-id` token in the header matches the analyst's known border gateway or trusted internal MTA.
   - If the `authserv-id` does not match the receiving organization's boundary, it MUST be classified as **Untrusted Upstream Telemetry**.
2. **Verified Authentication (Local Independent Verification)**:
   - Independently computed by PhishLens directly from the message bytes and authoritative DNS lookups.
   - Evaluates whether the envelope IP is authorized under SPF.
   - Evaluates whether DKIM signatures cryptographically match the public keys published in DNS.
   - Computes DMARC identifier alignment based on verified SPF/DKIM domains.

```
+-------------------------------------------------------------------------------+
|                             RAW EMAIL HEADERS                                 |
+-------------------------------------------------------------------------------+
       |                                                    |
       v                                                    v
[ Extract Upstream ]                                [ Local Verification ]
Authentication-Results                              Engine
       |                                                    |
       v                                                    v
Reported Verdict:                                   Verified Verdict:
spf=pass, dkim=pass (CLAIMED)                       spf=FAIL, dkim=FAIL (PROVEN)
       \                                                   /
        \                                                 /
         +-----------------------+-----------------------+
                                 |
                                 v
                     [ Forensic Discrepancy Flag ]
                "Upstream Authentication-Results Spoofed"
```

---

## 3. Received Header Hop Reconstruction

The `Received` header chain documents the physical and logical network path traversed by the email.

### 3.1 Hop Order & Traversal Logic
`Received` headers are added to the top of the message as it passes through each MTA.
- **Topmost Header**: Added by the final receiving MTA (most trusted, inside your perimeter).
- **Bottommost Header**: Added by the initial hop or submission agent (most untrusted).

PhishLens traverses hops in **chronological order** (bottom-to-top) while validating the integrity of the chain from the top-down (inside-out).

### 3.2 Field Extraction Matrix
For each `Received` line, PhishLens extracts:
- `from`: Sending host name and claimed IP.
- `by`: Receiving MTA host name and listening IP.
- `with`: Protocol token (e.g., `ESMTPA`, `ESMTPS`, `UTF8SMTP`).
- `id`: MTA queue identifier.
- `for`: Envelope recipient address (`RCPT TO`).
- `timestamp`: RFC 5322 date-time token.

### 3.3 Latency & Anomaly Computation
Transit delay ($\Delta t$) between Hop $N$ and Hop $N+1$ is calculated as:
$$\Delta t = \text{Timestamp}(N+1) - \text{Timestamp}(N)$$

- **Negative Latency ($\Delta t < 0$)**: Flags clock skew or forged timestamps injected by an attacker.
- **Excessive Latency ($\Delta t > 3600\text{ s}$)**: Flags suspicious message queuing, greylisting, or offline tampering.
- **Private-to-Public Jump**: Flags unexpected routing where internal RFC 1918 IPs follow public IPs in the untrusted segment.

---

## 4. SPF (Sender Policy Framework) Mechanics

SPF verifies whether the sending MTA IP is authorized by the domain owner in the envelope sender address (`RFC 5321.MailFrom` or `Return-Path`).

### 4.1 Evaluation Workflow
1. Extract domain from `Return-Path`. If empty (bounce notification), fallback to `HELO`/`EHLO` domain.
2. Query DNS TXT record starting with `v=spf1`.
3. Evaluate mechanisms sequentially: `ip4`, `ip6`, `a`, `mx`, `ptr`, `include`, `exists`.
4. Produce deterministic SPF result:
   - `Pass`: IP is explicitly authorized (`+`).
   - `Fail`: IP is explicitly unauthorized (`-`).
   - `SoftFail`: IP is discouraged (`~`).
   - `Neutral`: Domain makes no assertion (`?`).
   - `None`: No SPF record published.
   - `PermError`: Syntax error or $> 10$ DNS lookup limit exceeded.
   - `TempError`: Transient DNS failure / timeout.

---

## 5. DKIM (DomainKeys Identified Mail) Mechanics

DKIM provides cryptographic proof that specific email headers and the message body were not altered in transit.

### 5.1 Verification Workflow
1. Parse the `DKIM-Signature` header tags:
   - `v=1`: Version.
   - `a=`: Algorithm (e.g., `rsa-sha256`, `ed25519-sha256`).
   - `d=`: Signing domain.
   - `s=`: Selector.
   - `c=`: Canonicalization algorithm for header and body (`relaxed/simple`, `relaxed/relaxed`, etc.).
   - `h=`: List of signed header fields.
   - `bh=`: Canonicalized body hash.
   - `b=`: Cryptographic signature.
2. Canonicalize the email body according to `c=` and compute SHA-256 hash. Compare with `bh=`. If mismatched $\rightarrow$ **Body Tampered (`bh_fail`)**.
3. Fetch public key from DNS TXT record at `<selector>._domainkey.<domain>`.
4. Verify cryptographic signature `b=` over the canonicalized header block using the public key.

---

## 6. DMARC & ARC Alignment Mechanics

DMARC builds upon SPF and DKIM by enforcing identifier alignment with the visible RFC 5322 `From:` domain.

### 6.1 Alignment Modes
- **SPF Alignment**: The domain in `Return-Path` must match the domain in the `From:` header.
  - *Relaxed*: Organizational domains match (e.g., `mail.bank.com` matches `bank.com`).
  - *Strict*: Fully qualified domain names must match exactly (`bank.com` == `bank.com`).
- **DKIM Alignment**: The signing domain `d=` must match the domain in the `From:` header (relaxed or strict).
- **DMARC Pass Condition**: At least ONE authentication mechanism (SPF or DKIM) must both **Pass** and be **Aligned**.

### 6.2 ARC (Authenticated Received Chain)
When emails pass through mailing lists or intermediaries, SPF and DKIM signatures often break. ARC allows intermediate forwarders to sign an authentication chain (`ARC-Seal`, `ARC-Message-Signature`, `ARC-Authentication-Results`).
- PhishLens validates each ARC instance index ($i=1, 2, \dots$) to establish if a broken DMARC result is excusable via a validated ARC chain.
