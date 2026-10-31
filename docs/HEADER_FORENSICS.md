# PhishLens — Header Forensics Investigation Guide

**Document Version:** 2.0.0  
**Milestone:** M2 (Routing-Hop Reconstruction & Header Forensics)  
**Project:** PhishLens (Project 03)  
**Classification:** Defensive Cybersecurity Tooling  

---

## 1. Forensic Header Analysis Philosophy

In digital forensics and incident response (DFIR), email headers serve as the primary source of transit metadata. However, headers are fundamentally **untrusted client-supplied input** until verified against authoritative boundaries.

### Guiding Principles
1. **Never Assume Authenticity**: An attacker controlling an originating SMTP server can fabricate arbitrary `Received`, `From`, `Reply-To`, or `Authentication-Results` headers.
2. **Distinguish Physical Order from Chronological Route**: Incoming mail transfer agents prepend headers to the top of the message. Therefore, the physical order (top-to-bottom) is the reverse of the apparent transit path.
3. **Separate Observations from Malicious Verdicts**: Structural discrepancies (such as mismatched `From` and `Reply-To` domains) occur frequently in legitimate commercial, CRM, and mailing list workflows. Observations must be framed with explicit confidence levels and investigative limitations.
4. **Apparent Route vs. Verified Provenance**: Reconstructing hops creates an *apparent* timeline. Only hops inside the receiving organization's trusted perimeter or validated by cryptographic seals (e.g. ARC, DKIM) possess verified network provenance.

---

## 2. Sender Identity Investigation

PhishLens performs systematic comparison across six standard RFC 5322 identity fields:

```
+--------------------------------------------------------------------------+
|                        SENDER IDENTITY FIELDS MATRIX                     |
+-------------------+--------------------+---------------------------------+
| Header Field      | RFC Standard       | Forensic Meaning                |
+-------------------+--------------------+---------------------------------+
| From:             | RFC 5322 §3.6.2    | Author(s) of the message        |
| Sender:           | RFC 5322 §3.6.2    | Actual agent transmitting msg   |
| Reply-To:         | RFC 5322 §3.6.3    | Address intended for replies    |
| Return-Path:      | RFC 5321 §4.4      | Envelope bounce destination     |
| To:               | RFC 5322 §3.6.3    | Primary recipient(s)            |
| Cc:               | RFC 5322 §3.6.3    | Secondary recipient(s)          |
+-------------------+--------------------+---------------------------------+
```

### Forensic Checks & Interpretations
- **From vs. Reply-To Mismatch (`HDR-ID-002`)**:
  - *Observation*: The domain in `Reply-To` differs from the author in `From`.
  - *Threat Context*: Common in Business Email Compromise (BEC) and phishing to divert replies to attacker-controlled inboxes.
  - *Legitimate Context*: Standard for ticketing systems (e.g., Zendesk, Jira), marketing platforms, and automated newsletters.
- **From vs. Sender Mismatch (`HDR-ID-003`)**:
  - *Observation*: The `Sender` field specifies a different domain than `From`.
  - *Threat Context*: Impersonation of executives where an external account transmits on their behalf.
  - *Legitimate Context*: Delegated administrative sending (e.g., executive assistant sending on behalf of CEO; bulk email service providers).
- **Return-Path vs. From Mismatch (`HDR-ID-004`)**:
  - *Observation*: The SMTP envelope `MAIL FROM` domain differs from the visible `From` header.
  - *Impact*: Breaks SPF identifier alignment under DMARC unless DKIM signatures align with the `From` domain.
- **Display Name Deception (`HDR-ID-005`)**:
  - *Observation*: The display name contains an embedded email address (e.g., `"Security <security@bank.example>" <attacker@external.example.net>`).
  - *Threat Context*: Exploits mobile email clients that only display the display name text, hiding the transmitting mailbox.

---

## 3. IP Address and Host Analysis

Every IP address discovered across `Received` and `X-` routing headers is extracted and categorized into one of five standard network classifications:

```
+--------------------------------------------------------------------------+
|                     IP ADDRESS CLASSIFICATION TAXONOMY                   |
+------------------+--------------------------------+----------------------+
| Classification   | Subnet Examples                | Forensic Role        |
+------------------+--------------------------------+----------------------+
| Public           | Global unicast Internet routable| Border MTAs, Egress  |
| Private          | 10.0.0.0/8, 192.168.0.0/16     | Internal mail relays |
| Loopback         | 127.0.0.1, ::1                 | Local submission     |
| Link-Local       | 169.254.0.0/16, fe80::/10      | Autoconfigured hops  |
| Reserved         | Multicast, RFC 5737 Test nets  | Non-routable/testing |
+------------------+--------------------------------+----------------------+
```

### Defensive Guardrails
- **No Reverse DNS / Geolocation in M2**: To protect analyst OPSEC and ensure zero network dependencies in local analysis, M2 does not issue DNS PTR queries or contact external IP geolocation APIs.
- **Private IPs Are Not Inherently Suspicious**: Large corporate networks, cloud providers (e.g., Microsoft 365, Google Workspace), and containerized ingress proxies routinely route mail through RFC 1918 private subnets.

---

## 4. Authentication-Results Trust Assessment

The presence of an `Authentication-Results` header claiming `spf=pass` or `dkim=pass` **must never be accepted at face value**.

### The Gateway Trust Evaluation Model
1. **Extract `authserv-id`**: Read the service identifier from the header (e.g., `Authentication-Results: mx.internal.example.com; spf=pass...`).
2. **Check Gateway Allowlist**: Compare `authserv-id` against `authentication.trusted_gateways` in `config/phishlens.default.yaml`.
3. **Trust Decision**:
   - **TRUSTED**: The `authserv-id` matches a configured border gateway inside the organization's verified security perimeter. The reported upstream verdicts may be used as trusted diagnostic telemetry.
   - **UNTRUSTED**: The `authserv-id` is unknown, missing, or belongs to a third party. The header must be treated as untrusted metadata that may have been injected by the attacker.
4. **Independent Verification Separation**: Upstream reported results are strictly separate from independent local cryptographic verification (which is executed in Milestone M3).
