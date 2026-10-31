# Authenticated Received Chain (ARC) Analysis

## 1. Overview & Standard

PhishLens analyzes intermediary authentication chains according to **RFC 8617 (Authenticated Received Chain - ARC)**.

Standard email authentication protocols (SPF and DKIM) frequently break when messages pass through legitimate intermediaries such as mailing lists, discussion groups, and automatic forwarders. Intermediaries often modify the subject line, append unsubscribe footers, or re-send messages from their own IP addresses, causing downstream SPF and DKIM failures.

ARC solves this problem by allowing intermediate MTAs to sign and seal the authentication status of the incoming message before forwarding it, creating an unbroken verifiable chain of custody.

---

## 2. ARC Header Triplet & Chain Anatomy

Every participating ARC hop prepends a set of three interrelated headers sharing a common instance index $i$:

1. **ARC-Authentication-Results (AAR)**:
   Records the SPF, DKIM, and DMARC results evaluated by this intermediary upon receiving the message.
2. **ARC-Message-Signature (AMS)**:
   A DKIM-like signature computed over the message body and selected headers, demonstrating that content was not altered since leaving this intermediate hop.
3. **ARC-Seal (AS)**:
   A cryptographic seal covering all previous ARC-Authentication-Results, ARC-Message-Signature, and prior ARC-Seal headers up to instance $i$. The seal includes a chain validation tag (`cv=`).

---

## 3. Forensic Chain Validation Requirements

PhishLens implements strict forensic checks before validating an ARC chain:

### 1. Triplet Completeness
For every instance index $i$, all three headers (`ARC-Seal`, `ARC-Message-Signature`, `ARC-Authentication-Results`) must be present. If any header is missing, the chain is deemed incomplete.

### 2. Contiguous Instance Numbering
Instance indices must form a contiguous sequence starting at $1$ ($i = 1, 2, \dots, N$). Any gaps or duplicate indices invalidate the chain.

### 3. Chain Validation (`cv=`) Continuity
- **Instance $i = 1$**: Must specify `cv=none`, indicating that this was the initial sealing hop.
- **Instance $i > 1$**: Must specify `cv=pass`, indicating that the forwarder validated all prior ARC seals before applying its own seal.

### 4. Cryptographic Seal Verification
When all structural checks pass, PhishLens invokes `dkimpy`'s `arc_verify` using controlled DNS callbacks to verify the cryptographic seals across the entire chain.

---

## 4. Investigative Trust Boundaries & Limitations

> [!CAUTION]
> **ARC preserves authentication state, but it does NOT establish trustworthiness on its own.**
> - An ARC chain is only as trustworthy as the intermediary domains that sealed it.
> - If an attacker controls or compromises an intermediate mail relay, they can craft an ARC chain asserting that SPF and DKIM passed upstream.
> - Receiving systems must maintain a trusted forwarder list or verify the reputation of sealing domains before honoring ARC-reported passes.

---

## 5. Result Model

ARC analyses produce an `ARCResult` dataclass:
- `status`: `pass`, `fail`, `invalid_chain`, `none`, or `unverifiable`.
- `chain_length`: Total number of verified ARC hops.
- `instances_found`: List of discovered integer instance indices.
- `is_chain_complete`: Boolean indicating triplet and sequence completeness.
- `error_or_limitation`: Detailed explanation of broken links, missing tags, or validation errors.
- `details`: Diagnostic dictionary containing raw CV outcomes and sealing domains.
