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

### 1. Maximum Chain Length (RFC 8617 §4.1)
RFC 8617 §4.1 mandates an upper limit on ARC instances:
- The maximum allowed number of ARC sets is **50**.
- If a message contains more than 50 ARC sets, the chain is immediately evaluated as `fail` (or `invalid_chain`) with an explicit reason citing the 50-set ceiling to prevent resource exhaustion and denial-of-service.

### 2. Triplet Completeness and Header Uniqueness
For every instance index $i$:
- Exactly one `ARC-Seal`, one `ARC-Message-Signature`, and one `ARC-Authentication-Results` header must be present.
- Duplicate headers sharing the same instance index (e.g., two `ARC-Seal: i=1; ...` headers) are explicitly rejected as `invalid_chain`.

### 3. Contiguous Instance Numbering
Instance indices must form a contiguous sequence starting at $1$ ($i = 1, 2, \dots, N$). Any gaps or missing indices invalidate the chain.

### 4. Chain Validation (`cv=`) Continuity
- **Instance $i = 1$**: Must specify `cv=none`, indicating that this was the initial sealing hop.
- **Instance $i > 1$**: Must specify `cv=pass`, indicating that the forwarder validated all prior ARC seals before applying its own seal.
- Any instance with `cv=fail` terminates validation and marks the chain as invalid.

### 5. Cryptographic Seal Verification
When all structural checks pass, PhishLens invokes `dkimpy`'s `arc_verify` using controlled DNS callbacks to verify the cryptographic seals and message signatures across the entire chain.

### 6. RFC 8617 §5.2.1 DNS Failure Semantics
In contrast to standalone DKIM evaluation (where DNS failures report `temperror`), RFC 8617 §5.2.1 specifies that any failure during ARC verification—including DNS resolution failures, DNS timeouts, or missing public keys—must evaluate the overall ARC chain status as **`fail`**.
- PhishLens complies strictly with RFC 8617 §5.2.1 by returning `status="fail"` on DNS lookup failures while preserving the granular DNS diagnostic details (`dns_status="TIMEOUT"` or `"NXDOMAIN"`) in `details["dns_evidence"]` and `error_or_limitation`.

---

## 4. Investigative Trust Boundaries & Limitations

> [!CAUTION]
> **ARC preserves authentication state, but it does NOT establish trustworthiness on its own.**
> - **Cryptographic Validity $\neq$ Forwarder Trustworthiness**: An unbroken, cryptographically valid ARC chain proves only that the intermediate hops signed what they claimed. An attacker who controls a domain can easily set up valid DNS keys, sign a malicious email, and seal it with a valid ARC chain asserting that SPF and DKIM passed upstream.
> - **Trust Decisions**: PhishLens distinguishes between *verifying the cryptographic integrity of the chain* and *trusting the forwarder*. Mail receivers must only override SPF/DKIM failures via ARC when the most recent ARC sealer is on an explicitly curated trusted-forwarder whitelist.
> - **Ed25519 Limitation**: If an ARC seal uses `ed25519-sha256` signatures, verification requires `pynacl`. When `pynacl` is not installed, the verification fails closed and documents the missing dependency honestly in evidence.

---

## 5. Result Model

ARC analyses produce an `ARCResult` dataclass:
- `status`: `pass`, `fail`, `invalid_chain`, `none`, or `unverifiable`.
- `chain_length`: Total number of verified ARC hops.
- `instances_found`: List of discovered integer instance indices.
- `is_chain_complete`: Boolean indicating triplet and sequence completeness.
- `error_or_limitation`: Detailed explanation of broken links, missing tags, or validation errors.
- `details`: Diagnostic dictionary containing raw CV outcomes and sealing domains.
