# IntelGraph Portfolio Interoperability Contract

**Document Version:** 1.0.0  
**Source Project:** PhishLens (`phishlens.exports.intelgraph`)  
**Target Project:** IntelGraph (Threat Intelligence & IOC Relationship Graph)  
**Status:** Approved Architectural Standard (Milestone M4)

---

## 1. Architectural Purpose

PhishLens is strictly responsible for email-derived threat analysis, parsing RFC 5322 headers, analyzing embedded links, and safely extracting attachment metadata. It does **not** manage a global threat intelligence graph, track threat actor infrastructure over time, calculate community confidence decay, or export STIX 2.1 bundles.

Those global intelligence responsibilities belong exclusively to **IntelGraph**.

PhishLens exports normalized, high-fidelity observables extracted from analyzed emails via `export_intelgraph_indicators(report)`.

---

## 2. JSON Schema Specification

```json
{
  "export_source": "PhishLens",
  "case_id": "PL-CASE-20261107-001",
  "target_sha256": "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
  "timestamp": "2026-11-07T01:30:00Z",
  "total_observables": 3,
  "observables": [
    {
      "type": "domain",
      "value": "micros0ft-verify.com",
      "context": "extracted_url_domain",
      "is_lookalike": true,
      "matched_brand": "microsoft"
    },
    {
      "type": "ipv4",
      "value": "198.51.100.24",
      "context": "connecting_gateway_ip",
      "classification": "public"
    },
    {
      "type": "url",
      "value": "https://micros0ft-verify.com/login",
      "context": "extracted_email_url",
      "source_location": "body_html",
      "anchor_text": "Verify Your Account Now"
    }
  ]
}
```

---

## 3. Observable Types Supported

- `domain`: Sender domain, Return-Path apex, Reply-To domain, DKIM signing domain, or extracted URL domain. Includes `is_lookalike` and `matched_brand` metadata when detected.
- `ipv4` / `ipv6`: Connecting gateway client IP, public relay peer IP.
- `url`: Sanitized, defanged, or normalized link extracted from email HTML or plain text bodies.
- `sha256`: Cryptographic digest of email attachments or the target RFC 5322 message bytes.

---

## 4. Usage in Python

```python
from phishlens.exports.intelgraph import export_intelgraph_indicators

# Export from an InvestigationReport object
handoff_payload = export_intelgraph_indicators(report)

# Ingest into IntelGraph client or write to file
with open("intelgraph_ioc_feed.json", "w") as f:
    json.dump(handoff_payload, f, indent=2)
```
