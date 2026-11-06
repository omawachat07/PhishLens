# BinaryScope Portfolio Interoperability Contract

**Document Version:** 1.0.0  
**Source Project:** PhishLens (`phishlens.exports.binaryscope`)  
**Target Project:** BinaryScope (Static Binary Inspection & Malware Reverse Engineering)  
**Status:** Approved Architectural Standard (Milestone M4)

---

## 1. Architectural Purpose

PhishLens is strictly an email threat workbench. For email attachments, PhishLens performs only **deliberately bounded triage**:
- Extracts filename, declared MIME type, sniffed file type, size bytes, and SHA-256 digest.
- Flags double-extensions (`.pdf.exe`), RTLO Unicode overrides, and OOXML macro indicators.
- **Zero code execution:** Never unpacks unbounded archives or executes machine code.

Deep static disassembly, PE/ELF/Mach-O section entropy analysis, import/export analysis, and YARA triage belong exclusively to **BinaryScope**.

PhishLens bridges this workflow by generating structured handoff packages via `export_binaryscope_attachments(report)`.

---

## 2. JSON Schema Specification

```json
{
  "export_source": "PhishLens",
  "case_id": "PL-CASE-20261107-001",
  "total_attachments": 1,
  "attachments": [
    {
      "filename": "invoice_october.pdf.exe",
      "declared_mime": "application/pdf",
      "detected_mime": "application/x-dosexec",
      "size_bytes": 1048576,
      "sha256": "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
      "has_extension_mismatch": true,
      "has_double_extension": true,
      "has_active_macros": false,
      "is_archive": false,
      "handoff_recommendation": "Submit to BinaryScope for PE/ELF header disassembly, section entropy, and YARA signature triage."
    }
  ]
}
```

---

## 3. Usage in Python

```python
from phishlens.exports.binaryscope import export_binaryscope_attachments

# Export from an InvestigationReport object
bs_payload = export_binaryscope_attachments(report)

# Forward to BinaryScope CLI or API
with open("binaryscope_triage_job.json", "w") as f:
    json.dump(bs_payload, f, indent=2)
```
