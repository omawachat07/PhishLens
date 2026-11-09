"""
BinaryScope Portfolio Interoperability Export (Milestone M4).

Exports email attachment metadata, cryptographic hashes, and static triage indicators
in machine-readable JSON format for deep reverse-engineering handoff to BinaryScope.
"""

from typing import Any, Dict, List


def export_binaryscope_attachments(report: Any) -> Dict[str, Any]:
    """
    Extract attachment triage metadata from an InvestigationReport or dictionary.

    Returns machine-readable JSON matching the BinaryScope portfolio contract.
    """
    if hasattr(report, "to_dict"):
        data: Dict[str, Any] = report.to_dict()
    elif isinstance(report, dict):
        data = report
    else:
        raise TypeError(f"Expected InvestigationReport or dict, got {type(report).__name__}")

    case_id = data.get("case_id", "UNKNOWN_CASE")
    att_data = data.get("attachment_inspection", {})
    attachments_export: List[Dict[str, Any]] = []

    if isinstance(att_data, dict):
        inspected = att_data.get("inspected_attachments", [])
        for att in inspected:
            fn = att.get("sanitized_filename", "unnamed_attachment")
            dec_mime = att.get("declared_mime_type", "application/octet-stream")
            det_mime = att.get("detected_file_type", "unknown")
            size_b = att.get("raw_size_bytes", 0)
            sha = att.get("sha256", "")
            has_mismatch = bool(att.get("has_extension_mismatch"))
            has_double_ext = bool(att.get("has_double_extension"))
            has_macros = bool(att.get("has_active_content"))
            is_arch = bool(att.get("is_archive"))

            # Determine specific handoff recommendation
            pe_mimes = (
                "application/x-dosexec",
                "application/x-executable",
                "application/x-msdownload",
            )
            if det_mime in pe_mimes or has_double_ext:
                rec = (
                    "Submit to BinaryScope for PE/ELF header disassembly, "
                    "section entropy, and YARA signature triage."
                )
            elif has_macros:
                rec = (
                    "Submit to BinaryScope for OLE macro stream extraction, "
                    "VBA decompilation, and behavioral heuristic analysis."
                )
            elif is_arch:
                rec = (
                    "Submit to BinaryScope for safe container extraction, "
                    "nested archive inspection, and password verification."
                )
            else:
                rec = (
                    "Optional static inspection in BinaryScope if file behavior remains anomalous."
                )

            attachments_export.append(
                {
                    "filename": fn,
                    "declared_mime": dec_mime,
                    "detected_mime": det_mime,
                    "size_bytes": size_b,
                    "sha256": sha,
                    "has_extension_mismatch": has_mismatch,
                    "has_double_extension": has_double_ext,
                    "has_active_macros": has_macros,
                    "is_archive": is_arch,
                    "handoff_recommendation": rec,
                }
            )

    return {
        "export_source": "PhishLens",
        "case_id": case_id,
        "total_attachments": len(attachments_export),
        "attachments": attachments_export,
    }
