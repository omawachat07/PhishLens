"""
Comprehensive investigation report generator (Milestone M7).

Produces forensic deliverables in multiple structured formats:
- Full structured JSON export for SIEM/SOAR and programmatic automation.
- Safe, sanitized, self-contained HTML report with dark SOC styling and ZERO external scripts.
- Formatted Markdown report suitable for analyst ticketing notes.
"""

import html
import json
from dataclasses import asdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from phishlens.core.attachment_models import AttachmentInspectionReport
from phishlens.core.models import AuthenticationReport, HeaderForensicsReport, ParsedEmail
from phishlens.core.url_models import URLAnalysisReport
from phishlens.enrichment.models import ReputationReport
from phishlens.reporting.finding_model import AssessmentSummary, UnifiedFinding


class InvestigationReport:
    """
    Complete forensic case record for an analyzed email.
    """

    def __init__(
        self,
        email: ParsedEmail,
        summary: AssessmentSummary,
        findings: List[UnifiedFinding],
        header_report: Optional[HeaderForensicsReport] = None,
        auth_report: Optional[AuthenticationReport] = None,
        url_report: Optional[URLAnalysisReport] = None,
        attachment_report: Optional[AttachmentInspectionReport] = None,
        reputation_report: Optional[ReputationReport] = None,
        case_id: Optional[str] = None,
        source_type: str = "pasted_rfc5322",
    ):
        self.case_id = case_id or f"PL-{email.sha256[:8].upper()}"
        self.timestamp = datetime.now()
        self.email = email
        self.source_type = source_type
        self.summary = summary
        self.findings = findings
        self.header_report = header_report
        self.auth_report = auth_report
        self.url_report = url_report
        self.attachment_report = attachment_report
        self.reputation_report = reputation_report

    def to_dict(self) -> Dict[str, Any]:
        """Convert entire investigation case into a serializable dictionary."""

        def _serialize(obj: Any) -> Any:
            if isinstance(obj, datetime):
                return obj.isoformat()
            if hasattr(obj, "value"):
                return obj.value
            if isinstance(obj, list):
                return [_serialize(item) for item in obj]
            if isinstance(obj, dict):
                return {k: _serialize(v) for k, v in obj.items()}
            if hasattr(obj, "to_dict"):
                return obj.to_dict()
            if hasattr(obj, "__dataclass_fields__"):
                return _serialize(asdict(obj))
            return obj

        raw_headers_str = "\n".join(
            f"{h.raw_name}: {h.raw_value}" for h in self.email.headers.fields
        )

        mime_parts_list: List[Dict[str, Any]] = []
        for p in self.email.parts:
            mime_parts_list.append(
                {
                    "part_id": p.part_id,
                    "content_type": p.content_type,
                    "charset": p.charset,
                    "content_disposition": p.content_disposition,
                    "filename": p.filename,
                    "size_bytes": p.size_bytes,
                    "sha256": p.sha256,
                    "is_attachment": p.is_attachment,
                    "is_multipart": p.is_multipart,
                    "is_recovered": getattr(p, "is_recovered", False),
                    "recovery_source": getattr(p, "recovery_source", None),
                    "recovery_note": getattr(p, "recovery_note", None),
                    "parent_part_id": getattr(p, "parent_part_id", None),
                    "content_id": getattr(p, "content_id", None),
                    "is_inline": getattr(p, "is_inline", False),
                    "errors": list(p.errors) if p.errors else [],
                }
            )

        return {
            "case_id": self.case_id,
            "timestamp": self.timestamp.isoformat(),
            "target_sha256": self.email.sha256,
            "raw_size_bytes": self.email.size_bytes,
            "source_type": self.source_type,
            "subject": self.email.metadata.subject or "(No Subject)",
            "from": self.email.metadata.from_header or "(Unknown Sender)",
            "to": self.email.metadata.to_headers,
            "cc": self.email.metadata.cc_headers,
            "date": self.email.metadata.date,
            "message_id": self.email.metadata.message_id,
            "return_path": self.email.metadata.return_path,
            "reply_to": self.email.metadata.reply_to,
            "raw_headers": raw_headers_str,
            "mime_parts": mime_parts_list,
            "provenance": {
                "raw_size_bytes": self.email.size_bytes,
                "source_type": self.source_type,
                "sha256": self.email.sha256,
                "line_endings_preserved": True,
                "line_endings_normalized": False,
                "hash_calculation_basis": (
                    "SHA-256 digest computed over exact retained raw RFC 5322 bytes"
                ),
            },
            "metadata": {
                "subject": self.email.metadata.subject,
                "from": self.email.metadata.from_header,
                "to": self.email.metadata.to_headers,
                "cc": self.email.metadata.cc_headers,
                "date": self.email.metadata.date,
                "date_parsed": (
                    self.email.metadata.date_parsed.isoformat()
                    if self.email.metadata.date_parsed
                    else None
                ),
                "message_id": self.email.metadata.message_id,
                "return_path": self.email.metadata.return_path,
                "reply_to": self.email.metadata.reply_to,
                "size_bytes": self.email.size_bytes,
                "sha256": self.email.sha256,
                "source_type": self.source_type,
                "byte_provenance": (
                    "original_wire_bytes"
                    if self.source_type == "uploaded_eml"
                    else "reconstructed_utf8_text_bytes"
                ),
                "encoding_basis": "raw_binary" if self.source_type == "uploaded_eml" else "utf-8",
                "hash_basis": "sha256_over_raw_bytes",
            },
            "assessment": self.summary.to_dict(),
            "findings_count": len(self.findings),
            "findings": [_serialize(f) for f in self.findings],
            "header_forensics": (
                self.header_report.to_dict()
                if self.header_report is not None and hasattr(self.header_report, "to_dict")
                else None
            ),
            "authentication": (
                self.auth_report.to_dict()
                if self.auth_report is not None and hasattr(self.auth_report, "to_dict")
                else None
            ),
            "url_analysis": (
                self.url_report.to_dict()
                if self.url_report is not None and hasattr(self.url_report, "to_dict")
                else None
            ),
            "attachment_inspection": (
                self.attachment_report.to_dict()
                if self.attachment_report is not None and hasattr(self.attachment_report, "to_dict")
                else None
            ),
            "reputation_enrichment": (
                self.reputation_report.to_dict()
                if self.reputation_report is not None and hasattr(self.reputation_report, "to_dict")
                else None
            ),
        }

    def to_json(self, indent: int = 2) -> str:
        """Export case report to formatted JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        """Generate human-readable Markdown investigation brief."""
        lines = [
            f"# PhishLens Forensic Case Report: {self.case_id}",
            f"**Generated:** {self.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
            f"**Message SHA-256:** `{self.email.sha256}`  ",
            f"**Subject:** {self.email.metadata.subject or '(No Subject)'}  ",
            f"**From:** {self.email.metadata.from_header or '(Unknown)'}  ",
            f"**Date:** {self.email.metadata.date or '(No Date)'}  ",
            f"**Message-ID:** `{self.email.metadata.message_id or '(None)'}`  ",
            f"**Return-Path:** `{self.email.metadata.return_path or '(None)'}`  ",
            f"**Reply-To:** `{self.email.metadata.reply_to or '(None)'}`  ",
            f"**Raw Ingestion Size:** {self.email.size_bytes} bytes ({self.source_type})  ",
            "",
            "## 1. Executive Summary & SOC Verdict",
            f"- **Verdict:** `{self.summary.verdict.value}`",
            f"- **Risk Score:** {self.summary.risk_score} / 100",
            f"- **Analytic Confidence:** `{self.summary.confidence.value}`",
            f"- **Justification:** {self.summary.justification}",
            "",
            "### Risk Score Categorical Breakdown",
            f"- **Headers Risk:** {self.summary.score_breakdown.header_score:.1f}",
            f"- **Authentication Risk:** {self.summary.score_breakdown.auth_score:.1f}",
            f"- **URLs & Domains Risk:** {self.summary.score_breakdown.url_score:.1f}",
            f"- **Attachments Risk:** {self.summary.score_breakdown.attachment_score:.1f}",
            f"- **Reputation Risk:** {self.summary.score_breakdown.reputation_score:.1f}",
            f"- **Composite Score:** {self.summary.score_breakdown.total_score:.1f} / 100",
            "",
            f"## 2. Forensic Findings Inventory ({len(self.findings)} findings)",
            "",
        ]

        if not self.findings:
            lines.append("*No suspicious anomalies or security policy failures detected.*")
        else:
            for f in self.findings:
                lines.extend(
                    [
                        f"### [{f.severity.value}] {f.title} (`{f.finding_id}`)",
                        (
                            f"- **Category:** {f.category.value} | "
                            f"**Confidence:** {f.confidence.value} | "
                            f"**Impact:** +{f.score_impact:.1f}"
                        ),
                        f"- **Explanation:** {f.description}",
                        f"- **Forensic Limitations:** {f.limitations}",
                        "",
                    ]
                )

        if self.email.parts:
            lines.extend(
                [
                    "",
                    f"## 3. MIME Structure & Provenance ({len(self.email.parts)} parts)",
                ]
            )
            for p in self.email.parts:
                status_badge = "[RECOVERED]" if getattr(p, "is_recovered", False) else "[NORMAL]"
                lines.append(
                    f"- **Part {p.part_id}** `{status_badge}`: `{p.content_type}` "
                    f"({p.size_bytes} bytes, SHA-256: `{p.sha256[:16]}...`)"
                )
                if getattr(p, "is_recovered", False):
                    lines.append(
                        f"  - *Provenance Source:* `{p.recovery_source}` | "
                        f"*Note:* {p.recovery_note}"
                    )

        return "\n".join(lines)

    def to_html(self) -> str:
        """
        Generate self-contained, sanitized HTML report with dark SOC aesthetic.
        Strictly zero active scripts (<script>) and zero remote resources.
        """
        verdict = html.escape(self.summary.verdict.value)
        subject = html.escape(self.email.metadata.subject or "(No Subject)")
        from_hdr = html.escape(self.email.metadata.from_header or "(Unknown)")
        date_hdr = html.escape(self.email.metadata.date or "(No Date)")
        justification = html.escape(self.summary.justification)

        if "PHISHING" in verdict:
            v_color = "#ef4444"
        elif "SUSPICIOUS" in verdict:
            v_color = "#f59e0b"
        elif "INCONCLUSIVE" in verdict:
            v_color = "#3b82f6"
        else:
            v_color = "#10b981"

        findings_html_list = []
        for f in self.findings:
            if f.severity.value == "CRITICAL":
                sev_badge_color = "#dc2626"
            elif f.severity.value == "HIGH":
                sev_badge_color = "#ea580c"
            elif f.severity.value == "MEDIUM":
                sev_badge_color = "#d97706"
            else:
                sev_badge_color = "#2563eb"

            f_title = html.escape(f.title)
            f_id = html.escape(f.finding_id)
            f_desc = html.escape(f.description)
            f_lim = html.escape(f.limitations)
            f_cat = html.escape(f.category.value)
            f_conf = html.escape(f.confidence.value)

            box_style = (
                f"background: #1e293b; border-left: 4px solid {sev_badge_color}; "
                "border-radius: 6px; padding: 16px; margin-bottom: 12px;"
            )
            badge_style = (
                f"background: {sev_badge_color}; color: #ffffff; padding: 2px 8px; "
                "border-radius: 4px; font-size: 0.75rem; font-weight: 700;"
            )

            findings_html_list.append(
                f'<div style="{box_style}">\n'
                f'<div style="display: flex; justify-content: space-between; align-items: center; '
                f'margin-bottom: 8px;">\n'
                f'<span style="font-weight: 600; font-size: 1.05rem; color: #f8fafc;">'
                f"{f_title}</span>\n"
                f'<span style="{badge_style}">{f.severity.value}</span>\n'
                f"</div>\n"
                f'<div style="font-size: 0.8rem; color: #94a3b8; margin-bottom: 8px;">ID: '
                f"<code>{f_id}</code> | Category: {f_cat} | Confidence: {f_conf} | "
                f"Impact: +{f.score_impact:.1f}</div>\n"
                f'<p style="color: #cbd5e1; margin: 4px 0 8px 0; font-size: 0.9rem;">{f_desc}</p>\n'
                f'<div style="background: #0f172a; padding: 8px 12px; border-radius: 4px; '
                f'font-size: 0.8rem; color: #64748b;">\n'
                f"<strong>Analytic Limitations:</strong> {f_lim}\n"
                f"</div>\n"
                f"</div>\n"
            )

        findings_html = (
            "".join(findings_html_list)
            if findings_html_list
            else '<p style="color: #94a3b8;">No anomalies identified.</p>'
        )

        dt_str = self.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PhishLens Report: {html.escape(self.case_id)}</title>
    <style>
        body {{
            background-color: #0b0f19;
            color: #e2e8f0;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            line-height: 1.5;
            margin: 0;
            padding: 32px 20px;
        }}
        .container {{ max-width: 900px; margin: 0 auto; }}
        .header {{ border-bottom: 1px solid #1e293b; padding-bottom: 20px; margin-bottom: 24px; }}
        .verdict-box {{
            background: #111827;
            border: 1px solid #1f2937;
            border-radius: 8px;
            padding: 24px;
            margin-bottom: 24px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .card {{
            background: #111827;
            border: 1px solid #1e293b;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 24px;
        }}
        h1, h2, h3 {{ color: #f8fafc; margin-top: 0; }}
        code {{
            background: #1e293b;
            padding: 2px 6px;
            border-radius: 4px;
            font-family: monospace;
            font-size: 0.85em;
        }}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <div style="font-size: 0.85rem; color: #64748b; text-transform: uppercase;">
            PhishLens Forensic Case Deliverable
        </div>
        <h1 style="margin: 4px 0 0 0;">Case {html.escape(self.case_id)}</h1>
        <div style="color: #94a3b8; font-size: 0.85rem;">
            Generated {dt_str} | Target SHA-256: <code>{self.email.sha256}</code>
        </div>
    </div>

    <div class="verdict-box">
        <div>
            <div style="font-size: 0.8rem; color: #94a3b8; text-transform: uppercase;">
                Assessment Verdict
            </div>
            <div style="font-size: 1.8rem; font-weight: 800; color: {v_color}; margin: 4px 0;">
                {verdict}
            </div>
            <div style="color: #cbd5e1; font-size: 0.9rem; max-width: 550px;">{justification}</div>
        </div>
        <div style="text-align: right; border-left: 1px solid #1e293b; padding-left: 24px;">
            <div style="font-size: 0.8rem; color: #94a3b8; text-transform: uppercase;">
                Risk Score
            </div>
            <div style="font-size: 2.2rem; font-weight: 800; color: {v_color};">
                {self.summary.risk_score}
                <span style="font-size: 1rem; color: #64748b;">/ 100</span>
            </div>
            <div style="font-size: 0.8rem; color: #94a3b8;">
                Confidence: <strong>{html.escape(self.summary.confidence.value)}</strong>
            </div>
        </div>
    </div>

    <div class="card">
        <h2>Message Identification</h2>
        <table style="width: 100%; font-size: 0.9rem; border-collapse: collapse;">
            <tr>
                <td style="color: #64748b; padding: 4px 0; width: 120px;">Subject:</td>
                <td style="color: #f1f5f9;">{subject}</td>
            </tr>
            <tr>
                <td style="color: #64748b; padding: 4px 0;">From:</td>
                <td style="color: #f1f5f9;">{from_hdr}</td>
            </tr>
            <tr>
                <td style="color: #64748b; padding: 4px 0;">Date:</td>
                <td style="color: #f1f5f9;">{date_hdr}</td>
            </tr>
        </table>
    </div>

    <div class="card">
        <h2>Investigation Findings ({len(self.findings)})</h2>
        {findings_html}
    </div>
</div>
</body>
</html>
"""
