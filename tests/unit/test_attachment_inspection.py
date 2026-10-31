"""
Unit tests for Milestone M5: Safe Attachment Inspection & Archive Forensics.

Tests magic byte sniffing, double extensions, RTLO Unicode spoofing, macro/active content,
bounded archive traversal/bomb defenses, duplicate tracking, and deterministic findings.
"""

import io
import tarfile
import zipfile

from phishlens.core.attachment_models import ArchiveSafetyLimits
from phishlens.core.models import HeaderCollection, MessageMetadata, MIMEPart, ParsedEmail
from phishlens.detectors.archive_inspector import SafeArchiveInspector
from phishlens.detectors.attachment_analyzer import AttachmentAnalyzer
from phishlens.detectors.attachment_sniffing import (
    check_double_extension,
    check_rtlo_spoofing,
    sanitize_filename,
    sniff_file_type,
)


def _make_dummy_parsed_email(parts: list[MIMEPart]) -> ParsedEmail:
    """Helper to assemble a minimal ParsedEmail with given MIME parts."""
    return ParsedEmail(
        raw_bytes=b"Dummy raw email content",
        sha256="0000000000000000000000000000000000000000000000000000000000000000",
        size_bytes=100,
        headers=HeaderCollection(),
        metadata=MessageMetadata(),
        parts=parts,
        is_multipart=True,
    )


def test_sanitize_filename():
    """Ensure malicious characters and path components are stripped safely."""
    assert sanitize_filename("..\\..\\malicious.exe") == "malicious.exe"
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("invoice\x00_2026.pdf") == "invoice_2026.pdf"
    assert sanitize_filename("") == "unnamed_attachment"
    assert sanitize_filename(None) == "unnamed_attachment"


def test_rtlo_spoofing_detection():
    """Verify right-to-left override detection."""
    clean_name = "report_2026.pdf"
    assert not check_rtlo_spoofing(clean_name)

    # Unicode U+202E causes reversal in rendering
    rtlo_name = "urgent_invoice\u202egpj.exe"
    assert check_rtlo_spoofing(rtlo_name)


def test_double_extension_detection():
    """Verify identification of deceptive double extensions."""
    is_double, exts = check_double_extension("normal_doc.pdf")
    assert not is_double
    assert exts == []

    is_double, exts = check_double_extension("invoice.pdf.exe")
    assert is_double
    assert exts == [".pdf", ".exe"]

    is_double, exts = check_double_extension("statement.xlsx.vbs")
    assert is_double
    assert exts == [".xlsx", ".vbs"]


def test_magic_byte_sniffing():
    """Verify static magic byte sniffing for various file types."""
    # Windows PE
    pe_bytes = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00"
    desc, mime, active = sniff_file_type(pe_bytes, "test.exe")
    assert "Windows Executable" in desc
    assert mime == "application/x-dosexec"
    assert active is True

    # Linux ELF
    elf_bytes = b"\x7fELF\x02\x01\x01\x00"
    desc, mime, active = sniff_file_type(elf_bytes, "payload")
    assert "Linux Executable" in desc
    assert mime == "application/x-executable"
    assert active is True

    # PDF
    pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj"
    desc, mime, active = sniff_file_type(pdf_bytes, "doc.pdf")
    assert "Adobe Portable Document Format" in desc
    assert mime == "application/pdf"
    assert active is False

    # PDF with JavaScript
    active_pdf = b"%PDF-1.7\n<< /Names << /JavaScript 2 0 R >> >>\n/Launch /Action"
    desc, mime, active = sniff_file_type(active_pdf, "invoice.pdf")
    assert active is True

    # Script files
    ps1_bytes = b"Write-Host 'test'; Invoke-Expression (New-Object Net.WebClient)"
    desc, mime, active = sniff_file_type(ps1_bytes, "script.ps1")
    assert "PowerShell" in desc
    assert active is True


def test_ooxml_macro_detection():
    """Verify detection of vbaProject.bin inside OOXML archives."""
    # Clean DOCX (ZIP with word/document.xml and [Content_Types].xml)
    clean_buf = io.BytesIO()
    with zipfile.ZipFile(clean_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", b"<Types></Types>")
        zf.writestr("word/document.xml", b"<xml>Hello World</xml>")
    clean_payload = clean_buf.getvalue()

    desc, mime, active = sniff_file_type(clean_payload, "document.docx")
    assert "Word" in desc
    assert not active

    # Macro-enabled DOCM (ZIP with word/vbaProject.bin)
    macro_buf = io.BytesIO()
    with zipfile.ZipFile(macro_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", b"<Types></Types>")
        zf.writestr("word/document.xml", b"<xml>Invoice</xml>")
        zf.writestr("word/vbaProject.bin", b"VBA_BINARY_CODE_MOCK")
    macro_payload = macro_buf.getvalue()

    desc, mime, active = sniff_file_type(macro_payload, "document.docm")
    assert "Macro-Enabled" in desc
    assert active is True


def test_ole_macro_detection():
    """Verify detection of VBA stream in legacy compound files."""
    ole_header = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    ole_macro_payload = ole_header + b"\x00" * 512 + b"_VBA_PROJECT_CUR"
    desc, mime, active = sniff_file_type(ole_macro_payload, "legacy.doc")
    assert "Compound File" in desc
    assert active is True


def test_safe_archive_inspector_normal():
    """Test safe inspection of a standard benign ZIP."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("file1.txt", b"Plain text content")
        zf.writestr("docs/file2.txt", b"Nested content")
    payload = buf.getvalue()

    inspector = SafeArchiveInspector()
    is_arch, is_enc, entries, warnings = inspector.inspect_archive(payload)

    assert is_arch is True
    assert is_enc is False
    assert len(entries) == 2
    assert entries[0].sanitized_filename == "file1.txt"
    assert entries[1].sanitized_filename == "file2.txt"
    assert not warnings


def test_safe_archive_path_traversal():
    """Verify archive inspector catches directory traversal attempts."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../etc/cron.d/job", b"* * * * * root reboot")
    payload = buf.getvalue()

    inspector = SafeArchiveInspector()
    is_arch, is_enc, entries, warnings = inspector.inspect_archive(payload)

    assert is_arch is True
    assert len(entries) == 1
    assert entries[0].path_traversal_suspect is True
    assert any("traversal" in w.lower() for w in entries[0].warnings)


def test_safe_archive_entry_limits():
    """Verify archive inspector bounds excessive entry count."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(15):
            zf.writestr(f"item_{i}.txt", f"data {i}".encode())
    payload = buf.getvalue()

    limits = ArchiveSafetyLimits(max_archive_entries=5)
    inspector = SafeArchiveInspector(limits=limits)
    is_arch, is_enc, entries, warnings = inspector.inspect_archive(payload)

    assert len(entries) == 5
    assert any("exceeds limit" in w for w in warnings)


def test_tar_archive_inspection():
    """Verify safe inspection of TAR containers."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"Some log file data"
        ti = tarfile.TarInfo(name="syslog.log")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    payload = buf.getvalue()

    inspector = SafeArchiveInspector()
    is_arch, is_enc, entries, warnings = inspector.inspect_archive(payload)
    assert is_arch is True
    assert len(entries) == 1
    assert entries[0].sanitized_filename == "syslog.log"


def test_attachment_analyzer_pipeline():
    """Test full AttachmentAnalyzer coordinator with multiple attachments."""
    pe_payload = b"MZ\x90\x00" + b"\x00" * 200
    part1 = MIMEPart(
        part_id=1,
        content_type="application/pdf",  # MIME mismatch!
        filename="bonus_statement.pdf",
        size_bytes=len(pe_payload),
        sha256="",
        is_attachment=True,
        raw_payload_bytes=pe_payload,
    )

    part2 = MIMEPart(
        part_id=2,
        content_type="application/x-zip-compressed",
        filename="invoice.pdf.exe",  # Double extension + dangerous extension!
        size_bytes=50,
        sha256="",
        is_attachment=True,
        raw_payload_bytes=b"dummy script or executable bytes",
    )

    # Identical duplicate of part1
    part3 = MIMEPart(
        part_id=3,
        content_type="application/pdf",
        filename="bonus_statement_copy.pdf",
        size_bytes=len(pe_payload),
        sha256="",
        is_attachment=True,
        raw_payload_bytes=pe_payload,
    )

    email = _make_dummy_parsed_email([part1, part2, part3])
    analyzer = AttachmentAnalyzer()
    report = analyzer.analyze(email)

    assert report.total_attachments == 3
    assert len(report.inspected_attachments) == 3

    # Check MIME mismatch finding
    mime_findings = [f for f in report.findings if f.finding_id == "ATT-MIME-001"]
    assert len(mime_findings) >= 1
    assert mime_findings[0].severity == "CRITICAL"

    # Check double extension finding
    ext2_findings = [f for f in report.findings if f.finding_id == "ATT-EXT-002"]
    assert len(ext2_findings) == 1
    assert ext2_findings[0].severity == "HIGH"

    # Check duplicate finding
    dup_findings = [f for f in report.findings if f.finding_id == "ATT-DUP-001"]
    assert len(dup_findings) == 1
    assert report.summary["duplicate_attachments"] == 2

    # Check dictionary serialization
    serialized = report.to_dict()
    assert isinstance(serialized, dict)
    assert serialized["total_attachments"] == 3
    assert "findings" in serialized


def test_safe_archive_zip_bomb_detection():
    """Verify compression ratio calculation detects potential zip bombs."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        # 2 MB of zeroes compresses down to a few hundred bytes (> 2000:1 ratio)
        zf.writestr("huge_zeroes.dat", b"\x00" * (2 * 1024 * 1024))
    payload = buf.getvalue()

    inspector = SafeArchiveInspector(ArchiveSafetyLimits(max_compression_ratio=50.0))
    is_arch, is_enc, entries, warnings = inspector.inspect_archive(payload)
    assert is_arch is True
    assert len(entries) == 1
    assert any("bomb" in w.lower() for w in entries[0].warnings)


def test_safe_archive_encrypted_detection():
    """Verify detection of encrypted zip entries."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("secret.txt", b"Encrypted data")
    raw_data = bytearray(buf.getvalue())
    # In local file header, general purpose bit flag is at offset 6
    raw_data[6] |= 0x1
    # In central directory header (PK\x01\x02), flag is at offset 8
    cd_idx = raw_data.find(b"PK\x01\x02")
    if cd_idx != -1:
        raw_data[cd_idx + 8] |= 0x1
    payload = bytes(raw_data)

    inspector = SafeArchiveInspector()
    is_arch, is_enc, entries, warnings = inspector.inspect_archive(payload)
    assert is_arch is True
    assert is_enc is True
    assert entries[0].is_encrypted is True


def test_safe_archive_malformed():
    """Verify handling of malformed or corrupt zip archive."""
    bad_payload = b"PK\x03\x04CorruptedHeaderDataNotAZip"
    inspector = SafeArchiveInspector()
    is_arch, is_enc, entries, warnings = inspector.inspect_archive(bad_payload)
    assert is_arch is True
    assert any("malformed" in w.lower() or "error" in w.lower() for w in warnings)


def test_attachment_analyzer_rtlo_and_archive():
    """Verify AttachmentAnalyzer generates RTLO and archive traversal findings."""
    # Archive with path traversal and dangerous extension inside
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../evil.exe", b"MZ\x90\x00")
    arch_payload = buf.getvalue()

    part_rtlo = MIMEPart(
        part_id=1,
        content_type="application/zip",
        filename="urgent_docs\u202egpj.zip",
        size_bytes=len(arch_payload),
        sha256="",
        is_attachment=True,
        raw_payload_bytes=arch_payload,
    )

    analyzer = AttachmentAnalyzer()
    report = analyzer.analyze_parts([part_rtlo])

    assert len(report.inspected_attachments) == 1
    assert report.inspected_attachments[0].has_rtlo is True
    assert report.inspected_attachments[0].is_archive is True

    finding_ids = {f.finding_id for f in report.findings}
    assert "ATT-RTLO-001" in finding_ids
    assert "ATT-TRAVERSAL-001" in finding_ids
    assert "ATT-ARCHIVE-002" in finding_ids


def test_sniff_file_type_additional_variants():
    """Test sniffing edge cases: empty payload, HTML script, batch, XLSX, PPTX."""
    # Empty
    assert sniff_file_type(b"", "empty.bin") == ("Empty File", "application/x-empty", False)

    # HTML with script
    desc, mime, active = sniff_file_type(b"<html><script>alert(1)</script></html>", "doc.html")
    assert "HTML" in desc and active is True

    # Batch script
    desc, mime, active = sniff_file_type(b"@echo off\r\ncmd.exe /c calc", "run.bat")
    assert "Batch" in desc and active

    # OOXML Excel
    x_buf = io.BytesIO()
    with zipfile.ZipFile(x_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", b"<Types></Types>")
        zf.writestr("xl/workbook.xml", b"<sheet></sheet>")
    desc, mime, active = sniff_file_type(x_buf.getvalue(), "sheet.xlsx")
    assert "Excel" in desc and not active

    # OOXML PowerPoint
    p_buf = io.BytesIO()
    with zipfile.ZipFile(p_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", b"<Types></Types>")
        zf.writestr("ppt/presentation.xml", b"<presentation></presentation>")
    desc, mime, active = sniff_file_type(p_buf.getvalue(), "slides.pptx")
    assert "PowerPoint" in desc and not active


def test_archive_safety_limits_edges():
    """Test max depth, max uncompressed size, individual entry limit, non-archive."""
    inspector = SafeArchiveInspector(
        ArchiveSafetyLimits(
            max_archive_depth=1,
            max_uncompressed_bytes=100,
            max_individual_entry_bytes=40,
        )
    )

    # Max depth check
    is_arch, is_enc, entries, warnings = inspector.inspect_archive(b"PK\x03\x04", current_depth=2)
    assert any("max depth" in w.lower() for w in warnings)

    # Non archive check
    is_arch, _, _, _ = inspector.inspect_archive(b"NOT_AN_ARCHIVE_DATA")
    assert not is_arch

    # Individual size limit & total size limit
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("big1.txt", b"A" * 60)
        zf.writestr("big2.txt", b"B" * 60)
    payload = buf.getvalue()

    is_arch, is_enc, entries, warnings = inspector.inspect_archive(payload)
    assert any("exceeds limit" in w.lower() for w in entries[0].warnings)
    assert any("total archive uncompressed size exceeds limit" in w.lower() for w in warnings)


def test_zip_symlink_detection():
    """Verify symbolic link entries inside ZIP archives are flagged and never read."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        # Create standard Unix symlink entry
        zi = zipfile.ZipInfo("link_to_passwd")
        zi.create_system = 3  # Unix
        zi.external_attr = 0o120777 << 16  # S_IFLNK | 0777
        zf.writestr(zi, "/etc/shadow")
    payload = buf.getvalue()

    inspector = SafeArchiveInspector()
    is_arch, is_enc, entries, warnings = inspector.inspect_archive(payload)
    assert is_arch is True
    assert len(entries) == 1
    assert entries[0].is_symlink is True
    assert entries[0].sha256 is None  # Payload bytes never read for symlinks
    assert any("symbolic link" in w.lower() for w in entries[0].warnings)


def test_nested_archive_bounded_recursion_and_cumulative_limits():
    """Verify nested archives recurse safely and cannot bypass cumulative entry/size bounds."""
    # 1. Create inner zip with 3 files
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as zf_inner:
        zf_inner.writestr("inner_calc.exe", b"MZ\x90\x00")
        zf_inner.writestr("inner_doc.txt", b"Hello from inner")
        zf_inner.writestr("inner_data.bin", b"Some data")
    inner_payload = inner_buf.getvalue()

    # 2. Create outer zip containing inner.zip and outer.txt
    outer_buf = io.BytesIO()
    with zipfile.ZipFile(outer_buf, "w") as zf_outer:
        zf_outer.writestr("outer.txt", b"Outer readme")
        zf_outer.writestr("nested.zip", inner_payload)
    outer_payload = outer_buf.getvalue()

    # Normal inspection with depth=3 (should find outer + nested entries)
    inspector_normal = SafeArchiveInspector(ArchiveSafetyLimits(max_archive_depth=3))
    is_arch, _, entries, _ = inspector_normal.inspect_archive(outer_payload)
    assert is_arch is True
    filenames = [e.sanitized_filename for e in entries]
    assert "outer.txt" in filenames
    assert "nested.zip" in filenames
    assert "inner_calc.exe" in filenames

    # Check that depth is tracked
    calc_entry = next(e for e in entries if e.sanitized_filename == "inner_calc.exe")
    assert calc_entry.depth == 2
    assert calc_entry.is_suspicious_extension is True

    # Bounded depth: max depth 1
    inspector_depth1 = SafeArchiveInspector(ArchiveSafetyLimits(max_archive_depth=1))
    _, _, entries_d1, warnings_d1 = inspector_depth1.inspect_archive(outer_payload)
    assert "inner_calc.exe" not in [e.sanitized_filename for e in entries_d1]
    assert any("max depth" in w.lower() for w in warnings_d1)

    # Cumulative entry limit across nested archives
    inspector_capped_entries = SafeArchiveInspector(
        ArchiveSafetyLimits(max_archive_depth=3, max_archive_entries=3)
    )
    _, _, entries_capped, warnings_capped = inspector_capped_entries.inspect_archive(outer_payload)
    assert len(entries_capped) <= 3
    assert any("exceeds" in w.lower() for w in warnings_capped)
