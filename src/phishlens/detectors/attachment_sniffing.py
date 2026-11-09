"""
Static file type and magic byte sniffing for safe attachment analysis.

Evaluates binary file signatures deterministically using Python standard library:
- Strictly does not execute files or invoke external viewers.
- Identifies executables, scripts, archives, documents, images, and active content.
- Detects macro indicators in OOXML and legacy OLE Office documents.
"""

import io
import re
import zipfile
from typing import List, Optional, Set, Tuple

# Well-known magic byte signatures
MAGIC_SIGNATURES: List[Tuple[bytes, int, str, str]] = [
    # (magic_bytes, offset, file_type, mime_type)
    # Executables & Binaries
    (b"MZ", 0, "Windows Executable (PE/DLL)", "application/x-dosexec"),
    (b"\x7fELF", 0, "Linux Executable (ELF)", "application/x-executable"),
    (b"\xca\xfe\xba\xbe", 0, "Java Class / Mach-O Fat Binary", "application/java-vm"),
    (b"\xcf\xfa\xed\xfe", 0, "Mach-O 64-bit Binary", "application/x-mach-binary"),
    (b"\xfe\xed\xfa\xcf", 0, "Mach-O 64-bit Binary", "application/x-mach-binary"),
    # Archives & Compressed Containers
    (b"PK\x03\x04", 0, "ZIP Archive / Open Packaging", "application/zip"),
    (b"PK\x05\x06", 0, "Empty ZIP Archive", "application/zip"),
    (b"Rar!\x1a\x07\x00", 0, "RAR Archive (v4)", "application/x-rar-compressed"),
    (b"Rar!\x1a\x07\x01\x00", 0, "RAR Archive (v5)", "application/x-rar-compressed"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip Archive", "application/x-7z-compressed"),
    (b"\x1f\x8b\x08", 0, "GZIP Compressed File", "application/gzip"),
    (b"BZh", 0, "BZIP2 Compressed File", "application/x-bzip2"),
    (b"\xfd7zXZ\x00", 0, "XZ Compressed File", "application/x-xz"),
    (b"MSCF", 0, "Microsoft Cabinet File", "application/vnd.ms-cab-compressed"),
    (b"ustar", 257, "TAR Archive", "application/x-tar"),
    # Documents
    (b"%PDF-", 0, "Adobe Portable Document Format (PDF)", "application/pdf"),
    (
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        0,
        "Microsoft Compound File (OLE2)",
        "application/x-ole-storage",
    ),
    (b"{\\rtf", 0, "Rich Text Format (RTF)", "application/rtf"),
    # Images
    (b"\xff\xd8\xff", 0, "JPEG Image", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG Image", "image/png"),
    (b"GIF87a", 0, "GIF Image", "image/gif"),
    (b"GIF89a", 0, "GIF Image", "image/gif"),
    (b"BM", 0, "Bitmap Image (BMP)", "image/bmp"),
    (b"RIFF", 0, "RIFF Container (WEBP/AVI)", "image/webp"),
    (b"\x00\x00\x01\x00", 0, "Windows Icon (ICO)", "image/x-icon"),
    # Script headers
    (b"<?xml", 0, "XML Document", "application/xml"),
    (b"<!DOCTYPE html", 0, "HTML Document", "text/html"),
    (b"<html", 0, "HTML Document", "text/html"),
    (b"#!\x2f", 0, "Unix Script (Shebang)", "text/x-shellscript"),
]

# High-risk executable or script extensions
DANGEROUS_EXTENSIONS: Set[str] = {
    ".exe",
    ".dll",
    ".scr",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".hta",
    ".bat",
    ".cmd",
    ".ps1",
    ".psm1",
    ".iso",
    ".img",
    ".vhd",
    ".vhdx",
    ".msi",
    ".msp",
    ".wsf",
    ".wsh",
    ".lnk",
    ".chm",
    ".cpl",
    ".jar",
    ".pif",
    ".reg",
    ".com",
    ".inf",
}

# Macro-enabled Office extensions
MACRO_OFFICE_EXTENSIONS: Set[str] = {
    ".docm",
    ".xlsm",
    ".pptm",
    ".dotm",
    ".xltm",
    ".potm",
    ".ppam",
    ".xlam",
}


def sanitize_filename(filename: Optional[str]) -> str:
    """Sanitize attachment filename for safe reporting and display."""
    if not filename:
        return "unnamed_attachment"
    # Remove control characters, null bytes, and path traversal components
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", filename)
    cleaned = cleaned.replace("\\", "/").split("/")[-1].strip()
    return cleaned or "unnamed_attachment"


def check_rtlo_spoofing(filename: str) -> bool:
    """Check if filename contains Right-to-Left Override Unicode character (U+202E)."""
    return "\u202e" in filename or "\u202d" in filename or "\u202b" in filename


def check_double_extension(filename: str) -> Tuple[bool, List[str]]:
    """Check if filename contains double extension deceptive naming (e.g., invoice.pdf.exe)."""
    parts = filename.lower().split(".")
    if len(parts) >= 3:
        # Check if last extension is dangerous while an earlier one is document/image
        exts = [f".{p}" for p in parts[1:]]
        last_ext = exts[-1]
        earlier_exts = exts[:-1]
        doc_exts = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".jpg", ".png", ".txt"}
        if last_ext in DANGEROUS_EXTENSIONS and any(e in doc_exts for e in earlier_exts):
            return True, exts
        if len(exts) >= 2 and all(e in DANGEROUS_EXTENSIONS for e in exts[-2:]):
            return True, exts
    return False, []


def sniff_file_type(payload: bytes, filename: str) -> Tuple[str, str, bool]:
    """
    Statically sniff file type and MIME type from binary payload and evaluate active content.

    Returns:
    (detected_file_type, detected_mime_type, has_active_content)
    """
    if not payload:
        return "Empty File", "application/x-empty", False

    # Check magic byte table
    for magic, offset, desc, mime in MAGIC_SIGNATURES:
        if len(payload) >= offset + len(magic) and payload[offset : offset + len(magic)] == magic:
            # Further inspect specific container types
            if desc.startswith("ZIP Archive"):
                sub_desc, sub_mime, active = _inspect_zip_container(payload)
                return sub_desc, sub_mime, active
            if desc.startswith("Microsoft Compound File"):
                active = _inspect_ole_container(payload)
                return desc, mime, active
            if desc.startswith("Windows Executable"):
                return desc, mime, True
            if desc.startswith("Linux Executable") or desc.startswith("Mach-O"):
                return desc, mime, True
            if desc.startswith("Adobe Portable Document"):
                active = _inspect_pdf_active_content(payload)
                return desc, mime, active
            if desc.startswith("HTML Document"):
                active = b"<script" in payload.lower() or b"javascript:" in payload.lower()
                return desc, mime, active
            return desc, mime, False

    # Check for text scripts
    payload_sample = payload[:2048].lower()
    if b"<script" in payload_sample or b"javascript:" in payload_sample:
        return "HTML / Script Document", "text/html", True
    if b"powershell" in payload_sample or b"invoke-expression" in payload_sample:
        return "PowerShell Script", "text/x-powershell", True
    if b"@echo off" in payload_sample or b"cmd.exe" in payload_sample:
        return "Batch Script", "application/x-bat", True

    # Check for binary null bytes
    if b"\x00" in payload[:4096]:
        return "Unknown / Raw Binary", "application/octet-stream", False

    # Check for plain text
    try:
        sample_str = payload[:4096].decode("utf-8")
        if sample_str and all(c.isprintable() or c in "\r\n\t" for c in sample_str):
            return "Plain Text Document", "text/plain", False
    except UnicodeDecodeError:
        pass

    return "Unknown / Raw Binary", "application/octet-stream", False


def _inspect_zip_container(payload: bytes) -> Tuple[str, str, bool]:
    """Inspect OOXML (docx, xlsx, pptx) or generic zip for macros and structure."""
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            namelist = [n.lower() for n in zf.namelist()]
            # OOXML macro detection: vbaProject.bin indicates VBA macro code
            has_vba = any("vbaproject.bin" in name for name in namelist)

            if "[content_types].xml" in namelist:
                if any("word/" in name for name in namelist):
                    desc = (
                        "Microsoft Word Document (Macro-Enabled)"
                        if has_vba
                        else "Microsoft Word Document (DOCX)"
                    )
                    mime = (
                        "application/vnd.ms-word.document.macroEnabled.12"
                        if has_vba
                        else "application/vnd.openxmlformats-officedocument.wordprocessingml"
                        ".document"
                    )
                    return desc, mime, has_vba
                if any("xl/" in name for name in namelist):
                    desc = (
                        "Microsoft Excel Spreadsheet (Macro-Enabled)"
                        if has_vba
                        else "Microsoft Excel Spreadsheet (XLSX)"
                    )
                    mime = (
                        "application/vnd.ms-excel.sheet.macroEnabled.12"
                        if has_vba
                        else "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                    )
                    return desc, mime, has_vba
                if any("ppt/" in name for name in namelist):
                    desc = (
                        "Microsoft PowerPoint Presentation (Macro-Enabled)"
                        if has_vba
                        else "Microsoft PowerPoint Presentation (PPTX)"
                    )
                    mime = (
                        "application/vnd.ms-powerpoint.presentation.macroEnabled.12"
                        if has_vba
                        else "application/vnd.openxmlformats-officedocument"
                        ".presentationml.presentation"
                    )
                    return desc, mime, has_vba

            return "ZIP Archive", "application/zip", has_vba
    except Exception:
        return "ZIP Archive (Malformed)", "application/zip", False


def _inspect_ole_container(payload: bytes) -> bool:
    """Statically scan legacy OLE2 compound file for VBA macro signatures."""
    # OLE compound files with macros typically contain "VBA" or "_VBA_PROJECT" streams
    sample = payload.lower()
    return b"_vba_project" in sample or b"vba" in sample or b"macros" in sample


def _inspect_pdf_active_content(payload: bytes) -> bool:
    """Statically scan PDF stream for embedded JavaScript, Launch actions, or embedded files."""
    sample = payload.lower()
    has_js = b"/javascript" in sample or b"/js" in sample
    has_launch = b"/launch" in sample
    has_embedded = b"/embeddedfile" in sample
    has_openaction = b"/openaction" in sample and has_js
    return bool(has_js or has_launch or has_embedded or has_openaction)
