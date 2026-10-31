# Safe Attachment Inspection & Archive Forensics (Milestone M5)

## 1. Overview & Architecture

PhishLens implements a strictly passive, zero-execution forensic attachment inspection engine.
Attachments are analyzed entirely in memory without shell association, external viewer invocation, or temporary file detonation.

```
                              [ ParsedEmail Parts ]
                                        │
                                        ▼
                            [ AttachmentAnalyzer ]
                                        │
       ┌────────────────────────┬───────┴────────────────────────┐
       ▼                        ▼                                ▼
[ Magic Sniffing ]    [ Masquerade / RTLO ]            [ SafeArchiveInspector ]
 - PE / ELF / Mach-O   - Double Extension               - Bounded depth (<=3)
 - OOXML VBA macros    - Unicode U+202E (RTLO)          - Max entries (<=100)
 - OLE Compound VBA    - Dangerous extensions           - Ratio check (>100:1 bomb)
 - PDF scripts/launch  - MIME vs Header mismatch        - Path traversal (..)
                                                        - Encryption detection
                                        │
                                        ▼
                        [ AttachmentInspectionReport ]
                         - InspectedAttachment records
                         - Evidence-grounded findings
                         - Deduplication mapping
                         - Quantitative summary
```

## 2. Defensive Boundaries & Resource Limits

To defend against archive bombs, recursive denial-of-service, and host compromise, the archive inspector enforces strict limits via `ArchiveSafetyLimits`:

| Safety Metric | Default Limit | Purpose |
| :--- | :--- | :--- |
| **Max Depth** | 3 levels | Prevents recursive archive zip-in-zip exhaustion |
| **Max Entries** | 100 entries | Prevents CPU exhaustion on high file count archives |
| **Max Uncompressed Size** | 50 MB total | Bounds cumulative RAM footprint |
| **Max Single Entry Size** | 20 MB per file | Prevents allocation spikes on individual items |
| **Max Compression Ratio** | 100.0:1 | Flags zip bomb decompression attacks |

## 3. Threat Detections & Rule IDs

| Finding ID | Category | Default Severity | Description |
| :--- | :--- | :--- | :--- |
| `ATT-RTLO-001` | `ATTACHMENT_ANOMALY` | `CRITICAL` | Right-to-Left Override (`U+202E`) Unicode spoofing disguised extensions |
| `ATT-EXT-002` | `ATTACHMENT_ANOMALY` | `HIGH` | Double extensions (e.g. `.pdf.exe`, `.xlsx.vbs`) |
| `ATT-EXT-001` | `DANGEROUS_FILE` | `HIGH` | High-risk executable or script extensions (`.exe`, `.ps1`, `.bat`, etc.) |
| `ATT-MIME-001` | `ATTACHMENT_ANOMALY` | `CRITICAL` / `MEDIUM` | Declared MIME type mismatches sniffed magic byte payload signature |
| `ATT-MACRO-001` | `ACTIVE_CONTENT` | `HIGH` | Embedded VBA macros in OOXML (`vbaProject.bin`), OLE (`_VBA_PROJECT`), or PDF scripts |
| `ATT-ENCRYPTED-001` | `ARCHIVE_SECURITY` | `MEDIUM` | Password-protected archive preventing static inspection |
| `ATT-TRAVERSAL-001` | `ARCHIVE_SECURITY` | `HIGH` | Directory traversal sequences (`..`) in archive member pathnames |
| `ATT-SYMLINK-001` | `ARCHIVE_SECURITY` | `HIGH` | Archive contains symbolic link entries targeting external or arbitrary paths |
| `ATT-ARCHIVE-002` | `ARCHIVE_SECURITY` | `HIGH` | Archive contains dangerous executable or script entries |
| `ATT-BOMB-001` | `ARCHIVE_SECURITY` | `CRITICAL` | Abnormal compression ratio indicative of zip bomb attack |
| `ATT-DUP-001` | `ATTACHMENT_ANOMALY` | `INFO` | Duplicate attachments sharing identical SHA-256 digest |

## 4. Nested Archive & Symlink Safety

- **Cumulative Bounds Across Nested Archives**: When an archive contains nested archives, depth (<=3), cumulative entry count (<=100), and cumulative uncompressed size (<=50 MB) are tracked across all recursive levels. Chained archives cannot bypass limits through cumulative expansion.
- **Symbolic Links Blocked**: Symbolic links inside ZIP (Unix mode bits `0o120000`) and TAR (`issym()` / `islnk()`) archives are detected, flagged as `is_symlink=True`, and **never** read or followed into host filesystems.
- **Passive Analysis Only**: Payload bytes are read into memory buffers and compared against byte patterns. Under no circumstances are subprocesses spawned or binaries invoked.
- **Explicit Limitations**: All generated findings state investigative constraints directly within the finding record.
