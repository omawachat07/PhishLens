"""
Safe static archive inspection engine.

Inspects archive structure within strict defensive resource boundaries:
- Enforces maximum depth, entry count, individual entry size, and total uncompressed size.
- Calculates compression ratio to prevent ZIP bombs and resource exhaustion.
- Flags path traversal attempts (e.g., ../../evil) and symbolic links.
- Detects password encryption without attempting brute-force cracking.
- Never writes uncompressed entries to disk.
"""

import hashlib
import io
import os
import tarfile
import zipfile
from typing import List, Optional, Tuple

from phishlens.core.attachment_models import ArchiveEntryInfo, ArchiveSafetyLimits
from phishlens.detectors.attachment_sniffing import (
    DANGEROUS_EXTENSIONS,
    check_double_extension,
    sanitize_filename,
    sniff_file_type,
)


class SafeArchiveInspector:
    """
    Defensive inspector for ZIP and TAR archives.
    """

    def __init__(self, limits: Optional[ArchiveSafetyLimits] = None):
        self.limits = limits or ArchiveSafetyLimits()

    def inspect_archive(
        self,
        payload: bytes,
        current_depth: int = 1,
        cumulative_uncompressed: int = 0,
        cumulative_entries: int = 0,
    ) -> Tuple[bool, bool, List[ArchiveEntryInfo], List[str]]:
        """
        Statically inspect archive entries within configured safety bounds.

        Returns:
        (is_archive, is_encrypted, entries, warnings)
        """
        if current_depth > self.limits.max_archive_depth:
            return (
                True,
                False,
                [],
                [f"Archive inspection stopped: max depth {self.limits.max_archive_depth} reached"],
            )

        # Check for ZIP signature
        if payload.startswith(b"PK\x03\x04") or payload.startswith(b"PK\x05\x06"):
            return self._inspect_zip(
                payload, current_depth, cumulative_uncompressed, cumulative_entries
            )

        # Check for TAR signature
        if len(payload) > 262 and payload[257:262] == b"ustar":
            return self._inspect_tar(
                payload, current_depth, cumulative_uncompressed, cumulative_entries
            )

        return False, False, [], []

    def _inspect_zip(
        self,
        payload: bytes,
        current_depth: int,
        cumulative_uncompressed: int = 0,
        cumulative_entries: int = 0,
    ) -> Tuple[bool, bool, List[ArchiveEntryInfo], List[str]]:
        entries: List[ArchiveEntryInfo] = []
        warnings: List[str] = []
        is_encrypted = False
        total_uncompressed = cumulative_uncompressed
        total_entries = cumulative_entries

        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as zf:
                infolist = zf.infolist()
                if total_entries >= self.limits.max_archive_entries:
                    warnings.append(
                        f"Cumulative archive entry count exceeds limit "
                        f"({self.limits.max_archive_entries}); truncating analysis"
                    )
                    return True, False, [], warnings

                if total_entries + len(infolist) > self.limits.max_archive_entries:
                    allowed = max(0, self.limits.max_archive_entries - total_entries)
                    warnings.append(
                        f"Archive entry count ({total_entries + len(infolist)}) exceeds limit "
                        f"({self.limits.max_archive_entries}); truncating analysis"
                    )
                    infolist = infolist[:allowed]

                for info in infolist:
                    total_entries += 1
                    entry_warnings: List[str] = []
                    # Check encryption flag (bit 0 of flag_bits)
                    entry_encrypted = bool(info.flag_bits & 0x1)
                    if entry_encrypted:
                        is_encrypted = True

                    # Symbolic link check in ZIP (standard Unix mode bits in external_attr)
                    is_symlink = bool((info.external_attr >> 16) & 0o170000 == 0o120000)
                    if is_symlink:
                        entry_warnings.append(f"Symbolic link detected in entry: '{info.filename}'")

                    # Path traversal check
                    raw_name = info.filename
                    sanitized = sanitize_filename(raw_name)
                    has_traversal = ".." in raw_name.replace("\\", "/").split("/")
                    if has_traversal:
                        entry_warnings.append(f"Suspicious path traversal in entry: '{raw_name}'")

                    # Size checks & compression ratio (ZIP bomb defense)
                    comp_size = info.compress_size
                    uncomp_size = info.file_size
                    total_uncompressed += uncomp_size

                    ratio = (uncomp_size / comp_size) if comp_size > 0 else 1.0
                    if ratio > self.limits.max_compression_ratio and uncomp_size > 1024 * 1024:
                        entry_warnings.append(
                            f"Abnormal compression ratio {ratio:.1f}:1 "
                            "indicates potential archive bomb"
                        )

                    if uncomp_size > self.limits.max_individual_entry_bytes:
                        entry_warnings.append(
                            f"Entry uncompressed size ({uncomp_size} bytes) exceeds limit "
                            f"({self.limits.max_individual_entry_bytes})"
                        )

                    if total_uncompressed > self.limits.max_uncompressed_bytes:
                        warnings.append(
                            "Total archive uncompressed size exceeds limit "
                            f"({self.limits.max_uncompressed_bytes})"
                        )
                        break

                    # Extension checks
                    ext = os.path.splitext(sanitized)[1].lower()
                    is_suspicious_ext = ext in DANGEROUS_EXTENSIONS
                    has_double_ext, _ = check_double_extension(sanitized)

                    # Inspect payload sample safely if not encrypted and NOT a symlink
                    detected_type = None
                    sha256 = None
                    entry_bytes = None
                    if (
                        not entry_encrypted
                        and not is_symlink
                        and not info.is_dir()
                        and uncomp_size <= self.limits.max_individual_entry_bytes
                    ):
                        try:
                            entry_bytes = zf.read(info.filename)
                            sha256 = hashlib.sha256(entry_bytes).hexdigest()
                            detected_type, _, _ = sniff_file_type(entry_bytes[:2048], sanitized)
                        except Exception as e:
                            entry_warnings.append(f"Could not read uncompressed entry: {e}")

                    entries.append(
                        ArchiveEntryInfo(
                            filename=raw_name,
                            sanitized_filename=sanitized,
                            file_size_compressed=comp_size,
                            file_size_uncompressed=uncomp_size,
                            sha256=sha256,
                            is_encrypted=entry_encrypted,
                            is_directory=info.is_dir(),
                            is_symlink=is_symlink,
                            is_suspicious_extension=is_suspicious_ext,
                            has_double_extension=has_double_ext,
                            detected_type=detected_type,
                            path_traversal_suspect=has_traversal,
                            warnings=entry_warnings,
                            depth=current_depth,
                        )
                    )

                    # Check nested archive recursion
                    if (
                        entry_bytes
                        and not entry_encrypted
                        and not is_symlink
                        and not info.is_dir()
                        and (
                            entry_bytes.startswith(b"PK\x03\x04")
                            or entry_bytes.startswith(b"PK\x05\x06")
                            or (len(entry_bytes) > 262 and entry_bytes[257:262] == b"ustar")
                            or ext in {".zip", ".tar"}
                        )
                    ):
                        if current_depth >= self.limits.max_archive_depth:
                            warnings.append(
                                f"Nested archive '{raw_name}' reached max depth limit "
                                f"({self.limits.max_archive_depth})"
                            )
                        else:
                            _, n_enc, n_entries, n_warn = self.inspect_archive(
                                entry_bytes,
                                current_depth=current_depth + 1,
                                cumulative_uncompressed=total_uncompressed,
                                cumulative_entries=total_entries,
                            )
                            if n_enc:
                                is_encrypted = True
                            entries.extend(n_entries)
                            warnings.extend(n_warn)
                            total_entries += len(n_entries)
                            total_uncompressed += sum(e.file_size_uncompressed for e in n_entries)

            return True, is_encrypted, entries, warnings
        except zipfile.BadZipFile as e:
            return True, False, [], [f"Malformed or corrupt ZIP archive: {e}"]
        except Exception as e:
            return True, False, [], [f"Archive inspection error: {e}"]

    def _inspect_tar(
        self,
        payload: bytes,
        current_depth: int,
        cumulative_uncompressed: int = 0,
        cumulative_entries: int = 0,
    ) -> Tuple[bool, bool, List[ArchiveEntryInfo], List[str]]:
        entries: List[ArchiveEntryInfo] = []
        warnings: List[str] = []
        is_encrypted = False
        total_uncompressed = cumulative_uncompressed
        total_entries = cumulative_entries

        try:
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
                members = tf.getmembers()
                if total_entries >= self.limits.max_archive_entries:
                    warnings.append(
                        f"Cumulative archive entry count exceeds limit "
                        f"({self.limits.max_archive_entries}); truncating analysis"
                    )
                    return True, False, [], warnings

                if total_entries + len(members) > self.limits.max_archive_entries:
                    allowed = max(0, self.limits.max_archive_entries - total_entries)
                    warnings.append(
                        f"Archive entry count ({total_entries + len(members)}) exceeds limit; "
                        "truncating analysis"
                    )
                    members = members[:allowed]

                for m in members:
                    total_entries += 1
                    entry_warnings: List[str] = []
                    raw_name = m.name
                    sanitized = sanitize_filename(raw_name)
                    has_traversal = ".." in raw_name.replace("\\", "/").split("/")
                    if has_traversal:
                        entry_warnings.append(f"Suspicious path traversal in entry: '{raw_name}'")

                    is_symlink = m.issym() or m.islnk()
                    if is_symlink:
                        entry_warnings.append(f"Symbolic link detected in entry: '{raw_name}'")

                    uncomp_size = m.size
                    total_uncompressed += uncomp_size
                    if total_uncompressed > self.limits.max_uncompressed_bytes:
                        warnings.append(
                            "Total archive uncompressed size exceeds limit "
                            f"({self.limits.max_uncompressed_bytes})"
                        )
                        break

                    ext = os.path.splitext(sanitized)[1].lower()
                    is_suspicious_ext = ext in DANGEROUS_EXTENSIONS
                    has_double_ext, _ = check_double_extension(sanitized)

                    detected_type = None
                    sha256 = None
                    entry_bytes = None
                    if (
                        not is_symlink
                        and not m.isdir()
                        and uncomp_size <= self.limits.max_individual_entry_bytes
                    ):
                        try:
                            f = tf.extractfile(m)
                            if f is not None:
                                entry_bytes = f.read()
                                sha256 = hashlib.sha256(entry_bytes).hexdigest()
                                detected_type, _, _ = sniff_file_type(entry_bytes[:2048], sanitized)
                        except Exception as e:
                            entry_warnings.append(f"Could not read uncompressed TAR entry: {e}")

                    entries.append(
                        ArchiveEntryInfo(
                            filename=raw_name,
                            sanitized_filename=sanitized,
                            file_size_compressed=uncomp_size,
                            file_size_uncompressed=uncomp_size,
                            sha256=sha256,
                            is_encrypted=False,
                            is_directory=m.isdir(),
                            is_symlink=is_symlink,
                            is_suspicious_extension=is_suspicious_ext,
                            has_double_extension=has_double_ext,
                            detected_type=detected_type,
                            path_traversal_suspect=has_traversal,
                            warnings=entry_warnings,
                            depth=current_depth,
                        )
                    )

                    # Check nested archive recursion for TAR
                    if (
                        entry_bytes
                        and not is_symlink
                        and not m.isdir()
                        and (
                            entry_bytes.startswith(b"PK\x03\x04")
                            or entry_bytes.startswith(b"PK\x05\x06")
                            or (len(entry_bytes) > 262 and entry_bytes[257:262] == b"ustar")
                            or ext in {".zip", ".tar"}
                        )
                    ):
                        if current_depth >= self.limits.max_archive_depth:
                            warnings.append(
                                f"Nested archive '{raw_name}' reached max depth limit "
                                f"({self.limits.max_archive_depth})"
                            )
                        else:
                            _, n_enc, n_entries, n_warn = self.inspect_archive(
                                entry_bytes,
                                current_depth=current_depth + 1,
                                cumulative_uncompressed=total_uncompressed,
                                cumulative_entries=total_entries,
                            )
                            if n_enc:
                                is_encrypted = True
                            entries.extend(n_entries)
                            warnings.extend(n_warn)
                            total_entries += len(n_entries)
                            total_uncompressed += sum(e.file_size_uncompressed for e in n_entries)

            return True, is_encrypted, entries, warnings
        except Exception as e:
            return True, False, [], [f"TAR archive parsing error: {e}"]
