"""
PhishLens Ingestion & Parsing Exceptions.

Defines standardized exception hierarchy for safe email processing,
resource boundaries, and error recovery.
"""


class PhishLensError(Exception):
    """Base exception for all PhishLens operations."""

    pass


class IngestionError(PhishLensError):
    """Base exception for errors encountered during email ingestion."""

    pass


class EmptyEmailError(IngestionError):
    """Raised when the provided email byte stream is empty."""

    pass


class EmailTooLargeError(IngestionError):
    """Raised when the raw email exceeds the configured maximum byte limit."""

    def __init__(self, size_bytes: int, max_bytes: int):
        self.size_bytes = size_bytes
        self.max_bytes = max_bytes
        super().__init__(
            f"Email size {size_bytes} bytes exceeds configured maximum limit of {max_bytes} bytes"
        )


class HeaderLimitExceededError(IngestionError):
    """Raised when the number of header lines exceeds the safety threshold."""

    def __init__(self, line_count: int, max_lines: int):
        self.line_count = line_count
        self.max_lines = max_lines
        super().__init__(
            f"Email header count {line_count} lines exceeds safety limit of {max_lines} lines"
        )


class MIMELimitExceededError(IngestionError):
    """Raised when the number of MIME parts exceeds the recursion/bomb limit."""

    def __init__(self, part_count: int, max_parts: int):
        self.part_count = part_count
        self.max_parts = max_parts
        super().__init__(
            f"MIME part count {part_count} exceeds configured recursion safety limit of {max_parts}"
        )


class MIMEParsingError(IngestionError):
    """Raised when an unrecoverable structural flaw occurs during MIME traversal."""

    pass
