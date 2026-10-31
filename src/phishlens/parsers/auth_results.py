"""
Authentication-Results header parser and gateway trust assessor.

Parses RFC 8601/RFC 7601 Authentication-Results headers and evaluates
trustworthiness of reported upstream SPF, DKIM, DMARC, and ARC verdicts
against a configurable trusted gateway allowlist.
"""

import re
from typing import Dict, List, Optional, Sequence, Tuple

from phishlens.core.models import (
    AuthenticationHeaderAnalysis,
    AuthenticationResultItem,
    HeaderCollection,
)


class AuthResultsParser:
    """
    Forensic parser for Authentication-Results headers.

    Guarantees:
    - Never assumes an Authentication-Results header is trustworthy simply because it exists.
    - Compares authserv-id against an explicit trusted gateway allowlist.
    - Treats missing, unknown, or mismatched authserv-ids as untrusted telemetry.
    - Preserves reported results without performing live cryptographic verification.
    """

    def __init__(self, trusted_gateways: Optional[Sequence[str]] = None):
        # Normalize trusted gateway tokens to lowercase
        self.trusted_gateways = {g.strip().lower() for g in (trusted_gateways or []) if g.strip()}

    def parse_all(self, headers: HeaderCollection) -> List[AuthenticationHeaderAnalysis]:
        """Parse all Authentication-Results and ARC-Authentication-Results headers."""
        results: List[AuthenticationHeaderAnalysis] = []
        matching_fields = headers.get_all("Authentication-Results") + headers.get_all(
            "ARC-Authentication-Results"
        )

        for idx, field in enumerate(matching_fields):
            analysis = self.parse_single_header(field.raw_value, header_index=idx)
            results.append(analysis)

        return results

    def parse_single_header(
        self, raw_header: str, header_index: int = 0
    ) -> AuthenticationHeaderAnalysis:
        """Parse a single raw Authentication-Results header string."""
        warnings: List[str] = []
        clean_header = " ".join(raw_header.split())

        # An Authentication-Results header requires: <authserv-id> [version] ; <results>...
        if ";" not in clean_header:
            warnings.append("Malformed Authentication-Results header: missing semicolon delimiter")
            return AuthenticationHeaderAnalysis(
                header_index=header_index,
                raw_header=clean_header,
                authserv_id=None,
                is_trusted_gateway=False,
                trust_decision_reason=(
                    "Header is malformed (no semicolon); unable to determine authserv-id."
                ),
                is_malformed=True,
                results=[],
                parsing_warnings=warnings,
            )

        # Split authserv-id section from result clauses
        first_semi = clean_header.find(";")
        serv_section = clean_header[:first_semi].strip()
        results_section = clean_header[first_semi + 1:].strip()

        # Extract authserv-id token (first word before optional version)
        authserv_tokens = serv_section.split()
        if not authserv_tokens:
            warnings.append("Authentication-Results header missing authserv-id")
            authserv_id = None
        else:
            authserv_id = authserv_tokens[0].strip()

        # Evaluate gateway trust
        is_trusted, trust_reason = self._evaluate_trust(authserv_id)

        # Parse individual method results (spf, dkim, dmarc, arc)
        parsed_items = self._parse_method_results(results_section, warnings)

        return AuthenticationHeaderAnalysis(
            header_index=header_index,
            raw_header=clean_header,
            authserv_id=authserv_id,
            is_trusted_gateway=is_trusted,
            trust_decision_reason=trust_reason,
            is_malformed=len(warnings) > 0 and authserv_id is None,
            results=parsed_items,
            parsing_warnings=warnings,
        )

    def _evaluate_trust(self, authserv_id: Optional[str]) -> Tuple[bool, str]:
        """Determine whether authserv-id matches configured trusted gateways."""
        if not authserv_id:
            return False, "No authserv-id present; cannot verify gateway trust."

        if not self.trusted_gateways:
            return (
                False,
                f"authserv-id '{authserv_id}' is UNTRUSTED because no trusted gateways "
                "are configured in PhishLens.",
            )

        if authserv_id.lower() in self.trusted_gateways:
            return (
                True,
                f"authserv-id '{authserv_id}' matches a configured trusted border gateway.",
            )

        return (
            False,
            f"authserv-id '{authserv_id}' is UNTRUSTED because it does not match any "
            "configured trusted gateway.",
        )

    def _parse_method_results(
        self, results_str: str, warnings: List[str]
    ) -> List[AuthenticationResultItem]:
        """Extract method results (spf, dkim, dmarc, arc) and properties."""
        items: List[AuthenticationResultItem] = []

        # Clauses are typically separated by semicolons
        clauses = [c.strip() for c in results_str.split(";") if c.strip()]

        for clause in clauses:
            # Match method=result, e.g., 'spf=pass', 'dkim=fail'
            method_match = re.match(
                r"^([a-zA-Z0-9_-]+)\s*=\s*([a-zA-Z0-9_-]+)(.*)$", clause
            )
            if not method_match:
                continue

            protocol = method_match.group(1).lower()
            verdict = method_match.group(2).lower()
            rest = method_match.group(3).strip()

            # Extract reason if present inside parentheses (e.g. '(p=REJECT ...)')
            reason: Optional[str] = None
            paren_match = re.search(r"\(([^)]+)\)", rest)
            if paren_match:
                reason = paren_match.group(1).strip()
                # Remove paren block for cleaner property parsing
                rest = rest.replace(paren_match.group(0), "")

            # Extract key=value properties (e.g. smtp.mailfrom=..., header.from=..., header.d=...)
            properties: Dict[str, str] = {}
            identity: Optional[str] = None

            prop_matches = re.finditer(r"([a-zA-Z0-9._-]+)\s*=\s*([^\s;]+)", rest)
            for m in prop_matches:
                k = m.group(1).strip().lower()
                v = m.group(2).strip().strip("\"'")
                properties[k] = v

                # Common identity properties
                if k in ("smtp.mailfrom", "header.from", "header.i", "header.d") and not identity:
                    identity = v

            items.append(
                AuthenticationResultItem(
                    protocol=protocol,
                    verdict=verdict,
                    identity=identity,
                    properties=properties,
                    reason=reason,
                )
            )

        return items
