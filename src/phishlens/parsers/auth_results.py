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
        # Normalize trusted gateway tokens to lowercase, stripped of quotes and trailing dots
        self.trusted_gateways = {
            g.strip().strip("'\"").rstrip(".").lower()
            for g in (trusted_gateways or [])
            if g.strip()
        }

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
        orig_clean = " ".join(raw_header.split())
        clean_header = orig_clean
        if clean_header.lower().startswith("authentication-results:"):
            clean_header = clean_header[len("authentication-results:") :].strip()
        elif clean_header.lower().startswith("arc-authentication-results:"):
            clean_header = clean_header[len("arc-authentication-results:") :].strip()

        # Check for semicolon delimiter
        first_semi = clean_header.find(";")
        if first_semi != -1:
            serv_section = clean_header[:first_semi].strip()
            results_section = clean_header[first_semi + 1 :].strip()
        else:
            serv_section = ""
            results_section = clean_header.strip()
            warnings.append("Malformed Authentication-Results header: missing semicolon delimiter")

        # Check whether serv_section contains an authentication method assignment (e.g. 'spf=pass')
        # In RFC 8601 / RFC 7601, an authserv-id is an FQDN or token; it never contains '='.
        has_method_in_serv = bool(
            re.search(
                r"\b(?:spf|dkim|dmarc|arc|compauth|iprev|bimi)\s*=",
                serv_section,
                re.IGNORECASE,
            )
            or "=" in serv_section
        )

        if has_method_in_serv:
            # Header omitted authserv-id and began directly with a method result (e.g. spf=pass)
            warnings.append(
                "Authentication-Results header missing authserv-id (begins with method result)"
            )
            authserv_id = None
            results_to_parse = serv_section + ("; " + results_section if results_section else "")
        else:
            authserv_tokens = serv_section.split()
            if not authserv_tokens:
                warnings.append("Authentication-Results header missing authserv-id")
                authserv_id = None
            else:
                candidate_id = authserv_tokens[0].strip()
                if "=" in candidate_id or candidate_id.startswith("("):
                    warnings.append(f"Invalid authserv-id token '{candidate_id}'")
                    authserv_id = None
                else:
                    authserv_id = candidate_id
            results_to_parse = results_section

        # Evaluate gateway trust
        is_trusted, trust_reason = self._evaluate_trust(authserv_id)

        # Parse individual method results (spf, dkim, dmarc, arc, compauth)
        parsed_items = self._parse_method_results(results_to_parse, warnings)

        # Header is malformed if no valid authserv-id AND no valid method results could be parsed,
        # or if missing semicolon with zero parsed results
        is_malformed = (authserv_id is None and not parsed_items) or (
            first_semi == -1 and not parsed_items
        )

        return AuthenticationHeaderAnalysis(
            header_index=header_index,
            raw_header=clean_header,
            authserv_id=authserv_id,
            is_trusted_gateway=is_trusted,
            trust_decision_reason=trust_reason,
            is_malformed=is_malformed,
            results=parsed_items,
            parsing_warnings=warnings,
        )

    def _evaluate_trust(self, authserv_id: Optional[str]) -> Tuple[bool, str]:
        """Determine whether authserv-id matches configured trusted gateways."""
        if not authserv_id:
            return False, "No authserv-id present; cannot verify gateway trust."

        clean_id = authserv_id.strip().strip("'\"").rstrip(".").lower()
        if not self.trusted_gateways:
            return (
                False,
                f"authserv-id '{authserv_id}' is UNTRUSTED because no trusted gateways "
                "are configured in PhishLens.",
            )

        if clean_id in self.trusted_gateways:
            return (
                True,
                f"authserv-id '{authserv_id}' matches a configured trusted border gateway.",
            )

        return (
            False,
            f"authserv-id '{authserv_id}' is UNTRUSTED because it does not match any "
            "configured trusted gateway.",
        )

    def _split_clauses(self, results_str: str) -> List[str]:
        """
        Split authentication result clauses on semicolons, respecting nested
        parentheses and quotes.
        """
        clauses: List[str] = []
        current: List[str] = []
        paren_depth = 0
        in_quote = False
        quote_char = ""

        for char in results_str:
            if in_quote:
                current.append(char)
                if char == quote_char:
                    in_quote = False
            elif char in ('"', "'"):
                in_quote = True
                quote_char = char
                current.append(char)
            elif char == "(":
                paren_depth += 1
                current.append(char)
            elif char == ")":
                if paren_depth > 0:
                    paren_depth -= 1
                current.append(char)
            elif char == ";" and paren_depth == 0:
                clause = "".join(current).strip()
                if clause:
                    clauses.append(clause)
                current = []
            else:
                current.append(char)

        last_clause = "".join(current).strip()
        if last_clause:
            clauses.append(last_clause)

        # Secondary split: separate adjacent methods if semicolons were omitted
        # e.g., "dmarc=fail header.from=example.com compauth=pass reason=111"
        method_pattern = re.compile(
            r"(?<!^)(?=\b(?:spf|dkim|dmarc|arc|compauth|iprev|bimi)\s*=\s*[a-zA-Z0-9_-]+)",
            re.IGNORECASE,
        )
        expanded: List[str] = []
        for c in clauses:
            subparts = method_pattern.split(c)
            for sp in subparts:
                sp_clean = sp.strip().rstrip(";")
                if sp_clean:
                    expanded.append(sp_clean)
        return expanded

    def _parse_method_results(
        self, results_str: str, warnings: List[str]
    ) -> List[AuthenticationResultItem]:
        """Extract method results (spf, dkim, dmarc, arc) and properties."""
        items: List[AuthenticationResultItem] = []

        # Split clauses respecting nested parentheses and quoted strings
        clauses = self._split_clauses(results_str)

        prop_pattern = re.compile(r"([a-zA-Z0-9._-]+)\s*=\s*(?:\"([^\"]*)\"|<([^>]+)>|([^\s;]+))")

        for clause in clauses:
            # Match method=result, e.g., 'spf=pass', 'dkim=fail'
            method_match = re.match(r"^([a-zA-Z0-9_-]+)\s*=\s*([a-zA-Z0-9_-]+)(.*)$", clause)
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

            for m in prop_pattern.finditer(rest):
                k = m.group(1).strip().lower()
                raw_v = (m.group(2) or m.group(3) or m.group(4) or "").strip()

                # Clean syntactic delimiters at token boundary
                v = raw_v
                if v.startswith("<") and v.endswith(">"):
                    v = v[1:-1].strip()
                v = v.rstrip(">;,")

                properties[k] = v

                # Common identity properties
                if k in ("smtp.mailfrom", "header.from", "header.i", "header.d") and not identity:
                    clean_id = v
                    if clean_id.startswith("<") and clean_id.endswith(">"):
                        clean_id = clean_id[1:-1].strip()
                    clean_id = clean_id.rstrip(">;,")
                    if k in ("header.from", "header.d", "smtp.mailfrom") and "@" in clean_id:
                        clean_id = clean_id.rsplit("@", 1)[-1].strip().strip("<>").rstrip(">;,.")
                    elif k in ("header.from", "header.d", "smtp.mailfrom"):
                        clean_id = clean_id.strip("<>").rstrip(">;,.")
                    identity = clean_id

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
