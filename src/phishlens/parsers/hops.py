"""
Received header parser and routing-hop reconstructor.

Parses RFC 5321/5322 Received headers, extracts IP addresses and hostnames,
classifies IP routing boundaries, and builds chronological transit timelines.
"""

import email.utils
import ipaddress
import re
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from phishlens.core.models import IPAddressEvidence, ReceivedHop, RouteAnalysis

# Regular expressions for IPv4 and IPv6 extraction
IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)
IPV6_PATTERN = re.compile(
    r"(?:(?:[0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,7}:|"
    r"(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|"
    r"[0-9a-fA-F]{1,4}:(?:(?::[0-9a-fA-F]{1,4}){1,6})|"
    r":(?:(?::[0-9a-fA-F]{1,4}){1,7}|:))"
)


DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

# RFC 6890 and IANA Special-Purpose Address Registries
SPECIAL_PURPOSE_NETWORKS = (
    # IPv4 Special Ranges
    ipaddress.ip_network("0.0.0.0/8"),  # RFC 1122 This host on this network
    ipaddress.ip_network("10.0.0.0/8"),  # RFC 1918 Private-Use
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 Shared Address Space (CGNAT)
    ipaddress.ip_network("127.0.0.0/8"),  # RFC 1122 Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # RFC 3927 Link-Local
    ipaddress.ip_network("172.16.0.0/12"),  # RFC 1918 Private-Use
    ipaddress.ip_network("192.0.0.0/24"),  # RFC 6890 IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),  # RFC 5737 Documentation (TEST-NET-1)
    ipaddress.ip_network("192.88.99.0/24"),  # RFC 7526 6to4 Relay Anycast
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918 Private-Use
    ipaddress.ip_network("198.18.0.0/15"),  # RFC 2544 Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 Documentation (TEST-NET-2)
    ipaddress.ip_network("203.0.113.0/24"),  # RFC 5737 Documentation (TEST-NET-3)
    ipaddress.ip_network("224.0.0.0/4"),  # RFC 1112 Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # RFC 1112 Reserved for Future Use
    ipaddress.ip_network("255.255.255.255/32"),  # RFC 919 Limited Broadcast
    # IPv6 Special Ranges
    ipaddress.ip_network("::1/128"),  # RFC 4291 Loopback
    ipaddress.ip_network("::/128"),  # RFC 4291 Unspecified
    ipaddress.ip_network("64:ff9b::/96"),  # RFC 6052 IPv4/IPv6 translation
    ipaddress.ip_network("64:ff9b:1::/48"),  # RFC 8215 Local-Use IPv4/IPv6 translation
    ipaddress.ip_network("100::/64"),  # RFC 6666 Discard-Only Prefix
    ipaddress.ip_network("2001::/23"),  # RFC 2928 IETF Protocol Assignments
    ipaddress.ip_network("2001:2::/48"),  # RFC 5180 Benchmarking
    ipaddress.ip_network("2001:db8::/32"),  # RFC 3849 Documentation
    ipaddress.ip_network("fc00::/7"),  # RFC 4193 Unique Local
    ipaddress.ip_network("fe80::/10"),  # RFC 4291 Link-Local
    ipaddress.ip_network("ff00::/8"),  # RFC 4291 Multicast
)


class IPClassifier:
    """
    Forensic IP address classifier using standard Python ipaddress library.

    Categorizes IPs into public, private, loopback, link-local, and reserved.
    Enforces strict public eligibility for threat intelligence enrichment.
    Does NOT infer geolocation or perform outbound DNS lookups.
    """

    @staticmethod
    def is_public_eligible(ip_str: str) -> bool:
        """
        Conservative check determining if an IP address is genuinely eligible
        for external public reputation enrichment.

        Excludes private, loopback, link-local, unspecified, multicast, reserved,
        documentation (TEST-NET-1/2/3, 2001:db8::), benchmarking (198.18.0.0/15, 2001:2::),
        shared address space (100.64.0.0/10), and all non-globally-routable ranges.
        """
        if not ip_str or not isinstance(ip_str, str):
            return False

        clean_ip = ip_str.strip().strip("[]")
        if clean_ip.lower().startswith("ipv6:"):
            clean_ip = clean_ip[5:].strip()

        # Handle port suffix if present in IP:port format (IPv4 only; IPv6 uses brackets)
        if ":" in clean_ip and "." in clean_ip and not clean_ip.startswith("::"):
            clean_ip = clean_ip.split(":")[0].strip()

        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            # Handle IPv4-mapped IPv6 address (::ffff:192.0.2.1)
            mapped = getattr(ip_obj, "ipv4_mapped", None)
            if mapped:
                ip_obj = mapped

            if not ip_obj.is_global:
                return False
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return False

            for net in SPECIAL_PURPOSE_NETWORKS:
                if ip_obj.version == net.version and ip_obj in net:
                    return False

            return True
        except ValueError:
            return False

    @staticmethod
    def classify(ip_str: str) -> Tuple[Optional[int], str, Optional[str]]:
        """
        Classify IP string.

        Returns:
            Tuple of (version, classification, error_or_warning)
        """
        clean_ip = ip_str.strip("[]").strip()
        if clean_ip.lower().startswith("ipv6:"):
            clean_ip = clean_ip[5:].strip()

        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            version = ip_obj.version

            if ip_obj.is_loopback:
                classification = "loopback"
            elif ip_obj.is_link_local:
                classification = "link-local"
            elif any(ip_obj in net for net in DOCUMENTATION_NETWORKS):
                classification = "reserved"
            elif any(
                ip_obj in net
                for net in SPECIAL_PURPOSE_NETWORKS
                if net
                not in (
                    ipaddress.ip_network("10.0.0.0/8"),
                    ipaddress.ip_network("172.16.0.0/12"),
                    ipaddress.ip_network("192.168.0.0/16"),
                    ipaddress.ip_network("127.0.0.0/8"),
                    ipaddress.ip_network("169.254.0.0/16"),
                    ipaddress.ip_network("::1/128"),
                    ipaddress.ip_network("fe80::/10"),
                    ipaddress.ip_network("fc00::/7"),
                )
            ):
                classification = "reserved"
            elif ip_obj.is_reserved or ip_obj.is_multicast:
                classification = "reserved"
            elif ip_obj.is_private:
                classification = "private"
            elif ip_obj.is_global:
                classification = "public"
            else:
                classification = "reserved"

            return version, classification, None
        except ValueError as exc:
            return None, "unparseable", str(exc)


class ReceivedHeaderParser:
    """
    Dedicated forensic parser for email Received headers.

    Extracts from, by, with, id, for, timestamps, and embedded IPs.
    """

    def parse_header(self, raw_header: str, physical_index: int) -> ReceivedHop:
        """Parse an unfolded Received header string into a structured ReceivedHop."""
        warnings: List[str] = []
        clean_raw = " ".join(raw_header.split())

        # 1. Split header into routing tokens and date-time segment (separated by semicolon)
        clauses_part, timestamp_raw = self._split_clauses_and_timestamp(clean_raw)

        # 2. Extract clauses
        from_host, from_claimed_ip, from_tcp_peer_ip = self._extract_from_clause(clauses_part)
        by_host, by_ip = self._extract_by_clause(clauses_part)
        with_protocol = self._extract_clause_token(clauses_part, "with")
        id_identifier = self._extract_clause_token(clauses_part, "id")
        for_recipient = self._extract_for_clause(clauses_part)

        # 3. Parse timestamp
        timestamp_parsed: Optional[datetime] = None
        if timestamp_raw:
            try:
                dt = email.utils.parsedate_to_datetime(timestamp_raw)
                if dt.tzinfo is None:
                    timestamp_parsed = dt.replace(tzinfo=timezone.utc)
                else:
                    timestamp_parsed = dt.astimezone(timezone.utc)
            except Exception as exc:
                # Fallback for common non-standard date formats (e.g. DD/MM/YYYY HH:MM:SS)
                parsed_fallback: Optional[datetime] = None
                clean_ts_no_comment = re.sub(r"\s*\([^)]*\)", "", timestamp_raw.strip()).strip()
                for fmt in (
                    "%d/%m/%Y %H:%M:%S",
                    "%Y-%m-%d %H:%M:%S",
                    "%d-%m-%Y %H:%M:%S",
                    "%d %b %Y %H:%M:%S",
                ):
                    try:
                        parsed_fallback = datetime.strptime(clean_ts_no_comment, fmt).replace(
                            tzinfo=timezone.utc
                        )
                        break
                    except ValueError:
                        continue
                if parsed_fallback is not None:
                    timestamp_parsed = parsed_fallback
                else:
                    warnings.append(
                        f"Unparseable date in Received header: {timestamp_raw!r} ({exc})"
                    )
        else:
            warnings.append("Received header lacks semicolon-delimited date-time segment")

        # 4. Extract and classify all IP addresses in this header
        extracted_ips = self._extract_all_ips(
            clean_raw,
            source_label=f"Received[{physical_index}]",
            associated_host=from_host or by_host,
            position=physical_index,
        )

        return ReceivedHop(
            hop_index_physical=physical_index,
            hop_index_chronological=None,
            raw_header=clean_raw,
            from_host=from_host,
            from_claimed_ip=from_claimed_ip,
            from_tcp_peer_ip=from_tcp_peer_ip,
            by_host=by_host,
            by_ip=by_ip,
            with_protocol=with_protocol,
            id_identifier=id_identifier,
            for_recipient=for_recipient,
            timestamp_raw=timestamp_raw,
            timestamp_parsed=timestamp_parsed,
            delay_seconds=None,
            extracted_ips=extracted_ips,
            is_timestamp_anomaly=False,
            parsing_warnings=warnings,
        )

    def _split_clauses_and_timestamp(self, header_str: str) -> Tuple[str, Optional[str]]:
        """Split header by the last semicolon into routing clauses and timestamp."""
        semicolon_pos = header_str.rfind(";")
        if semicolon_pos != -1:
            clauses = header_str[:semicolon_pos].strip()
            timestamp = header_str[semicolon_pos + 1 :].strip()
            return clauses, timestamp if timestamp else None
        return header_str.strip(), None

    def _extract_from_clause(
        self, clauses: str
    ) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """Extract from-host, claimed IP, and TCP peer IP in brackets."""
        from_match = re.search(r"\bfrom\s+([^\s;]+)(?:\s+\(([^)]*)\))?", clauses, re.IGNORECASE)
        if not from_match:
            return None, None, None

        host_candidate = from_match.group(1).strip()
        paren_content = from_match.group(2) or ""

        # Claimed IP can be the host candidate itself if formatted as an IP
        claimed_ip = None
        if IPV4_PATTERN.match(host_candidate) or IPV6_PATTERN.match(host_candidate):
            claimed_ip = host_candidate

        # TCP peer IP is usually inside parentheses inside square brackets [192.0.2.1]
        tcp_peer_ip = None
        bracket_match = re.search(r"\[([a-fA-F0-9:.]+)\]", paren_content)
        if bracket_match:
            bracket_val = bracket_match.group(1)
            v, _, _ = IPClassifier.classify(bracket_val)
            if v is not None:
                tcp_peer_ip = bracket_val

        # If no brackets found but paren contains an IP
        if not tcp_peer_ip and paren_content:
            for token in paren_content.split():
                clean_tok = token.strip("[],()")
                v, _, _ = IPClassifier.classify(clean_tok)
                if v is not None:
                    tcp_peer_ip = clean_tok
                    break

        return host_candidate, claimed_ip, tcp_peer_ip

    def _extract_by_clause(self, clauses: str) -> Tuple[Optional[str], Optional[str]]:
        """Extract by-host and receiving MTA IP."""
        by_match = re.search(r"\bby\s+([^\s;]+)(?:\s+\(([^)]*)\))?", clauses, re.IGNORECASE)
        if not by_match:
            return None, None

        by_host = by_match.group(1).strip()
        paren_content = by_match.group(2) or ""

        by_ip = None
        if IPV4_PATTERN.match(by_host) or IPV6_PATTERN.match(by_host):
            by_ip = by_host
        elif paren_content:
            bracket_match = re.search(r"\[([a-fA-F0-9:.]+)\]", paren_content)
            if bracket_match:
                by_ip = bracket_match.group(1)

        return by_host, by_ip

    def _extract_clause_token(self, clauses: str, token_name: str) -> Optional[str]:
        """Extract single-token clause like 'with ESMTP' or 'id 1234ABC'."""
        pattern = rf"\b{token_name}\s+([^\s;]+)"
        match = re.search(pattern, clauses, re.IGNORECASE)
        return match.group(1).strip() if match else None

    def _extract_for_clause(self, clauses: str) -> Optional[str]:
        """Extract envelope recipient from 'for <user@example.com>'."""
        match = re.search(r"\bfor\s+<([^>]+)>", clauses, re.IGNORECASE)
        if match:
            return match.group(1).strip()
        match_simple = re.search(r"\bfor\s+([^\s;]+)", clauses, re.IGNORECASE)
        return match_simple.group(1).strip() if match_simple else None

    def _extract_all_ips(
        self, text: str, source_label: str, associated_host: Optional[str], position: int
    ) -> List[IPAddressEvidence]:
        """Scan text for all IPv4 and IPv6 addresses and classify them."""
        found_ips: List[IPAddressEvidence] = []
        seen = set()

        # Find IPv4 candidates
        for match in IPV4_PATTERN.finditer(text):
            ip_str = match.group(0)
            if ip_str in seen:
                continue
            seen.add(ip_str)
            version, classification, warning = IPClassifier.classify(ip_str)
            if version is not None:
                warn_list = [warning] if warning else []
                found_ips.append(
                    IPAddressEvidence(
                        ip=ip_str,
                        version=version,
                        classification=classification,
                        header_source=source_label,
                        associated_host=associated_host,
                        evidence_position=position,
                        warnings=warn_list,
                    )
                )

        # Find IPv6 candidates
        for match in IPV6_PATTERN.finditer(text):
            candidate = match.group(0).strip("[]")
            if candidate.lower().startswith("ipv6:"):
                candidate = candidate[5:]
            if candidate in seen:
                continue
            seen.add(candidate)
            version, classification, warning = IPClassifier.classify(candidate)
            if version == 6:
                warn_list = [warning] if warning else []
                found_ips.append(
                    IPAddressEvidence(
                        ip=candidate,
                        version=6,
                        classification=classification,
                        header_source=source_label,
                        associated_host=associated_host,
                        evidence_position=position,
                        warnings=warn_list,
                    )
                )

        return found_ips


class RouteReconstructor:
    """
    Reconstructs the apparent chronological mail transit route from Received headers.

    Guarantees:
    - Never invents missing hops or timestamps.
    - Treats earliest visible hop as apparent origin, explicitly documenting uncertainty.
    - Accurately computes transit delays and flags negative latency anomalies.
    """

    def __init__(self):
        self.parser = ReceivedHeaderParser()

    def analyze_route(self, received_header_lines: List[str]) -> RouteAnalysis:
        """
        Reconstruct routing route from list of raw Received header lines.

        Headers are expected in physical order (as encountered in raw message:
        topmost header is index 0).
        """
        if not received_header_lines:
            return RouteAnalysis(
                hops_physical=[],
                hops_chronological=[],
                total_hops=0,
                has_timestamp_anomalies=False,
                has_missing_timestamps=False,
                apparent_originating_hop=None,
                apparent_entry_gateway_hop=None,
                all_extracted_ips=[],
                summary_notes=["No Received headers present in email."],
            )

        # 1. Parse each physical hop
        physical_hops: List[ReceivedHop] = []
        for idx, line in enumerate(received_header_lines):
            hop = self.parser.parse_header(line, physical_index=idx)
            physical_hops.append(hop)

        # 2. Reconstruct apparent chronological order
        # Mail transfer prepends Received headers at the top:
        # Thus, bottommost (index N-1) is the earliest visible hop.
        chronological_hops: List[ReceivedHop] = list(reversed(physical_hops))

        has_timestamp_anomalies = False
        has_missing_timestamps = False
        prev_dt: Optional[datetime] = None

        for chrono_idx, hop in enumerate(chronological_hops):
            hop.hop_index_chronological = chrono_idx

            if hop.timestamp_parsed is not None:
                if prev_dt is not None:
                    # Calculate transit delay between hop N-1 and hop N
                    delay = (hop.timestamp_parsed - prev_dt).total_seconds()
                    hop.delay_seconds = delay
                    if delay < -60.0:
                        hop.is_timestamp_anomaly = True
                        has_timestamp_anomalies = True
                        hop.parsing_warnings.append(
                            f"Negative transit delay ({delay:.1f}s) relative to preceding hop. "
                            "Indicates clock skew or forged header timestamps."
                        )
                prev_dt = hop.timestamp_parsed
            else:
                has_missing_timestamps = True
                hop.is_timestamp_anomaly = True
                hop.parsing_warnings.append("Hop lacks parseable RFC 5322 timestamp.")

        # Collect all extracted IPs
        all_ips: List[IPAddressEvidence] = []
        for hop in physical_hops:
            all_ips.extend(hop.extracted_ips)

        notes: List[str] = [
            f"Parsed {len(physical_hops)} Received hop(s).",
            (
                "Physical order represents reverse reception path "
                "(index 0 is final recipient gateway)."
            ),
            "Chronological order is apparent and based on prepended MTA topology and timestamps.",
        ]
        if has_timestamp_anomalies:
            notes.append("WARNING: Chronological inconsistencies or negative delays detected.")

        apparent_origin = chronological_hops[0] if chronological_hops else None
        apparent_gateway = chronological_hops[-1] if chronological_hops else None

        return RouteAnalysis(
            hops_physical=physical_hops,
            hops_chronological=chronological_hops,
            total_hops=len(physical_hops),
            has_timestamp_anomalies=has_timestamp_anomalies,
            has_missing_timestamps=has_missing_timestamps,
            apparent_originating_hop=apparent_origin,
            apparent_entry_gateway_hop=apparent_gateway,
            all_extracted_ips=all_ips,
            summary_notes=notes,
        )
