"""
Sender identity investigation subsystem.

Performs forensic comparison across RFC 5322 identity fields (From, Sender, Reply-To,
Return-Path, To, Cc) to identify domain misalignments, display name masquerading,
and missing or contradictory sender data.
"""

import email.utils
import re
from typing import List, Tuple

from phishlens.core.models import (
    HeaderCollection,
    IdentityAddress,
    SenderIdentityAnalysis,
)


class SenderIdentityAnalyzer:
    """
    Forensic analyzer for sender and recipient identity fields.

    Normalizes addresses and flags structural discrepancies between visible headers
    and envelope identities without jumping prematurely to malicious conclusions.
    """

    def analyze(self, headers: HeaderCollection) -> SenderIdentityAnalysis:
        """Analyze identity fields from HeaderCollection."""
        from_addrs = self._parse_address_list(headers.get_all("From"))
        sender_addrs = self._parse_address_list(headers.get_all("Sender"))
        reply_to_addrs = self._parse_address_list(headers.get_all("Reply-To"))
        return_path_addrs = self._parse_address_list(headers.get_all("Return-Path"))
        to_addrs = self._parse_address_list(headers.get_all("To"))
        cc_addrs = self._parse_address_list(headers.get_all("Cc"))

        sender_addr = sender_addrs[0] if sender_addrs else None
        return_path_addr = return_path_addrs[0] if return_path_addrs else None

        # 1. From vs Reply-To domain comparison
        is_from_reply_to_mismatch = False
        if from_addrs and reply_to_addrs:
            from_domain = from_addrs[0].domain.lower()
            reply_domain = reply_to_addrs[0].domain.lower()
            if from_domain and reply_domain and from_domain != reply_domain:
                is_from_reply_to_mismatch = True

        # 2. From vs Sender comparison
        is_from_sender_mismatch = False
        if from_addrs and sender_addr:
            from_domain = from_addrs[0].domain.lower()
            sender_domain = sender_addr.domain.lower()
            if from_domain and sender_domain and from_domain != sender_domain:
                is_from_sender_mismatch = True

        # 3. From vs Return-Path comparison
        is_from_return_path_mismatch = False
        if from_addrs and return_path_addr:
            from_domain = from_addrs[0].domain.lower()
            rp_domain = return_path_addr.domain.lower()
            if from_domain and rp_domain and from_domain != rp_domain:
                is_from_return_path_mismatch = True

        # 4. Display Name Spoofing: Display name contains a deceptive email address
        is_display_name_spoofed = False
        for addr in from_addrs:
            if addr.display_name and "@" in addr.display_name:
                # Check if display name contains an embedded email address
                # that differs from addr.address
                embedded_emails = re.findall(r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}", addr.display_name)
                for embedded in embedded_emails:
                    if embedded.lower() != addr.address.lower():
                        is_display_name_spoofed = True
                        break

        # 5. Multiple From addresses
        has_multiple_from = len(from_addrs) > 1

        # 6. Mailing List Indicators
        prec_val = headers.get("Precedence")
        is_mailing_list = bool(
            headers.get("List-Id")
            or headers.get("List-Unsubscribe")
            or headers.get("List-Post")
            or headers.get("Mailing-List")
            or (prec_val is not None and prec_val.lower() in ("list", "bulk"))
        )

        notes: List[str] = []
        if is_from_reply_to_mismatch:
            notes.append("Reply-To domain differs from From domain (common in reply diversion).")
        if is_from_sender_mismatch:
            notes.append("Sender domain differs from From domain (common in delegated mailing).")
        if is_from_return_path_mismatch:
            notes.append("Return-Path envelope domain differs from visible From header.")
        if is_display_name_spoofed:
            notes.append("Display Name contains an embedded email address differing from sender.")
        if has_multiple_from:
            notes.append("RFC 5322 violation: Multiple From addresses without a Sender header.")
        if is_mailing_list:
            notes.append(
                "Mailing list / bulk sender headers detected (List-Id/List-Unsubscribe/Precedence)."
            )

        return SenderIdentityAnalysis(
            from_addresses=from_addrs,
            sender_address=sender_addr,
            reply_to_addresses=reply_to_addrs,
            return_path_address=return_path_addr,
            to_addresses=to_addrs,
            cc_addresses=cc_addrs,
            is_from_reply_to_mismatch=is_from_reply_to_mismatch,
            is_from_sender_mismatch=is_from_sender_mismatch,
            is_from_return_path_mismatch=is_from_return_path_mismatch,
            is_display_name_spoofed=is_display_name_spoofed,
            has_multiple_from=has_multiple_from,
            is_mailing_list=is_mailing_list,
            notes=notes,
        )

    def _parse_address_list(self, headers_list) -> List[IdentityAddress]:
        """Extract IdentityAddress models from a list of HeaderField instances."""
        results: List[IdentityAddress] = []
        for h in headers_list:
            display_val = h.display_value
            # Use getaddresses to parse comma-separated addresses
            parsed_pairs: List[Tuple[str, str]] = email.utils.getaddresses([display_val])
            for realname, addr_spec in parsed_pairs:
                clean_addr = addr_spec.strip()
                if not clean_addr and not realname:
                    continue

                domain = ""
                local_part = ""
                if "@" in clean_addr:
                    parts = clean_addr.rsplit("@", 1)
                    local_part = parts[0]
                    domain = parts[1].lower()

                results.append(
                    IdentityAddress(
                        display_name=realname.strip() if realname else None,
                        address=clean_addr.lower() if clean_addr else "",
                        domain=domain,
                        local_part=local_part,
                        raw=h.raw_value.strip(),
                    )
                )
        return results
