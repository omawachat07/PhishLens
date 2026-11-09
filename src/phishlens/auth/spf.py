"""
RFC 7208 Sender Policy Framework (SPF) evaluation engine.

Evaluates SPF policies against explicitly provided connecting SMTP IPs and envelope
senders with RFC 7208 DNS lookup limits (max 10 mechanism lookups, max 2 void lookups).
"""

import ipaddress
import re
from typing import List, Optional, Set, Tuple, Union

from phishlens.auth.dns_resolver import BaseDNSResolver
from phishlens.core.models import AuthenticationEvidence, SPFResult, is_reserved_test_domain

UnionIP = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class SPFEvaluator:
    """
    Forensic RFC 7208 SPF evaluator.

    Guarantees:
    - Never uses an arbitrary IP from an untrusted Received header.
    - Requires an explicitly verified connecting IP and envelope sender.
    - Strictly enforces RFC 7208 DNS lookup limits (max 10 lookups, max 2 void lookups).
    - Detects multiple SPF records (permerror), missing records (none), and syntax errors.
    """

    MAX_LOOKUPS = 10
    MAX_VOID_LOOKUPS = 2

    def __init__(self, resolver: BaseDNSResolver, offline_mode: bool = False):
        self.resolver = resolver
        self.offline_mode = offline_mode
        self.lookup_count = 0
        self.void_lookup_count = 0

    def evaluate(
        self,
        client_ip: Optional[str],
        sender: Optional[str],
        helo_domain: Optional[str] = None,
        offline_mode: Optional[bool] = None,
    ) -> SPFResult:
        """
        Evaluate SPF for the given client IP and envelope sender.

        Args:
            client_ip: Explicit connecting SMTP client IP address.
            sender: Envelope sender address (RFC 5321 MAIL FROM).
            helo_domain: Fallback domain from SMTP HELO/EHLO.
            offline_mode: Optional override for strict offline mode.
        """
        evidence: List[AuthenticationEvidence] = []
        self.lookup_count = 0
        self.void_lookup_count = 0
        is_offline = self.offline_mode if offline_mode is None else offline_mode

        # Enforce security requirement: explicit client IP and sender required
        if not client_ip or not client_ip.strip():
            return SPFResult(
                status="unavailable",
                error_or_limitation=(
                    "Connecting SMTP IP was not explicitly supplied by a trusted boundary MTA. "
                    "PhishLens strictly refuses to guess connecting IPs from untrusted "
                    "Received headers."
                ),
                verification_type="unavailable",
            )

        clean_ip = client_ip.strip("[]").strip()
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
        except ValueError as exc:
            return SPFResult(
                status="permerror",
                client_ip=clean_ip,
                error_or_limitation=f"Invalid client IP address syntax: {exc}",
                verification_type="independently_verified",
            )

        # Determine target domain
        target_domain = ""
        clean_sender = sender.strip().strip("<> ") if sender else ""
        if clean_sender and "@" in clean_sender:
            target_domain = clean_sender.rsplit("@", 1)[1].strip().lower().rstrip(".")
        elif clean_sender:
            target_domain = clean_sender.lower().rstrip(".")
        elif helo_domain and helo_domain.strip():
            target_domain = helo_domain.strip().strip("<> ").lower().rstrip(".")

        if not target_domain:
            return SPFResult(
                status="unavailable",
                client_ip=clean_ip,
                error_or_limitation=(
                    "No valid envelope sender domain or HELO domain was available for SPF lookup."
                ),
                verification_type="unavailable",
            )

        evidence.append(AuthenticationEvidence("client_ip", clean_ip))
        evidence.append(AuthenticationEvidence("envelope_sender", sender or helo_domain or ""))
        evidence.append(AuthenticationEvidence("domain", target_domain))

        has_mock_record = (
            hasattr(self.resolver, "records_map")
            and (target_domain.lower().rstrip("."), "TXT") in self.resolver.records_map
        )
        if is_reserved_test_domain(target_domain) and not has_mock_record:
            return SPFResult(
                status="unavailable",
                evidence=evidence,
                relevant_domain=target_domain,
                client_ip=clean_ip,
                sender=sender or helo_domain,
                record=None,
                error_or_limitation=(
                    f"Domain '{target_domain}' is an RFC 2606/6761 reserved test domain; "
                    "independent SPF evaluation is not applicable."
                ),
                verification_type="reserved_test_domain",
            )

        if is_offline and not has_mock_record:
            return SPFResult(
                status="unavailable",
                evidence=evidence,
                relevant_domain=target_domain,
                client_ip=clean_ip,
                sender=sender or helo_domain,
                record=None,
                error_or_limitation=(
                    f"Domain '{target_domain}' was not evaluated; strict offline mode "
                    "prohibits outbound DNS resolution."
                ),
                verification_type="offline_skipped",
            )

        visited_domains: Set[str] = set()
        status, reason, evaluated_mech, spf_record = self._check_host(
            target_domain, ip_obj, visited_domains, evidence
        )

        return SPFResult(
            status=status,
            evidence=evidence,
            relevant_domain=target_domain,
            client_ip=clean_ip,
            sender=sender or helo_domain,
            record=spf_record,
            error_or_limitation=reason,
            mechanisms_evaluated=evaluated_mech,
            dns_lookups_count=self.lookup_count,
            void_lookups_count=self.void_lookup_count,
            verification_type="independently_verified",
        )

    def _check_host(
        self,
        domain: str,
        ip_obj: UnionIP,
        visited_domains: Set[str],
        evidence: List[AuthenticationEvidence],
    ) -> Tuple[str, Optional[str], List[str], Optional[str]]:
        """Evaluate SPF record for domain."""
        evaluated_mechanisms: List[str] = []

        if domain in visited_domains:
            return (
                "permerror",
                f"Recursive SPF loop detected at domain '{domain}'",
                evaluated_mechanisms,
                None,
            )
        visited_domains.add(domain)

        # 1. Fetch TXT records for domain
        records, obs = self.resolver.resolve_txt(domain)
        if obs.status == "TIMEOUT":
            return "temperror", f"DNS query timed out for '{domain}'", evaluated_mechanisms, None
        if obs.status in ("ERROR",):
            return (
                "temperror",
                f"DNS error while querying TXT for '{domain}': {obs.error_message}",
                evaluated_mechanisms,
                None,
            )

        # Filter records starting with 'v=spf1' (case-insensitive)
        spf_records = [r for r in records if r.strip().lower().startswith("v=spf1")]

        if not spf_records:
            self.void_lookup_count += 1
            if self.void_lookup_count > self.MAX_VOID_LOOKUPS:
                return (
                    "permerror",
                    (
                        f"RFC 7208 void DNS lookup limit of {self.MAX_VOID_LOOKUPS} "
                        f"exceeded querying domain '{domain}'"
                    ),
                    evaluated_mechanisms,
                    None,
                )
            return (
                "none",
                f"No SPF record published for domain '{domain}'",
                evaluated_mechanisms,
                None,
            )

        if len(spf_records) > 1:
            return (
                "permerror",
                (
                    f"Multiple ({len(spf_records)}) SPF records published "
                    f"for domain '{domain}' (RFC 7208 §3.2)"
                ),
                evaluated_mechanisms,
                None,
            )

        spf_text = spf_records[0].strip()
        evidence.append(AuthenticationEvidence("spf_record", spf_text, context=f"domain={domain}"))

        tokens = spf_text.split()
        # tokens[0] is v=spf1
        redirect_domain: Optional[str] = None

        for token in tokens[1:]:
            evaluated_mechanisms.append(token)
            token_lower = token.lower()

            # Handle modifiers
            if token_lower.startswith("redirect="):
                redirect_domain = token[9:].strip().lower()
                continue
            if token_lower.startswith("exp="):
                continue

            # Determine qualifier (+, -, ~, ?)
            qualifier = "+"
            mech = token
            if token[0] in ("+", "-", "~", "?"):
                qualifier = token[0]
                mech = token[1:]

            mech_lower = mech.lower()

            # 'all' mechanism
            if mech_lower == "all":
                return self._qualifier_to_verdict(qualifier), None, evaluated_mechanisms, spf_text

            # 'ip4' mechanism
            if mech_lower.startswith("ip4:"):
                cidr = mech[4:]
                if self._match_ip4(ip_obj, cidr):
                    return (
                        self._qualifier_to_verdict(qualifier),
                        None,
                        evaluated_mechanisms,
                        spf_text,
                    )
                continue

            # 'ip6' mechanism
            if mech_lower.startswith("ip6:"):
                cidr = mech[4:]
                if self._match_ip6(ip_obj, cidr):
                    return (
                        self._qualifier_to_verdict(qualifier),
                        None,
                        evaluated_mechanisms,
                        spf_text,
                    )
                continue

            # 'a' mechanism
            if mech_lower == "a" or mech_lower.startswith("a:") or mech_lower.startswith("a/"):
                matched, err = self._evaluate_a_mechanism(mech, domain, ip_obj)
                if err:
                    return (
                        err,
                        f"Error in 'a' mechanism '{mech}': {err}",
                        evaluated_mechanisms,
                        spf_text,
                    )
                if matched:
                    return (
                        self._qualifier_to_verdict(qualifier),
                        None,
                        evaluated_mechanisms,
                        spf_text,
                    )
                continue

            # 'mx' mechanism
            if mech_lower == "mx" or mech_lower.startswith("mx:") or mech_lower.startswith("mx/"):
                matched, err = self._evaluate_mx_mechanism(mech, domain, ip_obj)
                if err:
                    return (
                        err,
                        f"Error in 'mx' mechanism '{mech}': {err}",
                        evaluated_mechanisms,
                        spf_text,
                    )
                if matched:
                    return (
                        self._qualifier_to_verdict(qualifier),
                        None,
                        evaluated_mechanisms,
                        spf_text,
                    )
                continue

            # 'include' mechanism
            if mech_lower.startswith("include:"):
                inc_domain = mech[8:].strip()
                self.lookup_count += 1
                if self.lookup_count > self.MAX_LOOKUPS:
                    return (
                        "permerror",
                        (
                            f"RFC 7208 lookup limit of {self.MAX_LOOKUPS} "
                            f"exceeded during include:{inc_domain}"
                        ),
                        evaluated_mechanisms,
                        spf_text,
                    )

                inc_status, inc_err, inc_mechs, _ = self._check_host(
                    inc_domain, ip_obj, visited_domains, evidence
                )
                evaluated_mechanisms.extend([f"inc({m})" for m in inc_mechs])

                if inc_status == "pass":
                    return (
                        self._qualifier_to_verdict(qualifier),
                        None,
                        evaluated_mechanisms,
                        spf_text,
                    )
                if inc_status in ("temperror", "permerror"):
                    return inc_status, inc_err, evaluated_mechanisms, spf_text
                # include match fails; continue to next mechanism
                continue

            # 'exists' mechanism
            if mech_lower.startswith("exists:"):
                exists_domain = mech[7:].strip()
                self.lookup_count += 1
                if self.lookup_count > self.MAX_LOOKUPS:
                    return (
                        "permerror",
                        "Lookup limit exceeded in exists mechanism",
                        evaluated_mechanisms,
                        spf_text,
                    )
                a_recs, obs_a = self.resolver.resolve_a(exists_domain)
                if obs_a.status == "TIMEOUT":
                    return (
                        "temperror",
                        "DNS timeout in exists mechanism",
                        evaluated_mechanisms,
                        spf_text,
                    )
                if a_recs:
                    return (
                        self._qualifier_to_verdict(qualifier),
                        None,
                        evaluated_mechanisms,
                        spf_text,
                    )
                continue

            # Unknown mechanism syntax
            return (
                "permerror",
                f"Unrecognized SPF mechanism syntax '{token}'",
                evaluated_mechanisms,
                spf_text,
            )

        # If no mechanism matched and a redirect was specified
        if redirect_domain:
            self.lookup_count += 1
            if self.lookup_count > self.MAX_LOOKUPS:
                return (
                    "permerror",
                    "Lookup limit exceeded in redirect modifier",
                    evaluated_mechanisms,
                    spf_text,
                )
            return self._check_host(redirect_domain, ip_obj, visited_domains, evidence)

        # Default fallback when no mechanism matched
        return (
            "neutral",
            "No mechanism matched and no 'all' rule was specified",
            evaluated_mechanisms,
            spf_text,
        )

    def _qualifier_to_verdict(self, qualifier: str) -> str:
        """Map qualifier token to canonical SPF verdict."""
        if qualifier == "+":
            return "pass"
        if qualifier == "-":
            return "fail"
        if qualifier == "~":
            return "softfail"
        if qualifier == "?":
            return "neutral"
        return "permerror"

    def _match_ip4(self, ip_obj: UnionIP, cidr_str: str) -> bool:
        """Check if IPv4 matches CIDR."""
        if ip_obj.version != 4:
            return False
        try:
            net = ipaddress.ip_network(cidr_str, strict=False)
            return ip_obj in net
        except ValueError:
            return False

    def _match_ip6(self, ip_obj: UnionIP, cidr_str: str) -> bool:
        """Check if IPv6 matches CIDR."""
        if ip_obj.version != 6:
            return False
        try:
            net = ipaddress.ip_network(cidr_str, strict=False)
            return ip_obj in net
        except ValueError:
            return False

    def _evaluate_a_mechanism(
        self, mech: str, default_domain: str, ip_obj: UnionIP
    ) -> Tuple[bool, Optional[str]]:
        """Evaluate 'a' mechanism."""
        self.lookup_count += 1
        if self.lookup_count > self.MAX_LOOKUPS:
            return False, "permerror"

        target = default_domain
        cidr_prefix: Optional[int] = None

        match = re.match(r"^a(?::([^/]+))?(?:/(\d+))?$", mech, re.IGNORECASE)
        if match:
            if match.group(1):
                target = match.group(1).strip()
            if match.group(2):
                cidr_prefix = int(match.group(2))

        # Resolve A or AAAA
        if ip_obj.version == 4:
            records, obs = self.resolver.resolve_a(target)
        else:
            records, obs = self.resolver.resolve_aaaa(target)

        if obs.status == "TIMEOUT":
            return False, "temperror"
        if not records:
            self.void_lookup_count += 1
            if self.void_lookup_count > self.MAX_VOID_LOOKUPS:
                return False, "permerror"
            return False, None

        for rec in records:
            try:
                rec_ip = ipaddress.ip_address(rec)
                if cidr_prefix is not None:
                    net = ipaddress.ip_network(f"{rec}/{cidr_prefix}", strict=False)
                    if ip_obj in net:
                        return True, None
                elif ip_obj == rec_ip:
                    return True, None
            except ValueError:
                continue

        return False, None

    def _evaluate_mx_mechanism(
        self, mech: str, default_domain: str, ip_obj: UnionIP
    ) -> Tuple[bool, Optional[str]]:
        """Evaluate 'mx' mechanism."""
        self.lookup_count += 1
        if self.lookup_count > self.MAX_LOOKUPS:
            return False, "permerror"

        target = default_domain
        cidr_prefix: Optional[int] = None

        match = re.match(r"^mx(?::([^/]+))?(?:/(\d+))?$", mech, re.IGNORECASE)
        if match:
            if match.group(1):
                target = match.group(1).strip()
            if match.group(2):
                cidr_prefix = int(match.group(2))

        mx_records, obs = self.resolver.resolve_mx(target)
        if obs.status == "TIMEOUT":
            return False, "temperror"
        if not mx_records:
            self.void_lookup_count += 1
            if self.void_lookup_count > self.MAX_VOID_LOOKUPS:
                return False, "permerror"
            return False, None

        # Check IP of each MX host
        for _, mx_host in mx_records:
            if ip_obj.version == 4:
                a_recs, a_obs = self.resolver.resolve_a(mx_host)
            else:
                a_recs, a_obs = self.resolver.resolve_aaaa(mx_host)

            if a_obs.status == "TIMEOUT":
                return False, "temperror"

            for rec in a_recs:
                try:
                    rec_ip = ipaddress.ip_address(rec)
                    if cidr_prefix is not None:
                        net = ipaddress.ip_network(f"{rec}/{cidr_prefix}", strict=False)
                        if ip_obj in net:
                            return True, None
                    elif ip_obj == rec_ip:
                        return True, None
                except ValueError:
                    continue

        return False, None
