"""
DNS resolution subsystem for email authentication (SPF, DKIM, DMARC, ARC).

Provides controlled, rate-bounded, cached, and testable DNS resolution with
detailed audit observations (DNSObservation).
"""

import time
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Dict, List, Optional, Sequence, Tuple

try:
    import dns.exception
    import dns.resolver
except ImportError:
    dns = None  # type: ignore

from phishlens.core.models import DNSObservation


class BaseDNSResolver(ABC):
    """Abstract base class for DNS resolution."""

    @abstractmethod
    def resolve_txt(self, qname: str) -> Tuple[List[str], DNSObservation]:
        """Resolve TXT records for a domain."""
        ...

    @abstractmethod
    def resolve_a(self, qname: str) -> Tuple[List[str], DNSObservation]:
        """Resolve IPv4 A records for a hostname."""
        ...

    @abstractmethod
    def resolve_aaaa(self, qname: str) -> Tuple[List[str], DNSObservation]:
        """Resolve IPv6 AAAA records for a hostname."""
        ...

    @abstractmethod
    def resolve_mx(self, qname: str) -> Tuple[List[Tuple[int, str]], DNSObservation]:
        """Resolve MX records returning list of (preference, exchange_host)."""
        ...

    @abstractmethod
    def get_observations(self) -> List[DNSObservation]:
        """Return history of all DNS queries made in this session."""
        ...


class LiveDNSResolver(BaseDNSResolver):
    """
    Production DNS resolver wrapping dnspython with defensive controls:
    - Bounded query ceiling to stop infinite loops / amplification.
    - Query-level timeouts and retries.
    - In-memory cache with TTL awareness.
    - Full telemetry logging via DNSObservation.
    """

    def __init__(
        self,
        timeout_seconds: float = 5.0,
        max_retries: int = 1,
        max_total_queries: int = 30,
        nameservers: Optional[Sequence[str]] = None,
    ):
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.max_total_queries = max_total_queries
        self.query_counter = 0
        self.observations: List[DNSObservation] = []
        # Cache format: (qname, qtype) -> (expires_at, records, status, error)
        self._cache: Dict[Tuple[str, str], Tuple[float, List[str], str, Optional[str]]] = {}

        if dns is not None:
            self._resolver = dns.resolver.Resolver()
            self._resolver.lifetime = timeout_seconds
            if nameservers:
                self._resolver.nameservers = list(nameservers)
        else:
            self._resolver = None

    def get_observations(self) -> List[DNSObservation]:
        return list(self.observations)

    def resolve_txt(self, qname: str) -> Tuple[List[str], DNSObservation]:
        return self._query(qname, "TXT")

    def resolve_a(self, qname: str) -> Tuple[List[str], DNSObservation]:
        return self._query(qname, "A")

    def resolve_aaaa(self, qname: str) -> Tuple[List[str], DNSObservation]:
        return self._query(qname, "AAAA")

    def resolve_mx(self, qname: str) -> Tuple[List[Tuple[int, str]], DNSObservation]:
        records, obs = self._query(qname, "MX")
        mx_pairs: List[Tuple[int, str]] = []
        for r in records:
            if isinstance(r, tuple):
                mx_pairs.append(r)
            else:
                parts = str(r).split()
                if len(parts) >= 2 and parts[0].isdigit():
                    mx_pairs.append((int(parts[0]), parts[1].rstrip(".")))
                else:
                    mx_pairs.append((10, str(r).rstrip(".")))
        return mx_pairs, obs

    def _query(self, qname: str, qtype: str) -> Tuple[List[str], DNSObservation]:
        normalized_qname = qname.strip().rstrip(".").lower()
        cache_key = (normalized_qname, qtype)
        now = time.time()

        # Check cache
        if cache_key in self._cache:
            expires_at, cached_records, status, err = self._cache[cache_key]
            if now < expires_at:
                obs = DNSObservation(
                    query_name=normalized_qname,
                    query_type=qtype,
                    status=status,
                    records=cached_records,
                    error_message=err,
                    ttl=int(expires_at - now),
                    timestamp=datetime.now(),
                )
                self.observations.append(obs)
                return cached_records, obs

        # Enforce maximum query ceiling
        self.query_counter += 1
        if self.query_counter > self.max_total_queries:
            obs = DNSObservation(
                query_name=normalized_qname,
                query_type=qtype,
                status="ERROR",
                records=[],
                error_message=(
                    f"Session maximum DNS query limit ({self.max_total_queries}) exceeded"
                ),
                timestamp=datetime.now(),
            )
            self.observations.append(obs)
            return [], obs

        if dns is None or self._resolver is None:
            obs = DNSObservation(
                query_name=normalized_qname,
                query_type=qtype,
                status="ERROR",
                records=[],
                error_message="dnspython library is not available in environment",
                timestamp=datetime.now(),
            )
            self.observations.append(obs)
            return [], obs

        try:
            answers = self._resolver.resolve(normalized_qname, qtype)
            records: List[str] = []
            ttl = answers.ttl or 300

            for rdata in answers:
                if qtype == "TXT":
                    # Handle multi-chunk TXT records (join byte chunks into string)
                    txt_bytes = b"".join(rdata.strings)
                    records.append(txt_bytes.decode("utf-8", errors="replace"))
                elif qtype in ("A", "AAAA"):
                    records.append(rdata.address)
                elif qtype == "MX":
                    records.append(
                        f"{rdata.preference} {rdata.exchange.to_text(omit_final_dot=True)}"
                    )
                else:
                    records.append(rdata.to_text())

            status = "SUCCESS" if records else "NO_RECORDS"
            obs = DNSObservation(
                query_name=normalized_qname,
                query_type=qtype,
                status=status,
                records=records,
                ttl=ttl,
                timestamp=datetime.now(),
            )
            self._cache[cache_key] = (now + min(ttl, 3600), records, status, None)
            self.observations.append(obs)
            return records, obs

        except dns.resolver.NXDOMAIN:
            obs = DNSObservation(
                query_name=normalized_qname,
                query_type=qtype,
                status="NXDOMAIN",
                records=[],
                error_message="Domain does not exist",
                timestamp=datetime.now(),
            )
            self._cache[cache_key] = (now + 60, [], "NXDOMAIN", "Domain does not exist")
            self.observations.append(obs)
            return [], obs

        except dns.resolver.NoAnswer:
            obs = DNSObservation(
                query_name=normalized_qname,
                query_type=qtype,
                status="NO_RECORDS",
                records=[],
                error_message="No records found for query type",
                timestamp=datetime.now(),
            )
            self._cache[cache_key] = (now + 60, [], "NO_RECORDS", "No records found")
            self.observations.append(obs)
            return [], obs

        except (dns.resolver.Timeout, dns.exception.Timeout):
            obs = DNSObservation(
                query_name=normalized_qname,
                query_type=qtype,
                status="TIMEOUT",
                records=[],
                error_message=f"DNS query timed out after {self.timeout_seconds}s",
                timestamp=datetime.now(),
            )
            self.observations.append(obs)
            return [], obs

        except Exception as exc:
            obs = DNSObservation(
                query_name=normalized_qname,
                query_type=qtype,
                status="ERROR",
                records=[],
                error_message=str(exc),
                timestamp=datetime.now(),
            )
            self.observations.append(obs)
            return [], obs


class MockDNSResolver(BaseDNSResolver):
    """
    In-memory mock DNS resolver for offline unit tests and deterministic verification.
    """

    def __init__(self, records_map: Optional[Dict[Tuple[str, str], List[str]]] = None):
        # Format: (qname.lower().rstrip('.'), qtype.upper()) -> List[str]
        self.records_map: Dict[Tuple[str, str], List[str]] = {}
        if records_map:
            for (qn, qt), recs in records_map.items():
                self.records_map[(qn.strip().lower().rstrip("."), qt.strip().upper())] = list(recs)
        self.observations: List[DNSObservation] = []
        self.timeouts: set = set()
        self.nxdomains: set = set()
        self.errors: Dict[Tuple[str, str], str] = {}

    def set_timeout(self, qname: str, qtype: str) -> None:
        self.timeouts.add((qname.strip().lower().rstrip("."), qtype.strip().upper()))

    def set_nxdomain(self, qname: str) -> None:
        self.nxdomains.add(qname.strip().lower().rstrip("."))

    def set_error(self, qname: str, qtype: str, err: str) -> None:
        self.errors[(qname.strip().lower().rstrip("."), qtype.strip().upper())] = err

    def set_records(self, qname: str, qtype: str, records: List[str]) -> None:
        self.records_map[(qname.strip().lower().rstrip("."), qtype.strip().upper())] = list(records)

    def get_observations(self) -> List[DNSObservation]:
        return list(self.observations)

    def resolve_txt(self, qname: str) -> Tuple[List[str], DNSObservation]:
        return self._lookup(qname, "TXT")

    def resolve_a(self, qname: str) -> Tuple[List[str], DNSObservation]:
        return self._lookup(qname, "A")

    def resolve_aaaa(self, qname: str) -> Tuple[List[str], DNSObservation]:
        return self._lookup(qname, "AAAA")

    def resolve_mx(self, qname: str) -> Tuple[List[Tuple[int, str]], DNSObservation]:
        records, obs = self._lookup(qname, "MX")
        mx_pairs: List[Tuple[int, str]] = []
        for r in records:
            if isinstance(r, tuple):
                mx_pairs.append(r)
            else:
                parts = str(r).split()
                if len(parts) >= 2 and parts[0].isdigit():
                    mx_pairs.append((int(parts[0]), parts[1].rstrip(".")))
                else:
                    mx_pairs.append((10, str(r).rstrip(".")))
        return mx_pairs, obs

    def _lookup(self, qname: str, qtype: str) -> Tuple[List[str], DNSObservation]:
        qn = qname.strip().lower().rstrip(".")
        qt = qtype.strip().upper()
        key = (qn, qt)

        if key in self.timeouts:
            obs = DNSObservation(
                query_name=qn,
                query_type=qt,
                status="TIMEOUT",
                records=[],
                error_message="Mock DNS timeout",
                timestamp=datetime.now(),
            )
            self.observations.append(obs)
            return [], obs

        if qn in self.nxdomains:
            obs = DNSObservation(
                query_name=qn,
                query_type=qt,
                status="NXDOMAIN",
                records=[],
                error_message="Mock NXDOMAIN",
                timestamp=datetime.now(),
            )
            self.observations.append(obs)
            return [], obs

        if key in self.errors:
            obs = DNSObservation(
                query_name=qn,
                query_type=qt,
                status="ERROR",
                records=[],
                error_message=self.errors[key],
                timestamp=datetime.now(),
            )
            self.observations.append(obs)
            return [], obs

        records = self.records_map.get(key, [])
        status = "SUCCESS" if records else "NO_RECORDS"
        obs = DNSObservation(
            query_name=qn,
            query_type=qt,
            status=status,
            records=records,
            ttl=300,
            timestamp=datetime.now(),
        )
        self.observations.append(obs)
        return records, obs


class ZeroNetworkDNSResolver(BaseDNSResolver):
    """
    Defensive resolver asserting absolute zero network or DNS resolution.

    Raises an AssertionError immediately if any DNS lookup method is invoked,
    providing mathematical and testable proof of offline zero-resolution guarantees.
    """

    def resolve_txt(self, qname: str) -> Tuple[List[str], DNSObservation]:
        raise AssertionError(
            f"ZeroNetworkDNSResolver: resolve_txt('{qname}') attempted in strict offline mode."
        )

    def resolve_a(self, qname: str) -> Tuple[List[str], DNSObservation]:
        raise AssertionError(
            f"ZeroNetworkDNSResolver: resolve_a('{qname}') attempted in strict offline mode."
        )

    def resolve_aaaa(self, qname: str) -> Tuple[List[str], DNSObservation]:
        raise AssertionError(
            f"ZeroNetworkDNSResolver: resolve_aaaa('{qname}') attempted in strict offline mode."
        )

    def resolve_mx(self, qname: str) -> Tuple[List[Tuple[int, str]], DNSObservation]:
        raise AssertionError(
            f"ZeroNetworkDNSResolver: resolve_mx('{qname}') attempted in strict offline mode."
        )

    def get_observations(self) -> List[DNSObservation]:
        return []
