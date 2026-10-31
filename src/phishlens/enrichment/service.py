"""
Reputation enrichment coordinator and consent enforcement service (Milestone M6).

Guarantees:
- Strict consent gating: no outbound traffic unless analyst explicitly authorizes it.
- Zero payload leakage: only public hashes, domains, and public IPs are queried.
- Private and loopback IPs are filtered locally and never sent to external providers.
- Local in-memory caching to eliminate redundant lookups.
- Graceful offline fallback if providers are unconfigured or unavailable.
"""

import ipaddress
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from phishlens.enrichment.base import BaseReputationProvider
from phishlens.enrichment.models import (
    ConsentRecord,
    ReputationFinding,
    ReputationQueryType,
    ReputationReport,
    ReputationResult,
)


class EnrichmentService:
    """
    Coordinator for external threat intelligence enrichment.
    """

    def __init__(
        self,
        providers: Optional[List[BaseReputationProvider]] = None,
        enabled: bool = True,
    ):
        self.providers = providers or []
        self.enabled = enabled
        self._cache: Dict[Tuple[str, str], ReputationResult] = {}

    def clear_cache(self) -> None:
        """Clear local in-memory reputation query cache."""
        self._cache.clear()

    def enrich(
        self,
        consent: Optional[ConsentRecord] = None,
        domains: Optional[List[str]] = None,
        ip_addresses: Optional[List[str]] = None,
        file_hashes: Optional[List[str]] = None,
    ) -> ReputationReport:
        """
        Enrich observables with external threat intelligence, strictly gated by consent.
        """
        if not self.enabled or consent is None or not consent.granted:
            return ReputationReport(
                consent_granted=False,
                analyst_id=consent.analyst_id if consent else None,
                total_queries=0,
                results=[],
                findings=[],
                provider_statuses={p.provider_name: "SKIPPED_NO_CONSENT" for p in self.providers},
                summary={"status": "NO_CONSENT_OR_DISABLED", "message": "Enrichment skipped"},
            )

        results: List[ReputationResult] = []
        findings: List[ReputationFinding] = []
        provider_statuses: Dict[str, str] = {}

        # Check provider statuses and consent authorization
        allowed_prov_names = [p.lower() for p in (consent.allowed_providers or [])]
        for p in self.providers:
            if not p.is_configured:
                provider_statuses[p.provider_name] = "UNCONFIGURED"
            elif allowed_prov_names and p.provider_name.lower() not in allowed_prov_names:
                provider_statuses[p.provider_name] = "SKIPPED_NOT_IN_CONSENT_SCOPE"
            else:
                provider_statuses[p.provider_name] = "ACTIVE"

        active_providers = [
            p
            for p in self.providers
            if p.is_configured
            and (not allowed_prov_names or p.provider_name.lower() in allowed_prov_names)
        ]
        if not active_providers:
            return ReputationReport(
                consent_granted=True,
                analyst_id=consent.analyst_id,
                total_queries=0,
                results=[],
                findings=[],
                provider_statuses=provider_statuses,
                summary={
                    "status": "NO_AUTHORIZED_PROVIDERS",
                    "message": "No configured providers authorized by consent scope",
                },
            )

        allowed_types = (
            consent.allowed_query_types
            if consent.allowed_query_types is not None
            else [ReputationQueryType.HASH, ReputationQueryType.DOMAIN, ReputationQueryType.IP]
        )

        # 1. Enrich File Hashes (Zero file upload; gated by query_type in consent)
        if ReputationQueryType.HASH in allowed_types:
            unique_hashes = set(h.strip().lower() for h in (file_hashes or []) if h.strip())
            for sha in unique_hashes:
                for prov in active_providers:
                    res = self._query_with_cache(prov, sha, ReputationQueryType.HASH)
                    results.append(res)
                    if res.is_malicious:
                        findings.append(
                            ReputationFinding(
                                finding_id="REP-HASH-001",
                                category="REPUTATION",
                                severity="CRITICAL",
                                confidence="HIGH",
                                title=f"Attachment Hash Flagged Malicious by {prov.provider_name}",
                                explanation=(
                                    f"Attachment SHA-256 '{sha[:12]}...' was flagged malicious by "
                                    f"{res.malicious_count}/{res.total_engines} engines on "
                                    f"{prov.provider_name}."
                                ),
                                limitations=(
                                    "Vendor detections may lag for newly compiled 0-day payloads."
                                ),
                                target=sha,
                                query_type="hash",
                                evidence=[
                                    {
                                        "provider": prov.provider_name,
                                        "malicious_engines": res.malicious_count,
                                        "total_engines": res.total_engines,
                                    }
                                ],
                            )
                        )

        # 2. Enrich Domains (Sanitized hostnames only; gated by query_type in consent)
        if ReputationQueryType.DOMAIN in allowed_types:
            unique_domains = self._sanitize_domains(domains or [])
            for dom in unique_domains:
                for prov in active_providers:
                    res = self._query_with_cache(prov, dom, ReputationQueryType.DOMAIN)
                    results.append(res)
                    if res.is_malicious:
                        findings.append(
                            ReputationFinding(
                                finding_id="REP-DOM-001",
                                category="REPUTATION",
                                severity="HIGH",
                                confidence="HIGH",
                                title=f"Domain Flagged Malicious by {prov.provider_name}",
                                explanation=(
                                    f"Domain '{dom}' was flagged malicious by "
                                    f"{res.malicious_count}/{res.total_engines} engines on "
                                    f"{prov.provider_name}."
                                ),
                                limitations="Third-party reputation intelligence at query time.",
                                target=dom,
                                query_type="domain",
                                evidence=[
                                    {
                                        "provider": prov.provider_name,
                                        "malicious_engines": res.malicious_count,
                                        "total_engines": res.total_engines,
                                    }
                                ],
                            )
                        )

        # 3. Enrich IP Addresses (Public IPs only; gated by query_type in consent)
        if ReputationQueryType.IP in allowed_types:
            unique_ips = set(ip.strip() for ip in (ip_addresses or []) if ip.strip())
            for ip in unique_ips:
                if not self._is_public_ip(ip):
                    # Never send private/loopback/reserved IPs outside
                    continue

                for prov in active_providers:
                    res = self._query_with_cache(prov, ip, ReputationQueryType.IP)
                    results.append(res)
                    if res.is_malicious:
                        findings.append(
                            ReputationFinding(
                                finding_id="REP-IP-001",
                                category="REPUTATION",
                                severity="HIGH",
                                confidence="HIGH",
                                title=f"IP Address Flagged Malicious by {prov.provider_name}",
                                explanation=(
                                    f"IP address '{ip}' was flagged malicious by "
                                    f"{res.malicious_count}/{res.total_engines} engines on "
                                    f"{prov.provider_name}."
                                ),
                                limitations=(
                                    "IP reputation may reflect shared or dynamic host pool."
                                ),
                                target=ip,
                                query_type="ip",
                                evidence=[
                                    {
                                        "provider": prov.provider_name,
                                        "malicious_engines": res.malicious_count,
                                        "total_engines": res.total_engines,
                                    }
                                ],
                            )
                        )

        summary = {
            "total_queries": len(results),
            "malicious_results": sum(1 for r in results if r.is_malicious),
            "errors": sum(1 for r in results if r.error),
            "cached_hits": sum(1 for r in results if r.cached),
            "findings_count": len(findings),
        }

        return ReputationReport(
            consent_granted=True,
            analyst_id=consent.analyst_id,
            total_queries=len(results),
            results=results,
            findings=findings,
            provider_statuses=provider_statuses,
            summary=summary,
        )

    def _query_with_cache(
        self,
        provider: BaseReputationProvider,
        target: str,
        query_type: ReputationQueryType,
    ) -> ReputationResult:
        cache_key = (provider.provider_name, target.lower())
        if cache_key in self._cache:
            cached_res = self._cache[cache_key]
            return ReputationResult(
                target=cached_res.target,
                query_type=cached_res.query_type,
                provider_name=cached_res.provider_name,
                is_malicious=cached_res.is_malicious,
                malicious_count=cached_res.malicious_count,
                suspicious_count=cached_res.suspicious_count,
                harmless_count=cached_res.harmless_count,
                total_engines=cached_res.total_engines,
                reputation_score=cached_res.reputation_score,
                cached=True,
                error=cached_res.error,
                raw_details=cached_res.raw_details,
            )

        res = provider.query(target, query_type)
        self._cache[cache_key] = res
        return res

    def _sanitize_domains(self, domains: List[str]) -> Set[str]:
        cleaned: Set[str] = set()
        for d in domains:
            d_clean = d.strip().lower()
            if not d_clean:
                continue
            # If a URL was accidentally passed, extract netloc only
            if "://" in d_clean:
                parsed = urlparse(d_clean)
                d_clean = parsed.hostname or d_clean
            # Strip port if present
            d_clean = d_clean.split(":")[0].strip()
            if d_clean:
                cleaned.add(d_clean)
        return cleaned

    def _is_public_ip(self, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
            return addr.is_global and not (
                addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local
            )
        except ValueError:
            return False
