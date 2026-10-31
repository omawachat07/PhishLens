"""
VirusTotal v3 API reputation provider adapter (Milestone M6).

Communicates with VirusTotal REST API using HTTP GET requests against observables:
- IP addresses (/api/v3/ip_addresses/{ip})
- Domains (/api/v3/domains/{domain})
- File hashes (/api/v3/files/{hash})

Zero upload of raw emails, attachments, or URL parameters.
"""

import json
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from phishlens.enrichment.base import BaseReputationProvider
from phishlens.enrichment.models import ReputationQueryType, ReputationResult


class VirusTotalProvider(BaseReputationProvider):
    """
    VirusTotal v3 REST API integration adapter.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        timeout_seconds: float = 5.0,
        base_url: str = "https://www.virustotal.com/api/v3",
        malicious_threshold: int = 2,
    ):
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.base_url = base_url.rstrip("/")
        self.malicious_threshold = malicious_threshold

    @property
    def provider_name(self) -> str:
        return "VirusTotal"

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key.strip())

    def lookup_ip(self, ip_address: str) -> ReputationResult:
        """Query VT v3 for public IP address reputation."""
        endpoint = f"{self.base_url}/ip_addresses/{ip_address.strip()}"
        return self._perform_get(endpoint, ip_address, ReputationQueryType.IP)

    def lookup_domain(self, domain: str) -> ReputationResult:
        """Query VT v3 for domain reputation."""
        endpoint = f"{self.base_url}/domains/{domain.strip().lower()}"
        return self._perform_get(endpoint, domain, ReputationQueryType.DOMAIN)

    def lookup_hash(self, sha256_hash: str) -> ReputationResult:
        """Query VT v3 for file hash reputation (attachment payload never uploaded)."""
        endpoint = f"{self.base_url}/files/{sha256_hash.strip().lower()}"
        return self._perform_get(endpoint, sha256_hash, ReputationQueryType.HASH)

    def _perform_get(
        self, endpoint: str, target: str, query_type: ReputationQueryType
    ) -> ReputationResult:
        """Execute authenticated GET request against VirusTotal API."""
        if not self.is_configured:
            return ReputationResult(
                target=target,
                query_type=query_type,
                provider_name=self.provider_name,
                error="VirusTotal provider not configured (missing API key)",
            )

        if not endpoint.startswith(("https://", "http://")):
            return ReputationResult(
                target=target,
                query_type=query_type,
                provider_name=self.provider_name,
                error=f"Refusing to query non-HTTP endpoint: {endpoint}",
            )

        headers: Dict[str, str] = {
            "x-apikey": self.api_key or "",
            "Accept": "application/json",
            "User-Agent": "PhishLens-Defensive-Analyzer/1.0",
        }

        req = urllib.request.Request(endpoint, headers=headers, method="GET")  # noqa: S310

        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
                status_code = resp.status
                if status_code != 200:
                    return ReputationResult(
                        target=target,
                        query_type=query_type,
                        provider_name=self.provider_name,
                        error=f"Unexpected HTTP status {status_code}",
                    )

                body = resp.read().decode("utf-8")
                data = json.loads(body)
                return self._parse_vt_response(data, target, query_type)

        except urllib.error.HTTPError as e:
            if e.code == 404:
                # HTTP 404 means the observable has no report / is not known to VirusTotal.
                # This represents an unknown or unanalyzed observable, NOT a clean verdict.
                return ReputationResult(
                    target=target,
                    query_type=query_type,
                    provider_name=self.provider_name,
                    status="not_found",
                    is_known=False,
                    is_malicious=False,
                    malicious_count=0,
                    suspicious_count=0,
                    harmless_count=0,
                    total_engines=0,
                    reputation_score=None,
                    error=None,
                    raw_details={
                        "status": "not_found",
                        "message": "No report or scan record known to VirusTotal",
                    },
                )
            elif e.code == 429:
                return ReputationResult(
                    target=target,
                    query_type=query_type,
                    provider_name=self.provider_name,
                    status="rate_limited",
                    is_known=False,
                    error="VirusTotal rate limit exceeded (HTTP 429)",
                )
            elif e.code in (401, 403):
                return ReputationResult(
                    target=target,
                    query_type=query_type,
                    provider_name=self.provider_name,
                    status="auth_failure",
                    is_known=False,
                    error=f"VirusTotal authentication/authorization failed (HTTP {e.code})",
                )
            else:
                return ReputationResult(
                    target=target,
                    query_type=query_type,
                    provider_name=self.provider_name,
                    status="error",
                    is_known=False,
                    error=f"VirusTotal API HTTP error {e.code}: {e.reason}",
                )

        except (urllib.error.URLError, TimeoutError) as e:
            err_msg = getattr(e, "reason", str(e))
            return ReputationResult(
                target=target,
                query_type=query_type,
                provider_name=self.provider_name,
                status="unavailable",
                is_known=False,
                error=f"Network error or provider outage contacting VirusTotal: {err_msg}",
            )
        except Exception as e:
            return ReputationResult(
                target=target,
                query_type=query_type,
                provider_name=self.provider_name,
                status="error",
                is_known=False,
                error=f"Error processing VirusTotal response: {e}",
            )

    def _parse_vt_response(
        self, data: Dict[str, Any], target: str, query_type: ReputationQueryType
    ) -> ReputationResult:
        """
        Extract engine statistics from standard VT v3 response.

        Note: Zero detections indicate no vendor signatures detected at time of inquiry;
        this must not be construed as certification that an observable is harmless.
        """
        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total_engines = malicious + suspicious + harmless + undetected

        is_mal = malicious >= self.malicious_threshold
        rep_score = float(attributes.get("reputation", 0))

        return ReputationResult(
            target=target,
            query_type=query_type,
            provider_name=self.provider_name,
            status="success",
            is_known=True,
            is_malicious=is_mal,
            malicious_count=malicious,
            suspicious_count=suspicious,
            harmless_count=harmless,
            total_engines=total_engines,
            reputation_score=rep_score,
            raw_details=stats,
        )
