"""
RFC 7489 Domain-based Message Authentication, Reporting, and Conformance (DMARC) engine.

Evaluates DMARC policy discovery, relaxed/strict SPF and DKIM identifier alignment,
organizational domain inheritance, policy disposition (none/quarantine/reject),
and percentage sampling.
"""

from typing import List, Optional, Tuple

try:
    import tldextract
except ImportError:
    tldextract = None  # type: ignore

from phishlens.auth.dns_resolver import BaseDNSResolver
from phishlens.core.models import (
    AuthenticationEvidence,
    DKIMResult,
    DMARCResult,
    SPFResult,
)


class DMARCEvaluator:
    """
    Forensic RFC 7489 DMARC evaluator.

    Guarantees:
    - Discovers DMARC policies at both the exact author domain and organizational domain fallback.
    - Evaluates relaxed and strict identifier alignment across SPF and DKIM.
    - Distinguishes authentication results, alignment results, published policy, and disposition.
    - Handles malformed records, multiple records, and DNS errors gracefully.
    """

    def __init__(self, resolver: BaseDNSResolver):
        self.resolver = resolver

    def get_organizational_domain(self, domain: str) -> str:
        """Extract organizational domain using Public Suffix List (PSL)."""
        clean = domain.strip().rstrip(".").lower()
        if tldextract is not None:
            ext = tldextract.extract(clean)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}".lower()
        # Fallback to last two parts if tldextract unavailable
        parts = clean.split(".")
        if len(parts) >= 2:
            return f"{parts[-2]}.{parts[-1]}".lower()
        return clean

    def evaluate(
        self,
        from_address_or_domain: Optional[str],
        spf_result: Optional[SPFResult],
        dkim_results: Optional[List[DKIMResult]] = None,
    ) -> DMARCResult:
        """
        Evaluate DMARC alignment and policy.

        Args:
            from_address_or_domain: RFC 5322 From address or domain.
            spf_result: Independent SPF evaluation result.
            dkim_results: List of independent DKIM signature results.
        """
        evidence: List[AuthenticationEvidence] = []
        dkim_results = dkim_results or []

        # 1. Extract from_domain
        if not from_address_or_domain or not from_address_or_domain.strip():
            return DMARCResult(
                status="none",
                error_or_limitation="No RFC 5322 From address available to evaluate DMARC",
                verification_type="independently_verified",
            )

        from_raw = from_address_or_domain.strip()
        from_domain = from_raw.rsplit("@", 1)[-1].strip().rstrip(".").lower()
        org_domain = self.get_organizational_domain(from_domain)

        evidence.append(AuthenticationEvidence("from_domain", from_domain))
        evidence.append(AuthenticationEvidence("organizational_domain", org_domain))

        # 2. Locate DMARC record via DNS
        record_text, target_qname, err_status, err_msg = self._discover_dmarc_record(
            from_domain, org_domain
        )

        if err_status is not None:
            return DMARCResult(
                status=err_status,
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=org_domain,
                error_or_limitation=err_msg,
                verification_type="independently_verified",
            )

        if not record_text:
            return DMARCResult(
                status="none",
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=org_domain,
                error_or_limitation=f"No DMARC record found for '{from_domain}' or '{org_domain}'",
                verification_type="independently_verified",
            )

        evidence.append(
            AuthenticationEvidence("dmarc_record", record_text, context=f"qname={target_qname}")
        )

        # 3. Parse DMARC tags
        tags = self._parse_dmarc_tags(record_text)

        # RFC 7489 §6.6.3: v=DMARC1 is required as the first tag
        if tags.get("v", "").upper() != "DMARC1":
            return DMARCResult(
                status="permerror",
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=org_domain,
                record=record_text,
                error_or_limitation="DMARC record missing valid 'v=DMARC1' tag",
                verification_type="independently_verified",
            )

        policy = tags.get("p", "").lower()
        if policy not in ("none", "quarantine", "reject"):
            return DMARCResult(
                status="permerror",
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=org_domain,
                record=record_text,
                error_or_limitation=f"Invalid or missing mandatory policy 'p={policy}'",
                verification_type="independently_verified",
            )

        sub_policy = tags.get("sp", policy).lower()
        pct_val = 100
        if "pct" in tags and tags["pct"].isdigit():
            pct_val = max(0, min(100, int(tags["pct"])))

        aspf = tags.get("aspf", "r").lower()
        adkim = tags.get("adkim", "r").lower()

        # 4. Evaluate SPF alignment
        spf_aligned = False
        if spf_result and spf_result.status == "pass" and spf_result.relevant_domain:
            spf_domain = spf_result.relevant_domain.lower()
            if aspf == "s":
                spf_aligned = spf_domain == from_domain
            else:
                spf_aligned = self.get_organizational_domain(spf_domain) == org_domain

        # 5. Evaluate DKIM alignment
        dkim_aligned = False
        for dkim_res in dkim_results:
            if dkim_res.status == "pass" and dkim_res.relevant_domain:
                d_domain = dkim_res.relevant_domain.lower()
                aligned_this_sig = False
                if adkim == "s":
                    aligned_this_sig = d_domain == from_domain
                else:
                    aligned_this_sig = self.get_organizational_domain(d_domain) == org_domain

                if aligned_this_sig:
                    dkim_aligned = True
                    break

        # 6. Overall status
        if spf_aligned or dkim_aligned:
            overall_status = "pass"
            disposition = "none"
        else:
            overall_status = "fail"
            # Apply policy or subdomain policy
            active_policy = sub_policy if (from_domain != org_domain and "sp" in tags) else policy
            disposition = active_policy

        evidence.append(AuthenticationEvidence("spf_aligned", str(spf_aligned)))
        evidence.append(AuthenticationEvidence("dkim_aligned", str(dkim_aligned)))
        evidence.append(AuthenticationEvidence("disposition", disposition))

        return DMARCResult(
            status=overall_status,
            evidence=evidence,
            relevant_domain=from_domain,
            from_domain=from_domain,
            organizational_domain=org_domain,
            record=record_text,
            policy=policy,
            subdomain_policy=sub_policy,
            percentage=pct_val,
            spf_alignment="strict" if aspf == "s" else "relaxed",
            spf_aligned=spf_aligned,
            dkim_alignment="strict" if adkim == "s" else "relaxed",
            dkim_aligned=dkim_aligned,
            disposition=disposition,
            error_or_limitation=None,
            verification_type="independently_verified",
        )

    def _discover_dmarc_record(
        self, from_domain: str, org_domain: str
    ) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
        """Query DNS for DMARC record at exact domain, falling back to org domain."""
        # Query 1: _dmarc.<from_domain>
        qname_exact = f"_dmarc.{from_domain}"
        recs, obs = self.resolver.resolve_txt(qname_exact)

        if obs.status == "TIMEOUT":
            return None, qname_exact, "temperror", f"DNS query timed out for '{qname_exact}'"

        dmarc_exact = [r for r in recs if r.strip().lower().startswith("v=dmarc1")]
        if len(dmarc_exact) > 1:
            return (
                None,
                qname_exact,
                "permerror",
                f"Multiple ({len(dmarc_exact)}) DMARC records found at '{qname_exact}'",
            )
        if len(dmarc_exact) == 1:
            return dmarc_exact[0].strip(), qname_exact, None, None

        # Fallback to org domain if different
        if from_domain != org_domain:
            qname_org = f"_dmarc.{org_domain}"
            recs_org, obs_org = self.resolver.resolve_txt(qname_org)

            if obs_org.status == "TIMEOUT":
                return None, qname_org, "temperror", f"DNS query timed out for '{qname_org}'"

            dmarc_org = [r for r in recs_org if r.strip().lower().startswith("v=dmarc1")]
            if len(dmarc_org) > 1:
                return (
                    None,
                    qname_org,
                    "permerror",
                    f"Multiple ({len(dmarc_org)}) DMARC records found at '{qname_org}'",
                )
            if len(dmarc_org) == 1:
                return dmarc_org[0].strip(), qname_org, None, None

        return None, None, None, None

    def _parse_dmarc_tags(self, record: str) -> dict:
        """Parse key=value tags from DMARC TXT record."""
        tags = {}
        parts = [p.strip() for p in record.split(";") if p.strip()]
        for p in parts:
            if "=" in p:
                k, v = p.split("=", 1)
                tags[k.strip().lower()] = v.strip()
        return tags
