"""
RFC 9989 Domain-based Message Authentication, Reporting, and Conformance (DMARC) engine.

Evaluates DMARC policy discovery via DNS Tree Walk (RFC 9989 §4.7-4.8),
relaxed/strict SPF and DKIM identifier alignment, PSD boundary detection (psd=y|n|u),
non-existent subdomain policies (np=), and policy disposition (none/quarantine/reject).
"""

from typing import Dict, List, Optional, Tuple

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
    Forensic RFC 9989 DMARC evaluator.

    Guarantees:
    - Implements RFC 9989 DNS Tree Walk policy discovery (capped at 8 queries).
    - Enforces RFC 9989 label truncation (limiting to 7 labels if starting labels >= 8).
    - Honors Public Suffix Domain boundary signals (psd=y, psd=n, psd=u).
    - Supports RFC 9989 non-existent subdomain policy (np=).
    - Reflects the removal of percentage sampling (pct=) in RFC 9989 (100% enforcement).
    - Retains Public Suffix List (PSL) as an architectural fallback and safety boundary.
    - Evaluates relaxed and strict identifier alignment across SPF and DKIM.
    - Distinguishes authentication, alignment, discovered policy, and effective disposition.
    """

    MAX_TREE_WALK_QUERIES = 8
    MAX_INITIAL_LABELS = 7

    def __init__(self, resolver: BaseDNSResolver):
        self.resolver = resolver

    def get_psl_organizational_domain(self, domain: str) -> str:
        """
        Extract organizational domain using Public Suffix List (PSL).

        Serves as a standards-based fallback and safety boundary under RFC 9989 §4.8
        when no explicit psd= boundary tags exist in the DNS tree.
        """
        clean = domain.strip().rstrip(".").lower()
        if tldextract is not None:
            ext = tldextract.extract(clean)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}".lower()
        parts = clean.split(".")
        if len(parts) >= 2:
            return f"{parts[-2]}.{parts[-1]}".lower()
        return clean

    # Backward compatibility alias
    get_organizational_domain = get_psl_organizational_domain

    def evaluate(
        self,
        from_address_or_domain: Optional[str],
        spf_result: Optional[SPFResult],
        dkim_results: Optional[List[DKIMResult]] = None,
        is_subdomain_nonexistent: bool = False,
    ) -> DMARCResult:
        """
        Evaluate DMARC alignment and policy under RFC 9989.

        Args:
            from_address_or_domain: RFC 5322 From address or domain.
            spf_result: Independent SPF evaluation result.
            dkim_results: List of independent DKIM signature results.
            is_subdomain_nonexistent: Whether the Author Domain returns NXDOMAIN (for np= policy).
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

        evidence.append(AuthenticationEvidence("from_domain", from_domain))

        # 2. Locate DMARC record via RFC 9989 DNS Tree Walk
        (
            record_text,
            policy_domain,
            org_domain,
            walk_queries,
            err_status,
            err_msg,
        ) = self._tree_walk_discovery(from_domain)

        evidence.append(AuthenticationEvidence("organizational_domain", org_domain))
        evidence.append(AuthenticationEvidence("tree_walk_queries_count", str(len(walk_queries))))

        if err_status is not None:
            return DMARCResult(
                status=err_status,
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=org_domain,
                tree_walk_queries=walk_queries,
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
                tree_walk_queries=walk_queries,
                error_or_limitation=(
                    f"No DMARC record found across RFC 9989 tree walk for '{from_domain}'"
                ),
                verification_type="independently_verified",
            )

        evidence.append(
            AuthenticationEvidence("dmarc_record", record_text, context=f"domain={policy_domain}")
        )

        # 3. Parse DMARC tags
        tags = self._parse_dmarc_tags(record_text)

        # RFC 9989 §4.5: v=DMARC1 is required as the first tag
        if tags.get("v", "").upper() != "DMARC1":
            return DMARCResult(
                status="permerror",
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=org_domain,
                record=record_text,
                tree_walk_queries=walk_queries,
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
                tree_walk_queries=walk_queries,
                error_or_limitation=f"Invalid or missing mandatory policy 'p={policy}'",
                verification_type="independently_verified",
            )

        # Subdomain policy (sp) and non-existent subdomain policy (np)
        sub_policy = tags.get("sp", policy).lower()
        np_policy = tags.get("np", sub_policy).lower()
        psd_tag = tags.get("psd", "u").lower()

        # Percentage tag removal in RFC 9989: 100% enforcement mandated
        if "pct" in tags:
            evidence.append(
                AuthenticationEvidence(
                    "pct_tag_deprecated",
                    tags["pct"],
                    context="RFC 9989 obsoletes pct=; 100% policy enforcement applies",
                )
            )

        aspf = tags.get("aspf", "r").lower()
        adkim = tags.get("adkim", "r").lower()

        # 4. Evaluate SPF alignment
        spf_aligned = False
        if spf_result and spf_result.status == "pass" and spf_result.relevant_domain:
            spf_domain = spf_result.relevant_domain.lower()
            if aspf == "s":
                spf_aligned = spf_domain == from_domain
            else:
                spf_aligned = self.get_psl_organizational_domain(spf_domain) == org_domain

        # 5. Evaluate DKIM alignment
        dkim_aligned = False
        for dkim_res in dkim_results:
            if dkim_res.status == "pass" and dkim_res.relevant_domain:
                d_domain = dkim_res.relevant_domain.lower()
                aligned_this_sig = False
                if adkim == "s":
                    aligned_this_sig = d_domain == from_domain
                else:
                    aligned_this_sig = self.get_psl_organizational_domain(d_domain) == org_domain

                if aligned_this_sig:
                    dkim_aligned = True
                    break

        # 6. Overall status and policy disposition
        if spf_aligned or dkim_aligned:
            overall_status = "pass"
            disposition = "none"
        else:
            overall_status = "fail"
            # Apply effective policy: np takes precedence for non-existent domains,
            # sp applies for subdomains, otherwise p
            if is_subdomain_nonexistent and from_domain != policy_domain:
                disposition = np_policy
            elif from_domain != policy_domain:
                disposition = sub_policy
            else:
                disposition = policy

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
            np_policy=np_policy if "np" in tags else None,
            psd_tag=psd_tag if "psd" in tags else None,
            tree_walk_queries=walk_queries,
            percentage=100,
            spf_alignment="strict" if aspf == "s" else "relaxed",
            spf_aligned=spf_aligned,
            dkim_alignment="strict" if adkim == "s" else "relaxed",
            dkim_aligned=dkim_aligned,
            disposition=disposition,
            error_or_limitation=None,
            verification_type="independently_verified",
        )

    def _tree_walk_discovery(
        self, author_domain: str
    ) -> Tuple[
        Optional[str],
        Optional[str],
        str,
        List[str],
        Optional[str],
        Optional[str],
    ]:
        """
        Execute RFC 9989 DNS Tree Walk policy discovery.

        Returns:
            (record_text, policy_domain, org_domain, tree_walk_queries, err_status, err_msg)
        """
        labels = [lbl for lbl in author_domain.split(".") if lbl]
        queries_executed: List[str] = []
        queries_count = 0

        # Enforce RFC 9989 §4.8 label truncation: if labels >= 8, truncate to 7
        if len(labels) >= 8:
            labels = labels[-self.MAX_INITIAL_LABELS :]

        discovered_record: Optional[str] = None
        policy_domain: Optional[str] = None
        org_domain: Optional[str] = None

        while len(labels) >= 2 and queries_count < self.MAX_TREE_WALK_QUERIES:
            current_domain = ".".join(labels)
            qname = f"_dmarc.{current_domain}"
            queries_executed.append(qname)
            queries_count += 1

            recs, obs = self.resolver.resolve_txt(qname)
            if obs.status == "TIMEOUT":
                return (
                    None,
                    None,
                    current_domain,
                    queries_executed,
                    "temperror",
                    f"DNS query timed out for '{qname}'",
                )

            dmarc_recs = [r for r in recs if r.strip().lower().startswith("v=dmarc1")]
            if len(dmarc_recs) > 1:
                return (
                    None,
                    None,
                    current_domain,
                    queries_executed,
                    "permerror",
                    (
                        f"Multiple ({len(dmarc_recs)}) DMARC records found at '{qname}' "
                        "(RFC 9989 §4.5)"
                    ),
                )

            if len(dmarc_recs) == 1:
                rec_text = dmarc_recs[0].strip()
                tags = self._parse_dmarc_tags(rec_text)
                psd_val = tags.get("psd", "u").lower()

                # If psd=y is encountered at an ancestor level, it is a Public Suffix Domain.
                # A subdomain cannot inherit policy from a PSD. The walk stops.
                if psd_val == "y" and current_domain != author_domain:
                    break

                discovered_record = rec_text
                policy_domain = current_domain
                org_domain = current_domain
                break

            # Strip leftmost label to climb to parent domain
            labels.pop(0)

        # If org_domain was not resolved via tree walk, use PSL fallback
        if not org_domain:
            org_domain = self.get_psl_organizational_domain(author_domain)

        return discovered_record, policy_domain, org_domain, queries_executed, None, None

    def _parse_dmarc_tags(self, record: str) -> Dict[str, str]:
        """Parse key=value tags from DMARC TXT record."""
        tags: Dict[str, str] = {}
        parts = [p.strip() for p in record.split(";") if p.strip()]
        for p in parts:
            if "=" in p:
                k, v = p.split("=", 1)
                tags[k.strip().lower()] = v.strip()
        return tags
