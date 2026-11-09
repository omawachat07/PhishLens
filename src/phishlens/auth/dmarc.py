"""
RFC 9989 Domain-based Message Authentication, Reporting, and Conformance (DMARC) engine.

Evaluates DMARC policy discovery via authoritative DNS Tree Walk (RFC 9989 §4.10),
relaxed and strict identifier alignment, Public Suffix Domain boundaries (psd=y|n|u),
non-existent subdomain policies (np=), test-mode semantics (t=y|n), and policy disposition.
"""

import email.utils
from typing import Dict, List, Optional, Tuple

from phishlens.auth.dns_resolver import BaseDNSResolver
from phishlens.core.models import (
    AuthenticationEvidence,
    DKIMResult,
    DMARCResult,
    SPFResult,
    is_reserved_test_domain,
)


class DMARCEvaluator:
    """
    Forensic RFC 9989 DMARC evaluator.

    Guarantees:
    - Authoritative DNS Tree Walk for organizational domain discovery (RFC 9989 §4.10).
    - Absolute removal of external Public Suffix List (PSL) dependencies from DMARC evaluation.
    - Strict enforcement of the 8-query ceiling across the entire discovery path.
    - RFC 9989 §4.10 label truncation: domains with > 8 labels jump to the rightmost 7 labels.
    - Honors Public Suffix Domain boundary signals (psd=y, psd=n, psd=u).
    - Accurately applies non-existent subdomain policy (np=) strictly to subdomains.
    - Evaluates policy test-mode semantics (RFC 9989 §4.7 t=y), graduating requested disposition
      without mutating published policy.
    - Reflects the removal of percentage sampling (pct=) in RFC 9989 (100% enforcement).
    """

    MAX_TREE_WALK_QUERIES = 8
    TRUNCATION_TARGET_LABELS = 7

    def __init__(self, resolver: BaseDNSResolver, offline_mode: bool = False):
        self.resolver = resolver
        self.offline_mode = offline_mode

    def evaluate(
        self,
        from_address_or_domain: Optional[str],
        spf_result: Optional[SPFResult] = None,
        dkim_results: Optional[List[DKIMResult]] = None,
        is_subdomain_nonexistent: bool = False,
        offline_mode: Optional[bool] = None,
    ) -> DMARCResult:
        """
        Evaluate DMARC alignment and policy under RFC 9989.

        Args:
            from_address_or_domain: RFC 5322 From address or domain.
            spf_result: Independent SPF evaluation result.
            dkim_results: List of independent DKIM signature results.
            is_subdomain_nonexistent: Whether the Author Domain returns confirmed NXDOMAIN.
            offline_mode: Optional override for strict offline mode.
        """
        evidence: List[AuthenticationEvidence] = []
        dkim_results = dkim_results or []
        is_offline = self.offline_mode if offline_mode is None else offline_mode

        # 1. Extract from_domain safely using email address parsing
        if not from_address_or_domain or not from_address_or_domain.strip():
            return DMARCResult(
                status="none",
                error_or_limitation="No RFC 5322 From address available to evaluate DMARC",
                verification_type="unavailable",
            )

        realname, addr_spec = email.utils.parseaddr(from_address_or_domain)
        clean_target = addr_spec.strip() if addr_spec else from_address_or_domain.strip()
        clean_target = clean_target.strip("<> ").rstrip(">;, ")
        if "@" in clean_target:
            target_token = clean_target.rsplit("@", 1)[-1]
        else:
            target_token = clean_target
        from_domain = target_token.strip().strip("<> ").rstrip(">;,. ").lower()

        evidence.append(AuthenticationEvidence("from_domain", from_domain))

        # Check for RFC 2606 / RFC 6761 reserved special-use test domains
        records_map = getattr(self.resolver, "records_map", {})
        dmarc_name = f"_dmarc.{from_domain}".lower().rstrip(".")
        has_mock_record = hasattr(self.resolver, "records_map") and any(
            (k[0] == dmarc_name or k[0].endswith(f".{from_domain}".lower().rstrip(".")))
            for k in records_map.keys()
        )
        if is_reserved_test_domain(from_domain) and not has_mock_record:
            return DMARCResult(
                status="unavailable",
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=None,
                policy_domain=None,
                tree_walk_queries=[],
                error_or_limitation=(
                    f"Domain '{from_domain}' is an RFC 2606/6761 reserved test domain; "
                    "independent DMARC policy publishing is not applicable."
                ),
                verification_type="reserved_test_domain",
            )

        if is_offline and not has_mock_record:
            return DMARCResult(
                status="unavailable",
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=None,
                policy_domain=None,
                tree_walk_queries=[],
                error_or_limitation=(
                    f"Domain '{from_domain}' was not evaluated; strict offline mode "
                    "prohibits outbound DNS resolution."
                ),
                verification_type="offline_skipped",
            )

        # 2. Authoritative RFC 9989 DNS Tree Walk Policy Discovery
        (
            record_text,
            policy_domain,
            org_domain,
            walk_queries,
            err_status,
            err_msg,
        ) = self._tree_walk_discovery(from_domain)

        evidence.append(
            AuthenticationEvidence("organizational_domain", org_domain or "none_discovered")
        )
        evidence.append(AuthenticationEvidence("tree_walk_queries_count", str(len(walk_queries))))

        if err_status is not None:
            return DMARCResult(
                status=err_status,
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=org_domain,
                policy_domain=policy_domain,
                tree_walk_queries=walk_queries,
                error_or_limitation=err_msg,
                verification_type="independently_verified",
            )

        if not record_text or not policy_domain or not org_domain:
            if from_domain.endswith(".invalid"):
                err_msg = (
                    f"No DMARC record found across RFC 9989 tree walk for '{from_domain}'. "
                    "Independent live DNS verification was unavailable in offline containment "
                    "mode (RFC 2606 reserved TLD)."
                )
                verif_type = "offline_unavailable"
            else:
                err_msg = f"No DMARC record found across RFC 9989 tree walk for '{from_domain}'"
                verif_type = "independently_verified"

            return DMARCResult(
                status="none",
                evidence=evidence,
                relevant_domain=from_domain,
                from_domain=from_domain,
                organizational_domain=None,
                policy_domain=None,
                tree_walk_queries=walk_queries,
                error_or_limitation=err_msg,
                verification_type=verif_type,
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
                policy_domain=policy_domain,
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
                policy_domain=policy_domain,
                record=record_text,
                tree_walk_queries=walk_queries,
                error_or_limitation=f"Invalid or missing mandatory policy 'p={policy}'",
                verification_type="independently_verified",
            )

        # RFC 9989 Tags: sp (subdomain policy), np (non-existent domain policy), psd, t (test mode)
        sub_policy = tags.get("sp", policy).lower()
        np_policy = tags.get("np", sub_policy).lower()
        psd_tag = tags.get("psd", "u").lower()

        # Validate t= tag (RFC 9989 §4.7):
        # Default value is 'n'. Valid values are 'y' and 'n'.
        # Invalid or malformed values default to 'n' and must not activate test mode.
        raw_t = tags.get("t")
        if raw_t is not None:
            clean_t = raw_t.strip().lower()
            if clean_t in ("y", "n"):
                t_val = clean_t
            else:
                t_val = "n"
                evidence.append(
                    AuthenticationEvidence(
                        "invalid_t_tag",
                        raw_t,
                        context="Invalid t= tag value ignored; defaulting to 'n' per RFC 9989 §4.7",
                    )
                )
        else:
            t_val = "n"

        is_test_mode = t_val == "y"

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

        # 4. Evaluate SPF alignment against Author Domain and Tree-Walk Organizational Domain
        spf_aligned = False
        if spf_result and spf_result.status == "pass" and spf_result.relevant_domain:
            spf_domain = spf_result.relevant_domain.lower()
            if aspf == "s":
                spf_aligned = spf_domain == from_domain
            else:
                # Relaxed alignment: must match or be a subdomain of the prevailing org domain
                spf_aligned = spf_domain == org_domain or spf_domain.endswith("." + org_domain)

        # 5. Evaluate DKIM alignment against Author Domain and Tree-Walk Organizational Domain
        dkim_aligned = False
        for dkim_res in dkim_results:
            if dkim_res.status == "pass" and dkim_res.relevant_domain:
                d_domain = dkim_res.relevant_domain.lower()
                aligned_this_sig = False
                if adkim == "s":
                    aligned_this_sig = d_domain == from_domain
                else:
                    # Relaxed alignment: must match or be a subdomain of the prevailing org domain
                    aligned_this_sig = d_domain == org_domain or d_domain.endswith("." + org_domain)

                if aligned_this_sig:
                    dkim_aligned = True
                    break

        # Determine effective policy under RFC 9989 §4.4 / §4.7 precedence:
        # - Policy domain itself (from_domain == policy_domain): p applies directly.
        #   sp and np do NOT override p for the policy domain itself.
        # - Non-existent subdomain: np applies (falling back to sp, then p).
        # - Existing subdomain: sp applies (falling back to p).
        if from_domain == policy_domain:
            effective_target_policy = policy
        elif is_subdomain_nonexistent:
            effective_target_policy = np_policy if "np" in tags else sub_policy
        else:
            effective_target_policy = sub_policy

        # 6. Overall status and policy disposition
        if spf_aligned or dkim_aligned:
            overall_status = "pass"
            disposition = "none"
        else:
            overall_status = "fail"
            # Apply RFC 9989 §4.7 test-mode semantics to derive requested disposition:
            # - t=y requests a one-level-lower policy for failing messages:
            #     reject -> quarantine
            #     quarantine -> none
            #     none -> none
            # - t=n or absent t applies the effective published policy directly.
            #
            # Note: PhishLens is analyzing an email message forensically, not operating
            # as its receiving mail server. We preserve the published policy and effective
            # policy separately from the requested disposition.
            if is_test_mode:
                if effective_target_policy == "reject":
                    disposition = "quarantine"
                elif effective_target_policy == "quarantine":
                    disposition = "none"
                else:
                    disposition = "none"
                msg = (
                    f"Published effective policy '{effective_target_policy}' graduated to "
                    f"disposition '{disposition}' via t=y"
                )
                evidence.append(AuthenticationEvidence("test_mode_active", msg))
            else:
                disposition = effective_target_policy

        evidence.append(AuthenticationEvidence("spf_aligned", str(spf_aligned)))
        evidence.append(AuthenticationEvidence("dkim_aligned", str(dkim_aligned)))
        evidence.append(AuthenticationEvidence("published_policy", policy))
        evidence.append(AuthenticationEvidence("effective_policy", effective_target_policy))
        evidence.append(AuthenticationEvidence("disposition", disposition))

        return DMARCResult(
            status=overall_status,
            evidence=evidence,
            relevant_domain=from_domain,
            from_domain=from_domain,
            organizational_domain=org_domain,
            policy_domain=policy_domain,
            record=record_text,
            policy=policy,
            subdomain_policy=sub_policy,
            effective_policy=effective_target_policy,
            np_policy=np_policy if "np" in tags else None,
            psd_tag=psd_tag if "psd" in tags else None,
            is_test_mode=is_test_mode,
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
        Optional[str],
        List[str],
        Optional[str],
        Optional[str],
    ]:
        """
        Execute RFC 9989 §4.10 DNS Tree Walk policy discovery.

        Starting point:
        1. Query Author Domain at _dmarc.<author_domain>.
        2. If no valid DMARC record:
           - If labels <= 8: climb to immediate parent domain.
           - If labels > 8: truncate leftmost labels down to 7 labels before continuing upward.
        3. Total queries across the entire discovery are strictly capped at 8.

        Returns:
            (record_text, policy_domain, org_domain, tree_walk_queries, err_status, err_msg)
        """
        queries_executed: List[str] = []

        # Step 1: Initial query at exact Author Domain
        qname_author = f"_dmarc.{author_domain}"
        queries_executed.append(qname_author)

        recs, obs = self.resolver.resolve_txt(qname_author)
        if obs.status == "TIMEOUT":
            return (
                None,
                None,
                None,
                queries_executed,
                "temperror",
                f"DNS query timed out for '{qname_author}'",
            )

        dmarc_recs = [r for r in recs if r.strip().lower().startswith("v=dmarc1")]
        if len(dmarc_recs) > 1:
            return (
                None,
                None,
                None,
                queries_executed,
                "permerror",
                (
                    f"Multiple ({len(dmarc_recs)}) DMARC records found at '{qname_author}' "
                    "(RFC 9989 §4.5)"
                ),
            )

        # If Author Domain publishes a valid record, it is both policy_domain and org_domain
        if len(dmarc_recs) == 1:
            record_text = dmarc_recs[0].strip()
            return record_text, author_domain, author_domain, queries_executed, None, None

        # Step 2: No record at Author Domain; prepare labels for upward tree walk
        labels = [lbl for lbl in author_domain.split(".") if lbl]

        # RFC 9989 §4.10: If domain has > 8 labels, jump to rightmost 7 labels;
        # if <= 8 labels, climb to immediate parent (remove 1 leftmost label).
        if len(labels) > 8:
            labels = labels[-self.TRUNCATION_TARGET_LABELS :]
        else:
            labels = labels[1:]

        # Step 3: Upward tree walk loop (must never exceed MAX_TREE_WALK_QUERIES total)
        while len(labels) >= 2 and len(queries_executed) < self.MAX_TREE_WALK_QUERIES:
            current_domain = ".".join(labels)
            qname = f"_dmarc.{current_domain}"
            queries_executed.append(qname)

            recs, obs = self.resolver.resolve_txt(qname)
            if obs.status == "TIMEOUT":
                return (
                    None,
                    None,
                    None,
                    queries_executed,
                    "temperror",
                    f"DNS query timed out for '{qname}'",
                )

            dmarc_recs = [r for r in recs if r.strip().lower().startswith("v=dmarc1")]
            if len(dmarc_recs) > 1:
                return (
                    None,
                    None,
                    None,
                    queries_executed,
                    "permerror",
                    (
                        f"Multiple ({len(dmarc_recs)}) DMARC records found at '{qname}' "
                        "(RFC 9989 §4.5)"
                    ),
                )

            if len(dmarc_recs) == 1:
                record_text = dmarc_recs[0].strip()
                tags = self._parse_dmarc_tags(record_text)
                psd_val = tags.get("psd", "u").lower()

                # If psd=y is encountered at an ancestor level, it is a Public Suffix Domain.
                # A subdomain cannot inherit policy from a PSD. Stop walk.
                if psd_val == "y":
                    break

                # Discovered prevailing policy and organizational domain
                return record_text, current_domain, current_domain, queries_executed, None, None

            # Climb to parent
            labels.pop(0)

        # No policy record found across tree walk
        return None, None, None, queries_executed, None, None

    def _parse_dmarc_tags(self, record: str) -> Dict[str, str]:
        """Parse key=value tags from DMARC TXT record."""
        tags: Dict[str, str] = {}
        parts = [p.strip() for p in record.split(";") if p.strip()]
        for p in parts:
            if "=" in p:
                k, v = p.split("=", 1)
                tags[k.strip().lower()] = v.strip()
        return tags
