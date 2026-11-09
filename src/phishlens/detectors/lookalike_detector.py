"""
Deterministic lookalike-domain and brand impersonation detector.

Implements explainable heuristic matching against a configurable brand watchlist:
- Computes Damerau-Levenshtein distance for substitutions, insertions, deletions,
  and transpositions.
- Detects deceptive subdomain brand embedding (e.g., paypal.com.attacker.example).
- Detects homoglyph and IDN confusable substitutions matching brand names.
- Explicitly excludes legitimate brand-owned domains and brand names appearing solely
  in paths or queries.
- Exposes similarity metrics, candidate labels, and investigative limitations.
"""

from typing import List, Optional

from phishlens.core.url_models import DomainIntelligence, LookalikeMatch, URLIntelligenceConfig
from phishlens.detectors.domain_intelligence import HOMOGLYPH_MAP


def damerau_levenshtein_distance(s1: str, s2: str) -> int:
    """
    Compute Damerau-Levenshtein distance between two strings.

    Measures minimum edit operations including:
    - Insertion
    - Deletion
    - Substitution
    - Transposition of two adjacent characters
    """
    d: dict[tuple[int, int], int] = {}
    len1, len2 = len(s1), len(s2)
    for i in range(-1, len1 + 1):
        d[(i, -1)] = i + 1
    for j in range(-1, len2 + 1):
        d[(-1, j)] = j + 1

    for i in range(len1):
        for j in range(len2):
            cost = 0 if s1[i] == s2[j] else 1
            d[(i, j)] = min(
                d[(i - 1, j)] + 1,  # deletion
                d[(i, j - 1)] + 1,  # insertion
                d[(i - 1, j - 1)] + cost,  # substitution
            )
            if i > 0 and j > 0 and s1[i] == s2[j - 1] and s1[i - 1] == s2[j]:
                d[(i, j)] = min(d[(i, j)], d[(i - 2, j - 2)] + cost)  # transposition

    return d[(len1 - 1, len2 - 1)]


def normalize_homoglyphs(text: str) -> str:
    """Replace visually confusable characters with their Latin equivalents."""
    return "".join(HOMOGLYPH_MAP.get(c, c) for c in text)


# ASCII / leetspeak confusable substitutions commonly used in brand impersonation
ASCII_CONFUSABLES: dict[str, str] = {
    "0": "o",
    "1": "l",
    "@": "a",
    "$": "s",
    "v": "u",
}


def normalize_ascii_confusables(text: str) -> str:
    """Normalize common ASCII leetspeak substitutions (e.g. 0->o, 1->l)."""
    return "".join(ASCII_CONFUSABLES.get(c, c) for c in text.lower())


def match_brand_token(
    token: str,
    brand_lower: str,
    product_suffixes: set[str],
) -> tuple[bool, str, str]:
    """
    Check if a candidate token matches a target brand name either exactly,
    via ASCII confusable substitution (e.g. 0->o, 1->l), or combined with
    a product/edition suffix (e.g. micros0ft365 -> brand 'microsoft' + suffix '365').

    Returns:
    (is_match, matched_suffix, match_technique)
    """
    t_lower = token.lower()
    if t_lower == brand_lower:
        return True, "", "exact"

    # Check with product/edition suffixes (e.g. 365, 360, pro)
    for s in product_suffixes:
        if t_lower.endswith(s) and len(t_lower) > len(s):
            base = t_lower[: -len(s)]
            if base == brand_lower:
                return True, s, "brand_suffix"
            norm_base = normalize_ascii_confusables(base)
            if norm_base == brand_lower:
                return True, s, "ascii_confusable_suffix"

    # Direct ASCII confusable substitution
    norm_t = normalize_ascii_confusables(t_lower)
    if norm_t == brand_lower:
        return True, "", "ascii_confusable"

    # Levenshtein edit distance <= 1 for brand base
    if len(brand_lower) >= 4 and len(norm_t) >= 4:
        if damerau_levenshtein_distance(norm_t, brand_lower) <= 1:
            return True, "", "typosquatting_near"

    return False, "", ""


class LookalikeDetector:
    """
    Analyzes domains against a configured brand watchlist for lookalike characteristics.
    """

    def __init__(self, config: Optional[URLIntelligenceConfig] = None):
        self.config = config or URLIntelligenceConfig()

    def evaluate(self, domain_intel: DomainIntelligence) -> List[LookalikeMatch]:
        """
        Evaluate a DomainIntelligence object against the brand watchlist.
        """
        matches: List[LookalikeMatch] = []
        if domain_intel.is_ip_literal or not domain_intel.domain:
            return matches

        candidate_domain = domain_intel.domain.lower()
        subdomain = (domain_intel.subdomain or "").lower()
        target_hostname = domain_intel.raw_hostname.lower()

        # Check each configured brand
        for brand in self.config.target_brands:
            brand_lower = brand.lower()

            # 1. Exact brand domain match (e.g., paypal.com for brand paypal)
            if candidate_domain == brand_lower:
                matches.append(
                    LookalikeMatch(
                        matched_brand=brand,
                        target_domain=target_hostname,
                        candidate_label=candidate_domain,
                        match_type="exact_brand_domain",
                        similarity_distance=0,
                        is_impersonation_suspect=False,
                        explanation=(
                            f"Domain '{candidate_domain}' is an exact match for brand '{brand}'."
                        ),
                    )
                )
                continue

            # 2. Homoglyph / Confusable match
            # If normalizing homoglyphs produces the brand name, but candidate_domain != brand_lower
            unicode_candidate = (domain_intel.unicode_domain or domain_intel.raw_hostname).lower()
            # Extract domain part of unicode domain
            unicode_domain_part = (
                unicode_candidate.split(".")[0] if "." in unicode_candidate else unicode_candidate
            )
            norm_candidate = normalize_homoglyphs(unicode_domain_part)
            if norm_candidate == brand_lower and unicode_domain_part != brand_lower:
                matches.append(
                    LookalikeMatch(
                        matched_brand=brand,
                        target_domain=target_hostname,
                        candidate_label=unicode_domain_part,
                        match_type="homoglyph_confusable",
                        similarity_distance=0,
                        is_impersonation_suspect=True,
                        explanation=(
                            f"Domain label '{unicode_domain_part}' contains confusable homoglyphs "
                            f"visually resolving to brand '{brand}'."
                        ),
                    )
                )
                continue

            # 3. Deceptive Subdomain Embedding
            # Brand name or brand.com embedded in subdomain (e.g. paypal.com.attacker.example)
            if subdomain:
                subdomain_labels = subdomain.split(".")
                # Check for exact brand label or brand with hyphen in subdomain
                is_in_subdomain = False
                for sub_lbl in subdomain_labels:
                    if (
                        sub_lbl == brand_lower
                        or sub_lbl.startswith(f"{brand_lower}-")
                        or sub_lbl.endswith(f"-{brand_lower}")
                    ):
                        is_in_subdomain = True
                        break
                    if f"{brand_lower}." in subdomain or f"{brand_lower}-" in subdomain:
                        is_in_subdomain = True
                        break

                if is_in_subdomain:
                    matches.append(
                        LookalikeMatch(
                            matched_brand=brand,
                            target_domain=target_hostname,
                            candidate_label=subdomain,
                            match_type="deceptive_subdomain",
                            similarity_distance=0,
                            is_impersonation_suspect=True,
                            explanation=(
                                f"Brand '{brand}' appears in deceptive subdomain '{subdomain}' "
                                f"under unrelated domain '{domain_intel.registrable_domain}'."
                            ),
                        )
                    )

            # 4. Combosquatting / ASCII Confusables / Hyphenated & Keyword Brand Impersonation
            combosquatting_detected = False
            combo_reason = ""
            combo_match_type = "combosquatting"
            combo_keywords = {
                "security",
                "secure",
                "update",
                "verify",
                "verification",
                "support",
                "login",
                "signin",
                "auth",
                "account",
                "billing",
                "service",
                "portal",
                "helpdesk",
                "alert",
                "notification",
                "confirm",
                "recovery",
                "password",
                "protect",
                "id",
                "check",
                "audit",
                "mailbox",
                "admin",
                "access",
                "office",
                "365",
            }
            product_suffixes = {"365", "360", "24", "pro", "plus", "one", "online"}

            # 4a. Product suffix on candidate domain itself (e.g., micros0ft365, microsoft365)
            is_m, sfx, tech = match_brand_token(candidate_domain, brand_lower, product_suffixes)
            if is_m and sfx and candidate_domain != brand_lower:
                m_type = (
                    "ascii_lookalike_combosquatting"
                    if ("ascii" in tech or sfx)
                    else "combosquatting"
                )
                explanation = (
                    f"Domain label '{candidate_domain}' targets protected brand '{brand}'"
                    + (f" with product suffix '{sfx}'" if sfx else "")
                    + (f" using ASCII confusable substitution ({tech})" if "ascii" in tech else "")
                    + "."
                )
                matches.append(
                    LookalikeMatch(
                        matched_brand=brand,
                        target_domain=target_hostname,
                        candidate_label=candidate_domain,
                        match_type=m_type,
                        similarity_distance=0,
                        is_impersonation_suspect=True,
                        explanation=explanation,
                    )
                )
                continue

            # 4b. Hyphen-separated combosquatting (e.g., micros0ft365-account-check)
            if "-" in candidate_domain:
                domain_parts = candidate_domain.split("-")
                matched_brand_token = None
                token_sfx = ""
                token_tech = ""
                for part in domain_parts:
                    is_tok_m, tok_sfx, tok_tech = match_brand_token(
                        part, brand_lower, product_suffixes
                    )
                    if is_tok_m:
                        matched_brand_token = part
                        token_sfx = tok_sfx
                        token_tech = tok_tech
                        break

                if matched_brand_token and candidate_domain != brand_lower:
                    other_parts = [p for p in domain_parts if p != matched_brand_token]
                    combosquatting_detected = True
                    combo_match_type = (
                        "ascii_lookalike_combosquatting"
                        if ("ascii" in token_tech or token_sfx)
                        else "combosquatting"
                    )
                    combo_reason = (
                        f"Domain label '{candidate_domain}' combines protected brand '{brand}' "
                        f"(token '{matched_brand_token}') with secondary terms "
                        f"({', '.join(other_parts)}) in a combosquatting pattern."
                    )

            # 4c. Suffix / Prefix keyword or product combosquatting (e.g., paypalsecurity)
            if not combosquatting_detected:
                norm_ascii_domain = normalize_ascii_confusables(candidate_domain)
                if norm_ascii_domain.startswith(brand_lower):
                    remainder = norm_ascii_domain[len(brand_lower) :]
                    if remainder in combo_keywords or remainder in product_suffixes:
                        combosquatting_detected = True
                        is_confusable = candidate_domain != norm_ascii_domain
                        combo_match_type = (
                            "ascii_lookalike_combosquatting" if is_confusable else "combosquatting"
                        )
                        combo_reason = (
                            f"Domain label '{candidate_domain}' combines brand '{brand}' with "
                            f"keyword/product suffix '{remainder}' in a combosquatting pattern."
                            + (" (Uses ASCII confusable substitution.)" if is_confusable else "")
                        )
                elif norm_ascii_domain.endswith(brand_lower):
                    prefix = norm_ascii_domain[: -len(brand_lower)]
                    if prefix in combo_keywords or prefix in {"my", "the", "e"}:
                        combosquatting_detected = True
                        is_confusable = candidate_domain != norm_ascii_domain
                        combo_match_type = (
                            "ascii_lookalike_combosquatting" if is_confusable else "combosquatting"
                        )
                        combo_reason = (
                            f"Domain label '{candidate_domain}' prepends sensitive keyword "
                            f"'{prefix}' to brand '{brand}' in a combosquatting pattern."
                            + (" (Uses ASCII confusable substitution.)" if is_confusable else "")
                        )

            if combosquatting_detected:
                matches.append(
                    LookalikeMatch(
                        matched_brand=brand,
                        target_domain=target_hostname,
                        candidate_label=candidate_domain,
                        match_type=combo_match_type,
                        similarity_distance=0,
                        is_impersonation_suspect=True,
                        explanation=combo_reason,
                    )
                )
                continue

            # 5. Typosquatting / Edit-Distance Lookalike
            # Compute Damerau-Levenshtein distance against candidate domain label
            dist = damerau_levenshtein_distance(candidate_domain, brand_lower)
            # For short brand names (<= 3 chars, e.g. dhl), restrict typosquatting distance
            # to 1 to prevent false positives on arbitrary 3-letter domains.
            max_allowed_dist = 1 if len(brand_lower) <= 3 else self.config.levenshtein_threshold
            if 0 < dist <= max_allowed_dist:
                # Classify specific typo technique
                len_diff = len(candidate_domain) - len(brand_lower)
                if len_diff == 0:
                    # Check transposition vs substitution
                    is_transposition = False
                    for i in range(len(brand_lower) - 1):
                        transposed = (
                            brand_lower[:i]
                            + brand_lower[i + 1]
                            + brand_lower[i]
                            + brand_lower[i + 2 :]
                        )
                        if candidate_domain == transposed:
                            is_transposition = True
                            break
                    match_type = (
                        "transposition" if is_transposition else "typosquatting_substitution"
                    )
                else:
                    match_type = "insertion_deletion"

                matches.append(
                    LookalikeMatch(
                        matched_brand=brand,
                        target_domain=target_hostname,
                        candidate_label=candidate_domain,
                        match_type=match_type,
                        similarity_distance=dist,
                        is_impersonation_suspect=True,
                        explanation=(
                            f"Domain label '{candidate_domain}' has edit distance {dist} "
                            f"(threshold {self.config.levenshtein_threshold}) to brand '{brand}' "
                            f"({match_type})."
                        ),
                    )
                )

        return matches
