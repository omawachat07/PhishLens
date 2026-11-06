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

            # 4. Combosquatting / Hyphenated & Keyword Brand Impersonation
            # Pairing a protected brand with keywords (e.g. paypal-security-update, apple-support)
            combosquatting_detected = False
            combo_reason = ""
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
            }

            # 4a. Hyphen-separated combosquatting (e.g. paypal-security-update)
            if "-" in candidate_domain:
                domain_parts = candidate_domain.split("-")
                matched_brand_token = None
                for part in domain_parts:
                    if part == brand_lower:
                        matched_brand_token = part
                        break
                    # For brands >= 4 chars, allow 1 edit distance if with sensitive keyword
                    elif len(brand_lower) >= 4 and len(part) >= 4:
                        dist = damerau_levenshtein_distance(part, brand_lower)
                        if dist <= 1 and any(
                            p in combo_keywords for p in domain_parts if p != part
                        ):
                            matched_brand_token = part
                            break

                if matched_brand_token and candidate_domain != brand_lower:
                    other_parts = [p for p in domain_parts if p != matched_brand_token]
                    combosquatting_detected = True
                    combo_reason = (
                        f"Domain label '{candidate_domain}' combines protected brand '{brand}' "
                        f"(token '{matched_brand_token}') with secondary terms "
                        f"({', '.join(other_parts)}) in a combosquatting pattern."
                    )

            # 4b. Suffix / Prefix keyword combosquatting (e.g. paypalsecurity, applelogin)
            if not combosquatting_detected:
                if candidate_domain.startswith(brand_lower):
                    remainder = candidate_domain[len(brand_lower) :]
                    if remainder in combo_keywords:
                        combosquatting_detected = True
                        combo_reason = (
                            f"Domain label '{candidate_domain}' appends sensitive keyword "
                            f"'{remainder}' to brand '{brand}' in a combosquatting pattern."
                        )
                elif candidate_domain.endswith(brand_lower):
                    prefix = candidate_domain[: -len(brand_lower)]
                    if prefix in combo_keywords or prefix in {"my", "the", "e"}:
                        combosquatting_detected = True
                        combo_reason = (
                            f"Domain label '{candidate_domain}' prepends sensitive keyword "
                            f"'{prefix}' to brand '{brand}' in a combosquatting pattern."
                        )

            if combosquatting_detected:
                matches.append(
                    LookalikeMatch(
                        matched_brand=brand,
                        target_domain=target_hostname,
                        candidate_label=candidate_domain,
                        match_type="combosquatting",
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
