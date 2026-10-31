"""
Unit tests for deterministic lookalike-domain and brand impersonation detection.

Validates:
- Exact brand-domain match (legitimate brand ownership vs impersonation).
- Character substitutions (paypa1, micros0ft).
- Character insertions and deletions (paypall, amzon).
- Character transpositions (goolge, paypla).
- Unicode confusable homoglyphs (Cyrillic a in paypal).
- Deceptive subdomain brand embedding (paypal.com.attacker.example).
- Exclusion of brand names occurring solely in paths or query strings.
- Configurable similarity threshold boundaries.
- Non-matching unrelated domains.
"""

from phishlens.core.url_models import URLIntelligenceConfig
from phishlens.detectors.domain_intelligence import DomainIntelligenceEngine
from phishlens.detectors.lookalike_detector import LookalikeDetector, damerau_levenshtein_distance


def test_damerau_levenshtein_distance():
    """Verify Damerau-Levenshtein distance calculations across edit types."""
    # Exact match
    assert damerau_levenshtein_distance("paypal", "paypal") == 0

    # Substitution (distance 1)
    assert damerau_levenshtein_distance("paypal", "paypa1") == 1
    assert damerau_levenshtein_distance("microsoft", "micros0ft") == 1

    # Insertion (distance 1)
    assert damerau_levenshtein_distance("paypal", "paypall") == 1
    assert damerau_levenshtein_distance("apple", "appple") == 1

    # Deletion (distance 1)
    assert damerau_levenshtein_distance("amazon", "amzon") == 1
    assert damerau_levenshtein_distance("google", "gogle") == 1

    # Transposition of adjacent characters (distance 1 in Damerau-Levenshtein)
    assert damerau_levenshtein_distance("google", "goolge") == 1
    assert damerau_levenshtein_distance("paypal", "paypla") == 1

    # Distance 2 (two edits)
    assert damerau_levenshtein_distance("paypal", "paypa11") == 2

    # Distance > 2
    assert damerau_levenshtein_distance("paypal", "paypa111") == 3


def test_exact_brand_domain_not_impersonator():
    """Verify legitimate brand domains are recognized as exact matches without suspicion."""
    engine = DomainIntelligenceEngine()
    detector = LookalikeDetector()

    intel_paypal = engine.analyze("paypal.com")
    matches = detector.evaluate(intel_paypal)
    assert len(matches) == 1
    m = matches[0]
    assert m.matched_brand == "paypal"
    assert m.match_type == "exact_brand_domain"
    assert m.similarity_distance == 0
    assert m.is_impersonation_suspect is False  # Legitimate brand domain


def test_lookalike_character_substitutions():
    """Verify typosquatting character substitutions against brand watchlist."""
    engine = DomainIntelligenceEngine()
    detector = LookalikeDetector()

    # paypa1.com -> paypal
    intel_paypa1 = engine.analyze("paypa1.com")
    matches_paypa1 = detector.evaluate(intel_paypa1)
    assert any(
        m.matched_brand == "paypal"
        and m.match_type == "typosquatting_substitution"
        and m.is_impersonation_suspect is True
        for m in matches_paypa1
    )

    # micros0ft.com -> microsoft
    intel_msft = engine.analyze("micros0ft.com")
    matches_msft = detector.evaluate(intel_msft)
    assert any(
        m.matched_brand == "microsoft"
        and m.match_type == "typosquatting_substitution"
        and m.is_impersonation_suspect is True
        for m in matches_msft
    )


def test_lookalike_insertions_and_deletions():
    """Verify typosquatting insertions and deletions."""
    engine = DomainIntelligenceEngine()
    detector = LookalikeDetector()

    # Insertion: paypall.com
    intel_ins = engine.analyze("paypall.com")
    matches_ins = detector.evaluate(intel_ins)
    assert any(
        m.matched_brand == "paypal"
        and m.match_type == "insertion_deletion"
        and m.is_impersonation_suspect is True
        for m in matches_ins
    )

    # Deletion: amzon.com
    intel_del = engine.analyze("amzon.com")
    matches_del = detector.evaluate(intel_del)
    assert any(
        m.matched_brand == "amazon"
        and m.match_type == "insertion_deletion"
        and m.is_impersonation_suspect is True
        for m in matches_del
    )


def test_lookalike_transpositions():
    """Verify typosquatting adjacent character transpositions."""
    engine = DomainIntelligenceEngine()
    detector = LookalikeDetector()

    # Transposition: goolge.com
    intel_trans = engine.analyze("goolge.com")
    matches_trans = detector.evaluate(intel_trans)
    assert any(
        m.matched_brand == "google"
        and m.match_type == "transposition"
        and m.is_impersonation_suspect is True
        for m in matches_trans
    )


def test_lookalike_homoglyph_confusable():
    """Verify visual homoglyphs resolving to a brand name trigger homoglyph_confusable."""
    engine = DomainIntelligenceEngine()
    detector = LookalikeDetector()

    # Cyrillic small letter a (\u0430) in paypal.com
    spoofed = "p\u0430ypal.com"
    intel_homo = engine.analyze(spoofed)
    matches_homo = detector.evaluate(intel_homo)

    assert any(
        m.matched_brand == "paypal"
        and m.match_type == "homoglyph_confusable"
        and m.is_impersonation_suspect is True
        for m in matches_homo
    )


def test_deceptive_subdomain_brand_embedding():
    """Verify brand name in subdomain under unrelated registrable domain is flagged."""
    engine = DomainIntelligenceEngine()
    detector = LookalikeDetector()

    # paypal.com.attacker.example -> registrable domain is attacker.example, subdomain is paypal.com
    intel_deceptive = engine.analyze("paypal.com.attacker.example")
    matches = detector.evaluate(intel_deceptive)

    assert any(
        m.matched_brand == "paypal"
        and m.match_type == "deceptive_subdomain"
        and m.is_impersonation_suspect is True
        for m in matches
    )

    # login-microsoft.account-verify.xyz
    intel_msft_sub = engine.analyze("login-microsoft.account-verify.xyz")
    matches_msft = detector.evaluate(intel_msft_sub)
    assert any(
        m.matched_brand == "microsoft"
        and m.match_type == "deceptive_subdomain"
        and m.is_impersonation_suspect is True
        for m in matches_msft
    )


def test_similarity_threshold_boundary():
    """Verify distance exceeding configured threshold does not match."""
    # Threshold = 1 (strict)
    strict_config = URLIntelligenceConfig(levenshtein_threshold=1)
    detector_strict = LookalikeDetector(strict_config)
    engine = DomainIntelligenceEngine(strict_config)

    # paypa11 has distance 2 from paypal
    intel_dist2 = engine.analyze("paypa11.com")
    matches_strict = detector_strict.evaluate(intel_dist2)
    assert not any(m.matched_brand == "paypal" for m in matches_strict)

    # Threshold = 2 (default) matches paypa11
    detector_default = LookalikeDetector()
    matches_default = detector_default.evaluate(intel_dist2)
    assert any(m.matched_brand == "paypal" for m in matches_default)


def test_unrelated_domain_no_match():
    """Verify benign unrelated domain produces no lookalike matches."""
    engine = DomainIntelligenceEngine()
    detector = LookalikeDetector()

    intel_unrelated = engine.analyze("totally-unrelated-blog.org")
    matches = detector.evaluate(intel_unrelated)
    assert len(matches) == 0


def test_combosquatting_hyphenated_and_keywords():
    """Verify combosquatting detection across hyphenated and keyword-affixed domains."""
    engine = DomainIntelligenceEngine()
    detector = LookalikeDetector()

    # 1. Hyphenated combosquatting: paypal-security-update.com
    intel_paypal_sec = engine.analyze("paypal-security-update.com")
    matches = detector.evaluate(intel_paypal_sec)
    assert any(
        m.matched_brand == "paypal"
        and m.match_type == "combosquatting"
        and m.is_impersonation_suspect is True
        for m in matches
    )

    # 2. Hyphenated combosquatting: apple-support.com
    intel_apple_supp = engine.analyze("apple-support.com")
    matches_apple = detector.evaluate(intel_apple_supp)
    assert any(
        m.matched_brand == "apple"
        and m.match_type == "combosquatting"
        and m.is_impersonation_suspect is True
        for m in matches_apple
    )

    # 3. Non-hyphenated keyword suffix: paypalsecure.com
    intel_paypal_sec2 = engine.analyze("paypalsecure.com")
    matches_sec2 = detector.evaluate(intel_paypal_sec2)
    assert any(
        m.matched_brand == "paypal"
        and m.match_type == "combosquatting"
        and m.is_impersonation_suspect is True
        for m in matches_sec2
    )


def test_benign_subwords_not_falsely_flagged_as_combosquatting():
    """Ensure natural English words containing brand substrings are NOT falsely flagged."""
    engine = DomainIntelligenceEngine()
    detector = LookalikeDetector()

    # pineapple.com contains 'apple' but is a benign fruit word, not combosquatting
    intel_pineapple = engine.analyze("pineapple.com")
    matches_pineapple = detector.evaluate(intel_pineapple)
    assert not any(m.matched_brand == "apple" for m in matches_pineapple)

    # applesauce.com contains 'apple' but 'sauce' is not a security/account keyword
    intel_applesauce = engine.analyze("applesauce.com")
    matches_applesauce = detector.evaluate(intel_applesauce)
    assert not any(m.matched_brand == "apple" for m in matches_applesauce)

    # amazonian.org contains 'amazon'
    intel_amazonian = engine.analyze("amazonian.org")
    matches_amazonian = detector.evaluate(intel_amazonian)
    assert not any(m.matched_brand == "amazon" for m in matches_amazonian)
