"""
Static forensic domain intelligence and IDN analysis.

Evaluates domain structures, IDNA/Punycode representations, Unicode mixed-script
homoglyphs, IP-literal hosts, and registrable domain boundaries:
- Strictly static: zero DNS lookups and zero network requests.
- Uses bundled, offline Public Suffix List snapshot via tldextract (suffix_list_urls=None).
- Does not use tldextract as a hostname validator.
- Detects mixed-script attacks (e.g., Cyrillic characters disguised in Latin domains).
- Flags deceptive subdomain structures and abnormal label formatting.
"""

import unicodedata
from typing import Dict, List, Optional, Set

from phishlens.parsers.hops import IPClassifier

try:
    import idna
except ImportError:
    idna = None  # type: ignore

try:
    import tldextract
except ImportError:
    tldextract = None  # type: ignore

from phishlens.core.models import RESERVED_TEST_TLDS
from phishlens.core.url_models import DomainIntelligence, URLIntelligenceConfig

# Confusable homoglyphs mapped to their visually identical Latin equivalents
HOMOGLYPH_MAP: Dict[str, str] = {
    # Cyrillic
    "\u0430": "a",  # Cyrillic small letter a
    "\u0441": "c",  # Cyrillic small letter es
    "\u0435": "e",  # Cyrillic small letter ie
    "\u0456": "i",  # Cyrillic small letter byelorussian-ukrainian i
    "\u0458": "j",  # Cyrillic small letter je
    "\u043e": "o",  # Cyrillic small letter o
    "\u0440": "p",  # Cyrillic small letter er
    "\u0455": "s",  # Cyrillic small letter dze
    "\u0445": "x",  # Cyrillic small letter ha
    "\u0443": "y",  # Cyrillic small letter u
    "\u0410": "A",  # Cyrillic capital letter A
    "\u0412": "B",  # Cyrillic capital letter Ve
    "\u0421": "C",  # Cyrillic capital letter Es
    "\u0415": "E",  # Cyrillic capital letter Ie
    "\u041d": "H",  # Cyrillic capital letter En
    "\u0406": "I",  # Cyrillic capital letter Byelorussian-Ukrainian I
    "\u0408": "J",  # Cyrillic capital letter Je
    "\u041a": "K",  # Cyrillic capital letter Ka
    "\u041c": "M",  # Cyrillic capital letter Em
    "\u041e": "O",  # Cyrillic capital letter O
    "\u0420": "P",  # Cyrillic capital letter Er
    "\u0422": "T",  # Cyrillic capital letter Te
    "\u0425": "X",  # Cyrillic capital letter Ha
    # Greek
    "\u03b1": "a",  # Greek small letter alpha
    "\u03b5": "e",  # Greek small letter epsilon
    "\u03b9": "i",  # Greek small letter iota
    "\u03bf": "o",  # Greek small letter omicron
    "\u03c1": "p",  # Greek small letter rho
    "\u03bd": "v",  # Greek small letter nu
    "\u0391": "A",  # Greek capital letter Alpha
    "\u0392": "B",  # Greek capital letter Beta
    "\u0395": "E",  # Greek capital letter Epsilon
    "\u0397": "H",  # Greek capital letter Eta
    "\u0399": "I",  # Greek capital letter Iota
    "\u039a": "K",  # Greek capital letter Kappa
    "\u039c": "M",  # Greek capital letter Mu
    "\u039d": "N",  # Greek capital letter Nu
    "\u039f": "O",  # Greek capital letter Omicron
    "\u03a1": "P",  # Greek capital letter Rho
    "\u03a4": "T",  # Greek capital letter Tau
    "\u03a7": "X",  # Greek capital letter Chi
    "\u03a5": "Y",  # Greek capital letter Upsilon
    "\u0396": "Z",  # Greek capital letter Zeta
}


def get_character_script(char: str) -> str:
    """Return the primary script family of a Unicode character."""
    code = ord(char)
    # ASCII common punctuation, digits, hyphen, period
    if code in (ord("."), ord("-"), ord("_")) or 0x30 <= code <= 0x39:
        return "COMMON"

    # Latin ranges
    if (
        (0x0041 <= code <= 0x005A)
        or (0x0061 <= code <= 0x007A)
        or (0x00C0 <= code <= 0x024F)
        or (0x1E00 <= code <= 0x1EFF)
    ):
        return "LATIN"

    # Cyrillic ranges
    if (0x0400 <= code <= 0x04FF) or (0x0500 <= code <= 0x052F) or (0x2DE0 <= code <= 0x2DFF):
        return "CYRILLIC"

    # Greek ranges
    if (0x0370 <= code <= 0x03FF) or (0x1F00 <= code <= 0x1FFF):
        return "GREEK"

    # Arabic
    if (0x0600 <= code <= 0x06FF) or (0x0750 <= code <= 0x077F):
        return "ARABIC"

    # Hebrew
    if 0x0590 <= code <= 0x05FF:
        return "HEBREW"

    # Chinese / Japanese / Korean (CJK)
    if (0x4E00 <= code <= 0x9FFF) or (0x3400 <= code <= 0x4DBF):
        return "HAN"

    try:
        name = unicodedata.name(char, "").upper()
        if "CYRILLIC" in name:
            return "CYRILLIC"
        if "GREEK" in name:
            return "GREEK"
        if "LATIN" in name:
            return "LATIN"
        if "ARABIC" in name:
            return "ARABIC"
    except (ValueError, KeyError):
        return "OTHER"

    return "OTHER"


class DomainIntelligenceEngine:
    """
    Forensic analyzer for domain names and hostnames.
    """

    def __init__(self, config: Optional[URLIntelligenceConfig] = None):
        self.config = config or URLIntelligenceConfig()
        # Initialize offline tldextract extractor (guaranteed 0 network requests)
        if tldextract is not None:
            self._tld_extractor = tldextract.TLDExtract(
                suffix_list_urls=(),
                cache_dir=None,
            )
        else:
            self._tld_extractor = None

    def analyze(self, raw_hostname: Optional[str]) -> DomainIntelligence:
        """
        Analyze a candidate hostname string.
        """
        if not raw_hostname:
            return DomainIntelligence(raw_hostname="", warnings=["Empty hostname"])

        warnings: List[str] = []
        host_to_analyze = raw_hostname.strip()
        has_trailing_dot = host_to_analyze.endswith(".")
        if has_trailing_dot:
            host_to_analyze = host_to_analyze[:-1]

        # 1. IP literal detection & classification
        is_ip_literal = False
        ip_version: Optional[int] = None
        ip_classification: Optional[str] = None

        # Clean IPv6 literal brackets
        ip_candidate = host_to_analyze
        if ip_candidate.startswith("[") and ip_candidate.endswith("]"):
            ip_candidate = ip_candidate[1:-1]

        ip_ver, ip_cls, _ = IPClassifier.classify(ip_candidate)
        if ip_ver is not None:
            is_ip_literal = True
            ip_version = ip_ver
            ip_classification = ip_cls

        if is_ip_literal:
            return DomainIntelligence(
                raw_hostname=raw_hostname,
                is_ip_literal=True,
                ip_version=ip_version,
                ip_classification=ip_classification,
                has_trailing_dot=has_trailing_dot,
            )

        # 2. Hostname length validation
        if len(host_to_analyze) > self.config.max_hostname_length:
            msg = (
                f"Hostname length ({len(host_to_analyze)}) exceeds "
                f"RFC 1035 limit ({self.config.max_hostname_length})"
            )
            warnings.append(msg)

        # 3. IDNA & Punycode analysis
        is_idn = any(ord(c) > 127 for c in host_to_analyze)
        is_punycode = "xn--" in host_to_analyze.lower()
        ascii_punycode: Optional[str] = None
        unicode_domain: Optional[str] = None

        if idna is not None:
            if is_idn:
                try:
                    ascii_punycode = idna.encode(host_to_analyze).decode("ascii")
                    unicode_domain = host_to_analyze
                except Exception as exc:
                    warnings.append(f"IDNA encode error: {exc}")
            elif is_punycode:
                try:
                    unicode_domain = idna.decode(host_to_analyze)
                    ascii_punycode = host_to_analyze
                except Exception as exc:
                    warnings.append(f"IDNA decode error: {exc}")
            else:
                ascii_punycode = host_to_analyze
                unicode_domain = host_to_analyze
        else:
            ascii_punycode = host_to_analyze
            unicode_domain = host_to_analyze

        # 4. Mixed script and confusable homoglyph analysis
        domain_for_chars = unicode_domain or host_to_analyze
        scripts_detected: Set[str] = set()
        confusable_details: List[Dict[str, str]] = []

        for char in domain_for_chars:
            script = get_character_script(char)
            if script != "COMMON":
                scripts_detected.add(script)

            if char in HOMOGLYPH_MAP:
                confusable_details.append(
                    {
                        "char": char,
                        "code_point": f"U+{ord(char):04X}",
                        "confusable_with": HOMOGLYPH_MAP[char],
                        "script": script,
                    }
                )

        # A mixed-script domain contains letters from more than one script family
        is_mixed_script = len(scripts_detected) > 1
        has_confusables = len(confusable_details) > 0

        # 5. Label structure analysis
        labels = host_to_analyze.split(".")
        label_count = len(labels)
        has_excessive_subdomains = label_count > self.config.max_subdomain_labels
        has_unusual_labels = False

        for lbl in labels:
            if len(lbl) > self.config.max_label_length:
                has_unusual_labels = True
                warnings.append(
                    f"Label '{lbl[:20]}...' exceeds {self.config.max_label_length} characters"
                )
            if lbl.startswith("-") or lbl.endswith("-"):
                has_unusual_labels = True
                warnings.append(f"Label '{lbl}' starts or ends with hyphen")
            if "--" in lbl and not lbl.startswith("xn--"):
                has_unusual_labels = True
                warnings.append(f"Label '{lbl}' contains consecutive hyphens")

        # 6. Registrable domain extraction via offline tldextract snapshot or RFC reserved TLDs
        subdomain: Optional[str] = None
        domain: Optional[str] = None
        suffix: Optional[str] = None
        registrable_domain: Optional[str] = None
        is_suspicious_tld = False
        is_special_use_tld = False
        special_use_designation: Optional[str] = None

        if labels and labels[-1].lower() in RESERVED_TEST_TLDS:
            suffix = labels[-1].lower()
            domain = labels[-2] if len(labels) >= 2 else labels[0]
            subdomain = ".".join(labels[:-2]) if len(labels) > 2 else None
            registrable_domain = f"{domain}.{suffix}"
            is_special_use_tld = True
            special_use_designation = f"RFC 2606 special-use test TLD (.{suffix})"
        elif self._tld_extractor:
            try:
                ext = self._tld_extractor(host_to_analyze)
                subdomain = ext.subdomain or None
                domain = ext.domain or None
                suffix = ext.suffix or None
                if domain and suffix:
                    registrable_domain = f"{domain}.{suffix}"
                elif domain:
                    registrable_domain = domain
            except Exception as exc:
                warnings.append(f"TLD extraction error: {exc}")

        # Check suspicious TLDs
        if suffix:
            dot_suffix = f".{suffix.lower()}"
            if any(dot_suffix.endswith(st.lower()) for st in self.config.suspicious_tlds):
                is_suspicious_tld = True

        return DomainIntelligence(
            raw_hostname=raw_hostname,
            is_ip_literal=False,
            is_idn=is_idn,
            is_punycode=is_punycode,
            ascii_punycode=ascii_punycode,
            unicode_domain=unicode_domain,
            is_mixed_script=is_mixed_script,
            scripts_detected=sorted(list(scripts_detected)),
            has_confusables=has_confusables,
            confusable_details=confusable_details,
            subdomain=subdomain,
            domain=domain,
            suffix=suffix,
            registrable_domain=registrable_domain,
            label_count=label_count,
            has_excessive_subdomains=has_excessive_subdomains,
            has_unusual_labels=has_unusual_labels,
            has_trailing_dot=has_trailing_dot,
            is_suspicious_tld=is_suspicious_tld,
            is_special_use_tld=is_special_use_tld,
            special_use_designation=special_use_designation,
            warnings=warnings,
        )
