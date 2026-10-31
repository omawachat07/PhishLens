r"""
RFC 8617 Authenticated Received Chain (ARC) verification subsystem.

Inspects ARC-Seal, ARC-Message-Signature, and ARC-Authentication-Results headers,
validating contiguous instance numbering ($i=1, 2, \dots$), chain completeness,
and cryptographic seal validation.
"""

import re
from typing import Dict, List, Optional, Set

try:
    import dkim  # type: ignore[import-untyped]
except ImportError:
    dkim = None  # type: ignore

from phishlens.auth.dns_resolver import BaseDNSResolver
from phishlens.core.models import ARCResult, AuthenticationEvidence, HeaderCollection


class ARCAnalyzer:
    """
    Forensic RFC 8617 ARC chain analyzer.

    Guarantees:
    - Never declares an ARC chain valid merely because ARC headers are present.
    - Validates contiguous instance numbering and presence of all three required header types.
    - Executes cryptographic verification via dkimpy when complete chains exist.
    - Explicitly reports limitations when chain elements are broken or unparseable.
    """

    def __init__(self, resolver: BaseDNSResolver):
        self.resolver = resolver

    def analyze(self, raw_bytes: bytes, headers: Optional[HeaderCollection] = None) -> ARCResult:
        """
        Analyze ARC chain on raw email bytes and parsed headers.
        """
        evidence: List[AuthenticationEvidence] = []

        # 1. Collect ARC headers
        seals: List[str] = []
        msg_sigs: List[str] = []
        auth_res: List[str] = []

        if headers is not None:
            seals = headers.get_raw_values("ARC-Seal")
            msg_sigs = headers.get_raw_values("ARC-Message-Signature")
            auth_res = headers.get_raw_values("ARC-Authentication-Results")
        else:
            header_block = raw_bytes.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
            header_text = header_block.decode("utf-8", errors="surrogateescape")
            seals = re.findall(r"^ARC-Seal:.*?(?=\r?\n[^\t ]|\Z)", header_text, re.M | re.S | re.I)
            msg_sigs = re.findall(
                r"^ARC-Message-Signature:.*?(?=\r?\n[^\t ]|\Z)", header_text, re.M | re.S | re.I
            )
            auth_res = re.findall(
                r"^ARC-Authentication-Results:.*?(?=\r?\n[^\t ]|\Z)",
                header_text,
                re.M | re.S | re.I,
            )

        total_arc_headers = len(seals) + len(msg_sigs) + len(auth_res)
        if total_arc_headers == 0:
            return ARCResult(
                status="none",
                error_or_limitation="No ARC headers present in email",
                verification_type="independently_verified",
            )

        # 2. Extract instance numbers
        seal_instances = self._extract_instances(seals)
        sig_instances = self._extract_instances(msg_sigs)
        aar_instances = self._extract_instances(auth_res)

        all_instance_nums: Set[int] = (
            set(seal_instances.keys()) | set(sig_instances.keys()) | set(aar_instances.keys())
        )
        sorted_instances = sorted(all_instance_nums)
        chain_length = len(sorted_instances)

        evidence.append(AuthenticationEvidence("arc_chain_length", str(chain_length)))
        evidence.append(AuthenticationEvidence("instances_found", str(sorted_instances)))

        # 3. Check for contiguous instance numbering 1 .. N
        expected_instances = list(range(1, chain_length + 1))
        is_contiguous = sorted_instances == expected_instances

        if not is_contiguous:
            return ARCResult(
                status="invalid_chain",
                evidence=evidence,
                chain_length=chain_length,
                instances_found=sorted_instances,
                is_chain_complete=False,
                error_or_limitation=(
                    f"Malformed ARC instance numbering: found {sorted_instances}, "
                    f"expected contiguous sequence {expected_instances}"
                ),
                verification_type="independently_verified",
            )

        # 4. Check completeness: each instance i must have Seal, Message-Signature, and AAR
        is_complete = True
        incomplete_details: List[str] = []
        for i in sorted_instances:
            missing = []
            if i not in seal_instances:
                missing.append("ARC-Seal")
            if i not in sig_instances:
                missing.append("ARC-Message-Signature")
            if i not in aar_instances:
                missing.append("ARC-Authentication-Results")
            if missing:
                is_complete = False
                incomplete_details.append(f"Instance i={i} missing: {', '.join(missing)}")

        if not is_complete:
            return ARCResult(
                status="invalid_chain",
                evidence=evidence,
                chain_length=chain_length,
                instances_found=sorted_instances,
                is_chain_complete=False,
                error_or_limitation=(
                    "Incomplete ARC instance triplet: " + "; ".join(incomplete_details)
                ),
                verification_type="independently_verified",
            )

        # 5. Check cv tag validity on ARC-Seal
        # Instance 1 must have cv=none
        # Instance >1 must have cv=pass
        for i in sorted_instances:
            seal_raw = seal_instances[i]
            cv_match = re.search(r"\bcv\s*=\s*([a-zA-Z0-9_-]+)", seal_raw, re.IGNORECASE)
            cv_val = cv_match.group(1).lower() if cv_match else None
            if i == 1 and cv_val != "none":
                return ARCResult(
                    status="invalid_chain",
                    evidence=evidence,
                    chain_length=chain_length,
                    instances_found=sorted_instances,
                    is_chain_complete=True,
                    error_or_limitation=(
                        f"ARC instance i=1 has invalid cv='{cv_val}' (must be cv=none)"
                    ),
                    verification_type="independently_verified",
                )
            if i > 1 and cv_val != "pass":
                return ARCResult(
                    status="invalid_chain",
                    evidence=evidence,
                    chain_length=chain_length,
                    instances_found=sorted_instances,
                    is_chain_complete=True,
                    error_or_limitation=(
                        f"ARC instance i={i} has invalid cv='{cv_val}' "
                        "(upstream forwarder reported broken chain)"
                    ),
                    verification_type="independently_verified",
                )

        # 6. Cryptographic verification via dkimpy
        if dkim is None:
            return ARCResult(
                status="unverifiable",
                evidence=evidence,
                chain_length=chain_length,
                instances_found=sorted_instances,
                is_chain_complete=True,
                error_or_limitation=(
                    "dkimpy library not installed; cryptographic validation unavailable"
                ),
                verification_type="independently_verified",
            )

        dns_timeouts: List[str] = []

        def dns_callback(name, **kwargs):
            qname = name.decode("utf-8", errors="replace") if isinstance(name, bytes) else str(name)
            recs, obs = self.resolver.resolve_txt(qname)
            if obs.status == "TIMEOUT":
                dns_timeouts.append(qname)
                raise dkim.DnsTimeoutError(f"DNS timeout querying {qname}")
            return recs[0].encode("utf-8") if recs else None

        try:
            cv_res, result_dicts, reason = dkim.arc_verify(raw_bytes, dnsfunc=dns_callback)

            if dns_timeouts:
                status = "temperror"
                err = f"DNS query timed out resolving ARC key for '{dns_timeouts[0]}'"
            elif cv_res in (dkim.CV_Pass, b"pass", "pass"):
                status = "pass"
                err = None
            elif cv_res in (dkim.CV_Fail, b"fail", "fail"):
                status = "fail"
                err = f"Cryptographic seal or message signature verification failed: {reason}"
            else:
                status = "unverifiable"
                err = f"ARC verification produced {cv_res}: {reason}"

            return ARCResult(
                status=status,
                evidence=evidence,
                chain_length=chain_length,
                instances_found=sorted_instances,
                is_chain_complete=True,
                error_or_limitation=err,
                verification_type="independently_verified",
                details={"reason": reason, "raw_cv": str(cv_res), "results": result_dicts},
            )
        except dkim.DnsTimeoutError as exc:
            return ARCResult(
                status="temperror",
                evidence=evidence,
                chain_length=chain_length,
                instances_found=sorted_instances,
                is_chain_complete=True,
                error_or_limitation=f"DNS query timed out resolving ARC key: {exc}",
                verification_type="independently_verified",
            )
        except Exception as exc:
            return ARCResult(
                status="unverifiable",
                evidence=evidence,
                chain_length=chain_length,
                instances_found=sorted_instances,
                is_chain_complete=True,
                error_or_limitation=f"ARC verification exception: {exc}",
                verification_type="independently_verified",
            )

    def _extract_instances(self, header_list: List[str]) -> Dict[int, str]:
        """Extract mapping of instance integer i -> raw header string."""
        mapping = {}
        for h in header_list:
            m = re.search(r"\bi\s*=\s*(\d+)", h, re.IGNORECASE)
            if m:
                mapping[int(m.group(1))] = h
        return mapping
