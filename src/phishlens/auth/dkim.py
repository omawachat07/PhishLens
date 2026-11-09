"""
RFC 6376 DomainKeys Identified Mail (DKIM) verification engine.

Verifies DKIM signatures against unmodified message bytes using controlled DNS resolution.
Supports multiple signatures, tag extraction, body hash verification, and detailed diagnostics.
"""

import re
from datetime import datetime
from typing import List, Optional

try:
    import dkim  # type: ignore[import-untyped]
except ImportError:
    dkim = None  # type: ignore

from phishlens.auth.dns_resolver import BaseDNSResolver
from phishlens.core.models import (
    AuthenticationEvidence,
    DKIMResult,
    HeaderCollection,
    is_reserved_test_domain,
)


class DKIMVerifier:
    """
    Forensic RFC 6376 DKIM signature verifier.

    Guarantees:
    - Verifies against original, unmodified raw message bytes.
    - Supports multiple DKIM-Signature headers.
    - Routes all public key lookups through controlled BaseDNSResolver.
    - Distinguishes cryptographic signature validity from organizational safety.
    """

    def __init__(self, resolver: BaseDNSResolver, offline_mode: bool = False):
        self.resolver = resolver
        self.offline_mode = offline_mode

    def verify(
        self,
        raw_bytes: bytes,
        headers: Optional[HeaderCollection] = None,
        offline_mode: Optional[bool] = None,
    ) -> List[DKIMResult]:
        """
        Verify all DKIM signatures present in the raw message bytes.

        Args:
            raw_bytes: Unmodified RFC 5322 message bytes.
            headers: Parsed headers (optional, for signature enumeration).
            offline_mode: Optional override for strict offline mode.
        """
        results: List[DKIMResult] = []
        is_offline = self.offline_mode if offline_mode is None else offline_mode

        if dkim is None:
            results.append(
                DKIMResult(
                    status="temperror",
                    error_or_limitation="dkimpy library is not available in environment",
                    verification_type="unavailable",
                )
            )
            return results

        # Find DKIM-Signature headers
        raw_dkim_headers: List[str] = []
        if headers is not None:
            raw_dkim_headers = headers.get_raw_values("DKIM-Signature")
        else:
            # Fallback regex scan in header block
            header_block = raw_bytes.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
            header_text = header_block.decode("utf-8", errors="surrogateescape")
            raw_dkim_headers = re.findall(
                r"^DKIM-Signature:.*?(?=\r?\n[^\t ]|\Z)",
                header_text,
                re.MULTILINE | re.DOTALL | re.IGNORECASE,
            )

        if not raw_dkim_headers:
            results.append(
                DKIMResult(
                    status="none",
                    error_or_limitation="No DKIM-Signature headers found in message",
                    verification_type="not_present",
                )
            )
            return results

        # Create DNS callback for dkimpy
        def dns_callback(name, **kwargs):
            if isinstance(name, bytes):
                qname = name.decode("utf-8", errors="replace")
            else:
                qname = str(name)
            recs, obs = self.resolver.resolve_txt(qname)
            if obs.status == "TIMEOUT":
                raise dkim.DnsTimeoutError(f"DNS timeout querying {qname}")
            if not recs:
                return None
            # Return first record as bytes
            return recs[0].encode("utf-8")

        # Parse DKIM object
        try:
            d = dkim.DKIM(raw_bytes)
        except Exception as exc:
            for raw_hdr in raw_dkim_headers:
                results.append(
                    DKIMResult(
                        status="permerror",
                        raw_signature_header=raw_hdr,
                        error_or_limitation=f"Failed to parse message into DKIM verifier: {exc}",
                        verification_type="independently_verified",
                    )
                )
            return results

        # Verify each signature index
        for idx, raw_hdr in enumerate(raw_dkim_headers):
            res = self._verify_single_signature(
                d, idx, raw_hdr, dns_callback, is_offline=is_offline
            )
            results.append(res)

        return results

    def _verify_single_signature(
        self,
        dkim_obj: "dkim.DKIM",
        sig_index: int,
        raw_header: str,
        dns_callback,
        is_offline: bool = False,
    ) -> DKIMResult:
        """Verify an individual signature and extract tag metadata."""
        tags = self._parse_dkim_tags(raw_header)
        domain = tags.get("d")
        selector = tags.get("s")
        algo = tags.get("a")
        canon = tags.get("c")
        body_hash = tags.get("bh")
        h_tags = [h.strip() for h in tags.get("h", "").split(":") if h.strip()]

        evidence: List[AuthenticationEvidence] = [
            AuthenticationEvidence("d", domain or "N/A"),
            AuthenticationEvidence("s", selector or "N/A"),
            AuthenticationEvidence("a", algo or "N/A"),
            AuthenticationEvidence("bh", body_hash or "N/A"),
        ]

        t_val = tags.get("t")
        x_val = tags.get("x")
        if t_val:
            evidence.append(AuthenticationEvidence("t", t_val))
        if x_val:
            evidence.append(AuthenticationEvidence("x", x_val))
            if x_val.isdigit():
                import time

                if int(time.time()) > int(x_val):
                    evidence.append(
                        AuthenticationEvidence(
                            "expiration_status",
                            (
                                f"Signature expiration timestamp (x={x_val}) has elapsed at "
                                "analysis time. Signatures expire post-delivery; historical "
                                "validity depends on receipt records or ARC."
                            ),
                        )
                    )

        if not domain or not selector:
            return DKIMResult(
                status="permerror",
                evidence=evidence,
                relevant_domain=domain,
                selector=selector,
                algorithm=algo,
                canonicalization=canon,
                signed_headers=h_tags,
                body_hash=body_hash,
                raw_signature_header=raw_header,
                error_or_limitation="DKIM-Signature missing mandatory 'd' or 's' tag",
                verification_type="independently_verified",
            )

        key_dns_name = f"{selector}._domainkey.{domain}"
        evidence.append(AuthenticationEvidence("public_key_dns", key_dns_name))

        has_mock_record = (
            hasattr(self.resolver, "records_map")
            and (key_dns_name.lower().rstrip("."), "TXT") in self.resolver.records_map
        )
        if is_reserved_test_domain(domain) and not has_mock_record:
            return DKIMResult(
                status="unavailable",
                evidence=evidence,
                relevant_domain=domain,
                selector=selector,
                algorithm=algo,
                canonicalization=canon,
                signed_headers=h_tags,
                body_hash=body_hash,
                public_key_record=None,
                raw_signature_header=raw_header,
                error_or_limitation=(
                    f"Domain '{domain}' is an RFC 2606/6761 reserved test domain; "
                    "independent DKIM public key lookup is not applicable."
                ),
                verification_type="reserved_test_domain",
            )

        if is_offline and not has_mock_record:
            return DKIMResult(
                status="unavailable",
                evidence=evidence,
                relevant_domain=domain,
                selector=selector,
                algorithm=algo,
                canonicalization=canon,
                signed_headers=h_tags,
                body_hash=body_hash,
                public_key_record=None,
                raw_signature_header=raw_header,
                error_or_limitation=(
                    f"Domain '{domain}' public key lookup not performed; strict offline mode "
                    "prohibits outbound DNS resolution."
                ),
                verification_type="offline_skipped",
            )

        # Check if DNS resolver finds key record first for evidence
        key_recs, obs = self.resolver.resolve_txt(key_dns_name)
        pk_record = key_recs[0] if key_recs else None

        if obs.status == "TIMEOUT":
            return DKIMResult(
                status="temperror",
                evidence=evidence,
                relevant_domain=domain,
                selector=selector,
                algorithm=algo,
                canonicalization=canon,
                signed_headers=h_tags,
                body_hash=body_hash,
                public_key_record=None,
                raw_signature_header=raw_header,
                error_or_limitation=(
                    f"DNS query timed out fetching public key from '{key_dns_name}'"
                ),
                verification_type="independently_verified",
            )

        if not pk_record:
            return DKIMResult(
                status="permerror",
                evidence=evidence,
                relevant_domain=domain,
                selector=selector,
                algorithm=algo,
                canonicalization=canon,
                signed_headers=h_tags,
                body_hash=body_hash,
                public_key_record=None,
                raw_signature_header=raw_header,
                error_or_limitation=f"DKIM public key not found at '{key_dns_name}' ({obs.status})",
                verification_type="independently_verified",
            )

        # Execute cryptographic verification via dkimpy
        try:
            is_valid = dkim_obj.verify(sig_index, dnsfunc=dns_callback)
            status = "pass" if is_valid else "fail"
            err = None if is_valid else "Cryptographic signature or body hash did not verify"
            sig_valid = is_valid
            bh_valid = is_valid
        except dkim.DnsTimeoutError as exc:
            status = "temperror"
            err = f"DNS lookup timed out: {exc}"
            sig_valid = False
            bh_valid = None
        except dkim.ValidationError as exc:
            err_str = str(exc).lower()
            if (
                "body hash mismatch" in err_str
                or "bad sig" in err_str
                or "signature mismatch" in err_str
            ):
                status = "fail"
                err = f"DKIM verification failed: {exc}"
                sig_valid = False
                bh_valid = False
            else:
                status = "permerror"
                err = f"Signature or key validation error: {exc}"
                sig_valid = False
                bh_valid = False
        except (dkim.KeyFormatError, dkim.UnparsableKeyError) as exc:
            status = "permerror"
            err = f"Public key format error: {exc}"
            sig_valid = False
            bh_valid = False
        except Exception as exc:
            status = "fail"
            err = f"DKIM verification exception: {exc}"
            sig_valid = False
            bh_valid = False

        return DKIMResult(
            status=status,
            evidence=evidence,
            relevant_domain=domain,
            selector=selector,
            algorithm=algo,
            canonicalization=canon,
            signed_headers=h_tags,
            body_hash=body_hash,
            body_hash_valid=bh_valid,
            signature_valid=sig_valid,
            public_key_record=pk_record,
            raw_signature_header=raw_header,
            error_or_limitation=err,
            verification_type="independently_verified",
            timestamp=datetime.now(),
        )

    def _parse_dkim_tags(self, raw_header: str) -> dict:
        """Parse key=value tags from raw DKIM-Signature header string."""
        tags = {}
        # Strip header prefix
        body = raw_header
        if body.lower().startswith("dkim-signature:"):
            body = body[15:]

        # Split on semicolon
        parts = [p.strip() for p in body.split(";") if p.strip()]
        for p in parts:
            if "=" in p:
                k, v = p.split("=", 1)
                tags[k.strip().lower()] = v.strip()
        return tags
