"""
File Hash Lookup & Cryptographic Analysis View.

Safe static inspection of file hashes and local byte signatures.
Operates strictly in-memory: files are hashed locally in the browser/runtime
and are NEVER transmitted across the network.
"""

import hashlib
import html
import re
from typing import Any, Dict, Optional

import streamlit as st

from phishlens.core.orchestrator import PhishLensEngine
from phishlens.detectors.attachment_sniffing import (
    check_double_extension,
    check_rtlo_spoofing,
    sniff_file_type,
)
from phishlens.enrichment.models import ConsentRecord, ReputationQueryType
from phishlens.ui.components import render_metric_card, render_severity_pill, render_top_bar


def _is_valid_hash(h: str) -> Optional[str]:
    """Validate and return hash algorithm if valid, else None."""
    clean = h.strip().lower()
    if re.fullmatch(r"[a-f0-9]{64}", clean):
        return "SHA-256"
    if re.fullmatch(r"[a-f0-9]{40}", clean):
        return "SHA-1"
    if re.fullmatch(r"[a-f0-9]{32}", clean):
        return "MD5"
    return None


def render_hash_lookup(engine: PhishLensEngine) -> None:
    """Render the File Hash Lookup workbench."""
    render_top_bar("File Hash Lookup")

    st.title("File Hash Lookup & Analysis")
    st.caption(
        "Cryptographic digest verification and static file signature inspection. "
        "Files are processed locally in memory; file bytes are never uploaded externally."
    )

    st.markdown(
        """
        <div class="workbench-card" style="padding: 14px 18px; margin-bottom: 20px;">
            <div style="color: #176B67; font-weight: 600; font-size: 0.9rem; margin-bottom: 4px;">
                Privacy-Guaranteed Static Hashing
            </div>
            <div style="color: #657481; font-size: 0.8rem; line-height: 1.45;">
                Compute cryptographic hashes (MD5, SHA-1, SHA-256) locally without remote execution or network leaks.
                Optionally query external threat intelligence providers using only the cryptographic digest.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_input, tab_upload = st.tabs(["Enter Hash String", "Hash a Local File (In-Memory)"])

    hash_to_analyze: Optional[str] = None
    file_metadata: Optional[Dict[str, Any]] = None

    with tab_input:
        col_text, col_samples = st.columns([3, 1])
        with col_samples:
            st.markdown("#### Sample Hashes")
            if st.button("Sample 1: EICAR Standard Test Hash", use_container_width=True):
                # EICAR SHA-256
                st.session_state["hash_input_val"] = (
                    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
                )
            if st.button("Sample 2: Emotet Trojan Loader", use_container_width=True):
                # Emotet sample SHA-256
                st.session_state["hash_input_val"] = (
                    "4c740a6e0df39a3f2fa7a7b827df6186bfae8b15d9cf9e5f6dc1553c39d01f56"
                )
            if st.button("Sample 3: Clean Document Digest", use_container_width=True):
                # Benign PDF SHA-256
                st.session_state["hash_input_val"] = (
                    "5fd71643f2fcb23e883618a895d8ab8507a5284a5c393bc35140ff926f921121"
                )

        with col_text:
            entered_hash = st.text_input(
                "Enter SHA-256, SHA-1, or MD5 hash:",
                value=st.session_state.get("hash_input_val", ""),
                placeholder="e.g. 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            )
            if entered_hash.strip():
                hash_to_analyze = entered_hash.strip().lower()

    with tab_upload:
        st.markdown(
            "Upload any file to calculate its cryptographic signatures in memory. "
            "**No file bytes leave your browser/computer.**"
        )
        uploaded = st.file_uploader(
            "Choose a file to hash locally:",
            type=None,
            help="Files are processed purely in memory and never written to disk or sent across the network.",
        )
        if uploaded is not None:
            raw_bytes = uploaded.read()
            md5_val = hashlib.md5(raw_bytes, usedforsecurity=False).hexdigest()
            sha1_val = hashlib.sha1(raw_bytes, usedforsecurity=False).hexdigest()
            sha256_val = hashlib.sha256(raw_bytes).hexdigest()

            # Static signature inspection
            sniffed_type, _, _ = sniff_file_type(raw_bytes, uploaded.name)
            has_double_ext, clean_name = check_double_extension(uploaded.name)
            has_rtlo = check_rtlo_spoofing(uploaded.name)

            file_metadata = {
                "filename": uploaded.name,
                "size_bytes": len(raw_bytes),
                "md5": md5_val,
                "sha1": sha1_val,
                "sha256": sha256_val,
                "sniffed_type": sniffed_type,
                "double_extension": has_double_ext,
                "rtlo_spoofing": has_rtlo,
            }
            hash_to_analyze = sha256_val

            st.success(f"Calculated hashes for '{uploaded.name}' ({len(raw_bytes):,} bytes).")

    # Display local file inspection results if available
    if file_metadata:
        st.markdown("---")
        st.subheader("Local File Inspection (Passive In-Memory)")
        c_m1, c_m2, c_m3 = st.columns(3)
        with c_m1:
            render_metric_card("File Name", file_metadata["filename"][:25])
        with c_m2:
            render_metric_card("File Size", f"{file_metadata['size_bytes']:,} bytes")
        with c_m3:
            render_metric_card("Detected File Type", file_metadata["sniffed_type"])

        st.markdown("##### Cryptographic Hashes")
        st.code(
            f"MD5:    {file_metadata['md5']}\nSHA-1:  {file_metadata['sha1']}\nSHA-256:{file_metadata['sha256']}"
        )

        # Danger flags
        if file_metadata.get("double_extension"):
            st.error("Dangerous double extension detected (e.g. invoice.pdf.exe).")
        if file_metadata.get("rtlo_spoofing"):
            st.error("Right-to-Left Override (RTLO) Unicode obfuscation detected.")

    st.markdown("---")
    st.subheader("Threat Intelligence Lookup (Optional)")

    col_opt1, col_opt2 = st.columns(2)
    with col_opt1:
        consent_opt = st.checkbox(
            "Query Threat Intelligence for Hash",
            value=False,
            help="Strictly queries the cryptographic hash digest only. File bytes and names are never sent.",
        )
    with col_opt2:
        analyst_label = st.text_input(
            "Reference Identifier (Optional):", value="", placeholder="case-reference"
        )

    if st.button("Analyze Hash", type="primary", use_container_width=True):
        if not hash_to_analyze:
            st.warning("Please enter a hash or upload a file to analyze.")
            return

        algo = _is_valid_hash(hash_to_analyze)
        if not algo:
            st.error(
                f"Invalid hash format '{hash_to_analyze}'. Must be valid 32-char MD5, "
                "40-char SHA-1, or 64-char SHA-256 hexadecimal string."
            )
            return

        st.markdown(f"#### Hash Analysis: `{hash_to_analyze}`")
        st.write(f"**Identified Algorithm:** `{algo}` ({len(hash_to_analyze) * 4} bits)")

        if consent_opt:
            with st.spinner("Querying threat intelligence provider with cryptographic hash..."):
                consent = ConsentRecord(
                    granted=True,
                    analyst_id=analyst_label or "anonymous-analyst",
                    allowed_providers=["VirusTotal"],
                    allowed_query_types=[ReputationQueryType.HASH],
                )
                report = engine.enrichment_service.enrich(
                    consent=consent,
                    file_hashes=[hash_to_analyze],
                )

                st.markdown("##### Threat Intelligence Results")
                if report.findings:
                    for f in report.findings:
                        st.markdown(
                            f"- {render_severity_pill(f.severity)} **{html.escape(f.title)}**: {html.escape(f.explanation)}",
                            unsafe_allow_html=True,
                        )
                else:
                    st.info(
                        f"No malicious threat records returned for hash `{hash_to_analyze}` by configured providers."
                    )
        else:
            st.info(
                "**Local Containment Active**: External reputation lookups skipped. "
                "Enable 'Query Threat Intelligence for Hash' to check public threat intelligence feeds."
            )
