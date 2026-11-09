"""
IntelGraph Portfolio Interoperability Export (Milestone M4).

Exports normalized email-derived indicators (domains, IPs, URLs, hashes)
in machine-readable JSON format for ingestion into IntelGraph IOC graph repository.
"""

from typing import Any, Dict, List


def export_intelgraph_indicators(report: Any) -> Dict[str, Any]:
    """
    Extract and normalize email-derived indicators from an InvestigationReport or dictionary.

    Returns machine-readable JSON matching the IntelGraph portfolio contract.
    """
    if hasattr(report, "to_dict"):
        data: Dict[str, Any] = report.to_dict()
    elif isinstance(report, dict):
        data = report
    else:
        raise TypeError(f"Expected InvestigationReport or dict, got {type(report).__name__}")

    case_id = data.get("case_id", "UNKNOWN_CASE")
    target_sha256 = data.get("target_sha256", "")
    timestamp = data.get("timestamp", "")

    observables: List[Dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    def add_obs(obs_type: str, value: str, context: str, **extra: Any) -> None:
        if not value or value in ("None", "-", "localhost", "127.0.0.1", "::1"):
            return
        clean_val = value.strip().rstrip(">").lstrip("<")
        key = (obs_type, clean_val.lower())
        if key in seen_keys:
            if extra:
                for existing in observables:
                    if (
                        existing["type"] == obs_type
                        and existing["value"].lower() == clean_val.lower()
                    ):
                        existing.update(extra)
            return
        seen_keys.add(key)
        item: Dict[str, Any] = {
            "type": obs_type,
            "value": clean_val,
            "context": context,
        }
        item.update(extra)
        observables.append(item)

    # 1. Connecting client IP & Hop IPs
    auth = data.get("authentication", {})
    spf = auth.get("spf", {}) if isinstance(auth, dict) else {}
    client_ip = spf.get("client_ip")
    if client_ip:
        add_obs("ipv4", client_ip, "connecting_gateway_ip", classification="evaluated_sender")

    hdr_forensics = data.get("header_forensics", {})
    if isinstance(hdr_forensics, dict):
        route = hdr_forensics.get("route_analysis", {})
        hops = route.get("hops_chronological") or route.get("hops_physical") or []
        for h in hops:
            peer_ip = h.get("from_tcp_peer_ip")
            claimed_ip = h.get("from_claimed_ip")
            h_idx = h.get("hop_index_physical")
            if peer_ip:
                add_obs("ipv4", peer_ip, "transit_relay_peer_ip", hop_index=h_idx)
            if claimed_ip and claimed_ip != peer_ip:
                add_obs("ipv4", claimed_ip, "transit_claimed_ip", hop_index=h_idx)

    # 2. Sender and Authentication Domains
    if spf.get("relevant_domain"):
        add_obs("domain", spf["relevant_domain"], "spf_evaluated_domain")

    dmarc = auth.get("dmarc", {}) if isinstance(auth, dict) else {}
    if dmarc.get("from_domain"):
        add_obs("domain", dmarc["from_domain"], "rfc5322_author_domain")

    dkim_list = auth.get("dkim_signatures", []) if isinstance(auth, dict) else []
    for sig in dkim_list:
        d_dom = sig.get("relevant_domain") or sig.get("domain")
        if d_dom:
            add_obs("domain", d_dom, "dkim_signing_domain", selector=sig.get("selector"))

    # 3. URL and Domain Intelligence
    url_data = data.get("url_analysis", {})
    if isinstance(url_data, dict):
        urls = url_data.get("extracted_urls", [])
        for u in urls:
            raw_url = u.get("raw_url")
            norm_url = u.get("normalized_url") or raw_url
            if norm_url:
                add_obs(
                    "url",
                    norm_url,
                    "extracted_email_url",
                    source_location=u.get("source_location"),
                    anchor_text=u.get("anchor_text"),
                )

        # Map lookalike matches by domain
        lk_map = {}
        for lk in url_data.get("lookalike_matches", []):
            t_dom = (lk.get("target_domain") or "").lower()
            if t_dom:
                lk_map[t_dom] = lk

        domains = url_data.get("domains_analyzed", [])
        for d in domains:
            d_val = d.get("raw_hostname") or d.get("registrable_domain") or d.get("domain")
            if d_val:
                lk_info = lk_map.get(d_val.lower())
                is_lk = lk_info is not None
                extra_args: Dict[str, Any] = {"is_lookalike": is_lk}
                if is_lk and lk_info:
                    extra_args["matched_brand"] = lk_info.get("matched_brand")
                    extra_args["match_type"] = lk_info.get("match_type")
                add_obs("domain", d_val, "extracted_url_domain", **extra_args)

    # 4. Attachment Hashes
    att_data = data.get("attachment_inspection", {})
    if isinstance(att_data, dict):
        atts = att_data.get("inspected_attachments", [])
        for a in atts:
            sha = a.get("sha256")
            fn = a.get("sanitized_filename")
            if sha:
                add_obs(
                    "sha256",
                    sha,
                    "email_attachment_digest",
                    filename=fn,
                    declared_mime=a.get("declared_mime_type"),
                    detected_mime=a.get("detected_file_type"),
                )

    # 5. Message Observables
    msg_id = data.get("message_id")
    if msg_id:
        add_obs("message_id", msg_id, "rfc5322_message_id")

    return {
        "export_source": "PhishLens",
        "case_id": case_id,
        "target_sha256": target_sha256,
        "timestamp": timestamp,
        "date": data.get("date"),
        "message_id": data.get("message_id"),
        "raw_size_bytes": data.get("raw_size_bytes"),
        "source_type": data.get("source_type", "pasted_rfc5322"),
        "total_observables": len(observables),
        "observables": observables,
    }
