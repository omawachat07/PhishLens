"""
Unit tests for Received-header parsing, IP address classification, and routing reconstruction.
"""

import pathlib

from phishlens.parsers.hops import IPClassifier, ReceivedHeaderParser, RouteReconstructor


def test_ip_classifier_classifications():
    """Verify IPClassifier categorizes IPv4/IPv6 across standard boundaries."""
    # IPv4 public (example.com global unicast)
    v, cls, err = IPClassifier.classify("93.184.216.34")
    assert v == 4 and cls == "public" and err is None

    # IPv4 private (RFC 1918)
    v, cls, err = IPClassifier.classify("10.0.0.1")
    assert v == 4 and cls == "private" and err is None
    v, cls, err = IPClassifier.classify("192.168.1.100")
    assert v == 4 and cls == "private" and err is None
    v, cls, err = IPClassifier.classify("172.16.5.20")
    assert v == 4 and cls == "private" and err is None

    # IPv4 loopback
    v, cls, err = IPClassifier.classify("127.0.0.1")
    assert v == 4 and cls == "loopback" and err is None

    # IPv4 link-local
    v, cls, err = IPClassifier.classify("169.254.1.5")
    assert v == 4 and cls == "link-local" and err is None

    # IPv4 reserved (RFC 5737 documentation net)
    v, cls, err = IPClassifier.classify("198.51.100.1")
    assert v == 4 and cls == "reserved" and err is None

    # IPv6 public (example.com global unicast)
    v, cls, err = IPClassifier.classify("2606:2800:220:1:248:1893:25c8:1946")
    assert v == 6 and cls == "public" and err is None

    # IPv6 loopback
    v, cls, err = IPClassifier.classify("::1")
    assert v == 6 and cls == "loopback" and err is None

    # IPv6 link-local
    v, cls, err = IPClassifier.classify("fe80::1")
    assert v == 6 and cls == "link-local" and err is None

    # Unparseable invalid string
    v, cls, err = IPClassifier.classify("not-an-ip")
    assert v is None and cls == "unparseable" and err is not None


def test_received_header_parser_clauses():
    """Verify detailed extraction of from, by, with, id, for, and timestamp clauses."""
    parser = ReceivedHeaderParser()
    raw = (
        "from mail-out.example.com (mail-out.example.com [93.184.216.34]) "
        "by mx.receiver.example (Postfix) with ESMTPS id 4ABC1234 "
        "for <user@receiver.example>; Fri, 20 Nov 2026 12:00:00 +0000"
    )
    hop = parser.parse_header(raw, physical_index=0)

    assert hop.hop_index_physical == 0
    assert hop.from_host == "mail-out.example.com"
    assert hop.from_tcp_peer_ip == "93.184.216.34"
    assert hop.by_host == "mx.receiver.example"
    assert hop.with_protocol == "ESMTPS"
    assert hop.id_identifier == "4ABC1234"
    assert hop.for_recipient == "user@receiver.example"
    assert hop.timestamp_parsed is not None
    assert hop.timestamp_parsed.year == 2026
    assert len(hop.extracted_ips) >= 1
    assert hop.extracted_ips[0].ip == "93.184.216.34"
    assert hop.extracted_ips[0].classification == "public"


def test_multi_hop_route_chronological_reconstruction(fixtures_dir: pathlib.Path):
    """Verify multi-hop route reconstruction orders hops chronologically and computes delays."""
    from phishlens.parsers.email_parser import EmailParser

    sample = fixtures_dir / "route_multi_hop.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    reconstructor = RouteReconstructor()
    received_lines = parsed_email.headers.get_raw_values("Received")
    route = reconstructor.analyze_route(received_lines)

    assert route.total_hops == 4
    # Physical hops: index 0 is topmost (final internal filter)
    assert "internal-filter.example.com" in route.hops_physical[0].raw_header
    assert route.hops_physical[0].hop_index_physical == 0

    # Chronological hops: index 0 is earliest visible hop (client workstation)
    assert route.hops_chronological[0].hop_index_chronological == 0
    assert "client-workstation.partner.example.org" in route.hops_chronological[0].raw_header
    assert route.hops_chronological[-1].hop_index_chronological == 3

    # Apparent origin and gateway
    assert route.apparent_originating_hop is not None
    assert "client-workstation" in route.apparent_originating_hop.raw_header
    assert route.apparent_entry_gateway_hop is not None

    # Verify transit delays are positive
    for hop in route.hops_chronological[1:]:
        assert hop.delay_seconds is not None
        assert hop.delay_seconds >= 0.0

    # Verify both IPv4 and IPv6 were discovered
    ip_versions = {ip.version for ip in route.all_extracted_ips}
    assert 4 in ip_versions
    assert 6 in ip_versions

    # Verify private and public classifications
    ip_classes = {ip.classification for ip in route.all_extracted_ips}
    assert "private" in ip_classes
    assert "public" in ip_classes


def test_route_negative_timestamp_anomaly(fixtures_dir: pathlib.Path):
    """Verify that negative transit delays trigger timestamp anomaly flags."""
    from phishlens.parsers.email_parser import EmailParser

    sample = fixtures_dir / "route_timestamp_anomaly.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    reconstructor = RouteReconstructor()
    route = reconstructor.analyze_route(parsed_email.headers.get_raw_values("Received"))

    assert route.has_timestamp_anomalies
    anomaly_hops = [h for h in route.hops_chronological if h.is_timestamp_anomaly]
    assert len(anomaly_hops) >= 1
    # Check that negative delay is recorded
    assert any(h.delay_seconds is not None and h.delay_seconds < 0 for h in anomaly_hops)


def test_route_missing_timestamp_handled(fixtures_dir: pathlib.Path):
    """Verify that hops without timestamps are captured without throwing exceptions."""
    from phishlens.parsers.email_parser import EmailParser

    sample = fixtures_dir / "route_missing_timestamp.eml"
    parsed_email = EmailParser().parse(sample.read_bytes())

    reconstructor = RouteReconstructor()
    route = reconstructor.analyze_route(parsed_email.headers.get_raw_values("Received"))

    assert route.has_missing_timestamps
    missing = [h for h in route.hops_physical if h.timestamp_parsed is None]
    assert len(missing) >= 1
    assert "lacks" in missing[0].parsing_warnings[0].lower()


def test_empty_received_headers():
    """Verify graceful handling when no Received headers exist."""
    reconstructor = RouteReconstructor()
    route = reconstructor.analyze_route([])
    assert route.total_hops == 0
    assert route.apparent_originating_hop is None
    assert route.apparent_entry_gateway_hop is None
