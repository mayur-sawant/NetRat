import pandas as pd

from conftest import CLIENT, SERVER, clean, pkt, raw_df
from netrat.processing.cleaning import clean_packets
from netrat.processing.extraction import COLUMNS, FIELDS, build_tshark_command, parse_tshark_fields


def _line(values: dict) -> str:
    return "\t".join(values.get(c, "") for c in COLUMNS) + "\n"


# ---------------------------------------------------------------- extraction
def test_parse_tshark_fields_basic_and_multivalue():
    lines = [
        _line({"frame_no": "1", "timestamp": "1000.5", "packet_size": "60", "ip_src": "10.0.0.1|10.0.0.2",
               "dns_query": "a.com|a.com|b.com", "dns_answer_a": "1.1.1.1|2.2.2.2"}),
        "\n",
    ]
    res = parse_tshark_fields(lines)
    assert res.total_lines == 1 and res.malformed_lines == 0
    row = res.packets.iloc[0]
    assert row["ip_src"] == "10.0.0.1"               # scalar field -> first (outer) occurrence
    assert row["dns_query"] == "a.com|b.com"         # multi-value -> unique, order kept
    assert row["dns_answer_a"] == "1.1.1.1|2.2.2.2"


def test_parse_tshark_fields_skips_malformed_lines():
    good = _line({"frame_no": "1", "timestamp": "1.0", "packet_size": "60"})
    res = parse_tshark_fields([good, "only\tthree\tcols\n", good])
    assert res.total_lines == 3
    assert res.malformed_lines == 1
    assert len(res.packets) == 2


def test_tshark_command_contains_all_fields_and_no_name_resolution():
    cmd = build_tshark_command("tshark", "x.pcapng")
    assert "-n" in cmd
    for field_name, _ in FIELDS:
        assert field_name in cmd
    assert "separator=/t" in cmd


# ---------------------------------------------------------------- cleaning
def test_typed_fields_extracted(tcp_session_rows):
    df = clean(tcp_session_rows)
    assert len(df) == 10
    syn = df[df["frame_no"] == 3].iloc[0]
    assert syn["protocol"] == 6 and syn["protocol_name"] == "TCP"
    assert syn["src_port"] == 50000 and syn["dst_port"] == 443
    assert syn["tcp_flags"] == 0x02
    assert syn["ttl"] == 64
    dns = df[df["frame_no"] == 2].iloc[0]
    assert bool(dns["dns_is_response"]) is True
    assert dns["dns_answers"] == SERVER
    assert df[df["frame_no"] == 6].iloc[0]["tls_sni"] == "www.example.com"


def test_missing_fields_stay_missing_not_zero():
    df = clean([pkt(1, 1.0, CLIENT, SERVER, "udp", None, None, 60)])
    row = df.iloc[0]
    assert pd.isna(row["src_port"]) and pd.isna(row["dst_port"])
    assert bool(row["ports_missing"]) is True
    assert pd.isna(row["tcp_flags"]) and pd.isna(row["dns_query"])


def test_invalid_ip_records_removed():
    rows = [pkt(1, 1.0, "999.1.1.1", SERVER, "udp", 1, 2), pkt(2, 2.0, "not-an-ip", SERVER, "udp", 1, 2),
            pkt(3, 3.0, CLIENT, SERVER, "udp", 1000, 53)]
    df, rep = clean_packets(raw_df(rows))
    assert rep.dropped_invalid_ip == 2
    assert list(df["frame_no"]) == [3]


def test_missing_timestamp_length_and_duplicates_removed():
    rows = [pkt(1, 1.0, CLIENT, SERVER, "udp", 1, 2), pkt(1, 1.5, CLIENT, SERVER, "udp", 1, 2),
            pkt(2, 2.0, CLIENT, SERVER, "udp", 1, 2), pkt(3, 3.0, CLIENT, SERVER, "udp", 1, 2)]
    rows[2]["timestamp"] = ""
    rows[3]["packet_size"] = "0"
    df, rep = clean_packets(raw_df(rows))
    assert rep.dropped_duplicate_frames == 1
    assert rep.dropped_missing_timestamp == 1
    assert rep.dropped_missing_length == 1
    assert rep.output_records == 1


def test_out_of_range_ports_cleared():
    df, rep = clean_packets(raw_df([pkt(1, 1.0, CLIENT, SERVER, "tcp", 70000, 443)]))
    assert rep.invalid_ports_cleared == 1
    assert pd.isna(df.iloc[0]["src_port"]) and df.iloc[0]["dst_port"] == 443


def test_icmp_error_embedded_udp_ports_ignored():
    # ICMP port-unreachable carries the original IP/UDP header; tshark's first udp.srcport is the inner one.
    row = pkt(1, 1.0, SERVER, CLIENT, "icmp", size=90, icmp_type="3", udp_src_port="5000", udp_dst_port="9999",
              frame_protocols="eth:ethertype:ip:icmp:ip:udp")
    df = clean([row])
    r = df.iloc[0]
    assert r["protocol_name"] == "ICMP" and r["icmp_type"] == 3
    assert pd.isna(r["src_port"]) and pd.isna(r["dst_port"])
    assert bool(r["ports_missing"]) is False


def test_ipv6_and_non_ip_frames_preserved():
    rows = [pkt(1, 1.0, "fe80::1", "ff02::1", "icmpv6", icmpv6_type="135"),
            pkt(2, 2.0, "2001:db8::1", "2001:db8::2", "tcp", 40000, 443)]
    arp = {c: "" for c in COLUMNS}
    arp.update(frame_no="3", timestamp="3.0", packet_size="42", frame_protocols="eth:ethertype:arp")
    df, rep = clean_packets(raw_df(rows + [arp]))
    assert rep.ipv6_packets == 2 and rep.non_ip_frames == 1
    assert df[df["frame_no"] == 1].iloc[0]["protocol_name"] == "ICMPv6"
    non_ip = df[~df["is_ip"]].iloc[0]
    assert non_ip["link_protocol"] == "arp" and pd.isna(non_ip["src_ip"])
