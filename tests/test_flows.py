import pandas as pd
import pytest

from conftest import ACK, CLIENT, DNS_SERVER, PSHACK, RST, SERVER, SYN, clean, pkt
from netrat.features.flows import build_flows


def flows_of(rows, **kw):
    return build_flows(clean(rows), **kw)


def test_tcp_flow_creation_and_statistics(tcp_session_rows):
    flows = flows_of(tcp_session_rows)
    tcp = flows[flows["protocol_name"] == "TCP"]
    assert len(tcp) == 1
    f = tcp.iloc[0]
    assert (f["src_ip"], f["src_port"], f["dst_ip"], f["dst_port"]) == (CLIENT, 50000, SERVER, 443)
    assert f["direction_basis"] == "tcp_syn"
    assert f["packet_count"] == 8
    assert f["forward_packets"] == 4 and f["reverse_packets"] == 4
    assert f["forward_bytes"] == 66 + 54 + 571 + 54
    assert f["reverse_bytes"] == 66 + 1514 + 1514 + 54
    assert f["total_bytes"] == f["forward_bytes"] + f["reverse_bytes"]
    assert f["min_packet_size"] == 54 and f["max_packet_size"] == 1514
    assert f["duration"] == pytest.approx(1.0)
    assert f["packets_per_second"] == pytest.approx(8.0)
    assert f["bytes_per_second"] == pytest.approx(f["total_bytes"] / 1.0)
    assert f["mean_inter_arrival"] == pytest.approx(1.0 / 7)
    assert f["tcp_handshake"] == "complete"
    assert f["tcp_syn_count"] == 1 and f["tcp_synack_count"] == 1 and f["tcp_fin_count"] == 2
    assert f["tls_sni"] == ["www.example.com"]
    assert f["resolved_names"] == ["www.example.com"]          # from the DNS answer
    assert f["payload_bytes"] == 517 + 1460 + 1460


def test_udp_flow_creation(tcp_session_rows):
    flows = flows_of(tcp_session_rows)
    udp = flows[flows["protocol_name"] == "UDP"].iloc[0]
    assert (udp["src_ip"], udp["src_port"], udp["dst_ip"], udp["dst_port"]) == (CLIENT, 53000, DNS_SERVER, 53)
    assert udp["packet_count"] == 2 and udp["forward_packets"] == 1
    assert pd.isna(udp["tcp_handshake"])
    assert udp["dns_queries"] == ["www.example.com"]


def test_bidirectional_grouping_independent_of_first_direction():
    # first observed packet comes from the server (connection already open)
    rows = [pkt(1, 1.0, SERVER, CLIENT, "tcp", 443, 51000, 1500, PSHACK),
            pkt(2, 1.1, CLIENT, SERVER, "tcp", 51000, 443, 60, ACK),
            pkt(3, 1.2, SERVER, CLIENT, "tcp", 443, 51000, 1500, PSHACK)]
    flows = flows_of(rows)
    assert len(flows) == 1
    f = flows.iloc[0]
    # port heuristic: the well-known port side is the responder
    assert f["direction_basis"] == "port_heuristic"
    assert f["src_ip"] == CLIENT and f["dst_port"] == 443
    assert f["forward_packets"] == 1 and f["reverse_packets"] == 2
    assert f["tcp_handshake"] == "not_observed"


def test_different_ports_are_different_flows():
    rows = [pkt(1, 1.0, CLIENT, SERVER, "tcp", 50001, 443, flags=SYN),
            pkt(2, 1.1, CLIENT, SERVER, "tcp", 50002, 443, flags=SYN)]
    assert len(flows_of(rows)) == 2


def test_icmp_and_igmp_flows_have_no_fabricated_ports():
    rows = [pkt(1, 1.0, CLIENT, "8.8.8.8", "icmp", icmp_type="8"),
            pkt(2, 1.1, "8.8.8.8", CLIENT, "icmp", icmp_type="0"),
            pkt(3, 1.2, CLIENT, "224.0.0.251", "igmp")]
    flows = flows_of(rows)
    assert set(flows["protocol_name"]) == {"ICMP", "IGMP"}
    icmp = flows[flows["protocol_name"] == "ICMP"].iloc[0]
    assert icmp["packet_count"] == 2 and icmp["forward_packets"] == 1
    assert icmp["icmp_types"] == [0, 8]
    assert flows["src_port"].isna().all() and flows["dst_port"].isna().all()
    assert not flows["flow_key"].str.contains(":0").any()


def test_icmp_not_merged_with_tcp_between_same_hosts():
    rows = [pkt(1, 1.0, CLIENT, SERVER, "tcp", 50000, 443, flags=SYN),
            pkt(2, 1.1, SERVER, CLIENT, "icmp", icmp_type="3")]
    flows = flows_of(rows)
    assert sorted(flows["protocol_name"]) == ["ICMP", "TCP"]


def test_missing_transport_ports_flagged_not_zero():
    rows = [pkt(1, 1.0, CLIENT, SERVER, "udp", 5000, 6000, 1500),
            pkt(2, 1.0, CLIENT, SERVER, "udp", None, None, 1500)]  # e.g. a non-first IP fragment
    flows = flows_of(rows)
    assert len(flows) == 2
    missing = flows[flows["ports_missing"]].iloc[0]
    assert pd.isna(missing["src_port"]) and pd.isna(missing["dst_port"])
    assert missing["flow_key"].endswith("ports-missing")
    assert not flows["flow_key"].str.contains(":0\\b|:0\\|", regex=True).any()


def test_single_packet_flow_rates_are_missing_not_zero():
    f = flows_of([pkt(1, 1.0, CLIENT, SERVER, "udp", 5000, 6000)]).iloc[0]
    assert f["duration"] == 0
    assert pd.isna(f["packets_per_second"]) and pd.isna(f["bytes_per_second"]) and pd.isna(f["mean_inter_arrival"])


def test_idle_timeout_splits_flows():
    rows = [pkt(1, 0.0, CLIENT, SERVER, "udp", 5000, 6000), pkt(2, 10.0, CLIENT, SERVER, "udp", 5000, 6000),
            pkt(3, 500.0, CLIENT, SERVER, "udp", 5000, 6000)]
    flows = flows_of(rows, idle_timeout=120)
    assert sorted(flows["packet_count"]) == [1, 2]


def test_syn_without_reply_and_reset_states():
    rows = [pkt(1, 1.0, CLIENT, SERVER, "tcp", 50010, 8443, flags=SYN),
            pkt(2, 2.0, CLIENT, SERVER, "tcp", 50011, 443, flags=SYN),
            pkt(3, 2.1, SERVER, CLIENT, "tcp", 443, 50011, flags=RST)]
    flows = flows_of(rows).set_index("src_port")
    assert flows.loc[50010, "tcp_handshake"] == "syn_no_reply"
    assert flows.loc[50011, "tcp_handshake"] == "syn_without_synack"
    assert flows.loc[50011, "tcp_rst_count"] == 1


def test_ipv6_flow():
    rows = [pkt(1, 1.0, "2001:db8::10", "2001:db8::1", "tcp", 40000, 443, flags=SYN),
            pkt(2, 1.1, "2001:db8::1", "2001:db8::10", "tcp", 443, 40000, flags="0x0012")]
    f = flows_of(rows).iloc[0]
    assert f["ip_version"] == 6 and f["tcp_handshake"] == "complete"
    assert "[2001:db8::10]:40000" in f["flow_key"]


def test_flow_ids_unique_and_packets_conserved(tcp_session_rows):
    packets = clean(tcp_session_rows)
    flows = build_flows(packets)
    assert flows["flow_id"].is_unique
    assert flows["packet_count"].sum() == packets["is_ip"].sum()
    assert flows["total_bytes"].sum() == packets["packet_size"].sum()


def test_no_ip_packets_gives_empty_flow_table():
    from netrat.processing.extraction import COLUMNS
    from conftest import raw_df
    from netrat.processing.cleaning import clean_packets
    arp = {c: "" for c in COLUMNS}
    arp.update(frame_no="1", timestamp="1.0", packet_size="42", frame_protocols="eth:ethertype:arp")
    packets, _ = clean_packets(raw_df([arp]))
    assert build_flows(packets).empty
