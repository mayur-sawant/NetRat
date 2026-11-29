"""Shared fixtures: synthetic packets in the exact raw format tshark extraction produces."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netrat.processing.cleaning import clean_packets  # noqa: E402
from netrat.processing.extraction import COLUMNS  # noqa: E402

CLIENT = "192.168.1.10"
SERVER = "142.250.1.1"
DNS_SERVER = "192.168.1.1"

SYN, SYNACK, ACK, PSHACK, FINACK, RST = "0x0002", "0x0012", "0x0010", "0x0018", "0x0011", "0x0004"


def pkt(n, ts, src, dst, proto="tcp", sport=None, dport=None, size=100, flags="", payload=None, **extra) -> dict:
    """Build one raw packet row (all strings, '' = field absent), like tshark -T fields."""
    v6 = ":" in src
    layers = {"tcp": "tcp", "udp": "udp", "icmp": "icmp", "icmpv6": "icmpv6", "igmp": "igmp"}
    proto_num = {"tcp": "6", "udp": "17", "icmp": "1", "icmpv6": "58", "igmp": "2"}
    row = {c: "" for c in COLUMNS}
    row.update(frame_no=str(n), timestamp=f"{ts:.6f}", packet_size=str(size))
    ip_layer = "ipv6" if v6 else "ip"
    row["frame_protocols"] = extra.pop("frame_protocols", f"eth:ethertype:{ip_layer}:{layers.get(proto, proto)}")
    if v6:
        row.update(ipv6_src=src, ipv6_dst=dst, ipv6_nxt=proto_num.get(proto, ""), ipv6_hlim="64")
    else:
        row.update(ip_src=src, ip_dst=dst, ip_proto=proto_num.get(proto, ""), ip_ttl="64")
    if proto == "tcp":
        row.update(tcp_src_port="" if sport is None else str(sport), tcp_dst_port="" if dport is None else str(dport),
                   tcp_flags=flags or ACK, tcp_payload_size=str(payload if payload is not None else max(size - 54, 0)),
                   window_size="1024")
    elif proto == "udp":
        row.update(udp_src_port="" if sport is None else str(sport), udp_dst_port="" if dport is None else str(dport),
                   udp_length=str(max(size - 34, 8)))
    for k, v in extra.items():
        row[k] = str(v)
    return row


def raw_df(rows: list[dict]) -> pd.DataFrame:
    return pd.DataFrame(rows, columns=COLUMNS, dtype="object")


def clean(rows: list[dict]) -> pd.DataFrame:
    df, _ = clean_packets(raw_df(rows))
    return df


@pytest.fixture
def tcp_session_rows():
    """A complete TCP connection client:50000 -> server:443 with SNI, plus DNS lookup."""
    t = 1000.0
    return [
        pkt(1, t + 0.00, CLIENT, DNS_SERVER, "udp", 53000, 53, 80, dns_query="www.example.com",
            dns_is_response="False", frame_protocols="eth:ethertype:ip:udp:dns", app_protocol="DNS"),
        pkt(2, t + 0.02, DNS_SERVER, CLIENT, "udp", 53, 53000, 120, dns_query="www.example.com",
            dns_is_response="True", dns_rcode="0", dns_answer_a=SERVER,
            frame_protocols="eth:ethertype:ip:udp:dns", app_protocol="DNS"),
        pkt(3, t + 0.10, CLIENT, SERVER, "tcp", 50000, 443, 66, SYN, 0),
        pkt(4, t + 0.15, SERVER, CLIENT, "tcp", 443, 50000, 66, SYNACK, 0),
        pkt(5, t + 0.16, CLIENT, SERVER, "tcp", 50000, 443, 54, ACK, 0),
        pkt(6, t + 0.20, CLIENT, SERVER, "tcp", 50000, 443, 571, PSHACK, 517, tls_sni="www.example.com",
            frame_protocols="eth:ethertype:ip:tcp:tls", app_protocol="TLSv1.3"),
        pkt(7, t + 0.30, SERVER, CLIENT, "tcp", 443, 50000, 1514, PSHACK, 1460),
        pkt(8, t + 0.40, SERVER, CLIENT, "tcp", 443, 50000, 1514, PSHACK, 1460),
        pkt(9, t + 0.50, CLIENT, SERVER, "tcp", 50000, 443, 54, FINACK, 0),
        pkt(10, t + 1.10, SERVER, CLIENT, "tcp", 443, 50000, 54, FINACK, 0),
    ]
