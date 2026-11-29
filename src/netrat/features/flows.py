"""Bidirectional, protocol-aware flow construction.

Fixes the old flow_builder.py ":0 flows" bug. Previously every packet without TCP/UDP
ports got port 0, so all ICMP/IGMP/other packets between two hosts (and IP
fragments) were merged into fabricated `ip:0_ip:0` flows, and IPv6 was dropped.

Flow identity now depends on the protocol:
* TCP / UDP with both ports  -> canonical {(ipA, portA), (ipB, portB)} + protocol
* TCP / UDP missing ports    -> canonical {ipA, ipB} + protocol, flagged
                                 `ports_missing=True` (ports stay NA, never 0)
* ICMP / ICMPv6 / IGMP / other IP protocols -> canonical {ipA, ipB} + protocol
                                 (ports are NA; ICMP types are recorded instead)

Endpoint pairs are canonicalised (sorted) so both directions map to the same flow,
while forward/reverse statistics are kept relative to the *initiator*:
* TCP: the sender of the first SYN without ACK, when observed          ("tcp_syn")
* else, if exactly one side uses a well-known port (<1024), the other side ("port_heuristic")
* otherwise: the sender of the first packet seen                       ("first_packet")
`direction_basis` records which rule was used.

A flow is split when the same key is idle for longer than `idle_timeout` seconds.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from ..processing.cleaning import PORT_PROTOCOLS, protocol_name
from ..utils.logging_utils import get_logger

log = get_logger("flows")

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10

FLOW_COLUMNS = [
    "flow_id", "flow_key", "protocol", "protocol_name",
    "src_ip", "src_port", "dst_ip", "dst_port", "ip_version",
    "direction_basis", "ports_missing",
    "start_time", "end_time", "duration",
    "packet_count", "total_bytes",
    "forward_packets", "reverse_packets", "forward_bytes", "reverse_bytes",
    "mean_packet_size", "std_packet_size", "min_packet_size", "max_packet_size",
    "payload_bytes", "packets_per_second", "bytes_per_second", "mean_inter_arrival",
    "tcp_syn_count", "tcp_synack_count", "tcp_fin_count", "tcp_rst_count", "tcp_psh_count",
    "tcp_handshake",
    "icmp_types", "app_protocols", "dns_queries", "tls_sni", "http_hosts", "resolved_names",
]


def _endpoint_str(ip: str, port) -> str:
    if port is None or pd.isna(port):
        return f"[{ip}]" if ":" in ip else ip
    return f"[{ip}]:{int(port)}" if ":" in ip else f"{ip}:{int(port)}"


def _split_unique(values: pd.Series) -> list[str]:
    seen: dict[str, None] = {}
    for v in values.dropna():
        for part in str(v).split("|"):
            part = part.strip()
            if part:
                seen.setdefault(part, None)
    return list(seen)


def build_dns_map(packets: pd.DataFrame) -> dict[str, list[str]]:
    """Map resolved IP address -> DNS names that resolved to it (from DNS responses)."""
    mapping: dict[str, dict[str, None]] = {}
    if "dns_answers" not in packets:
        return {}
    resp = packets[packets["dns_answers"].notna() & packets["dns_query"].notna()]
    for answers, queries in zip(resp["dns_answers"], resp["dns_query"]):
        names = [q for q in str(queries).split("|") if q]
        for ip in str(answers).split("|"):
            ip = ip.strip()
            if ip:
                bucket = mapping.setdefault(ip, {})
                for n in names:
                    bucket.setdefault(n, None)
    return {ip: list(names) for ip, names in mapping.items()}


def build_flows(packets: pd.DataFrame, idle_timeout: float = 120.0) -> pd.DataFrame:
    ip = packets[packets["is_ip"]].copy()
    if ip.empty:
        log.info("No IP packets - no flows built")
        return pd.DataFrame(columns=FLOW_COLUMNS)

    # ---- canonical flow key -----------------------------------------------------------
    use_ports = ip["protocol"].isin(list(PORT_PROTOCOLS)).fillna(False) & ~ip["ports_missing"]
    sp = ip["src_port"].astype("float64").fillna(-1).to_numpy()
    dp = ip["dst_port"].astype("float64").fillna(-1).to_numpy()
    s = ip["src_ip"].to_numpy(dtype=object)
    d = ip["dst_ip"].to_numpy(dtype=object)
    up = use_ports.to_numpy()
    sp_eff = np.where(up, sp, -1)
    dp_eff = np.where(up, dp, -1)
    src_first = (s < d) | ((s == d) & (sp_eff <= dp_eff))
    a_ip = np.where(src_first, s, d)
    b_ip = np.where(src_first, d, s)
    a_port = np.where(src_first, sp_eff, dp_eff)
    b_port = np.where(src_first, dp_eff, sp_eff)
    pname = ip["protocol"].map(protocol_name).to_numpy(dtype=object)

    keys = []
    for pn, ai, ap, bi, bp, usep, miss in zip(pname, a_ip, a_port, b_ip, b_port, up,
                                              ip["ports_missing"].to_numpy()):
        if usep:
            keys.append(f"{pn}|{_endpoint_str(ai, ap)}|{_endpoint_str(bi, bp)}")
        else:
            suffix = "|ports-missing" if miss else ""
            keys.append(f"{pn}|{_endpoint_str(ai, None)}|{_endpoint_str(bi, None)}{suffix}")
    ip["flow_key"] = keys

    # ---- idle-timeout segmentation -----------------------------------------------------
    ip = ip.sort_values(["flow_key", "ts", "frame_no"], kind="stable")
    gap = ip.groupby("flow_key", sort=False)["ts"].diff()
    ip["_segment"] = (gap > idle_timeout).astype(int).groupby(ip["flow_key"], sort=False).cumsum()
    ip["_fid"] = ip["flow_key"] + "#" + ip["_segment"].astype(str)

    # ---- initiator (direction) -----------------------------------------------------------
    flags = ip["tcp_flags"].astype("float64").fillna(0).astype(int)
    ip["_syn"] = ((flags & TCP_SYN) > 0) & ((flags & TCP_ACK) == 0) & (ip["protocol"] == 6).fillna(False)
    ip["_synack"] = ((flags & TCP_SYN) > 0) & ((flags & TCP_ACK) > 0)
    ip["_fin"] = (flags & TCP_FIN) > 0
    ip["_rst"] = (flags & TCP_RST) > 0
    ip["_psh"] = (flags & TCP_PSH) > 0
    ip["_ep"] = [_endpoint_str(i, p if u else None) for i, p, u in
                 zip(ip["src_ip"], ip["src_port"], use_ports.loc[ip.index])]

    init = _initiators(ip, use_ports)
    ip["_forward"] = ip["_ep"].to_numpy() == init["init_ep"].reindex(ip["_fid"]).to_numpy()

    ip["_payload"] = ip["tcp_payload_size"].astype("float64").fillna(
        ip["udp_payload_size"].astype("float64")).fillna(0)
    ip["_size"] = ip["packet_size"].astype("float64")
    ip["_fwd_bytes"] = np.where(ip["_forward"], ip["_size"], 0.0)

    g = ip.groupby("_fid", sort=False)
    agg = pd.DataFrame({
        "flow_key": g["flow_key"].first(),
        "protocol": g["protocol"].first(),
        "ip_version": g["ip_version"].first(),
        "ports_missing": g["ports_missing"].first(),
        "start_ts": g["ts"].min(),
        "end_ts": g["ts"].max(),
        "packet_count": g.size(),
        "total_bytes": g["_size"].sum(),
        "forward_packets": g["_forward"].sum(),
        "forward_bytes": g["_fwd_bytes"].sum(),
        "mean_packet_size": g["_size"].mean(),
        "std_packet_size": g["_size"].std(ddof=0),
        "min_packet_size": g["_size"].min(),
        "max_packet_size": g["_size"].max(),
        "payload_bytes": g["_payload"].sum(),
        "tcp_syn_count": g["_syn"].sum(),
        "tcp_synack_count": g["_synack"].sum(),
        "tcp_fin_count": g["_fin"].sum(),
        "tcp_rst_count": g["_rst"].sum(),
        "tcp_psh_count": g["_psh"].sum(),
    })
    agg["icmp_types"] = g["icmp_type"].agg(lambda x: sorted({int(v) for v in x.dropna()}))
    for col, src_col in [("app_protocols", "app_protocol"), ("dns_queries", "dns_query"),
                         ("tls_sni", "tls_sni"), ("http_hosts", "http_host")]:
        agg[col] = g[src_col].agg(_split_unique)

    # initiator / responder endpoints
    init = init.reindex(agg.index)
    agg["src_ip"] = init["src_ip"]
    agg["dst_ip"] = init["dst_ip"]
    has_ports = ~agg["ports_missing"] & agg["protocol"].isin(list(PORT_PROTOCOLS))
    agg["src_port"] = init["src_port"].where(has_ports, pd.NA)
    agg["dst_port"] = init["dst_port"].where(has_ports, pd.NA)
    agg["direction_basis"] = init["basis"]

    # ---- derived statistics -------------------------------------------------------------
    agg["duration"] = agg["end_ts"] - agg["start_ts"]
    agg["reverse_packets"] = agg["packet_count"] - agg["forward_packets"]
    agg["reverse_bytes"] = agg["total_bytes"] - agg["forward_bytes"]
    positive = agg["duration"] > 0
    # Rates are undefined for single-instant flows: keep them missing instead of 0.
    agg["packets_per_second"] = (agg["packet_count"] / agg["duration"]).where(positive)
    agg["bytes_per_second"] = (agg["total_bytes"] / agg["duration"]).where(positive)
    agg["mean_inter_arrival"] = (agg["duration"] / (agg["packet_count"] - 1)).where(agg["packet_count"] > 1)
    agg["start_time"] = pd.to_datetime(agg["start_ts"], unit="s", utc=True)
    agg["end_time"] = pd.to_datetime(agg["end_ts"], unit="s", utc=True)
    agg["protocol_name"] = agg["protocol"].map(protocol_name)
    agg["tcp_handshake"] = [_handshake_state(r) for r in agg.itertuples()]

    # ---- DNS-based name association for the responder ------------------------------------
    dns_map = build_dns_map(packets)
    agg["resolved_names"] = [dns_map.get(dst, []) or dns_map.get(src, [])
                             for src, dst in zip(agg["src_ip"], agg["dst_ip"])]

    agg = agg.sort_values(["start_ts", "flow_key"], kind="stable").reset_index(drop=True)
    width = max(3, len(str(len(agg))))
    agg["flow_id"] = [f"F{i + 1:0{width}d}" for i in range(len(agg))]

    int_cols = ["packet_count", "forward_packets", "reverse_packets", "total_bytes", "forward_bytes",
                "reverse_bytes", "payload_bytes", "min_packet_size", "max_packet_size", "tcp_syn_count",
                "tcp_synack_count", "tcp_fin_count", "tcp_rst_count", "tcp_psh_count"]
    for c in int_cols:
        agg[c] = agg[c].astype("int64")
    agg["src_port"] = agg["src_port"].astype("Int32")
    agg["dst_port"] = agg["dst_port"].astype("Int32")
    agg["ports_missing"] = agg["ports_missing"].astype(bool)

    flows = agg[FLOW_COLUMNS].copy()
    log.info("Built %d flows from %d IP packets (%s)", len(flows), len(ip),
             ", ".join(f"{k}: {v}" for k, v in flows["protocol_name"].value_counts().items()))
    missing = int(flows["ports_missing"].sum())
    if missing:
        log.info("  - %d TCP/UDP flows have no port information (kept with NA ports)", missing)
    return flows


def _initiators(ip: pd.DataFrame, use_ports: pd.Series) -> pd.DataFrame:
    """Decide the initiator (client) endpoint of every flow.

    1. TCP: sender of the first SYN (without ACK)                   -> basis "tcp_syn"
    2. Ports known and exactly one side uses a well-known port (<1024):
       the other side is the client                                  -> basis "port_heuristic"
    3. Otherwise the sender of the first observed packet             -> basis "first_packet"
    """
    first = ip.groupby("_fid", sort=False).head(1).set_index("_fid")
    syn = ip[ip["_syn"]].groupby("_fid", sort=False).head(1).set_index("_fid")
    first_has_ports = use_ports.loc[ip.groupby("_fid", sort=False).head(1).index].to_numpy()

    rows = {}
    for (fid, r), hp in zip(first.iterrows(), first_has_ports):
        if fid in syn.index:
            s = syn.loc[fid]
            rows[fid] = (s["src_ip"], s["src_port"], s["dst_ip"], s["dst_port"], "tcp_syn")
            continue
        sp, dp = r["src_port"], r["dst_port"]
        if hp and not pd.isna(sp) and not pd.isna(dp) and int(sp) < 1024 <= int(dp):
            # first packet came from the server side -> flip
            rows[fid] = (r["dst_ip"], dp, r["src_ip"], sp, "port_heuristic")
        elif hp and not pd.isna(sp) and not pd.isna(dp) and int(dp) < 1024 <= int(sp):
            rows[fid] = (r["src_ip"], sp, r["dst_ip"], dp, "port_heuristic")
        else:
            rows[fid] = (r["src_ip"], sp, r["dst_ip"], dp, "first_packet")
    init = pd.DataFrame.from_dict(rows, orient="index",
                                  columns=["src_ip", "src_port", "dst_ip", "dst_port", "basis"])
    hp_map = dict(zip(first.index, first_has_ports))
    init["init_ep"] = [_endpoint_str(i, p if hp_map[f] else None)
                       for f, i, p in zip(init.index, init["src_ip"], init["src_port"])]
    return init


def _handshake_state(row) -> str | None:
    if row.protocol != 6:
        return None
    if row.tcp_syn_count and row.tcp_synack_count:
        return "complete"
    if row.tcp_syn_count and not row.tcp_synack_count:
        return "syn_no_reply" if row.reverse_packets == 0 else "syn_without_synack"
    return "not_observed"  # connection started before the capture window
