"""Deterministic, evidence-backed candidate observations.

These are simple, explainable rules computed in Python *before* the LLM is called.
They give the agent concrete evidence (with flow IDs) to reason about. They are
"noteworthy" indicators, never verdicts - most have benign explanations, and the
agent is instructed to say so.
"""

from __future__ import annotations

import math
from collections import Counter

import pandas as pd

from .sanitize import ip_scope, is_local_scope

# Ports commonly seen in normal desktop traffic. Anything else towards a public
# address is listed as "uncommon" (not suspicious by itself).
COMMON_PORTS = {
    20, 21, 22, 25, 53, 67, 68, 80, 110, 123, 137, 138, 143, 443, 465, 587, 853, 993, 995,
    1900, 3478, 3479, 5222, 5228, 5353, 5355, 8080, 8443, 19302, 19305,
}

MAX_RELATED = 10


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _ids(df: pd.DataFrame, by: str = "total_bytes") -> list[str]:
    return df.sort_values(by, ascending=False)["flow_id"].head(MAX_RELATED).tolist()


def detect_observations(flows: pd.DataFrame, packets: pd.DataFrame, session_seconds: float) -> list[dict]:
    obs: list[dict] = []

    def add(kind, title, detail, metrics, related):
        obs.append({"id": f"O{len(obs) + 1:02d}", "type": kind, "title": title,
                    "detail": detail, "metrics": metrics, "related_flows": related})

    if flows.empty:
        return obs
    total_bytes = float(flows["total_bytes"].sum()) or 1.0
    tcp = flows[flows["protocol"] == 6]

    # 1. TCP connection attempts without a reply / without SYN-ACK
    unanswered = tcp[tcp["tcp_handshake"].isin(["syn_no_reply", "syn_without_synack"])]
    if len(unanswered):
        by_dst = unanswered.groupby("dst_ip").size().sort_values(ascending=False)
        add("tcp_incomplete_handshakes",
            "TCP connection attempts without a completed handshake",
            f"{len(unanswered)} TCP flow(s) sent SYN but no SYN-ACK was observed. Can be caused by "
            "unreachable hosts, firewalls, short capture windows, or scanning.",
            {"flows": len(unanswered), "distinct_destinations": int(by_dst.size),
             "top_destinations": {k: int(v) for k, v in by_dst.head(5).items()}},
            _ids(unanswered, "start_time"))

    # 2. TCP resets
    resets = tcp[tcp["tcp_rst_count"] > 0]
    if len(resets):
        add("tcp_resets", "TCP connections terminated with RST",
            f"{len(resets)} TCP flow(s) contained RST packets ({int(resets['tcp_rst_count'].sum())} RSTs). "
            "Common when applications close connections abruptly; many RSTs to one host can mean refused connections.",
            {"flows": len(resets), "rst_packets": int(resets["tcp_rst_count"].sum())},
            _ids(resets))

    # 3. DNS failures (NXDOMAIN) and unusual names
    if "dns_rcode" in packets:
        resp = packets[packets["dns_is_response"].fillna(False).astype(bool) & packets["dns_query"].notna()]
        nx = resp[resp["dns_rcode"] == 3]
        if len(nx):
            names = Counter(n for q in nx["dns_query"] for n in str(q).split("|") if n)
            add("dns_nxdomain", "DNS queries for non-existent domains (NXDOMAIN)",
                f"{len(nx)} DNS response(s) returned NXDOMAIN for {len(names)} name(s). Often typos, "
                "ad/tracker blocking or search-suffix lookups; large volumes of random-looking names can indicate DGA malware.",
                {"responses": len(nx), "names": dict(names.most_common(10))}, [])
        queries = packets[packets["dns_query"].notna() & ~packets["dns_is_response"].fillna(False).astype(bool)]
        odd = []
        for name in {n for q in queries["dns_query"] for n in str(q).split("|") if n}:
            labels = name.rstrip(".").split(".")
            longest = max((len(lbl) for lbl in labels), default=0)
            first = labels[0] if labels else ""
            if longest > 40 or (len(first) >= 20 and _entropy(first) > 4.0) or len(name) > 100:
                odd.append(name)
        if odd:
            add("dns_unusual_names", "Unusually long or random-looking DNS names",
                f"{len(odd)} queried name(s) have very long or high-entropy labels. CDNs and telemetry "
                "services sometimes do this legitimately; it is also a pattern of DNS tunnelling/DGA.",
                {"names": sorted(odd)[:10]}, [])

    # 4. Uncommon destination ports on public addresses
    port_flows = flows[flows["dst_port"].notna()]
    if len(port_flows):
        public_dst = port_flows["dst_ip"].map(lambda x: ip_scope(x) == "public")
        unusual = port_flows[public_dst & ~port_flows["dst_port"].astype(int).isin(COMMON_PORTS)
                             & (port_flows["dst_port"].astype(int) < 49152)]
        if len(unusual):
            ports = unusual.groupby("dst_port")["total_bytes"].agg(["size", "sum"]).sort_values("sum", ascending=False)
            add("uncommon_ports", "Traffic to uncommon destination ports",
                f"{len(unusual)} flow(s) to public hosts used ports outside the common set. Many "
                "applications (games, VoIP, VPNs) use custom ports, so this needs context.",
                {"ports": {str(int(p)): {"flows": int(r["size"]), "bytes": int(r["sum"])}
                           for p, r in ports.head(10).iterrows()}},
                _ids(unusual))

    # 5. Dominant / high-volume flows
    big = flows[(flows["total_bytes"] >= 0.5 * total_bytes) & (flows["total_bytes"] >= 1_000_000)]
    if len(big):
        add("dominant_flow", "A single flow dominates the session's traffic",
            "One flow carries at least half of all bytes; typical of streaming, downloads or uploads.",
            {"share_of_bytes": round(float(big["total_bytes"].max()) / total_bytes, 3),
             "bytes": int(big["total_bytes"].max())}, _ids(big))

    # 6. Large uploads from a local initiator
    local_init = flows["src_ip"].map(lambda x: is_local_scope(ip_scope(x)))
    uploads = flows[local_init & (flows["forward_bytes"] >= 5_000_000)
                    & (flows["forward_bytes"] > 3 * flows["reverse_bytes"].clip(lower=1))]
    if len(uploads):
        add("large_upload", "Large outbound (upload-heavy) transfers",
            f"{len(uploads)} flow(s) sent much more data out than they received. Expected for cloud "
            "backup, file sharing or video calls; unexpected uploads are worth checking.",
            {"flows": len(uploads), "uploaded_bytes": int(uploads["forward_bytes"].sum())}, _ids(uploads, "forward_bytes"))

    # 7. Fan-out: one local host contacting many distinct remotes / ports
    fan = flows[local_init].groupby("src_ip").agg(remotes=("dst_ip", "nunique"))
    many = fan[fan["remotes"] >= 50]
    if len(many):
        add("high_fan_out", "A host contacted many distinct remote addresses",
            "High fan-out is normal for busy browsing sessions, but can also indicate scanning or P2P traffic.",
            {"hosts": {k: int(v) for k, v in many["remotes"].items()}}, [])
    per_target = port_flows
    if len(per_target):
        ports_per_target = per_target.groupby(["src_ip", "dst_ip"])["dst_port"].nunique()
        scans = ports_per_target[ports_per_target >= 20]
        if len(scans):
            add("many_ports_one_host", "Many different destination ports on a single host",
                "Connections to 20+ distinct ports of the same host is a classic port-scan pattern "
                "(or a service using dynamic port ranges).",
                {"pairs": {f"{s} -> {d}": int(n) for (s, d), n in scans.head(5).items()}},
                _ids(per_target[per_target.set_index(["src_ip", "dst_ip"]).index.isin(scans.index)]))

    # 8. Long-lived connections
    if session_seconds > 0:
        long_flows = flows[flows["duration"] >= 0.8 * session_seconds]
        if len(long_flows) and session_seconds >= 10:
            add("long_lived_connections", "Connections active for most of the capture",
                f"{len(long_flows)} flow(s) lasted at least 80% of the capture window "
                "(persistent connections: push notifications, streaming, VPN, chat...).",
                {"flows": len(long_flows)}, _ids(long_flows, "duration"))

    # 9. Cleartext HTTP
    http = flows[flows["http_hosts"].map(len) > 0]
    if len(http):
        add("cleartext_http", "Unencrypted HTTP traffic observed",
            f"{len(http)} flow(s) carried plaintext HTTP requests; host names and content are visible on the network.",
            {"flows": len(http)}, _ids(http))

    # 10. Periodic small flows to the same destination (possible beaconing / keep-alives)
    if session_seconds >= 60:
        small = flows[(flows["packet_count"] <= 20) & flows["src_ip"].map(lambda x: is_local_scope(ip_scope(x)))]
        periodic = []
        for (dst, port), grp in small.groupby(["dst_ip", "dst_port"], dropna=False):
            if len(grp) >= 5:
                gaps = grp["start_time"].sort_values().diff().dt.total_seconds().dropna()
                if len(gaps) >= 4 and gaps.mean() > 0 and gaps.std(ddof=0) / gaps.mean() < 0.15:
                    periodic.append((dst, port, len(grp), round(float(gaps.mean()), 1), grp))
        if periodic:
            related = []
            for *_, grp in periodic:
                related.extend(grp["flow_id"].head(3).tolist())
            add("periodic_connections", "Regularly repeating short connections",
                "Short connections repeated at a near-constant interval. Usually keep-alives or polling; "
                "the same pattern is characteristic of malware beaconing.",
                {"patterns": [{"destination": d, "port": None if pd.isna(p) else int(p), "connections": n,
                               "mean_interval_s": m} for d, p, n, m, _ in periodic[:5]]},
                related[:MAX_RELATED])
    return obs
