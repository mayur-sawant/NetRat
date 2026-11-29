"""Packet cleaning and validation.

Turns the raw tshark string table into a typed, validated packet table. Every
cleaning operation is counted in a `CleaningReport` and logged.

Key rules (explicit missing values, nothing invented):
* Missing values stay missing (pandas NA) - ports are NEVER filled with 0.
* The transport protocol is taken from `frame.protocols` (first transport layer after
  the outer IP header). This ignores the embedded TCP/UDP header inside ICMP error
  messages, which previously produced bogus port values.
* Non-IP frames (ARP, LLDP, ...) are kept with `is_ip=False` so they can be counted
  in the summary, but they are not turned into IP flows.
* Records with no timestamp/length, invalid IP addresses or duplicate frame numbers
  are genuinely invalid and are removed.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field

import numpy as np
import pandas as pd

from ..utils.logging_utils import get_logger

log = get_logger("cleaning")

# Transport / IP-payload protocols recognised in tshark's frame.protocols string.
TRANSPORT_TOKENS: dict[str, int] = {
    "icmp": 1, "igmp": 2, "tcp": 6, "udp": 17, "gre": 47, "esp": 50, "ah": 51,
    "icmpv6": 58, "ospf": 89, "pim": 103, "vrrp": 112, "sctp": 132, "udplite": 136,
}
PROTOCOL_NAMES: dict[int, str] = {v: k.upper() for k, v in TRANSPORT_TOKENS.items()}
PROTOCOL_NAMES.update({1: "ICMP", 58: "ICMPv6", 4: "IPv4-in-IP", 41: "IPv6-in-IP"})
PORT_PROTOCOLS = {6, 17}  # protocols whose flows are identified by ports here


def protocol_name(number) -> str:
    if number is None or pd.isna(number):
        return "UNKNOWN"
    return PROTOCOL_NAMES.get(int(number), f"IP-PROTO-{int(number)}")


@dataclass
class CleaningReport:
    input_records: int = 0
    malformed_lines: int = 0
    dropped_missing_timestamp: int = 0
    dropped_missing_length: int = 0
    dropped_invalid_ip: int = 0
    dropped_duplicate_frames: int = 0
    invalid_ports_cleared: int = 0
    tcp_udp_missing_ports: int = 0
    non_ip_frames: int = 0
    ipv4_packets: int = 0
    ipv6_packets: int = 0
    output_records: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _transport_from_protocols(frame_protocols: str) -> str | None:
    """Return the first transport token after the outermost IP layer, if any."""
    if not frame_protocols:
        return None
    tokens = frame_protocols.split(":")
    start = None
    for i, tok in enumerate(tokens):
        if tok in ("ip", "ipv6"):
            start = i
            break
    if start is None:
        return None
    for tok in tokens[start + 1:]:
        if tok in TRANSPORT_TOKENS:
            return tok
        if tok.startswith("ipv6.") or tok in ("ipv6", "ip"):
            continue  # IPv6 extension headers / tunnelled IP: keep looking
        return None
    return None


def _link_protocol(frame_protocols: str) -> str | None:
    """Best-effort name for a non-IP frame, e.g. 'arp', 'lldp'."""
    if not frame_protocols:
        return None
    tokens = [t for t in frame_protocols.split(":") if t not in ("eth", "ethertype", "sll", "vlan", "llc")]
    return tokens[0] if tokens else frame_protocols


def _to_num(series: pd.Series, dtype: str) -> pd.Series:
    return pd.to_numeric(series.replace("", np.nan), errors="coerce").round().astype(dtype)


def _hex_to_int(series: pd.Series) -> pd.Series:
    def conv(v):
        if not v:
            return pd.NA
        try:
            return int(v, 16) if str(v).lower().startswith("0x") else int(v)
        except ValueError:
            return pd.NA
    return series.map(conv).astype("Int16")


def _bool_field(series: pd.Series) -> pd.Series:
    mapping = {"true": True, "1": True, "false": False, "0": False}
    return series.map(lambda v: mapping.get(str(v).strip().lower(), pd.NA) if v else pd.NA).astype("boolean")


def _none_if_empty(series: pd.Series) -> pd.Series:
    return series.where(series != "", None)


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def clean_packets(raw: pd.DataFrame, malformed_lines: int = 0) -> tuple[pd.DataFrame, CleaningReport]:
    rep = CleaningReport(input_records=len(raw), malformed_lines=malformed_lines)
    df = raw.copy()
    for col in df.columns:
        df[col] = df[col].fillna("").astype(str)

    # --- timestamps & lengths --------------------------------------------------------
    ts = pd.to_numeric(df["timestamp"].replace("", np.nan), errors="coerce")
    bad_ts = ts.isna()
    rep.dropped_missing_timestamp = int(bad_ts.sum())
    df = df[~bad_ts].copy()
    df["ts"] = ts[~bad_ts].astype("float64")

    size = pd.to_numeric(df["packet_size"].replace("", np.nan), errors="coerce")
    bad_size = size.isna() | (size <= 0)
    rep.dropped_missing_length = int(bad_size.sum())
    df = df[~bad_size].copy()

    # --- duplicates ----------------------------------------------------------------------
    frame_no = pd.to_numeric(df["frame_no"].replace("", np.nan), errors="coerce")
    dup = frame_no.notna() & frame_no.duplicated(keep="first")
    rep.dropped_duplicate_frames = int(dup.sum())
    df = df[~dup].copy()

    out = pd.DataFrame(index=df.index)
    out["frame_no"] = _to_num(df["frame_no"], "Int64")
    out["ts"] = df["ts"]
    out["timestamp"] = pd.to_datetime(df["ts"], unit="s", utc=True)
    out["packet_size"] = _to_num(df["packet_size"], "Int64")
    out["frame_protocols"] = _none_if_empty(df["frame_protocols"])
    out["app_protocol"] = _none_if_empty(df["app_protocol"])

    # --- IP layer ---------------------------------------------------------------------
    has_v4 = df["ip_src"] != ""
    has_v6 = (~has_v4) & (df["ipv6_src"] != "")
    src = np.where(has_v4, df["ip_src"], np.where(has_v6, df["ipv6_src"], ""))
    dst = np.where(has_v4, df["ip_dst"], np.where(has_v6, df["ipv6_dst"], ""))
    is_ip = has_v4 | has_v6

    candidates = set(src[is_ip.to_numpy()]) | set(dst[is_ip.to_numpy()])
    validity = {v: _valid_ip(v) for v in candidates}
    src_ok = np.array([validity.get(v, False) for v in src], dtype=bool)
    dst_ok = np.array([validity.get(v, False) for v in dst], dtype=bool)
    invalid_ip = is_ip.to_numpy() & ~(src_ok & dst_ok)
    rep.dropped_invalid_ip = int(invalid_ip.sum())

    out["is_ip"] = is_ip.to_numpy()
    out["ip_version"] = pd.array(np.where(has_v4, 4, np.where(has_v6, 6, 0)), dtype="Int8")
    out.loc[~out["is_ip"], "ip_version"] = pd.NA
    out["src_ip"] = pd.Series(src, index=df.index).where(is_ip, None)
    out["dst_ip"] = pd.Series(dst, index=df.index).where(is_ip, None)
    out["ttl"] = _to_num(df["ip_ttl"].where(has_v4, df["ipv6_hlim"]), "Int16")

    # --- transport --------------------------------------------------------------------
    transport_tok = df["frame_protocols"].map(_transport_from_protocols)
    proto_from_tok = transport_tok.map(lambda t: TRANSPORT_TOKENS.get(t) if t else np.nan)
    proto_numeric = pd.to_numeric(
        df["ip_proto"].where(has_v4, df["ipv6_nxt"]).replace("", np.nan), errors="coerce")
    protocol = proto_from_tok.astype("float64").fillna(proto_numeric)
    out["protocol"] = protocol.where(is_ip).round().astype("Int16")
    out["protocol_name"] = [protocol_name(p) if ip else None for p, ip in zip(out["protocol"], out["is_ip"])]
    out["link_protocol"] = [None if ip else _link_protocol(fp) for fp, ip in zip(df["frame_protocols"], out["is_ip"])]
    rep.non_ip_frames = int((~out["is_ip"]).sum())

    tcp_src = _to_num(df["tcp_src_port"], "Int32")
    tcp_dst = _to_num(df["tcp_dst_port"], "Int32")
    udp_src = _to_num(df["udp_src_port"], "Int32")
    udp_dst = _to_num(df["udp_dst_port"], "Int32")
    is_tcp = out["protocol"] == 6
    is_udp = out["protocol"] == 17
    src_port = pd.Series(pd.NA, index=df.index, dtype="Int32")
    dst_port = pd.Series(pd.NA, index=df.index, dtype="Int32")
    src_port = src_port.mask(is_tcp.fillna(False), tcp_src).mask(is_udp.fillna(False), udp_src)
    dst_port = dst_port.mask(is_tcp.fillna(False), tcp_dst).mask(is_udp.fillna(False), udp_dst)

    bad_src = src_port.notna() & ((src_port < 0) | (src_port > 65535))
    bad_dst = dst_port.notna() & ((dst_port < 0) | (dst_port > 65535))
    rep.invalid_ports_cleared = int(bad_src.sum() + bad_dst.sum())
    src_port = src_port.mask(bad_src, pd.NA)
    dst_port = dst_port.mask(bad_dst, pd.NA)
    out["src_port"] = src_port.astype("Int32")
    out["dst_port"] = dst_port.astype("Int32")
    port_proto = out["protocol"].isin(list(PORT_PROTOCOLS)).fillna(False)
    out["ports_missing"] = (port_proto & (out["src_port"].isna() | out["dst_port"].isna())).astype(bool)

    out["tcp_flags"] = _hex_to_int(df["tcp_flags"]).where(is_tcp.fillna(False), pd.NA)
    out["tcp_payload_size"] = _to_num(df["tcp_payload_size"], "Int32").where(is_tcp.fillna(False), pd.NA)
    udp_len = _to_num(df["udp_length"], "Int32")
    out["udp_payload_size"] = (udp_len - 8).clip(lower=0).where(is_udp.fillna(False), pd.NA)
    out["window_size"] = _to_num(df["window_size"], "Int32").where(is_tcp.fillna(False), pd.NA)
    icmp4 = _to_num(df["icmp_type"], "Int16")
    icmp6 = _to_num(df["icmpv6_type"], "Int16")
    out["icmp_type"] = icmp4.where(out["protocol"] == 1, icmp6.where(out["protocol"] == 58, pd.NA)).astype("Int16")

    # --- application metadata (untrusted strings, stored as-is, sanitized later) ---------
    out["dns_query"] = _none_if_empty(df["dns_query"])
    out["dns_is_response"] = _bool_field(df["dns_is_response"])
    out["dns_rcode"] = _to_num(df["dns_rcode"], "Int16")
    answers = (df["dns_answer_a"] + "|" + df["dns_answer_aaaa"]).str.strip("|")
    out["dns_answers"] = _none_if_empty(answers)
    out["tls_sni"] = _none_if_empty(df["tls_sni"])
    out["http_host"] = _none_if_empty(df["http_host"])

    # --- drop invalid IP records --------------------------------------------------------
    out = out[~invalid_ip].copy()
    rep.tcp_udp_missing_ports = int(out["ports_missing"].sum())
    rep.ipv4_packets = int((out["ip_version"] == 4).sum())
    rep.ipv6_packets = int((out["ip_version"] == 6).sum())
    out = out.sort_values(["ts", "frame_no"], kind="stable").reset_index(drop=True)
    rep.output_records = len(out)

    _log_report(rep)
    return out, rep


def _log_report(rep: CleaningReport) -> None:
    log.info("Cleaning: %d records in -> %d records out", rep.input_records, rep.output_records)
    checks = [
        ("malformed tshark lines skipped", rep.malformed_lines),
        ("dropped: missing/invalid timestamp", rep.dropped_missing_timestamp),
        ("dropped: missing/invalid packet length", rep.dropped_missing_length),
        ("dropped: duplicate frame numbers", rep.dropped_duplicate_frames),
        ("dropped: invalid IP address", rep.dropped_invalid_ip),
        ("out-of-range ports cleared to missing", rep.invalid_ports_cleared),
        ("TCP/UDP packets without ports (kept, e.g. IP fragments)", rep.tcp_udp_missing_ports),
        ("non-IP frames kept for summary (ARP etc.)", rep.non_ip_frames),
    ]
    for label, count in checks:
        if count:
            log.info("  - %s: %d", label, count)
    log.info("  - IPv4 packets: %d, IPv6 packets: %d", rep.ipv4_packets, rep.ipv6_packets)
