"""Packet metadata extraction from a pcapng with `tshark -T fields`.

Only header/metadata fields are extracted - no application payload contents.

Differences from the original capture_pipeline.py extraction:
* IPv6 fields are extracted (previously IPv6 packets were silently discarded).
* `frame.protocols` is extracted so the real transport protocol can be determined
  (needed to avoid reading the *embedded* TCP/UDP header of ICMP error messages).
* All occurrences are aggregated with "|" so DNS answers / multiple names are kept;
  scalar fields use the first (outermost) occurrence.
* Tab-separated, unquoted output parsed line-by-line: malformed lines (wrong field
  count) are counted and dropped instead of crashing pandas' CSV parser.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from ..utils.logging_utils import get_logger

log = get_logger("extraction")

AGGREGATOR = "|"

# (tshark field, column name). Order defines the TSV column order.
FIELDS: list[tuple[str, str]] = [
    ("frame.number", "frame_no"),
    ("frame.time_epoch", "timestamp"),
    ("frame.len", "packet_size"),
    ("frame.protocols", "frame_protocols"),
    ("_ws.col.Protocol", "app_protocol"),
    ("ip.src", "ip_src"),
    ("ip.dst", "ip_dst"),
    ("ip.proto", "ip_proto"),
    ("ip.ttl", "ip_ttl"),
    ("ipv6.src", "ipv6_src"),
    ("ipv6.dst", "ipv6_dst"),
    ("ipv6.nxt", "ipv6_nxt"),
    ("ipv6.hlim", "ipv6_hlim"),
    ("tcp.srcport", "tcp_src_port"),
    ("tcp.dstport", "tcp_dst_port"),
    ("tcp.len", "tcp_payload_size"),
    ("tcp.flags", "tcp_flags"),
    ("tcp.window_size_value", "window_size"),
    ("udp.srcport", "udp_src_port"),
    ("udp.dstport", "udp_dst_port"),
    ("udp.length", "udp_length"),
    ("icmp.type", "icmp_type"),
    ("icmpv6.type", "icmpv6_type"),
    ("dns.qry.name", "dns_query"),
    ("dns.flags.response", "dns_is_response"),
    ("dns.flags.rcode", "dns_rcode"),
    ("dns.a", "dns_answer_a"),
    ("dns.aaaa", "dns_answer_aaaa"),
    ("tls.handshake.extensions_server_name", "tls_sni"),
    ("http.host", "http_host"),
]

COLUMNS = [c for _, c in FIELDS]

# Columns where every occurrence is meaningful (kept as "|"-joined unique values).
MULTI_VALUE_COLUMNS = {"dns_query", "dns_answer_a", "dns_answer_aaaa", "tls_sni", "http_host"}


@dataclass
class ExtractionResult:
    packets: pd.DataFrame
    total_lines: int
    malformed_lines: int


def build_tshark_command(tshark: str, pcap_path: Path) -> list[str]:
    cmd = [tshark, "-r", str(pcap_path), "-n", "-T", "fields"]
    for field_name, _ in FIELDS:
        cmd.extend(["-e", field_name])
    cmd.extend([
        "-E", "header=n",
        "-E", "separator=/t",
        "-E", "quote=n",
        "-E", "occurrence=a",
        "-E", f"aggregator={AGGREGATOR}",
    ])
    return cmd


def _first(value: str) -> str:
    return value.split(AGGREGATOR, 1)[0] if value else value


def _unique_join(value: str) -> str:
    if not value:
        return value
    seen: list[str] = []
    for part in value.split(AGGREGATOR):
        part = part.strip()
        if part and part not in seen:
            seen.append(part)
    return AGGREGATOR.join(seen)


def parse_tshark_fields(lines) -> ExtractionResult:
    """Parse tshark TSV output (an iterable of lines) into a raw string DataFrame.

    Empty strings mean "field not present in this packet".
    """
    n_cols = len(COLUMNS)
    rows: list[list[str]] = []
    total = malformed = 0
    multi_idx = [i for i, c in enumerate(COLUMNS) if c in MULTI_VALUE_COLUMNS]
    multi_set = set(multi_idx)
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        total += 1
        parts = line.split("\t")
        if len(parts) != n_cols:
            malformed += 1
            continue
        for i in range(n_cols):
            parts[i] = _unique_join(parts[i]) if i in multi_set else _first(parts[i])
        rows.append(parts)
    df = pd.DataFrame(rows, columns=COLUMNS, dtype="object")
    return ExtractionResult(df, total, malformed)


def extract_packets(tshark: str, pcap_path: Path, tsv_path: Path, keep_tsv: bool = False) -> ExtractionResult:
    """Run tshark over the session pcap and parse the per-packet metadata."""
    if not pcap_path.exists():
        raise FileNotFoundError(f"Capture file not found: {pcap_path}")
    cmd = build_tshark_command(tshark, pcap_path)
    log.debug("Running: %s", " ".join(cmd))
    with open(tsv_path, "w", encoding="utf-8", errors="replace", newline="\n") as out:
        proc = subprocess.run(cmd, stdout=out, stderr=subprocess.PIPE, text=True,
                              encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        # tshark returns 2 for e.g. a truncated final packet but still writes the rest
        if tsv_path.stat().st_size == 0:
            raise RuntimeError(f"tshark field extraction failed: {proc.stderr.strip()}")
        log.warning("tshark reported a problem while reading the capture (continuing): %s",
                    proc.stderr.strip()[:300])
    try:
        with open(tsv_path, "r", encoding="utf-8", errors="replace") as fh:
            result = parse_tshark_fields(fh)
    finally:
        if not keep_tsv:
            tsv_path.unlink(missing_ok=True)
    log.info("Extracted %d packet records (%d malformed lines skipped)",
             len(result.packets), result.malformed_lines)
    return result
