"""Builds agent_report.json and agent_report.md.

The report has two clearly separated parts:
* `facts`    - deterministic numbers computed by the pipeline (always present)
* `analysis` - the validated LLM interpretation (present when the agent succeeded)
If the LLM is unavailable, a facts-only report is still produced and the failure
reason is recorded - the pipeline never fabricates an analysis.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..utils.io import write_json
from .network_analyzer import AnalysisResult

REPORT_VERSION = 1


def _fmt_bytes(n) -> str:
    if n is None:
        return "n/a"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} GB"


def _pct(x) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def _md_escape(text) -> str:
    """Escape table-breaking characters in (possibly untrusted) values."""
    return str(text).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


def build_report(summary: dict, result: AnalysisResult | None, status: str, error: str | None = None,
                 error_kind: str | None = None, llm_info: dict | None = None,
                 ip_aliases: dict | None = None) -> dict[str, Any]:
    facts = {
        "session": summary.get("session"),
        "totals": summary.get("totals"),
        "protocol_distribution": summary.get("protocol_distribution"),
        "non_ip_protocols": summary.get("non_ip_protocols"),
        "top_destinations": summary.get("top_destinations", [])[:10],
        "top_flows_by_bytes": summary.get("top_flows_by_bytes", [])[:10],
        "longest_flows": summary.get("longest_flows", [])[:5],
        "tcp_connection_states": summary.get("tcp_connection_states"),
        "tls_server_names": summary.get("tls_server_names", [])[:20],
        "dns": {k: summary.get("dns", {}).get(k) for k in
                ("queries", "responses", "unique_names", "top_queried_names", "response_codes", "nxdomain_names")},
        "candidate_observations": summary.get("observations", []),
        "cleaning": summary.get("cleaning"),
    }
    return {
        "report_version": REPORT_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "session_id": summary.get("session", {}).get("session_id"),
        "analysis_status": status,             # completed | failed | skipped
        "analysis_error": error,
        "analysis_error_kind": error_kind,
        "llm": llm_info or {},
        "structured_output_mode": result.mode if result else None,
        "validation_warnings": result.warnings if result else [],
        "analysis": result.analysis.model_dump(mode="json") if result else None,
        "facts": facts,
        "ip_aliases": {v: k for k, v in (ip_aliases or {}).items()},  # local only, never sent to the LLM
    }


def render_markdown(report: dict) -> str:
    f = report["facts"]
    a = report.get("analysis")
    s = f.get("session") or {}
    t = f.get("totals") or {}
    L: list[str] = []
    add = L.append

    add(f"# NetRat Network Activity Report - `{report['session_id']}`")
    add("")
    status = report["analysis_status"]
    if status != "completed":
        add(f"> **LLM analysis {status}.** {report.get('analysis_error') or ''}".rstrip())
        add("> AI interpretation is unavailable; all statistics below were computed directly from the capture.")
        add("")
    else:
        llm = report.get("llm") or {}
        add(f"_Generated {report['generated_at']} · LLM: {llm.get('provider', '?')} / {llm.get('model', '?')} "
            f"· AI interpretation is evidence-based but may be wrong; verify important findings._")
        add("")

    # 1. overview
    add("## 1. Session overview")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    for label, val in [
        ("Session", s.get("session_id")), ("Source", s.get("source")), ("Interface", s.get("interface")),
        ("Capture filter", s.get("capture_filter") or "none"),
        ("Capture started", s.get("capture_started_at")), ("Capture ended", s.get("capture_ended_at")),
        ("Requested duration", f"{s.get('requested_duration_s')} s" if s.get("requested_duration_s") else "n/a"),
        ("Observed traffic span", f"{s.get('observed_duration_s')} s"),
        ("Interrupted", "yes" if s.get("interrupted") else "no"),
    ]:
        add(f"| {label} | {_md_escape(val if val is not None else 'n/a')} |")
    add("")
    if a:
        add(a["session_summary"])
        add("")

    # 2-3. totals
    add("## 2. Totals")
    add("")
    add(f"- **Packets captured:** {t.get('packets', 0):,} ({t.get('ip_packets', 0):,} IP, "
        f"{t.get('non_ip_frames', 0):,} non-IP; IPv4 {t.get('ipv4_packets') or 0:,} / IPv6 {t.get('ipv6_packets') or 0:,})")
    add(f"- **Bytes transferred:** {_fmt_bytes(t.get('bytes'))} ({t.get('bytes', 0):,} bytes)")
    add(f"- **Flows:** {t.get('flows', 0):,} · **Unique IPs:** {t.get('unique_ip_addresses', 0):,}")
    if t.get("avg_bytes_per_second") is not None:
        add(f"- **Average rate:** {t.get('avg_packets_per_second')} pkt/s, {_fmt_bytes(t.get('avg_bytes_per_second'))}/s")
    add("")

    add("## 3. Protocol distribution")
    add("")
    add("| Protocol | Packets | Bytes | Flows | Byte share |")
    add("|---|---:|---:|---:|---:|")
    for p in f.get("protocol_distribution") or []:
        add(f"| {p['protocol']} | {p['packets']:,} | {_fmt_bytes(p['bytes'])} | {p['flows']:,} | {_pct(p['byte_share'])} |")
    if f.get("non_ip_protocols"):
        add("")
        add("Non-IP frames: " + ", ".join(f"{_md_escape(k)} ({v})" for k, v in f["non_ip_protocols"].items()))
    if a and a.get("protocol_analysis"):
        add("")
        for p in a["protocol_analysis"]:
            add(f"- **{_md_escape(p['protocol'])}:** {p['observation']}")
    add("")

    # 4. endpoints
    add("## 4. Top communicating endpoints")
    add("")
    add("| Remote endpoint | Names (SNI / DNS / HTTP) | Protocols | Ports | Flows | Bytes |")
    add("|---|---|---|---|---:|---:|")
    for d in f.get("top_destinations") or []:
        names = ", ".join(_md_escape(n) for n in d.get("names", [])[:3]) or "-"
        add(f"| {d['ip']} ({d['scope']}) | {names} | {', '.join(d['protocols'])} | "
            f"{', '.join(map(str, d['remote_ports'][:5])) or '-'} | {d['flows']} | {_fmt_bytes(d['bytes'])} |")
    if a and a.get("top_destinations"):
        add("")
        for d in a["top_destinations"]:
            add(f"- **{_md_escape(d['endpoint'])}** [{d['status']}]: {d['interpretation']}")
    add("")

    # 5/6. activity
    add("## 5. Likely application and service activity")
    add("")
    if a and a.get("application_activity"):
        add("| Activity | Category | Status | Confidence | Evidence | Flows |")
        add("|---|---|---|---|---|---|")
        for x in a["application_activity"]:
            add(f"| {_md_escape(x['activity'])} | {x['category']} | {x['status']} | {x['confidence']} | "
                f"{_md_escape('; '.join(x['evidence']))} | {', '.join(x['related_flows']) or '-'} |")
    elif a:
        add("_No application activity could be identified with sufficient evidence._")
    else:
        add("_Requires LLM analysis._")
    add("")

    # 7. flows
    add("## 6. Highest data-consuming flows")
    add("")
    add("| Flow | Protocol | Initiator | Responder | Names | Packets | Bytes (out / in) | Duration |")
    add("|---|---|---|---|---|---:|---|---:|")
    for r in f.get("top_flows_by_bytes") or []:
        src = r["src_ip"] + (f":{r['src_port']}" if r.get("src_port") is not None else "")
        dst = r["dst_ip"] + (f":{r['dst_port']}" if r.get("dst_port") is not None else "")
        names = ", ".join(_md_escape(n) for n in (r.get("tls_sni") or r.get("http_hosts") or r.get("dns_resolved_names") or [])[:2]) or "-"
        add(f"| {r['flow_id']} | {r['protocol']} | {src} | {dst} | {names} | {r['packets']:,} | "
            f"{_fmt_bytes(r['bytes'])} ({_fmt_bytes(r['forward_bytes'])} / {_fmt_bytes(r['reverse_bytes'])}) | {r['duration_s']} s |")
    if a and a.get("traffic_insights"):
        add("")
        add("**Traffic insights**")
        add("")
        for x in a["traffic_insights"]:
            refs = f" _(flows: {', '.join(x['related_flows'])})_" if x["related_flows"] else ""
            add(f"- **{_md_escape(x['title'])}:** {x['detail']}{refs}")
    add("")

    # 8. anomalies
    add("## 7. Unusual traffic observations")
    add("")
    obs = f.get("candidate_observations") or []
    if obs:
        add("Rule-based candidate indicators (computed by the pipeline, not verdicts):")
        add("")
        for o in obs:
            add(f"- `{o['id']}` **{o['title']}** - {o['detail']}")
        add("")
    if a:
        if a.get("anomalies"):
            add("Agent assessment:")
            add("")
            for x in a["anomalies"]:
                add(f"### {_md_escape(x['title'])} ({x['severity']}, {x['status']})")
                add("")
                add(x["description"])
                add("")
                add(f"- **Why noteworthy:** {x['why_noteworthy']}")
                add(f"- **Evidence:** {_md_escape('; '.join(x['evidence']))}")
                if x["benign_explanations"]:
                    add(f"- **Possible benign explanations:** {'; '.join(x['benign_explanations'])}")
                refs = x["related_flows"] + x["related_observations"]
                if refs:
                    add(f"- **References:** {', '.join(refs)}")
                add("")
        else:
            add("_The agent did not identify anomalies._")
            add("")
    elif not obs:
        add("_No candidate observations._")
        add("")

    # 9. security
    add("## 8. Potential security concerns")
    add("")
    if a and a.get("security_observations"):
        for x in a["security_observations"]:
            add(f"- **{_md_escape(x['title'])}** ({x['severity']}): {x['detail']}")
    elif a:
        add("_No security concerns were identified from the available evidence._")
    else:
        add("_Requires LLM analysis._")
    add("")

    # 10. recommendations
    add("## 9. Recommendations")
    add("")
    if a and a.get("recommendations"):
        for x in a["recommendations"]:
            add(f"- **[{x['priority']}] {x['action']}** - {x['rationale']}")
    else:
        add("_None._" if a else "_Requires LLM analysis._")
    add("")

    # 11. limitations
    add("## 10. Limitations and confidence")
    add("")
    if a:
        add(f"**Overall confidence:** {a['confidence']} - {a['confidence_rationale']}")
        add("")
        for lim in a.get("limitations") or []:
            add(f"- {lim}")
    add("- Encrypted payloads are not inspected; identification relies on metadata (SNI, DNS, ports, volumes).")
    add("- Only traffic visible on the captured interface during the capture window is included.")
    if report.get("validation_warnings"):
        add("")
        add("**Evidence-check warnings** (unsupported references removed from the AI output):")
        add("")
        for w in report["validation_warnings"]:
            add(f"- {_md_escape(w)}")
    add("")

    # data quality appendix
    c = f.get("cleaning") or {}
    add("## Appendix: data quality")
    add("")
    add(f"Records in: {c.get('input_records', 0):,} · out: {c.get('output_records', 0):,} · "
        f"malformed lines: {c.get('malformed_lines', 0)} · invalid IP dropped: {c.get('dropped_invalid_ip', 0)} · "
        f"duplicates dropped: {c.get('dropped_duplicate_frames', 0)} · TCP/UDP without ports: {c.get('tcp_udp_missing_ports', 0)}")
    if report.get("ip_aliases"):
        add("")
        add("Private IP aliases used in the AI text (local only, not sent to the LLM): " +
            ", ".join(f"{k} = {v}" for k, v in report["ip_aliases"].items()))
    add("")
    return "\n".join(L)


def save_report(report: dict, json_path: Path, md_path: Path) -> None:
    write_json(json_path, report)
    md_path.write_text(render_markdown(report), encoding="utf-8")
