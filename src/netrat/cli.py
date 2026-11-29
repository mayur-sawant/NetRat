"""Command-line entry point (`python main.py ...`)."""

from __future__ import annotations

import argparse
import sys
import textwrap
from pathlib import Path

from .capture import CaptureError, TSharkNotFoundError, find_tshark, list_interfaces, resolve_interface
from .config import Settings, load_settings
from .pipeline import analyze, capture_into_session, import_pcap_into_session, load_processed, process_session
from .session import create_session, list_sessions, open_session
from .utils.logging_utils import attach_session_log, detach_handler, get_logger, setup_logging

log = get_logger("cli")

EPILOG = """examples:
  python main.py                              capture with .env settings, then analyse
  python main.py -i "Wi-Fi" -d 60             capture 60 s on Wi-Fi, then analyse
  python main.py --list-interfaces            show capture interfaces
  python main.py --capture-only               capture + process, no LLM call
  python main.py --analyze-session <ID>       (re)run the agent on one explicit session
  python main.py --import-pcap file.pcapng    analyse an existing capture as a new session
  python main.py --no-llm                     facts-only report (no API key needed)
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netrat", description="NetRat - GenAI network activity analysis agent",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EPILOG)
    p.add_argument("-i", "--interface", help="capture interface name or tshark index (overrides NETRAT_INTERFACE)")
    p.add_argument("-d", "--duration", type=int, help="capture duration in seconds (overrides NETRAT_CAPTURE_DURATION)")
    p.add_argument("-f", "--filter", dest="capture_filter", help="BPF capture filter (overrides NETRAT_CAPTURE_FILTER)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--list-interfaces", action="store_true", help="list capture interfaces and exit")
    mode.add_argument("--list-sessions", action="store_true", help="list stored sessions and exit")
    mode.add_argument("--capture-only", action="store_true", help="capture and process, but do not call the LLM")
    mode.add_argument("--analyze-session", metavar="SESSION_ID", help="analyse an explicitly chosen existing session")
    mode.add_argument("--import-pcap", metavar="PCAP", type=Path, help="create a new session from an existing pcap/pcapng")
    p.add_argument("--reprocess", action="store_true", help="with --analyze-session: rebuild packets/flows from the pcap")
    p.add_argument("--no-llm", action="store_true", help="skip the LLM; write a facts-only report")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    return p


def _choose_interface(settings: Settings, tshark: str) -> str:
    interfaces = list_interfaces(tshark)
    requested = settings.capture.interface
    if not requested:
        print("\nAvailable capture interfaces:")
        for i in interfaces:
            print(f"  {i.index:>3}. {i.label}")
        if not sys.stdin.isatty():
            raise CaptureError("No interface configured. Set NETRAT_INTERFACE in .env or pass -i.")
        requested = input("\nInterface number or name (tip: set NETRAT_INTERFACE in .env): ").strip()
    return resolve_interface(requested, interfaces)


def _print_summary(report: dict, session) -> None:
    f = report["facts"]
    t = f["totals"] or {}
    a = report.get("analysis")
    line = "=" * 70
    print(f"\n{line}\nNetRat session {report['session_id']}\n{line}")
    print(f"Packets: {t.get('packets', 0):,}   Bytes: {t.get('bytes', 0):,}   Flows: {t.get('flows', 0):,}   "
          f"Unique IPs: {t.get('unique_ip_addresses', 0):,}")
    protos = ", ".join(f"{p['protocol']} {p['byte_share'] * 100:.0f}%" for p in (f.get("protocol_distribution") or [])[:4]
                       if p.get("byte_share") is not None)
    if protos:
        print(f"Protocols (by bytes): {protos}")
    if a:
        print("\nSummary:")
        print(textwrap.fill(a["session_summary"], width=70, initial_indent="  ", subsequent_indent="  "))
        if a["application_activity"]:
            print("\nLikely activity:")
            for x in a["application_activity"][:6]:
                print(f"  - {x['activity']} [{x['status']}, {x['confidence']} confidence]")
        if a["anomalies"]:
            print("\nNoteworthy:")
            for x in a["anomalies"][:5]:
                print(f"  - ({x['severity']}) {x['title']}")
        print(f"\nConfidence: {a['confidence']}")
    else:
        print(f"\nLLM analysis {report['analysis_status']}: {report.get('analysis_error')}")
        for o in (f.get("candidate_observations") or [])[:5]:
            print(f"  - [{o['id']}] {o['title']}")
    if report.get("validation_warnings"):
        print(f"\nEvidence check removed {len(report['validation_warnings'])} unsupported reference(s); see report.")
    print(f"\nReport: {session.report_md_path}\nJSON:   {session.report_json_path}\n{line}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.verbose)
    try:
        settings = load_settings()
    except ValueError as exc:
        log.error("Configuration error: %s", exc)
        return 2
    if args.interface:
        settings.capture.interface = args.interface
    if args.duration is not None:
        if args.duration <= 0:
            log.error("--duration must be positive")
            return 2
        settings.capture.duration = args.duration
    if args.capture_filter is not None:
        settings.capture.capture_filter = args.capture_filter

    if args.list_sessions:
        sessions = list_sessions(settings.sessions_dir)
        if not sessions:
            print("No sessions yet.")
        for s in sessions:
            print(f"{s['session_id']}  {s.get('status', '?'):<22} packets={s.get('packets', '-')}  "
                  f"source={s.get('source', '-')}")
        return 0

    try:
        tshark = find_tshark(settings.capture.tshark_path)
    except TSharkNotFoundError as exc:
        log.error(str(exc))
        return 3

    if args.list_interfaces:
        try:
            for i in list_interfaces(tshark):
                print(f"{i.index:>3}. {i.label}    [{i.device}]")
        except CaptureError as exc:
            log.error(str(exc))
            return 3
        return 0

    if not args.no_llm and not args.capture_only and not settings.llm.is_configured:
        log.warning("LLM_PROVIDER / LLM_MODEL not configured - a facts-only report will be produced. "
                    "See .env.example.")

    session = None
    handler = None
    try:
        if args.analyze_session:
            session = open_session(settings.sessions_dir, args.analyze_session)
            handler = attach_session_log(session.session_dir)
            log.info("Analysis-only mode for explicitly selected session %s", session.session_id)
            loaded = None if args.reprocess else load_processed(session)
            if loaded:
                summary, agent_input, aliases = loaded
            else:
                if not session.pcap_path.exists():
                    raise FileNotFoundError(f"Session pcap missing: {session.pcap_path}")
                processed = process_session(session, settings, tshark)
                summary, agent_input, aliases = processed.summary, processed.agent_input, processed.ip_aliases
        else:
            source = "imported_pcap" if args.import_pcap else "live_capture"
            session = create_session(settings.raw_dir, settings.sessions_dir, source=source)
            handler = attach_session_log(session.session_dir)
            log.info("New session %s", session.session_id)
            if args.import_pcap:
                import_pcap_into_session(session, args.import_pcap)
            else:
                interface = _choose_interface(settings, tshark)
                capture_into_session(session, settings, tshark, interface)
            processed = process_session(session, settings, tshark)
            summary, agent_input, aliases = processed.summary, processed.agent_input, processed.ip_aliases
            if args.capture_only:
                log.info("Capture-only mode: skipping LLM. Analyse later with: "
                         "python main.py --analyze-session %s", session.session_id)
                return 0

        report = analyze(session, settings, summary, agent_input, aliases, skip_llm=args.no_llm)
        _print_summary(report, session)
        return 0 if report["analysis_status"] in ("completed", "skipped") else 1
    except KeyboardInterrupt:
        log.error("Aborted by user")
        return 130
    except (CaptureError, FileNotFoundError, RuntimeError) as exc:
        log.error(str(exc))
        if session is not None:
            session.update_metadata(status="failed", error=str(exc))
        return 1
    finally:
        if handler is not None:
            detach_handler(handler)
