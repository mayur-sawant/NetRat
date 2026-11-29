"""End-to-end orchestration for ONE session.

    capture (optional) -> extract -> clean -> flows -> summary -> agent input -> LLM -> report

Every function takes an explicit `Session`; nothing here discovers files by globbing.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from .agent import AgentError, LLMConfigError, NetworkAnalyzer, build_report, create_chat_model, save_report
from .capture import run_capture
from .config import Settings
from .features import build_agent_input, build_flows, build_network_summary
from .processing import clean_packets, extract_packets
from .session import Session
from .utils.io import read_json, write_json
from .utils.logging_utils import get_logger

log = get_logger("pipeline")


@dataclass
class ProcessedSession:
    packets: pd.DataFrame
    flows: pd.DataFrame
    summary: dict
    agent_input: dict
    ip_aliases: dict


def capture_into_session(session: Session, settings: Settings, tshark: str, interface: str) -> None:
    c = settings.capture
    log.info("Capturing on %s for %d s -> %s", interface, c.duration, session.pcap_path.name)
    log.info("Press Ctrl+C to stop early (captured packets are kept).")
    session.update_metadata(status="capturing", interface=interface, requested_duration=c.duration,
                            capture_filter=c.capture_filter)
    try:
        result = run_capture(tshark, interface, c.duration, session.pcap_path, c.capture_filter)
    except Exception as exc:
        session.update_metadata(status="capture_failed", error=str(exc))
        raise
    session.update_metadata(
        status="captured", capture_started_at=result.started_at, capture_ended_at=result.ended_at,
        actual_duration=result.actual_duration, interrupted=result.interrupted, pcap_size=result.file_size)
    log.info("Capture complete: %.1f s, %d bytes%s", result.actual_duration, result.file_size,
             " (interrupted)" if result.interrupted else "")


def import_pcap_into_session(session: Session, source: Path) -> None:
    """Copy an existing capture into a NEW session (explicit user choice)."""
    if not source.is_file():
        raise FileNotFoundError(f"PCAP not found: {source}")
    shutil.copy2(source, session.pcap_path)
    session.update_metadata(status="captured", source="imported_pcap", imported_from=str(source.resolve()),
                            pcap_size=session.pcap_path.stat().st_size)
    log.info("Imported %s into %s", source, session.session_id)


def process_session(session: Session, settings: Settings, tshark: str) -> ProcessedSession:
    p = settings.processing
    log.info("[1/4] Extracting packet metadata with tshark")
    extracted = extract_packets(tshark, session.pcap_path, session.raw_tsv_path, keep_tsv=p.keep_raw_tsv)

    log.info("[2/4] Cleaning and validating packets")
    packets, cleaning = clean_packets(extracted.packets, extracted.malformed_lines)
    packets.to_parquet(session.packets_path, index=False)

    log.info("[3/4] Building bidirectional flows (idle timeout %.0f s)", p.flow_idle_timeout)
    flows = build_flows(packets, idle_timeout=p.flow_idle_timeout)
    flows.to_parquet(session.flows_path, index=False)

    log.info("[4/4] Building network summary and agent context")
    meta = session.load_metadata()
    summary = build_network_summary(packets, flows, cleaning.to_dict(), meta, top_n=p.top_n)
    write_json(session.summary_path, summary)
    agent_input, aliases = build_agent_input(summary, top_n=p.top_n, redact_private_ips=p.redact_private_ips,
                                             max_chars=p.max_agent_input_chars)
    write_json(session.agent_input_path, agent_input)
    session.update_metadata(status="processed", packets=len(packets), flows=len(flows), ip_aliases=aliases)
    log.info("Agent context: %d characters (%s)", len(session.agent_input_path.read_text(encoding="utf-8")),
             session.agent_input_path.name)
    return ProcessedSession(packets, flows, summary, agent_input, aliases)


def load_processed(session: Session) -> tuple[dict, dict, dict] | None:
    if session.summary_path.exists() and session.agent_input_path.exists():
        aliases = session.load_metadata().get("ip_aliases", {})
        return read_json(session.summary_path), read_json(session.agent_input_path), aliases
    return None


def analyze(session: Session, settings: Settings, summary: dict, agent_input: dict, ip_aliases: dict,
            skip_llm: bool = False, llm=None) -> dict:
    """Run the agent and write agent_report.json / agent_report.md. Never raises for LLM errors."""
    llm_info = {"provider": settings.llm.provider or None, "model": settings.llm.model or None}
    result, status, error, kind = None, "completed", None, None

    if skip_llm:
        status, error = "skipped", "LLM analysis disabled (--no-llm)."
    elif (summary.get("totals") or {}).get("packets", 0) == 0:
        status, error = "skipped", "No packets were captured, so there is nothing to analyse."
    else:
        try:
            model = llm if llm is not None else create_chat_model(settings.llm)
            log.info("Sending compact context to LLM (%s / %s)", llm_info["provider"], llm_info["model"])
            analyzer = NetworkAnalyzer(model, structured_mode=settings.llm.structured_mode)
            result = analyzer.analyze(agent_input)
            log.info("LLM analysis validated (%s mode, %d attempt(s))", result.mode, result.attempts)
        except LLMConfigError as exc:
            status, error, kind = "failed", str(exc), "config"
        except AgentError as exc:
            status, error, kind = "failed", str(exc), exc.kind
        if error:
            log.error("LLM analysis %s: %s", status, error)

    report = build_report(summary, result, status, error, kind, llm_info, ip_aliases)
    save_report(report, session.report_json_path, session.report_md_path)
    session.update_metadata(status=f"analysis_{status}", analysis_error=error)
    log.info("Reports written: %s, %s", session.report_json_path.name, session.report_md_path.name)
    return report
