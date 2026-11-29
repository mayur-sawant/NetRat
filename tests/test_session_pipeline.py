"""Session isolation and pipeline orchestration (tshark and LLM are mocked)."""

import json

import pytest

import netrat.pipeline as pipeline
from conftest import raw_df
from netrat.capture.tshark import CaptureError, Interface, parse_interface_list, resolve_interface
from netrat.config import Settings
from netrat.processing.extraction import ExtractionResult
from netrat.session import SESSION_ID_RE, create_session, list_sessions, open_session
from test_agent import FakeStructuredLLM, valid_analysis


@pytest.fixture
def settings(tmp_path):
    s = Settings(data_dir=tmp_path / "data")
    return s


def test_sessions_are_unique_and_isolated(settings):
    a = create_session(settings.raw_dir, settings.sessions_dir)
    b = create_session(settings.raw_dir, settings.sessions_dir)
    assert a.session_id != b.session_id
    assert SESSION_ID_RE.match(a.session_id)
    assert a.session_dir != b.session_dir and a.pcap_path != b.pcap_path
    assert a.pcap_path.parent == settings.raw_dir
    assert {s["session_id"] for s in list_sessions(settings.sessions_dir)} == {a.session_id, b.session_id}


def test_open_session_requires_existing_explicit_id(settings):
    s = create_session(settings.raw_dir, settings.sessions_dir)
    assert open_session(settings.sessions_dir, s.session_id).pcap_path == s.pcap_path
    assert open_session(settings.sessions_dir, str(s.session_dir)).session_id == s.session_id
    with pytest.raises(FileNotFoundError):
        open_session(settings.sessions_dir, "session_19990101_000000_dead")


def _fake_extract(rows, seen):
    def fake(tshark, pcap_path, tsv_path, keep_tsv=False):
        seen.append(pcap_path)
        return ExtractionResult(raw_df(rows), len(rows), 0)
    return fake


def test_processing_uses_only_the_session_pcap(settings, monkeypatch, tcp_session_rows):
    old = create_session(settings.raw_dir, settings.sessions_dir)
    old.pcap_path.write_bytes(b"old")
    current = create_session(settings.raw_dir, settings.sessions_dir)
    current.pcap_path.write_bytes(b"new")
    seen = []
    monkeypatch.setattr(pipeline, "extract_packets", _fake_extract(tcp_session_rows, seen))

    processed = pipeline.process_session(current, settings, "tshark")
    assert seen == [current.pcap_path]
    for path in (current.packets_path, current.flows_path, current.summary_path, current.agent_input_path):
        assert path.exists()
    assert not old.packets_path.exists()   # the old session was never touched
    assert processed.summary["session"]["session_id"] == current.session_id
    agent_input = json.loads(current.agent_input_path.read_text(encoding="utf-8"))
    assert agent_input["session"]["session_id"] == current.session_id


def test_full_analysis_with_mocked_llm(settings, monkeypatch, tcp_session_rows):
    s = create_session(settings.raw_dir, settings.sessions_dir)
    s.pcap_path.write_bytes(b"x")
    monkeypatch.setattr(pipeline, "extract_packets", _fake_extract(tcp_session_rows, []))
    p = pipeline.process_session(s, settings, "tshark")
    flow_ids = list(p.agent_input["flows"])
    analysis = valid_analysis(session_id=s.session_id)
    for section in ("application_activity", "top_destinations", "anomalies"):
        analysis[section][0]["related_flows"] = flow_ids[:1]
    analysis["application_activity"][0]["related_names"] = ["www.example.com"]
    analysis["top_destinations"][0]["names"] = ["www.example.com"]
    analysis["top_destinations"][0]["endpoint"] = "142.250.1.1"
    analysis["anomalies"][0]["related_observations"] = []

    report = pipeline.analyze(s, settings, p.summary, p.agent_input, p.ip_aliases,
                              llm=FakeStructuredLLM(result=analysis))
    assert report["analysis_status"] == "completed"
    assert report["validation_warnings"] == []
    assert s.report_json_path.exists() and s.report_md_path.exists()
    assert json.loads(s.report_json_path.read_text(encoding="utf-8"))["session_id"] == s.session_id
    assert s.load_metadata()["status"] == "analysis_completed"


def test_llm_failure_is_graceful(settings, monkeypatch, tcp_session_rows):
    s = create_session(settings.raw_dir, settings.sessions_dir)
    s.pcap_path.write_bytes(b"x")
    monkeypatch.setattr(pipeline, "extract_packets", _fake_extract(tcp_session_rows, []))
    p = pipeline.process_session(s, settings, "tshark")

    class Boom(Exception):
        status_code = 429
    report = pipeline.analyze(s, settings, p.summary, p.agent_input, p.ip_aliases,
                              llm=FakeStructuredLLM(exc=Boom("rate limited")))
    assert report["analysis_status"] == "failed" and report["analysis_error_kind"] == "rate_limit"
    assert s.report_md_path.exists()

    # no provider configured at all -> config failure, still a report
    report = pipeline.analyze(s, settings, p.summary, p.agent_input, p.ip_aliases)
    assert report["analysis_status"] == "failed" and report["analysis_error_kind"] == "config"


def test_interface_parsing_and_resolution():
    out = "1. \\Device\\NPF_{AAA} (Wi-Fi)\n2. eth0\n3. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)\n"
    ifaces = parse_interface_list(out)
    assert [i.index for i in ifaces] == ["1", "2", "3"]
    assert resolve_interface("wi-fi", ifaces) == "\\Device\\NPF_{AAA}"
    assert resolve_interface("eth0", ifaces) == "eth0"
    assert resolve_interface("1", ifaces) == "\\Device\\NPF_{AAA}"
    with pytest.raises(CaptureError):
        resolve_interface("wlan9", ifaces)
    assert resolve_interface("anything", []) == "anything"
    assert Interface("1", "dev", "").label == "dev"


def test_cli_analysis_only_requires_existing_session(monkeypatch, tmp_path):
    from netrat import cli
    monkeypatch.setenv("NETRAT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(cli, "find_tshark", lambda *_: "tshark")
    assert cli.main(["--analyze-session", "session_19990101_000000_dead", "--no-llm"]) == 1
    with pytest.raises(SystemExit):
        cli.main(["--capture-only", "--analyze-session", "x"])  # mutually exclusive modes
