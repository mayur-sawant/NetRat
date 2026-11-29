"""Capture-session isolation.

Every run gets its own session ID and directory. All pipeline stages receive explicit
paths from a `Session` object - nothing globs data directories for "whatever files
exist", so stale captures from earlier runs can never leak into the current analysis.

Layout:
    data/raw/<session_id>.pcapng
    data/sessions/<session_id>/
        session.json          metadata (interface, timestamps, status)
        packets.parquet       cleaned packet metadata
        flows.parquet         constructed flows
        network_summary.json  full deterministic summary
        agent_input.json      compact, sanitized context actually sent to the LLM
        agent_report.json     validated report
        agent_report.md       human-readable report
        pipeline.log          full log of the run
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .utils.io import read_json, write_json

SESSION_ID_RE = re.compile(r"^session_\d{8}_\d{6}_[0-9a-f]{4}$")


def new_session_id(now: datetime | None = None) -> str:
    now = now or datetime.now()
    return f"session_{now:%Y%m%d_%H%M%S}_{secrets.token_hex(2)}"


@dataclass
class Session:
    session_id: str
    session_dir: Path
    pcap_path: Path

    # --- file locations -------------------------------------------------------------
    @property
    def metadata_path(self) -> Path:
        return self.session_dir / "session.json"

    @property
    def packets_path(self) -> Path:
        return self.session_dir / "packets.parquet"

    @property
    def flows_path(self) -> Path:
        return self.session_dir / "flows.parquet"

    @property
    def summary_path(self) -> Path:
        return self.session_dir / "network_summary.json"

    @property
    def agent_input_path(self) -> Path:
        return self.session_dir / "agent_input.json"

    @property
    def report_json_path(self) -> Path:
        return self.session_dir / "agent_report.json"

    @property
    def report_md_path(self) -> Path:
        return self.session_dir / "agent_report.md"

    @property
    def raw_tsv_path(self) -> Path:
        return self.session_dir / "packets_raw.tsv"

    # --- metadata ---------------------------------------------------------------------
    def load_metadata(self) -> dict[str, Any]:
        if self.metadata_path.exists():
            return read_json(self.metadata_path)
        return {"session_id": self.session_id}

    def update_metadata(self, **fields: Any) -> dict[str, Any]:
        meta = self.load_metadata()
        meta.update(fields)
        meta["session_id"] = self.session_id
        meta["pcap_path"] = str(self.pcap_path)
        write_json(self.metadata_path, meta)
        return meta


def create_session(raw_dir: Path, sessions_dir: Path, source: str = "live_capture") -> Session:
    raw_dir.mkdir(parents=True, exist_ok=True)
    sessions_dir.mkdir(parents=True, exist_ok=True)
    while True:
        session_id = new_session_id()
        session_dir = sessions_dir / session_id
        if not session_dir.exists():
            break
    session_dir.mkdir(parents=True)
    session = Session(session_id, session_dir, raw_dir / f"{session_id}.pcapng")
    session.update_metadata(
        source=source,
        created_at=datetime.now(timezone.utc).isoformat(),
        status="created",
    )
    return session


def open_session(sessions_dir: Path, session_id: str) -> Session:
    """Open an existing session by its explicit ID (used by analysis-only mode)."""
    session_id = session_id.strip().rstrip("/\\")
    session_id = Path(session_id).name  # allow passing the session directory path
    session_dir = sessions_dir / session_id
    if not session_dir.is_dir():
        raise FileNotFoundError(f"Session not found: {session_dir}")
    meta_path = session_dir / "session.json"
    if not meta_path.exists():
        raise FileNotFoundError(f"Session metadata missing: {meta_path}")
    meta = read_json(meta_path)
    pcap = Path(meta.get("pcap_path", ""))
    return Session(session_id, session_dir, pcap)


def list_sessions(sessions_dir: Path) -> list[dict[str, Any]]:
    if not sessions_dir.exists():
        return []
    out = []
    for d in sorted(sessions_dir.iterdir()):
        meta = d / "session.json"
        if d.is_dir() and meta.exists():
            try:
                out.append(read_json(meta))
            except ValueError:
                continue
    return out
