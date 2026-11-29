"""Central configuration loaded from environment variables (and an optional .env file).

Nothing here is hardcoded per machine: interface, capture duration, TShark path and
LLM provider are all configurable. API keys are only ever read from the environment.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _load_dotenv() -> None:
    """Load PROJECT_ROOT/.env if python-dotenv is installed. Existing env vars win."""
    try:
        from dotenv import load_dotenv
    except ImportError:  # optional dependency
        return
    env_file = PROJECT_ROOT / ".env"
    if env_file.exists():
        load_dotenv(env_file, override=False)


def _env_str(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return value.strip() if value is not None and value.strip() != "" else default


def _env_int(name: str, default: int) -> int:
    raw = _env_str(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}") from exc


def _env_float(name: str, default: float) -> float:
    raw = _env_str(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be a number, got {raw!r}") from exc


def _env_bool(name: str, default: bool) -> bool:
    raw = _env_str(name).lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


@dataclass
class CaptureSettings:
    interface: str = ""            # interface name ("Wi-Fi", "eth0") or tshark index ("5")
    duration: int = 30             # seconds
    capture_filter: str = ""       # optional BPF filter, e.g. "not port 22"
    tshark_path: str = ""          # optional explicit path to tshark executable


@dataclass
class ProcessingSettings:
    flow_idle_timeout: float = 120.0   # seconds of silence that splits a flow
    top_n: int = 15                    # items per ranked list in the agent context
    max_agent_input_chars: int = 60000 # hard cap on the JSON sent to the LLM
    redact_private_ips: bool = True    # replace private/LAN IPs with aliases for the LLM
    keep_raw_tsv: bool = False         # keep tshark's intermediate field dump


@dataclass
class LLMSettings:
    provider: str = ""          # LangChain provider id: google_genai, anthropic, openai, ollama, ...
    model: str = ""
    api_key: str = ""
    temperature: float = 0.0
    timeout: float = 120.0
    max_retries: int = 2
    structured_mode: str = "auto"   # auto | native | json
    base_url: str = ""              # optional, e.g. for ollama or OpenAI-compatible servers

    @property
    def is_configured(self) -> bool:
        return bool(self.provider and self.model)


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "data")
    capture: CaptureSettings = field(default_factory=CaptureSettings)
    processing: ProcessingSettings = field(default_factory=ProcessingSettings)
    llm: LLMSettings = field(default_factory=LLMSettings)

    @property
    def raw_dir(self) -> Path:
        return self.data_dir / "raw"

    @property
    def sessions_dir(self) -> Path:
        return self.data_dir / "sessions"


def load_settings(load_env_file: bool = True) -> Settings:
    if load_env_file:
        _load_dotenv()

    data_dir_raw = _env_str("NETRAT_DATA_DIR")
    data_dir = Path(data_dir_raw).expanduser() if data_dir_raw else PROJECT_ROOT / "data"
    if not data_dir.is_absolute():
        data_dir = PROJECT_ROOT / data_dir

    capture = CaptureSettings(
        interface=_env_str("NETRAT_INTERFACE"),
        duration=_env_int("NETRAT_CAPTURE_DURATION", 30),
        capture_filter=_env_str("NETRAT_CAPTURE_FILTER"),
        tshark_path=_env_str("NETRAT_TSHARK_PATH"),
    )
    processing = ProcessingSettings(
        flow_idle_timeout=_env_float("NETRAT_FLOW_IDLE_TIMEOUT", 120.0),
        top_n=_env_int("NETRAT_TOP_N", 15),
        max_agent_input_chars=_env_int("NETRAT_MAX_AGENT_INPUT_CHARS", 60000),
        redact_private_ips=_env_bool("NETRAT_REDACT_PRIVATE_IPS", True),
        keep_raw_tsv=_env_bool("NETRAT_KEEP_RAW_TSV", False),
    )
    llm = LLMSettings(
        provider=_env_str("LLM_PROVIDER").lower(),
        model=_env_str("LLM_MODEL"),
        api_key=_env_str("LLM_API_KEY"),
        temperature=_env_float("LLM_TEMPERATURE", 0.0),
        timeout=_env_float("LLM_TIMEOUT", 120.0),
        max_retries=_env_int("LLM_MAX_RETRIES", 2),
        structured_mode=_env_str("LLM_STRUCTURED_MODE", "auto").lower(),
        base_url=_env_str("LLM_BASE_URL"),
    )
    if capture.duration <= 0:
        raise ValueError("NETRAT_CAPTURE_DURATION must be a positive number of seconds")
    if llm.structured_mode not in {"auto", "native", "json"}:
        raise ValueError("LLM_STRUCTURED_MODE must be one of: auto, native, json")
    return Settings(data_dir=data_dir, capture=capture, processing=processing, llm=llm)
