"""The NetRat network analysis agent.

One LangChain chat model, one carefully constrained prompt, one validated Pydantic
output. Deliberately not an autonomous tool-using agent: the task is passive
interpretation of pre-computed evidence, and the model is never given tools that could
act on the network or the host.

Robustness:
* Structured output via `with_structured_output` (native tool/JSON mode) when the
  provider supports it, otherwise JSON-in-text parsed with Pydantic ("json" mode).
* One repair attempt if the response does not validate.
* Provider errors are classified (auth / rate limit / timeout / ...) into `AgentError`.
* Evidence verification: cited flow IDs, observation IDs and host names must exist in
  the data that was sent; anything else is removed and reported as a warning.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from pydantic import ValidationError

from ..utils.logging_utils import get_logger
from .prompts import JSON_FORMAT_INSTRUCTIONS, build_prompt
from .schemas import NetworkAnalysis

log = get_logger("agent")


class AgentError(RuntimeError):
    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


@dataclass
class AnalysisResult:
    analysis: NetworkAnalysis
    mode: str
    attempts: int
    warnings: list[str] = field(default_factory=list)


def classify_exception(exc: Exception) -> AgentError:
    if isinstance(exc, AgentError):
        return exc
    name = type(exc).__name__.lower()
    msg = str(exc)
    low = msg.lower()
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
    if status is None:
        code = getattr(exc, "code", None)
        status = code if isinstance(code, int) else None
    short = msg[:300]
    if status in (401, 403) or any(t in name or t in low for t in (
            "authentication", "unauthorized", "permissiondenied", "invalid api key", "api key not valid",
            "api_key_invalid", "incorrect api key")):
        return AgentError("auth", f"LLM authentication failed - check LLM_API_KEY. ({short})")
    if status == 429 or any(t in name or t in low for t in (
            "ratelimit", "rate limit", "rate_limit", "resourceexhausted", "resource_exhausted", "quota", "429")):
        return AgentError("rate_limit", f"LLM rate limit or quota exceeded - wait and retry. ({short})")
    if "timeout" in name or "timed out" in low or "deadline" in low:
        return AgentError("timeout", f"LLM request timed out - increase LLM_TIMEOUT. ({short})")
    if "connection" in name or "connection" in low or "network is unreachable" in low:
        return AgentError("connection", f"Could not reach the LLM provider. ({short})")
    if status == 404 or ("not found" in low and "model" in low):
        return AgentError("model_not_found", f"LLM model not found - check LLM_MODEL. ({short})")
    return AgentError("provider", f"LLM provider error: {type(exc).__name__}: {short}")


def _message_text(msg: Any) -> str:
    content = getattr(msg, "content", msg)
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # content blocks
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and block.get("type") in (None, "text"):
                parts.append(str(block.get("text", "")))
        return "".join(parts)
    return str(content)


def extract_json_object(text: str) -> dict:
    """Parse a JSON object from model text, tolerating ``` fences and surrounding prose."""
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end <= start:
            raise
        data = json.loads(text[start:end + 1])
    if not isinstance(data, dict):
        raise ValueError("LLM response JSON is not an object")
    return data


class NetworkAnalyzer:
    def __init__(self, llm, structured_mode: str = "auto", max_repair_attempts: int = 1):
        self.llm = llm
        self.structured_mode = structured_mode
        self.max_repair_attempts = max_repair_attempts
        self.prompt = build_prompt()

    # ------------------------------------------------------------------ public API
    def analyze(self, agent_input: dict, known_flow_ids: set[str] | None = None,
                known_observation_ids: set[str] | None = None) -> AnalysisResult:
        session_id = str(agent_input.get("session", {}).get("session_id", ""))
        data_json = json.dumps(agent_input, ensure_ascii=False, separators=(",", ":"))
        analysis, mode, attempts = self._run(data_json)
        warnings = verify_evidence(
            analysis, session_id, data_json,
            # flows the model could actually see: any flow id present in the data sent
            known_flow_ids if known_flow_ids is not None else set(re.findall(r'"(F\d{3,})"', data_json)),
            known_observation_ids if known_observation_ids is not None else
            {o["id"] for o in agent_input.get("candidate_observations", [])},
        )
        for w in warnings:
            log.warning("Evidence check: %s", w)
        return AnalysisResult(analysis, mode, attempts, warnings)

    # ------------------------------------------------------------------ internals
    def _run(self, data_json: str) -> tuple[NetworkAnalysis, str, int]:
        if self.structured_mode in ("auto", "native"):
            try:
                return self._run_native(data_json), "native", 1
            except NotImplementedError:
                if self.structured_mode == "native":
                    raise AgentError("provider", "This model does not support native structured output; "
                                                 "set LLM_STRUCTURED_MODE=json")
                log.info("Model has no native structured output - using JSON mode")
            except (ValidationError, ValueError) as exc:
                log.warning("Structured output did not validate (%s) - retrying in JSON mode",
                            str(exc).splitlines()[0][:200])
                analysis, attempts = self._run_json(data_json)
                return analysis, "json", attempts + 1
        analysis, attempts = self._run_json(data_json)
        return analysis, "json", attempts

    def _invoke(self, runnable, messages):
        try:
            return runnable.invoke(messages)
        except (ValidationError, NotImplementedError):
            raise
        except Exception as exc:  # provider/network errors
            if type(exc).__name__ in ("OutputParserException",):
                raise ValueError(str(exc)) from exc
            raise classify_exception(exc) from exc

    def _run_native(self, data_json: str) -> NetworkAnalysis:
        try:
            structured = self.llm.with_structured_output(NetworkAnalysis)
        except NotImplementedError:
            raise
        messages = self.prompt.format_messages(network_data=data_json, format_instructions="")
        result = self._invoke(structured, messages)
        if result is None:
            raise ValueError("LLM returned no structured output")
        if isinstance(result, NetworkAnalysis):
            return result
        if isinstance(result, dict):
            return NetworkAnalysis.model_validate(result)
        if isinstance(result, str):
            return NetworkAnalysis.model_validate(extract_json_object(result))
        raise ValueError(f"Unexpected structured output type: {type(result).__name__}")

    def _run_json(self, data_json: str) -> tuple[NetworkAnalysis, int]:
        schema = json.dumps(NetworkAnalysis.model_json_schema(), separators=(",", ":"))
        messages: list[BaseMessage] = self.prompt.format_messages(
            network_data=data_json, format_instructions=JSON_FORMAT_INSTRUCTIONS.format(schema=schema))
        attempts = 0
        last_error = ""
        while attempts <= self.max_repair_attempts:
            attempts += 1
            response = self._invoke(self.llm, messages)
            text = _message_text(response)
            try:
                return NetworkAnalysis.model_validate(extract_json_object(text)), attempts
            except (ValidationError, ValueError) as exc:
                last_error = str(exc)[:1500]
                log.warning("LLM response failed validation (attempt %d): %s", attempts,
                            last_error.splitlines()[0][:200])
                messages = messages + [
                    AIMessage(content=text[:8000]),
                    HumanMessage(content="Your previous response was not valid for the required schema:\n"
                                         f"{last_error}\nReturn ONLY the corrected JSON object."),
                ]
        raise AgentError("invalid_response",
                         f"LLM response did not match the schema after {attempts} attempt(s): "
                         f"{last_error.splitlines()[0] if last_error else 'unknown error'}")


def verify_evidence(analysis: NetworkAnalysis, session_id: str, data_json: str,
                    known_flow_ids: set[str], known_observation_ids: set[str]) -> list[str]:
    """Remove references the data does not support. Mutates `analysis`; returns warnings."""
    warnings: list[str] = []
    if session_id and analysis.session_id != session_id:
        warnings.append(f"session_id {analysis.session_id!r} replaced with {session_id!r}")
        analysis.session_id = session_id

    def check_flows(items, section):
        for item in items:
            refs = getattr(item, "related_flows", None)
            if refs is None:
                continue
            bad = [r for r in refs if r not in known_flow_ids]
            if bad:
                warnings.append(f"{section}: removed unknown flow id(s) {bad}")
                item.related_flows = [r for r in refs if r in known_flow_ids]

    for section in ("application_activity", "top_destinations", "traffic_insights", "anomalies",
                    "security_observations"):
        check_flows(getattr(analysis, section), section)

    for item in analysis.anomalies:
        bad = [r for r in item.related_observations if r not in known_observation_ids]
        if bad:
            warnings.append(f"anomalies: removed unknown observation id(s) {bad}")
            item.related_observations = [r for r in item.related_observations if r in known_observation_ids]

    def name_known(n: str) -> bool:
        return json.dumps(n)[1:-1] in data_json

    for item in analysis.application_activity:
        bad = [n for n in item.related_names if not name_known(n)]
        if bad:
            warnings.append(f"application_activity: removed host name(s) not present in data {bad}")
            item.related_names = [n for n in item.related_names if name_known(n)]
    for item in analysis.top_destinations:
        if not name_known(item.endpoint):
            warnings.append(f"top_destinations: endpoint {item.endpoint!r} not present in data")
        bad = [n for n in item.names if not name_known(n)]
        if bad:
            warnings.append(f"top_destinations: removed host name(s) not present in data {bad}")
            item.names = [n for n in item.names if name_known(n)]
    return warnings
