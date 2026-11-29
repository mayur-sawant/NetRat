"""Pydantic schema for the LLM's analysis.

The LLM only produces *interpretation* (activities, insights, anomalies, ...). Hard
numbers (packet/byte totals, protocol distribution, top flows) are computed by
Python and attached to the final report separately, so they cannot be hallucinated.

Every finding must cite evidence, and flow references are checked against the
flows that actually exist in the session (see network_analyzer.verify_evidence).
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Confidence(str, Enum):
    high = "high"
    medium = "medium"
    low = "low"


class EvidenceStatus(str, Enum):
    confirmed = "confirmed"   # directly observed in the data (e.g. SNI says www.youtube.com)
    likely = "likely"         # reasonable inference from several signals
    unknown = "unknown"       # insufficient evidence


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"


class ActivityCategory(str, Enum):
    video_streaming = "video_streaming"
    audio_streaming = "audio_streaming"
    web_browsing = "web_browsing"
    social_media = "social_media"
    file_download = "file_download"
    file_upload = "file_upload"
    dns_resolution = "dns_resolution"
    software_update = "software_update"
    cloud_service = "cloud_service"
    messaging = "messaging"
    video_conferencing = "video_conferencing"
    email = "email"
    gaming = "gaming"
    ai_service = "ai_service"
    advertising_tracking = "advertising_tracking"
    telemetry = "telemetry"
    local_network_service = "local_network_service"
    vpn_or_tunnel = "vpn_or_tunnel"
    other = "other"
    unknown = "unknown"


_FLOW_ID_PATTERN = r"^F\d{3,}$"


class _Base(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True, use_enum_values=True)


class ProtocolInsight(_Base):
    protocol: str = Field(..., max_length=60)
    observation: str = Field(..., max_length=1000)


class ApplicationActivity(_Base):
    activity: str = Field(..., max_length=200, description="Short name, e.g. 'YouTube video streaming'")
    category: ActivityCategory
    status: EvidenceStatus
    confidence: Confidence
    evidence: list[str] = Field(..., min_length=1, description="Concrete facts from the data")
    related_flows: list[str] = Field(default_factory=list)
    related_names: list[str] = Field(default_factory=list, description="Host names exactly as given in the data")


class DestinationInsight(_Base):
    endpoint: str = Field(..., max_length=100, description="IP address or alias exactly as in the data")
    names: list[str] = Field(default_factory=list)
    interpretation: str = Field(..., max_length=500)
    status: EvidenceStatus
    related_flows: list[str] = Field(default_factory=list)


class TrafficInsight(_Base):
    title: str = Field(..., max_length=200)
    detail: str = Field(..., max_length=1500)
    evidence: list[str] = Field(default_factory=list)
    related_flows: list[str] = Field(default_factory=list)


class Anomaly(_Base):
    title: str = Field(..., max_length=200)
    description: str = Field(..., max_length=1500)
    why_noteworthy: str = Field(..., max_length=1000)
    severity: Severity
    status: EvidenceStatus
    evidence: list[str] = Field(..., min_length=1)
    benign_explanations: list[str] = Field(default_factory=list)
    related_flows: list[str] = Field(default_factory=list)
    related_observations: list[str] = Field(default_factory=list, description="Candidate observation IDs, e.g. O01")


class SecurityObservation(_Base):
    title: str = Field(..., max_length=200)
    detail: str = Field(..., max_length=1500)
    severity: Severity
    evidence: list[str] = Field(default_factory=list)
    related_flows: list[str] = Field(default_factory=list)


class Recommendation(_Base):
    action: str = Field(..., max_length=500, description="Passive, human-performed action")
    rationale: str = Field(..., max_length=1000)
    priority: Severity


class NetworkAnalysis(_Base):
    """The structure the LLM must return."""

    session_id: str
    session_summary: str = Field(..., min_length=20, max_length=4000)
    protocol_analysis: list[ProtocolInsight] = Field(default_factory=list)
    application_activity: list[ApplicationActivity] = Field(default_factory=list)
    top_destinations: list[DestinationInsight] = Field(default_factory=list)
    traffic_insights: list[TrafficInsight] = Field(default_factory=list)
    anomalies: list[Anomaly] = Field(default_factory=list)
    security_observations: list[SecurityObservation] = Field(default_factory=list)
    recommendations: list[Recommendation] = Field(default_factory=list)
    confidence: Confidence
    confidence_rationale: str = Field(..., max_length=1000)
    limitations: list[str] = Field(default_factory=list)

    @field_validator("limitations", mode="after")
    @classmethod
    def _non_empty_strings(cls, v: list[str]) -> list[str]:
        return [s for s in (x.strip() for x in v) if s]


def is_valid_flow_id(value: str) -> bool:
    import re

    return bool(re.match(_FLOW_ID_PATTERN, value or ""))
