"""Pydantic schemas for the REST API (request and response models)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

Severity = Literal["informational", "low", "medium", "high", "critical"]
AlertStatus = Literal["new", "investigating", "resolved", "false_positive"]


def iso_z(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.isoformat(timespec="seconds") + "Z"


def loads(value: str | None) -> Any:
    if not value:
        return None
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return None


def _parse_json_field(value: Any) -> Any:
    if value is None or isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        return loads(value)
    return value


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------- events
class EventList(ORMModel):
    id: int
    event_id: str
    event_time: datetime
    channel: str | None = None
    identity_quality: str | None = None
    event_name: str
    event_source: str | None = None
    aws_region: str | None = None
    source_ip: str | None = None
    identity_type: str | None = None
    identity_name: str | None = None
    identity_arn: str | None = None
    event_status: str = "unknown"
    risk_level: str = "informational"
    risk_score: int = 0
    is_synthetic: bool = False
    scenario_id: str | None = None

    @field_serializer("event_time")
    def _ser_time(self, value: datetime) -> str | None:
        return iso_z(value)


class EventDetail(EventList):
    event_version: str | None = None
    user_agent: str | None = None
    principal_id: str | None = None
    recipient_account_id: str | None = None
    read_only: bool | None = None
    management_event: bool | None = None
    error_code: str | None = None
    error_message: str | None = None
    request_parameters: Any = None
    response_elements: Any = None
    raw_event: Any = None

    @field_validator("request_parameters", "response_elements", "raw_event", mode="before")
    @classmethod
    def _parse(cls, value: Any) -> Any:
        return _parse_json_field(value)


class PagedEvents(BaseModel):
    items: list[EventList]
    total: int
    page: int
    page_size: int
    pages: int


# ---------------------------------------------------------------- alerts
class ScoreFactor(BaseModel):
    key: str
    label: str
    points: int


class EvidenceItem(BaseModel):
    event_id: str
    event_name: str
    event_time: str | None = None
    role: str | None = None
    summary: str | None = None


class AlertList(ORMModel):
    id: int
    alert_ref: str
    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    risk_score: int
    title: str
    identity_name: str | None = None
    identity_arn: str | None = None
    identity_type: str | None = None
    source_ip: str | None = None
    aws_region: str | None = None
    scenario_id: str | None = None
    detected_at: datetime
    status: AlertStatus
    is_synthetic: bool = False
    correlation_group_id: int | None = None
    event_id: str | None = None

    @field_serializer("detected_at")
    def _ser_time(self, value: datetime) -> str | None:
        return iso_z(value)


class AlertDetail(AlertList):
    description: str | None = None
    justification: str | None = None
    remediation: str | None = None
    evidence: list[EvidenceItem] = Field(default_factory=list)
    score_breakdown: list[ScoreFactor] = Field(default_factory=list)
    metadata: Any = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    @field_serializer("created_at", "updated_at")
    def _ser_opt(self, value: datetime | None) -> str | None:
        return iso_z(value)


class PagedAlerts(BaseModel):
    items: list[AlertList]
    total: int
    page: int
    page_size: int
    pages: int


class AlertStatusUpdate(BaseModel):
    status: AlertStatus
    note: str | None = Field(default=None, max_length=500)


# ---------------------------------------------------------------- rules
class RuleOut(ORMModel):
    id: int
    rule_id: str
    name: str
    description: str | None = None
    category: str
    severity: Severity
    base_score: int
    enabled: bool
    matcher: str
    parameters: Any = None
    mitre_attack: str | None = None
    explanation: str | None = None
    remediation: str | None = None

    @field_validator("parameters", mode="before")
    @classmethod
    def _parse(cls, value: Any) -> Any:
        return _parse_json_field(value)


class RuleStatusUpdate(BaseModel):
    enabled: bool


# ---------------------------------------------------------------- identities
class IdentityOut(ORMModel):
    id: int
    arn: str | None = None
    actor_key: str | None = None
    name: str
    type: str | None = None
    account_id: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    event_count: int = 0
    sensitive_event_count: int = 0
    max_risk_score: int = 0
    risk_level: str = "informational"
    is_synthetic: bool = False

    @field_serializer("first_seen", "last_seen")
    def _ser(self, value: datetime | None) -> str | None:
        return iso_z(value)


# ---------------------------------------------------------------- correlation
class CorrelationGroupOut(ORMModel):
    id: int
    sequence_id: str
    sequence_name: str
    identity_name: str | None = None
    identity_arn: str | None = None
    started_at: datetime
    ended_at: datetime
    event_count: int
    event_ids: list[str] = Field(default_factory=list)
    risk_score: int
    severity: str
    description: str | None = None

    @field_serializer("started_at", "ended_at")
    def _ser(self, value: datetime) -> str | None:
        return iso_z(value)

    @field_validator("event_ids", mode="before")
    @classmethod
    def _ids(cls, value: Any) -> Any:
        if isinstance(value, str):
            parsed = loads(value)
            return parsed if isinstance(parsed, list) else []
        return value or []


# ---------------------------------------------------------------- dashboard
class DashboardSummary(BaseModel):
    total_events: int
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    informational_alerts: int
    identities_count: int
    sensitive_events: int
    correlation_groups: int
    synthetic_events: int
    aws_events: int
    last_import_at: str | None = None
    recent_alerts: list[AlertList] = Field(default_factory=list)
    severity_breakdown: dict[str, int] = Field(default_factory=dict)
    category_breakdown: list[dict[str, Any]] = Field(default_factory=list)
    rule_breakdown: list[dict[str, Any]] = Field(default_factory=list)


class TrendPoint(BaseModel):
    date: str
    events: int = 0
    alerts: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0


# ---------------------------------------------------------------- misc
class ImportResult(BaseModel):
    job_id: int
    status: str
    events_read: int
    events_imported: int
    events_skipped: int
    alerts_created: int = 0
    error_message: str | None = None
    scenario_id: str | None = None
    is_synthetic: bool = False


class AnalysisResult(BaseModel):
    events_analysed: int
    alerts_created: int
    alerts_updated: int
    alerts_removed: int = 0
    correlation_groups: int
    rules_executed: int
    duration_ms: int


class SettingsOut(BaseModel):
    settings: dict[str, Any]
    auth_enabled: bool
    aws_enabled: bool
    max_upload_mb: int


class SettingsUpdate(BaseModel):
    settings: dict[str, Any]


class JobOut(ORMModel):
    id: int
    source_type: str
    receipt: str | None = None
    file_name: str | None = None
    scenario_id: str | None = None
    status: str
    events_read: int
    events_imported: int
    events_skipped: int
    alerts_created: int
    error_message: str | None = None
    started_at: datetime
    finished_at: datetime | None = None

    @field_serializer("started_at", "finished_at")
    def _ser(self, value: datetime | None) -> str | None:
        return iso_z(value)


class HealthOut(BaseModel):
    status: str
    version: str
    database: str
    events: int
    alerts: int
    rules: int
    aws_integration_enabled: bool
    auth_enabled: bool
    synthetic_events: int
