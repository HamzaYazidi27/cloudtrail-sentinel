"""SQLAlchemy 2 ORM models for CloudTrail Sentinel.

Design notes
------------
* ``cloudtrail_events.event_id`` is the CloudTrail ``eventID`` and is unique:
  importing the same file twice never duplicates an event.
* ``security_alerts.dedup_key`` makes the detection engine idempotent: running
  the analysis twice does not create duplicate alerts, while manual statuses
  (Investigating / Resolved / False Positive) are preserved.
* All JSON columns are stored as TEXT and (de)serialised explicitly so the
  schema also works on PostgreSQL without dialect specific types.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class CloudTrailEvent(Base):
    __tablename__ = "cloudtrail_events"
    __table_args__ = (
        Index("ix_events_time_name", "event_time", "event_name"),
        Index("ix_events_identity_time", "identity_name", "event_time"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    actor_key: Mapped[str | None] = mapped_column(String(64), index=True)
    session_key: Mapped[str | None] = mapped_column(String(64), index=True)
    identity_quality: Mapped[str | None] = mapped_column(String(24))
    channel: Mapped[str | None] = mapped_column(String(24), index=True)
    fingerprint: Mapped[str | None] = mapped_column(String(64))
    analysis_version: Mapped[str | None] = mapped_column(String(64),index=True)
    event_version: Mapped[str | None] = mapped_column(String(16))
    event_time: Mapped[datetime] = mapped_column(DateTime, index=True, nullable=False)
    event_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    event_source: Mapped[str | None] = mapped_column(String(160), index=True)
    aws_region: Mapped[str | None] = mapped_column(String(32), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(80), index=True)
    user_agent: Mapped[str | None] = mapped_column(String(300))
    identity_type: Mapped[str | None] = mapped_column(String(32), index=True)
    identity_arn: Mapped[str | None] = mapped_column(String(300), index=True)
    identity_name: Mapped[str | None] = mapped_column(String(128), index=True)
    identity_account_id: Mapped[str | None] = mapped_column(String(32))
    principal_id: Mapped[str | None] = mapped_column(String(160))
    recipient_account_id: Mapped[str | None] = mapped_column(String(32))
    read_only: Mapped[bool | None] = mapped_column(Boolean)
    management_event: Mapped[bool | None] = mapped_column(Boolean)
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(String(600))
    request_parameters: Mapped[str | None] = mapped_column(Text)
    response_elements: Mapped[str | None] = mapped_column(Text)
    raw_event: Mapped[str | None] = mapped_column(Text)
    event_status: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    risk_level: Mapped[str] = mapped_column(String(16), default="informational", index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    scenario_id: Mapped[str | None] = mapped_column(String(64), index=True)
    import_job_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("import_jobs.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    __table_args__ = (
        UniqueConstraint("dedup_key", name="uq_alerts_dedup_key"),
        Index("ix_alerts_severity_time", "severity", "detected_at"),
        Index("ix_alerts_rule_time", "rule_id", "detected_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_ref: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    active: Mapped[bool] = mapped_column(Boolean,default=True,server_default="true")
    dedup_key: Mapped[str] = mapped_column(String(280))
    rule_id: Mapped[str] = mapped_column(String(24), index=True)
    rule_name: Mapped[str] = mapped_column(String(160))
    category: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    risk_score: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text)
    justification: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    event_id: Mapped[str | None] = mapped_column(String(80), index=True)
    db_event_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("cloudtrail_events.id", ondelete="SET NULL")
    )
    identity_name: Mapped[str | None] = mapped_column(String(128), index=True)
    identity_arn: Mapped[str | None] = mapped_column(String(300))
    identity_type: Mapped[str | None] = mapped_column(String(32))
    source_ip: Mapped[str | None] = mapped_column(String(80))
    aws_region: Mapped[str | None] = mapped_column(String(32))
    scenario_id: Mapped[str | None] = mapped_column(String(64), index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    status: Mapped[str] = mapped_column(String(24), default="new", index=True)
    correlation_group_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("correlation_groups.id", ondelete="SET NULL")
    )
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence: Mapped[str | None] = mapped_column(Text)  # JSON list of contributing events
    score_breakdown: Mapped[str | None] = mapped_column(Text)  # JSON list of score factors
    extra: Mapped[str | None] = mapped_column(Text)  # JSON
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(160))
    description: Mapped[str | None] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    base_score: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    matcher: Mapped[str] = mapped_column(String(64))
    parameters: Mapped[str | None] = mapped_column(Text)  # JSON
    source_file: Mapped[str | None] = mapped_column(String(255))
    mitre_attack: Mapped[str | None] = mapped_column(String(255))
    explanation: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class IamIdentity(Base):
    __tablename__ = "iam_identities"
    __table_args__ = (UniqueConstraint("actor_key", name="uq_identities_actor"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    arn: Mapped[str | None] = mapped_column(String(300))
    actor_key: Mapped[str | None] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(128), index=True)
    type: Mapped[str | None] = mapped_column(String(32), index=True)
    account_id: Mapped[str | None] = mapped_column(String(32))
    first_seen: Mapped[datetime | None] = mapped_column(DateTime)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    sensitive_event_count: Mapped[int] = mapped_column(Integer, default=0)
    max_risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_level: Mapped[str] = mapped_column(String(16), default="informational")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class CorrelationGroup(Base):
    __tablename__ = "correlation_groups"
    __table_args__ = (
        UniqueConstraint("group_key", name="uq_correlation_group_key"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    group_key: Mapped[str] = mapped_column(String(280))
    sequence_id: Mapped[str] = mapped_column(String(24), index=True)
    sequence_name: Mapped[str] = mapped_column(String(200))
    identity_name: Mapped[str | None] = mapped_column(String(128), index=True)
    identity_arn: Mapped[str | None] = mapped_column(String(300))
    started_at: Mapped[datetime] = mapped_column(DateTime)
    ended_at: Mapped[datetime] = mapped_column(DateTime)
    event_count: Mapped[int] = mapped_column(Integer)
    event_ids: Mapped[str | None] = mapped_column(Text)  # JSON list of CloudTrail eventIDs
    risk_score: Mapped[int] = mapped_column(Integer)
    severity: Mapped[str] = mapped_column(String(16))
    description: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(String(400))
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    action: Mapped[str] = mapped_column(String(80), index=True)
    actor: Mapped[str | None] = mapped_column(String(120))
    resource: Mapped[str | None] = mapped_column(String(200))
    detail: Mapped[str | None] = mapped_column(Text)  # JSON
    ip_address: Mapped[str | None] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(16), default="success")


class ImportJob(Base):
    __tablename__ = "import_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_type: Mapped[str] = mapped_column(String(24), index=True)
    file_name: Mapped[str | None] = mapped_column(String(255))
    scenario_id: Mapped[str | None] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(24), default="pending")
    receipt: Mapped[str | None] = mapped_column(Text)
    events_read: Mapped[int] = mapped_column(Integer, default=0)
    events_imported: Mapped[int] = mapped_column(Integer, default=0)
    events_skipped: Mapped[int] = mapped_column(Integer, default=0)
    alerts_created: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)


class Observation(Base):
    __tablename__ = 'observations'
    id: Mapped[int] = mapped_column(primary_key=True)
    job: Mapped[int] = mapped_column(ForeignKey('import_jobs.id', ondelete='CASCADE'),index=True)
    position: Mapped[int]
    event_ref: Mapped[str | None] = mapped_column(String(80),index=True)
    outcome: Mapped[str] = mapped_column(String(28))
    fingerprint: Mapped[str | None] = mapped_column(String(64))


class Prediction(Base):
    __tablename__ = 'predictions'
    id: Mapped[int] = mapped_column(primary_key=True)
    event: Mapped[int] = mapped_column(ForeignKey('cloudtrail_events.id',ondelete='CASCADE'),index=True)
    created: Mapped[datetime] = mapped_column(default=utcnow)
    version: Mapped[str] = mapped_column(String(64),index=True)
    window: Mapped[str] = mapped_column(String(64),index=True)
    rf: Mapped[float | None]
    anomaly: Mapped[float | None]
    priority: Mapped[float | None]
    detail: Mapped[str] = mapped_column(Text)
    current: Mapped[bool] = mapped_column(default=True,index=True)


class Work(Base):
    __tablename__ = 'work_queue'
    key: Mapped[str] = mapped_column(String(128),primary_key=True)
    kind: Mapped[str]
    state: Mapped[str] = mapped_column(default='pending')
    due: Mapped[datetime] = mapped_column(default=utcnow)
    lease: Mapped[str | None]
    attempts: Mapped[int] = mapped_column(default=0)
    last_success: Mapped[datetime | None]
    cursor: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None]


class Operator(Base):
    __tablename__ = 'operators'
    name: Mapped[str] = mapped_column(String(80),primary_key=True)
    role: Mapped[str]
    password_hash: Mapped[str]
    enabled: Mapped[bool] = mapped_column(default=True)


class Login(Base):
    __tablename__ = 'sessions'
    fingerprint: Mapped[str] = mapped_column(String(64),primary_key=True)
    name: Mapped[str] = mapped_column(ForeignKey('operators.name',ondelete='CASCADE'))
    expires: Mapped[datetime]


class Verdict(Base):
    __tablename__ = 'verdicts'
    id: Mapped[int] = mapped_column(primary_key=True)
    ref: Mapped[str] = mapped_column(String(24),index=True)
    status: Mapped[str]
    actor: Mapped[str]
    note: Mapped[str]
    at: Mapped[datetime] = mapped_column(default=utcnow)
