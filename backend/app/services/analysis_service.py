"""Persistence of detection results: alerts, correlation groups, risk scores."""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select, or_, text
from collections import defaultdict
from app.services.identity import digest
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import log_event
from app.models.db import (
    CloudTrailEvent,
    CorrelationGroup,
    IamIdentity,
    SecurityAlert,
    utcnow,
)
from app.services.audit import audit
from app.services.detection.engine import DetectionEngine, Detection
from app.services.detection.rules import (
    effective_rules,
    load_rule_specs,
    load_sequences,
    sync_rules_to_db,
)
from app.services.detection.runtime_settings import load_settings
from app.services.normalizer.normalizer import is_sensitive_event
from app.services.risk_scoring.scoring import severity_for


@dataclass
class AnalysisStats:
    events_analysed: int = 0
    alerts_created: int = 0
    alerts_updated: int = 0
    alerts_removed: int = 0
    correlation_groups: int = 0
    rules_executed: int = 0
    duration_ms: int = 0
    details: dict[str, Any] = field(default_factory=dict)


def load_engine(db: Session) -> DetectionEngine:
    """Build a detection engine from the YAML rules and the database flags."""

    specs = load_rule_specs(settings.rules_dir)
    sync_rules_to_db(db, specs)
    rules = effective_rules(db, specs)
    sequences = load_sequences(settings.rules_dir)
    return DetectionEngine(rules, sequences, load_settings(db))


def run_analysis(
    db: Session,
    *,
    events: list[CloudTrailEvent] | None = None,
    actor: str = "system",
    ip_address: str | None = None,
) -> AnalysisStats:
    started = time.time()
    engine = load_engine(db)
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(380021)"))
    from app.services.ml import active_model, persist
    model=active_model()
    signature=digest("v2.0",str(engine.rules),str(engine.sequences),engine.settings.data,model.get("version"))
    E=CloudTrailEvent
    dirty=or_(E.analysis_version.is_(None),E.analysis_version!=signature)
    targets=select(E.actor_key).where(dirty).distinct()
    if events is not None:
        targets=select(E.actor_key).where(E.actor_key.in_([e.actor_key for e in events])).distinct()
    actors=list(db.scalars(targets))
    stats=AnalysisStats(rules_executed=len(engine.rules))
    for start in range(0,len(actors),128):
        keys=actors[start:start+128]
        batch=list(db.scalars(select(E).where(E.actor_key.in_(keys)).order_by(E.event_time,E.event_id)))
        outcome=engine.analyse(batch)
        stats.events_analysed+=len(batch)
        _batch(db, batch, outcome, keys, stats)
        persist(db,batch,model,signature)
        for item in batch:
            item.analysis_version=signature
        db.flush()
    db.commit()
    stats.duration_ms=int((time.time()-started)*1000)
    audit(db, "analysis.run", actor=actor, detail={"events":stats.events_analysed,
        "signature":signature,"alerts":stats.alerts_created,"duration_ms":stats.duration_ms},ip_address=ip_address)
    return stats


def _batch(db, events, outcome, keys, stats):
    # ------------------------------------------------------------- correlations
    group_ids: dict[str, int] = {}
    detection_by_group: dict[str, Detection] = {}
    for result in outcome.correlations:
        row = db.execute(
            select(CorrelationGroup).where(CorrelationGroup.group_key == result.group_key)
        ).scalar_one_or_none()
        if row is None:
            row = CorrelationGroup(
                group_key=result.group_key,
                sequence_id=result.sequence.sequence_id,
                sequence_name=result.sequence.name,
                identity_name=result.identity,
                identity_arn=result.events[0].identity_arn,
                started_at=result.events[0].event_time,
                ended_at=result.events[-1].event_time,
                event_count=len(result.events),
                event_ids=json.dumps([e.event_id for e in result.events]),
                risk_score=0,
                severity="informational",
                description=result.sequence.description,
            )
            db.add(row)
        else:
            row.event_count = len(result.events)
            row.event_ids = json.dumps([e.event_id for e in result.events])
        db.flush()
        group_ids[result.group_key] = row.id
        stats.correlation_groups += 1

    # ------------------------------------------------------------------ alerts
    existing = {
        row.dedup_key: row
        for row in db.scalars(select(SecurityAlert).join(CloudTrailEvent,SecurityAlert.db_event_id==CloudTrailEvent.id).where(CloudTrailEvent.actor_key.in_(keys)))
    }
    for detection in outcome.detections:
        _upsert_alert(db, detection, existing, group_ids, stats)
        if detection.correlation_group_key:
            current = detection_by_group.get(detection.correlation_group_key)
            if current is None or detection.score > current.score:
                detection_by_group[detection.correlation_group_key] = detection

    # ------------------------------------------------- stale alert cleanup
    active_keys={d.dedup_key for d in outcome.detections}
    for key,row in existing.items():
        if key not in active_keys and row.active:
            row.active=False
            stats.alerts_removed+=1
    # ------------------------------------------------------- event risk levels
    db.flush()
    for group_key, detection in detection_by_group.items():
        group_id = group_ids.get(group_key)
        if not group_id:
            continue
        group = db.get(CorrelationGroup, group_id)
        if group is not None:
            group.risk_score = detection.score
            group.severity = detection.severity
    scores=defaultdict(int)
    for detection in outcome.detections:
        for evidence in detection.evidence:
            eid=evidence.get("event_id")
            scores[eid]=max(scores[eid],detection.score)
    grouped=defaultdict(list)
    for e in events:
        e.risk_score=scores[e.event_id]
        e.risk_level=severity_for(e.risk_score)
        grouped[e.actor_key].append(e)
    previous={r.actor_key:r for r in db.scalars(select(IamIdentity).where(IamIdentity.actor_key.in_(keys)))}
    for key,rows in grouped.items():
        e=rows[-1]
        identity=previous.get(key) or IamIdentity(actor_key=key)
        identity.arn=e.identity_arn
        identity.name=e.identity_name or "unknown"
        identity.type=e.identity_type
        identity.account_id=e.identity_account_id
        identity.first_seen=rows[0].event_time
        identity.last_seen=e.event_time
        identity.event_count=len(rows)
        identity.sensitive_event_count=sum(is_sensitive_event(r.event_name,r.event_source) for r in rows)
        identity.max_risk_score=max(r.risk_score for r in rows)
        identity.risk_level=severity_for(identity.max_risk_score)
        identity.is_synthetic=any(r.is_synthetic for r in rows)
        db.add(identity)


def _upsert_alert(
    db: Session,
    detection: Detection,
    existing: dict[str, SecurityAlert],
    group_ids: dict[str, int],
    stats: AnalysisStats,
) -> None:
    row = existing.get(detection.dedup_key)
    evidence = json.dumps(detection.evidence, ensure_ascii=False, default=str)
    breakdown = json.dumps(detection.factors, ensure_ascii=False)
    metadata = json.dumps(detection.metadata, ensure_ascii=False, default=str)
    correlation_id = (
        group_ids.get(detection.correlation_group_key)
        if detection.correlation_group_key
        else None
    )
    if row is not None:
        row.active=True
        row.event_id=detection.event.event_id
        row.db_event_id=detection.event.id
        row.detected_at=detection.event.event_time
        row.rule_name = detection.rule.name
        row.severity = detection.severity
        row.risk_score = detection.score
        row.title = detection.title
        row.description = detection.description
        row.justification = detection.justification
        row.remediation = detection.remediation
        row.evidence = evidence
        row.score_breakdown = breakdown
        row.extra = metadata
        row.correlation_group_id = correlation_id
        row.updated_at = utcnow()
        stats.alerts_updated += 1
        return

    db.add(
        SecurityAlert(
            alert_ref=f"ALT-{secrets.token_hex(4).upper()}",
            dedup_key=detection.dedup_key,
            rule_id=detection.rule.rule_id,
            rule_name=detection.rule.name,
            category=detection.rule.category,
            severity=detection.severity,
            risk_score=detection.score,
            title=detection.title,
            description=detection.description,
            justification=detection.justification,
            remediation=detection.remediation,
            event_id=detection.event.event_id,
            db_event_id=detection.event.id,
            identity_name=detection.event.identity_name,
            identity_arn=detection.event.identity_arn,
            identity_type=detection.event.identity_type,
            source_ip=detection.event.source_ip,
            aws_region=detection.event.aws_region,
            scenario_id=detection.event.scenario_id,
            detected_at=detection.event.event_time,
            status="new",
            correlation_group_id=correlation_id,
            is_synthetic=bool(detection.event.is_synthetic),
            evidence=evidence,
            score_breakdown=breakdown,
            extra=metadata,
        )
    )
    stats.alerts_created += 1


def sensitive_condition():
    from app.services.normalizer.normalizer import SENSITIVE_IAM_EVENTS, CLOUDTRAIL_EVENTS
    return or_(CloudTrailEvent.event_name.in_(SENSITIVE_IAM_EVENTS),
            CloudTrailEvent.event_name.in_(CLOUDTRAIL_EVENTS) & CloudTrailEvent.event_source.startswith("cloudtrail"))


def sensitive_event_count(db: Session) -> int:
    return db.query(CloudTrailEvent).filter(sensitive_condition()).count()
