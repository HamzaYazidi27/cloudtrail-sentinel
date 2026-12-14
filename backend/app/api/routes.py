"""REST API for CloudTrail Sentinel.

All endpoints are read-mostly: the only mutations are local (import events,
run analysis, change an alert status, toggle a rule, edit settings). No
endpoint performs any AWS write operation.
"""

from __future__ import annotations

import csv
import io
import json
import math
from datetime import datetime, time, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import log_event
from app.core.security import safe_int
from app.access import authorize
from app.models.db import Verdict
from app.database import get_db
from app.models.db import (
    AuditLog,
    CloudTrailEvent,
    CorrelationGroup,
    DetectionRule,
    IamIdentity,
    ImportJob,
    SecurityAlert,
    utcnow,
)
from app.schemas.api import (
    AlertDetail,
    AlertStatus,
    AlertStatusUpdate,
    AnalysisResult,
    CorrelationGroupOut,
    DashboardSummary,
    EventDetail,
    EventList,
    HealthOut,
    IdentityOut,
    ImportResult,
    JobOut,
    PagedAlerts,
    PagedEvents,
    RuleOut,
    RuleStatusUpdate,
    ScoreFactor,
    SettingsOut,
    SettingsUpdate,
    TrendPoint,
)
from app.services import analysis_service
from app.services.analysis_service import load_engine, run_analysis
from app.services.audit import audit
from app.services.aws_ingest import aws_status
from app.services.detection.rules import load_rule_specs
from app.services.detection.runtime_settings import load_settings, update_settings
from app.services.import_service import (
    ImportError,
    import_payload_text,
    import_raw_records,
    import_upload,
)
from app.services.normalizer.normalizer import is_sensitive_event

router = APIRouter(prefix="/api", dependencies=[Depends(authorize)])

ALLOWED_EVENT_SORTS = {
    "event_time": CloudTrailEvent.event_time,
    "event_name": CloudTrailEvent.event_name,
    "risk_score": CloudTrailEvent.risk_score,
    "source_ip": CloudTrailEvent.source_ip,
    "identity_name": CloudTrailEvent.identity_name,
    "created_at": CloudTrailEvent.created_at,
}
ALLOWED_ALERT_SORTS = {
    "detected_at": SecurityAlert.detected_at,
    "risk_score": SecurityAlert.risk_score,
    "severity": SecurityAlert.severity,
    "rule_id": SecurityAlert.rule_id,
    "identity_name": SecurityAlert.identity_name,
    "created_at": SecurityAlert.created_at,
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _pagination(total: int, page: int, page_size: int) -> dict[str, int]:
    pages = math.ceil(total / page_size) if total else 0
    return {"total": total, "page": page, "page_size": page_size, "pages": pages}


def _parse_date(value: str | None, *, end: bool = False) -> datetime | None:
    if not value:
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        try:
            parsed = datetime.strptime(raw, "%Y-%m-%d")
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Date invalide : {value}") from None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    if end and len(value.strip()) <= 10:
        parsed = parsed.replace(hour=23, minute=59, second=59)
    return parsed


def _alert_detail(row: SecurityAlert) -> AlertDetail:
    def _load(raw: str | None, default: Any) -> Any:
        if not raw:
            return default
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return default

    return AlertDetail(
        id=row.id,
        alert_ref=row.alert_ref,
        rule_id=row.rule_id,
        rule_name=row.rule_name,
        category=row.category,
        severity=row.severity,
        risk_score=row.risk_score,
        title=row.title,
        identity_name=row.identity_name,
        identity_arn=row.identity_arn,
        identity_type=row.identity_type,
        source_ip=row.source_ip,
        aws_region=row.aws_region,
        detected_at=row.detected_at,
        status=row.status,
        is_synthetic=row.is_synthetic,
        correlation_group_id=row.correlation_group_id,
        event_id=row.event_id,
        description=row.description,
        justification=row.justification,
        remediation=row.remediation,
        evidence=_load(row.evidence, []),
        score_breakdown=_load(row.score_breakdown, []),
        metadata=_load(row.extra, {}),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _csv_response(rows: list[dict[str, Any]], filename: str) -> Response:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()) if rows else ["empty"])
    writer.writeheader()
    for row in rows:
        writer.writerow({k: ("'" + v if isinstance(v,str) and v.lstrip().startswith(("=", "+", "-", "@")) else v) for k,v in row.items()})
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


# --------------------------------------------------------------------------- #
# Health & dashboard
# --------------------------------------------------------------------------- #
@router.get("/health", response_model=HealthOut)
def health(db: Session = Depends(get_db)) -> HealthOut:
    return HealthOut(
        status="ok",
        version=settings.app_version,
        database="sqlite" if settings.database_url.startswith("sqlite") else "postgresql",
        events=db.scalar(select(func.count(CloudTrailEvent.id))) or 0,
        alerts=db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.active.is_(True))) or 0,
        rules=db.scalar(select(func.count(DetectionRule.id))) or 0,
        aws_integration_enabled=bool(settings.aws_enabled),
        auth_enabled=bool(settings.auth_enabled),
        synthetic_events=db.scalar(
            select(func.count(CloudTrailEvent.id)).where(CloudTrailEvent.is_synthetic.is_(True))
        )
        or 0,
    )


def _active_groups():
    return select(SecurityAlert.correlation_group_id).where(SecurityAlert.active.is_(True))

@router.get("/dashboard/summary", response_model=DashboardSummary)
def dashboard_summary(db: Session = Depends(get_db)) -> DashboardSummary:
    total_events = db.scalar(select(func.count(CloudTrailEvent.id))) or 0
    total_alerts = db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.active.is_(True))) or 0
    severity_rows = db.execute(
        select(SecurityAlert.severity, func.count(SecurityAlert.id)).where(SecurityAlert.active.is_(True)).group_by(SecurityAlert.severity)
    ).all()
    severity_breakdown = {key: 0 for key in SEVERITY_ORDER}
    severity_breakdown.update({row[0]: row[1] for row in severity_rows})
    category_rows = db.execute(
        select(SecurityAlert.category, func.count(SecurityAlert.id)).where(SecurityAlert.active.is_(True)).group_by(SecurityAlert.category)
    ).all()
    rule_rows = db.execute(
        select(
            SecurityAlert.rule_id,
            SecurityAlert.rule_name,
            func.count(SecurityAlert.id),
            func.max(SecurityAlert.risk_score),
        )
        .where(SecurityAlert.active.is_(True)).group_by(SecurityAlert.rule_id, SecurityAlert.rule_name)
        .order_by(func.count(SecurityAlert.id).desc())
    ).all()
    recent = (
        db.query(SecurityAlert).filter(SecurityAlert.active.is_(True)).order_by(SecurityAlert.detected_at.desc()).limit(6).all()
    )
    last_job = (
        db.query(ImportJob)
        .filter(ImportJob.status == "completed")
        .order_by(ImportJob.finished_at.desc())
        .first()
    )
    synthetic = (
        db.scalar(
            select(func.count(CloudTrailEvent.id)).where(
                CloudTrailEvent.is_synthetic.is_(True)
            )
        )
        or 0
    )
    return DashboardSummary(
        total_events=total_events,
        total_alerts=total_alerts,
        critical_alerts=severity_breakdown.get("critical", 0),
        high_alerts=severity_breakdown.get("high", 0),
        medium_alerts=severity_breakdown.get("medium", 0),
        low_alerts=severity_breakdown.get("low", 0),
        informational_alerts=severity_breakdown.get("informational", 0),
        identities_count=db.scalar(select(func.count(IamIdentity.id)).where(IamIdentity.actor_key.isnot(None))) or 0,
        sensitive_events=analysis_service.sensitive_event_count(db),
        correlation_groups=db.scalar(select(func.count(CorrelationGroup.id)).where(CorrelationGroup.id.in_(_active_groups()))) or 0,
        synthetic_events=synthetic,
        aws_events=db.query(CloudTrailEvent).filter(CloudTrailEvent.channel.in_(("lookup_events","s3_read"))).count(),
        last_import_at=(
            last_job.finished_at.isoformat(timespec="seconds") + "Z" if last_job else None
        ),
        recent_alerts=[_alert_list(a) for a in recent],
        severity_breakdown=severity_breakdown,
        category_breakdown=[
            {"category": row[0], "count": row[1]} for row in category_rows
        ],
        rule_breakdown=[
            {"rule_id": row[0], "rule_name": row[1], "count": row[2], "max_score": row[3]}
            for row in rule_rows
        ],
    )


def _alert_list(row: SecurityAlert):
    from app.schemas.api import AlertList

    return AlertList.model_validate(row)


@router.get("/dashboard/trends", response_model=list[TrendPoint])
def dashboard_trends(
    days: int = Query(30, ge=1, le=365),
    db: Session = Depends(get_db),
) -> list[TrendPoint]:
    latest_event = db.scalar(select(func.max(CloudTrailEvent.event_time)))
    today = latest_event or datetime.now(timezone.utc).replace(tzinfo=None)
    start = (today - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    event_rows = db.execute(
        select(func.date(CloudTrailEvent.event_time), func.count(CloudTrailEvent.id))
        .where(CloudTrailEvent.event_time >= start)
        .group_by(func.date(CloudTrailEvent.event_time))
    ).all()
    alert_rows = db.execute(
        select(
            func.date(SecurityAlert.detected_at),
            SecurityAlert.severity,
            func.count(SecurityAlert.id),
        )
        .where(SecurityAlert.detected_at >= start,SecurityAlert.active.is_(True))
        .group_by(
            func.date(SecurityAlert.detected_at), SecurityAlert.severity
        )
    ).all()
    events_by_day = {str(row[0]): row[1] for row in event_rows}
    alerts_by_day: dict[str, dict[str, int]] = {}
    for day, severity_value, count in alert_rows:
        alerts_by_day.setdefault(str(day), {})[severity_value] = count

    points: list[TrendPoint] = []
    for offset in range(days):
        day = (start + timedelta(days=offset)).date().isoformat()
        counts = alerts_by_day.get(day, {})
        points.append(
            TrendPoint(
                date=day,
                events=events_by_day.get(day, 0),
                alerts=sum(counts.values()),
                critical=counts.get("critical", 0),
                high=counts.get("high", 0),
                medium=counts.get("medium", 0),
                low=counts.get("low", 0),
                informational=counts.get("informational", 0),
            )
        )
    return points


# --------------------------------------------------------------------------- #
# Events
# --------------------------------------------------------------------------- #
def _filtered_events(
    search: str | None = Query(None, max_length=200),
    event_name: str | None = Query(None, max_length=128),
    event_source: str | None = Query(None, max_length=160),
    identity: str | None = Query(None, max_length=128),
    source_ip: str | None = Query(None, max_length=80),
    region: str | None = Query(None, max_length=32),
    risk_level: str | None = Query(None, max_length=16),
    event_status: str | None = Query(None, alias="status", max_length=16),
    scenario_id: str | None = Query(None, max_length=64),
    synthetic: bool | None = Query(None),
    date_from: str | None = Query(None, alias="from"),
    date_to: str | None = Query(None, alias="to"),
    channel: str | None = None,
    sensitive: bool = False,
    sort: str = Query("event_time", max_length=32),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    db: Session = Depends(get_db),
):
    query = db.query(CloudTrailEvent)
    if search:
        needle = f"%{search.strip()}%"
        query = query.filter(
            or_(
                CloudTrailEvent.event_name.ilike(needle),
                CloudTrailEvent.identity_name.ilike(needle),
                CloudTrailEvent.identity_arn.ilike(needle),
                CloudTrailEvent.source_ip.ilike(needle),
                CloudTrailEvent.event_id.ilike(needle),
            )
        )
    if sensitive:query=query.filter(analysis_service.sensitive_condition())
    if channel:query=query.filter(CloudTrailEvent.channel==channel)
    if event_name:
        query = query.filter(CloudTrailEvent.event_name.ilike(f"%{event_name}%"))
    if event_source:
        query = query.filter(CloudTrailEvent.event_source.ilike(f"%{event_source}%"))
    if identity:
        query = query.filter(CloudTrailEvent.identity_name.ilike(f"%{identity}%"))
    if source_ip:
        query = query.filter(CloudTrailEvent.source_ip.ilike(f"%{source_ip}%"))
    if region:
        query = query.filter(CloudTrailEvent.aws_region == region)
    if risk_level:
        query = query.filter(CloudTrailEvent.risk_level == risk_level)
    if event_status:
        query = query.filter(CloudTrailEvent.event_status == event_status)
    if scenario_id:
        query = query.filter(CloudTrailEvent.scenario_id == scenario_id)
    if synthetic is not None:
        query = query.filter(CloudTrailEvent.is_synthetic.is_(synthetic))
    start = _parse_date(date_from)
    end = _parse_date(date_to, end=True)
    if start:
        query = query.filter(CloudTrailEvent.event_time >= start)
    if end:
        query = query.filter(CloudTrailEvent.event_time <= end)

    column = ALLOWED_EVENT_SORTS.get(sort, CloudTrailEvent.event_time)
    query = query.order_by(column.desc() if order == "desc" else column.asc()).order_by(CloudTrailEvent.id)
    return query


@router.get("/events", response_model=PagedEvents)
def list_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    query=Depends(_filtered_events),
) -> PagedEvents:
    total = query.count()
    rows = query.offset((page - 1) * page_size).limit(page_size).all()
    meta = _pagination(total, page, page_size)
    return PagedEvents(items=[EventList.model_validate(r) for r in rows], **meta)


@router.get("/events/export")
def export_events(
    format: str = Query("json", pattern="^(json|csv)$"),
    limit: int = Query(5000, ge=1, le=50000),
    query=Depends(_filtered_events),
) -> Response:
    rows = query.limit(limit).all()
    payload = [
        {
            "event_time": r.event_time.isoformat(timespec="seconds") + "Z",
            "event_id": r.event_id,
            "event_name": r.event_name,
            "event_source": r.event_source,
            "identity_type": r.identity_type,
            "identity_name": r.identity_name,
            "identity_arn": r.identity_arn,
            "source_ip": r.source_ip,
            "aws_region": r.aws_region,
            "event_status": r.event_status,
            "risk_level": r.risk_level,
            "risk_score": r.risk_score,
            "is_synthetic": r.is_synthetic,
            "scenario_id": r.scenario_id,
        }
        for r in rows
    ]
    if format == "csv":
        return _csv_response(payload, "cloudtrail_sentinel_events.csv")
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="cloudtrail_sentinel_events.json"'},
    )


@router.get("/events/{event_id}", response_model=EventDetail)
def get_event(event_id: int, db: Session = Depends(get_db)) -> EventDetail:
    row = db.get(CloudTrailEvent, event_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Événement introuvable.")
    return EventDetail.model_validate(row)


@router.post("/events/import", response_model=ImportResult, status_code=status.HTTP_201_CREATED)
async def import_events(
    request: Request,
    file: UploadFile = File(...),
    scenario_id: str | None = Form(default=None, max_length=64),
    db: Session = Depends(get_db),
) -> ImportResult:
    filename=file.filename or "upload.json"
    if settings.workspace=="live":
        raise HTTPException(403,"Les imports locaux exigent une base laboratoire séparée")
    if settings.environment!="test" or settings.auth_enabled:
        from app.services.ingest import file_import
        from starlette.concurrency import run_in_threadpool
        try:
            job=await run_in_threadpool(file_import,db,file.file,filename,request.state.actor)
        except OverflowError as ex:
            raise HTTPException(413,str(ex)) from None
        except ValueError as ex:
            raise HTTPException(400,str(ex)) from None
        return ImportResult(job_id=job.id,status=job.status,events_read=job.events_read,
            events_imported=job.events_imported,events_skipped=job.events_skipped)
    chunks: list[bytes] = []
    read = 0
    limit = settings.max_upload_mb * 1024 * 1024
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        read += len(chunk)
        if read > limit:
            raise HTTPException(
                status_code=413,
                detail=f"Fichier trop volumineux. Limite : {settings.max_upload_mb} Mo.",
            )
        chunks.append(chunk)
    payload = b"".join(chunks)
    try:
        job = import_upload(
            db,
            filename=filename,
            payload=payload,
            scenario_id=scenario_id,
            actor=request.state.actor,
            ip_address=_client_ip(request),
        )
    except (ImportError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ImportResult(
        job_id=job.id,
        status=job.status,
        events_read=job.events_read,
        events_imported=job.events_imported,
        events_skipped=job.events_skipped,
        alerts_created=0,
        error_message=job.error_message,
        scenario_id=job.scenario_id,
        is_synthetic=bool(job.scenario_id),
    )


@router.post("/events/analyze", response_model=AnalysisResult)
def analyse_events(request: Request, db: Session = Depends(get_db)) -> AnalysisResult:
    stats = run_analysis(db, actor=request.state.actor, ip_address=_client_ip(request))
    return AnalysisResult(
        events_analysed=stats.events_analysed,
        alerts_created=stats.alerts_created,
        alerts_updated=stats.alerts_updated,
        alerts_removed=stats.alerts_removed,
        correlation_groups=stats.correlation_groups,
        rules_executed=stats.rules_executed,
        duration_ms=stats.duration_ms,
    )


@router.delete("/events", status_code=status.HTTP_200_OK)
def clear_events(confirm: bool = Query(False), db: Session = Depends(get_db)) -> dict[str, Any]:
    if not confirm:
        raise HTTPException(status_code=400, detail="confirm=true est requis pour vider les événements.")
    if settings.environment!="test":raise HTTPException(403,"Purge via la CLI locale uniquement")
    count = db.scalar(select(func.count(CloudTrailEvent.id))) or 0
    db.execute(SecurityAlert.__table__.delete())  # type: ignore[attr-defined]
    db.execute(CorrelationGroup.__table__.delete())  # type: ignore[attr-defined]
    db.execute(IamIdentity.__table__.delete())
    db.execute(CloudTrailEvent.__table__.delete())  # type: ignore[attr-defined]
    db.commit()
    audit(db, "events.clear", detail={"deleted": count}, status="success")
    return {"deleted": count}


# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #
def _filtered_alerts(
    severity: str | None = Query(None, max_length=64),
    rule_id: str | None = Query(None, max_length=24),
    identity: str | None = Query(None, max_length=128),
    alert_status: AlertStatus | None = Query(None, alias="status"),
    category: str | None = Query(None, max_length=64),
    scenario_id: str | None = Query(None, max_length=64),
    search: str | None = Query(None, max_length=200),
    date_from: str | None = Query(None, alias="from"),
    date_to: str | None = Query(None, alias="to"),
    synthetic: bool | None = Query(None),
    sort: str = Query("detected_at", max_length=32),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityAlert).filter(SecurityAlert.active.is_(True))
    if severity:
        values = [v.strip().lower() for v in severity.split(",") if v.strip()]
        query = query.filter(SecurityAlert.severity.in_(values))
    if rule_id:
        query = query.filter(SecurityAlert.rule_id == rule_id)
    if identity:
        query = query.filter(SecurityAlert.identity_name.ilike(f"%{identity}%"))
    if alert_status:
        query = query.filter(SecurityAlert.status == alert_status)
    if category:
        query = query.filter(SecurityAlert.category == category)
    if scenario_id:
        query = query.filter(SecurityAlert.scenario_id == scenario_id)
    if search:
        needle = f"%{search.strip()}%"
        query = query.filter(
            or_(
                SecurityAlert.title.ilike(needle),
                SecurityAlert.rule_name.ilike(needle),
                SecurityAlert.identity_name.ilike(needle),
                SecurityAlert.source_ip.ilike(needle),
                SecurityAlert.alert_ref.ilike(needle),
            )
        )
    if synthetic is not None:
        query = query.filter(SecurityAlert.is_synthetic.is_(synthetic))
    start = _parse_date(date_from)
    end = _parse_date(date_to, end=True)
    if start:
        query = query.filter(SecurityAlert.detected_at >= start)
    if end:
        query = query.filter(SecurityAlert.detected_at <= end)

    column = ALLOWED_ALERT_SORTS.get(sort, SecurityAlert.detected_at)
    query = query.order_by(column.desc() if order == "desc" else column.asc()).order_by(SecurityAlert.id)
    return query


@router.get("/alerts", response_model=PagedAlerts)
def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    query=Depends(_filtered_alerts),
) -> PagedAlerts:
    total = query.count()
    rows = query.offset((page - 1) * page_size).limit(page_size).all()
    meta = _pagination(total, page, page_size)
    return PagedAlerts(items=[_alert_list(r) for r in rows], **meta)


@router.get("/alerts/export")
def export_alerts(
    format: str = Query("json", pattern="^(json|csv)$"),
    limit: int = Query(5000, ge=1, le=50000),
    query=Depends(_filtered_alerts),
) -> Response:
    rows = query.limit(limit).all()
    payload = [
        {
            "alert_ref": r.alert_ref,
            "detected_at": r.detected_at.isoformat(timespec="seconds") + "Z",
            "rule_id": r.rule_id,
            "rule_name": r.rule_name,
            "category": r.category,
            "severity": r.severity,
            "risk_score": r.risk_score,
            "status": r.status,
            "identity_name": r.identity_name,
            "identity_type": r.identity_type,
            "source_ip": r.source_ip,
            "aws_region": r.aws_region,
            "event_id": r.event_id,
            "is_synthetic": r.is_synthetic,
            "title": r.title,
            "justification": r.justification,
            "remediation": r.remediation,
        }
        for r in rows
    ]
    if format == "csv":
        return _csv_response(payload, "cloudtrail_sentinel_alerts.csv")
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="cloudtrail_sentinel_alerts.json"'},
    )


def _get_alert(db: Session, alert_id: str) -> SecurityAlert:
    if alert_id.isdigit():
        row = db.get(SecurityAlert, int(alert_id))
        if row and row.active:
            return row
    row = (
        db.query(SecurityAlert).filter(SecurityAlert.active.is_(True))
        .filter(SecurityAlert.alert_ref == alert_id.upper())
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Alerte introuvable.")
    return row


@router.get("/alerts/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: str, db: Session = Depends(get_db)) -> AlertDetail:
    return _alert_detail(_get_alert(db, alert_id))


@router.patch("/alerts/{alert_id}/status", response_model=AlertDetail)
def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
) -> AlertDetail:
    row = _get_alert(db, alert_id)
    db.add(Verdict(ref=row.alert_ref,status=payload.status,actor=request.state.actor,note=payload.note or ""))
    previous = row.status
    row.status = payload.status
    row.updated_at = utcnow()
    db.commit()
    audit(
        db,
        "alert.status",
        actor=request.state.actor,
        resource=row.alert_ref,
        detail={"from": previous, "to": payload.status, "has_note": bool(payload.note)},
        ip_address=_client_ip(request),
    )
    return _alert_detail(row)


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #
@router.get("/rules", response_model=list[RuleOut])
def list_rules(db: Session = Depends(get_db)) -> list[RuleOut]:
    return [RuleOut.model_validate(row) for row in db.query(DetectionRule).order_by(DetectionRule.rule_id).all()]


@router.get("/rules/{rule_id}", response_model=RuleOut)
def get_rule(rule_id: str, db: Session = Depends(get_db)) -> RuleOut:
    row = db.query(DetectionRule).filter(DetectionRule.rule_id == rule_id.upper()).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Règle introuvable.")
    return RuleOut.model_validate(row)


@router.patch("/rules/{rule_id}/status", response_model=RuleOut)
def update_rule_status(
    rule_id: str,
    payload: RuleStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
) -> RuleOut:
    row = db.query(DetectionRule).filter(DetectionRule.rule_id == rule_id.upper()).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Règle introuvable.")
    row.enabled = payload.enabled
    row.updated_at = utcnow()
    db.commit()
    audit(
        db,
        "rule.toggle",
        actor=request.state.actor,
        resource=row.rule_id,
        detail={"enabled": payload.enabled},
        ip_address=_client_ip(request),
    )
    return RuleOut.model_validate(row)


# --------------------------------------------------------------------------- #
# Identities & correlation
# --------------------------------------------------------------------------- #
@router.get("/identities", response_model=list[IdentityOut])
def list_identities(db: Session = Depends(get_db)) -> list[IdentityOut]:
    rows = db.query(IamIdentity).filter(IamIdentity.actor_key.isnot(None)).order_by(IamIdentity.max_risk_score.desc()).all()
    return [IdentityOut.model_validate(r) for r in rows]


@router.get("/correlation/groups", response_model=list[CorrelationGroupOut])
def list_correlation_groups(db: Session = Depends(get_db)) -> list[CorrelationGroupOut]:
    rows = (
        db.query(CorrelationGroup).filter(CorrelationGroup.id.in_(_active_groups()))
        .order_by(CorrelationGroup.risk_score.desc(), CorrelationGroup.started_at.desc())
        .all()
    )
    return [CorrelationGroupOut.model_validate(r) for r in rows]


# --------------------------------------------------------------------------- #
# Data sources
# --------------------------------------------------------------------------- #
@router.get("/sources")
def get_sources(db: Session = Depends(get_db)) -> dict[str, Any]:
    jobs = db.query(ImportJob).order_by(ImportJob.started_at.desc()).limit(15).all()
    total_events = db.scalar(select(func.count(CloudTrailEvent.id))) or 0
    synthetic = (
        db.scalar(
            select(func.count(CloudTrailEvent.id)).where(CloudTrailEvent.is_synthetic.is_(True))
        )
        or 0
    )
    scenarios = (
        db.execute(
            select(CloudTrailEvent.scenario_id, func.count(CloudTrailEvent.id))
            .where(CloudTrailEvent.scenario_id.isnot(None))
            .group_by(CloudTrailEvent.scenario_id)
            .order_by(CloudTrailEvent.scenario_id)
        ).all()
    )
    return {
        "modes": [
            {
                "id": "public_replay",
                "label": "Rejeu public",
                "description": "Corpus public vérifié, isolé des flux AWS.",
                "available": settings.workspace=="lab",
                "recommended": True,
            },
            {
                "id": "upload",
                "label": "Import de fichier CloudTrail",
                "description": "Fichiers JSON/JSONL issus d'un export CloudTrail (Records).",
                "available": settings.workspace=="lab",
                "max_upload_mb": settings.max_upload_mb,
                "allowed_extensions": settings.allowed_extension_list,
            },
            {
                "id": "aws",
                "label": "Connexion AWS facultative",
                "description": "Lecture seule via cloudtrail:LookupEvents (désactivée par défaut).",
                "available": bool(settings.aws_enabled),
                "config": aws_status(),
            },
        ],
        "counts": {
            "total_events": total_events,
            "synthetic_events": synthetic,
            "aws_events": db.query(CloudTrailEvent).filter(CloudTrailEvent.channel.in_(("lookup_events","s3_read"))).count(),
            "scenarios": [{"scenario_id": row[0], "events": row[1]} for row in scenarios],
        },
        "recent_jobs": [JobOut.model_validate(j) for j in jobs],
    }


@router.post("/sources/simulation", response_model=AnalysisResult)
def run_simulation(request: Request, db: Session = Depends(get_db)) -> AnalysisResult:
    if settings.environment!="test":raise HTTPException(404,"Scénarios réservés aux tests")
    scenario_root = settings.rules_dir.parent.parent / "data" / "scenarios"
    files = sorted(scenario_root.glob("*/events.json"))
    if not files:
        raise HTTPException(status_code=404, detail="Aucun scénario de démonstration trouvé.")
    for path in files:
        payload = path.read_text(encoding="utf-8")
        try:
            import_payload_text(
                db,
                payload,
                filename=path.name,
                scenario_id=path.parent.name,
                synthetic=True,
                actor="simulation",
            )
        except ImportError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    stats = run_analysis(db, actor="simulation", ip_address=_client_ip(request))
    return AnalysisResult(
        events_analysed=stats.events_analysed,
        alerts_created=stats.alerts_created,
        alerts_updated=stats.alerts_updated,
        alerts_removed=stats.alerts_removed,
        correlation_groups=stats.correlation_groups,
        rules_executed=stats.rules_executed,
        duration_ms=stats.duration_ms,
    )


@router.post("/sources/aws/collect", response_model=AnalysisResult,status_code=202)
def collect_from_aws(request: Request, db: Session = Depends(get_db)) -> AnalysisResult:
    if not settings.aws_enabled:
        raise HTTPException(
            status_code=400,
            detail=(
                "L'intégration AWS est désactivée. Définissez AWS_ENABLED=true dans le "
                "fichier .env local et configurez la chaîne d'identifiants standard boto3."
            ),
        )
    from app.worker import schedule
    schedule(db,now=True)
    audit(db,"collection.requested",actor=request.state.actor)
    return AnalysisResult(events_analysed=0,alerts_created=0,alerts_updated=0,
        correlation_groups=0,rules_executed=0,duration_ms=0)


# Settings & audit
# --------------------------------------------------------------------------- #
@router.get("/settings", response_model=SettingsOut)
def get_settings(db: Session = Depends(get_db)) -> SettingsOut:
    runtime = load_settings(db)
    return SettingsOut(
        settings=runtime.data,
        auth_enabled=bool(settings.auth_enabled),
        aws_enabled=bool(settings.aws_enabled),
        max_upload_mb=settings.max_upload_mb,
    )


@router.put("/settings", response_model=SettingsOut)
def put_settings(
    payload: SettingsUpdate,
    request: Request,
    db: Session = Depends(get_db),
) -> SettingsOut:
    if settings.auth_enabled and isinstance(payload.settings.get("known_source_ips"),list):
        from app.services.ingest import pseudonym,salt
        from ipaddress import ip_address
        import re
        values=[]
        for value in payload.settings['known_source_ips']:
            if isinstance(value,str) and re.fullmatch(r'id-[a-f0-9]{14}',value):
                values.append(value)
            else:
                try:
                    if not isinstance(value,str):raise ValueError
                    ip_address(value)
                except ValueError:raise HTTPException(422,"Adresse IP ou pseudonyme invalide") from None
                values.append(pseudonym(salt(),value))
        payload.settings['known_source_ips']=values
    try:
        runtime = update_settings(db, payload.settings)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    audit(
        db,
        "settings.update",
        actor=request.state.actor,
        detail={"keys": sorted(payload.settings.keys())},
        ip_address=_client_ip(request),
    )
    return SettingsOut(
        settings=runtime.data,
        auth_enabled=bool(settings.auth_enabled),
        aws_enabled=bool(settings.aws_enabled),
        max_upload_mb=settings.max_upload_mb,
    )


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit).all()
    return [
        {
            "timestamp": r.timestamp.isoformat(timespec="seconds") + "Z",
            "action": r.action,
            "actor": r.actor,
            "resource": r.resource,
            "detail": json.loads(r.detail) if r.detail else None,
            "ip_address": r.ip_address,
            "status": r.status,
        }
        for r in rows
    ]
