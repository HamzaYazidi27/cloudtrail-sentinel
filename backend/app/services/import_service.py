"""Import pipeline: upload validation, parsing, normalisation, persistence."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import log_event
from app.core.security import (
    UploadValidationError,
    sniff_json_bytes,
    validate_filename,
    validate_upload_size,
)
from app.models.db import CloudTrailEvent, ImportJob, utcnow
from app.services.audit import audit
from app.services.collector.parser import (
    CollectorError,
    ParseReport,
    parse_cloudtrail_text,
)
from app.services.normalizer.normalizer import normalize_record

MAX_RECORDS_PER_IMPORT = 100_000


class ImportError(Exception):
    """Raised for user-facing import failures (safe to display)."""


def persist_records(
    db: Session,
    report: ParseReport,
    *,
    source_type: str,
    file_name: str | None,
    scenario_id: str | None = None,
    actor: str = "system",
    ip_address: str | None = None,
) -> ImportJob:
    """Insert every new record exactly once and update the import job."""

    job = ImportJob(
        source_type=source_type,
        file_name=(file_name or "")[:255] or None,
        scenario_id=scenario_id,
        status="running",
        started_at=utcnow(),
    )
    db.add(job)
    db.flush()

    existing_ids: set[str] = set()
    event_ids = [str(r.get("eventID")) for r in report.records]
    for start in range(0, len(event_ids), 900):
        chunk = event_ids[start : start + 900]
        rows = db.execute(
            select(CloudTrailEvent.event_id).where(CloudTrailEvent.event_id.in_(chunk))
        ).scalars().all()
        existing_ids.update(rows)

    rows: list[dict[str, Any]] = []
    skipped_existing = 0
    for record in report.records:
        event_id = str(record.get("eventID"))
        if event_id in existing_ids:
            skipped_existing += 1
            continue
        data = normalize_record(
            record,
            scenario_id=scenario_id,
            is_synthetic=bool(report.synthetic or record.get("synthetic")),
            import_job_id=job.id,
        )
        if not data:
            report.rejected += 1
            continue
        data["channel"] = source_type
        rows.append(data)
        existing_ids.add(event_id)

    imported = 0
    if rows:
        db.execute(insert(CloudTrailEvent), rows)
        imported = len(rows)

    job.events_read = len(report.records) + report.rejected
    job.events_imported = imported
    job.events_skipped = report.duplicates + skipped_existing
    job.status = "completed" if imported else ("completed" if report.records else "failed")
    job.finished_at = utcnow()
    if not report.records:
        job.error_message = "Aucun enregistrement exploitable."
    db.commit()

    audit(
        db,
        "events.import",
        actor=actor,
        resource=file_name,
        detail={
            "imported": imported,
            "skipped": job.events_skipped,
            "rejected": report.rejected,
            "scenario_id": scenario_id,
        },
        ip_address=ip_address,
    )
    log_event(
        "Import terminé",
        imported=imported,
        skipped=job.events_skipped,
        rejected=report.rejected,
        scenario_id=scenario_id,
    )
    return job


def import_upload(
    db: Session,
    *,
    filename: str,
    payload: bytes,
    scenario_id: str | None = None,
    actor: str = "anonymous",
    ip_address: str | None = None,
) -> ImportJob:
    validate_filename(filename)
    validate_upload_size(len(payload))
    sniff_json_bytes(payload)

    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ImportError("Encodage non supporté : le fichier doit être en UTF-8.") from exc

    try:
        report = parse_cloudtrail_text(
            text,
            source_name=filename,
            scenario_override=scenario_id,
        )
    except CollectorError as exc:
        job = ImportJob(
            source_type="upload",
            file_name=filename[:255],
            scenario_id=scenario_id,
            status="failed",
            error_message=str(exc)[:1000],
            started_at=utcnow(),
            finished_at=utcnow(),
        )
        db.add(job)
        db.commit()
        audit(db, "events.import", actor=actor, resource=filename, detail={"error": str(exc)}, ip_address=ip_address, status="failure")
        raise ImportError(str(exc)) from exc

    if len(report.records) > MAX_RECORDS_PER_IMPORT:
        raise ImportError(
            f"Trop d'enregistrements ({len(report.records)}). Limite : {MAX_RECORDS_PER_IMPORT}."
        )

    return persist_records(
        db,
        report,
        source_type="upload",
        file_name=filename,
        scenario_id=scenario_id or report.scenario_id,
        actor=actor,
        ip_address=ip_address,
    )


def import_payload_text(
    db: Session,
    text: str,
    *,
    filename: str,
    scenario_id: str | None = None,
    synthetic: bool = False,
    actor: str = "system",
) -> ImportJob:
    """Import raw JSON/JSONL text (used for bundled scenario files)."""

    sniff_json_bytes(text.encode("utf-8"))
    validate_upload_size(len(text.encode("utf-8")))
    report = parse_cloudtrail_text(
        text,
        source_name=filename,
        synthetic_override=synthetic,
        scenario_override=scenario_id,
    )
    return persist_records(
        db,
        report,
        source_type="simulation" if synthetic else "upload",
        file_name=filename,
        scenario_id=scenario_id,
        actor=actor,
    )


def import_scenario_file(
    db: Session,
    path: str | Path,
    *,
    actor: str = "simulation",
) -> ImportJob:
    path = Path(path)
    payload = path.read_bytes()
    validate_upload_size(len(payload))
    sniff_json_bytes(payload)
    text = payload.decode("utf-8", errors="strict")
    report = parse_cloudtrail_text(
        text, source_name=path.name, synthetic_override=True
    )
    return persist_records(
        db,
        report,
        source_type="simulation",
        file_name=path.name,
        scenario_id=report.scenario_id or path.parent.name,
        actor=actor,
    )


def import_raw_records(
    db: Session,
    records: list[dict[str, Any]],
    *,
    source_type: str,
    file_name: str | None,
    scenario_id: str | None = None,
    synthetic: bool = False,
    actor: str = "system",
) -> ImportJob:
    """Persist records already parsed (used by the AWS collector)."""

    text = json.dumps({"Records": records, "synthetic": synthetic}, default=str)
    report = parse_cloudtrail_text(
        text, source_name=file_name or "records", synthetic_override=synthetic
    )
    return persist_records(
        db,
        report,
        source_type=source_type,
        file_name=file_name,
        scenario_id=scenario_id,
        actor=actor,
    )


def store_upload_copy(payload: bytes, filename: str) -> Path:
    """Keep an audit copy of the uploaded file outside the database."""

    settings.uploads_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(filename).name.replace("/", "_")
    target = settings.uploads_dir / f"{secrets.token_hex(8)}-{safe_name}"
    target.write_bytes(payload)
    return target
