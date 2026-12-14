"""CloudTrail collector: file parsing, validation, de-duplication.

Supported inputs
----------------
* a JSON object containing a ``Records`` array (CloudTrail export);
* a bare JSON array of records;
* JSON Lines (one record per line);
* a single JSON record.

Records missing ``eventID``/``eventTime``/``eventName`` are rejected and
reported, never silently accepted. Duplicate ``eventID`` values are skipped so
re-importing the same file is a no-op.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REQUIRED_FIELDS = ("eventID", "eventTime", "eventName")


class CollectorError(Exception):
    """Raised when a payload cannot be parsed at all."""


@dataclass
class ParseReport:
    records: list[dict[str, Any]] = field(default_factory=list)
    rejected: int = 0
    duplicates: int = 0
    synthetic: bool = False
    scenario_id: str | None = None
    source_name: str = ""
    errors: list[str] = field(default_factory=list)


def _strip_bom(text: str) -> str:
    return text.lstrip("﻿")


def _looks_like_jsonl(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return False
    if stripped.startswith("["):
        return False
    lines = [ln for ln in stripped.splitlines() if ln.strip()]
    return len(lines) > 1 and all(ln.strip().startswith("{") for ln in lines[:5])


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        try:
            dt = datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
                try:
                    dt = datetime.strptime(raw, fmt)
                    break
                except ValueError:
                    continue
            else:
                return None
    else:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _unwrap_lookup_event(item: dict[str, Any]) -> dict[str, Any]:
    """Unwrap an AWS LookupEvents wrapper item (API or `aws cloudtrail lookup-events`)."""

    raw_inner = item.get("CloudTrailEvent")
    if isinstance(raw_inner, str) and raw_inner.strip():
        try:
            inner = json.loads(raw_inner)
            if isinstance(inner, dict):
                if item.get("EventId") and not inner.get("eventID"):
                    inner["eventID"] = item["EventId"]
                if item.get("EventName") and not inner.get("eventName"):
                    inner["eventName"] = item["EventName"]
                if item.get("EventTime") and not inner.get("eventTime"):
                    inner["eventTime"] = str(item["EventTime"])
                return inner
        except json.JSONDecodeError:
            pass
    elif isinstance(raw_inner, dict):
        return dict(raw_inner)

    if "EventId" in item or "EventName" in item:
        mapped = dict(item)
        if "EventId" in item and "eventID" not in mapped:
            mapped["eventID"] = item["EventId"]
        if "EventName" in item and "eventName" not in mapped:
            mapped["eventName"] = item["EventName"]
        if "EventTime" in item and "eventTime" not in mapped:
            mapped["eventTime"] = str(item["EventTime"])
        if "EventSource" in item and "eventSource" not in mapped:
            mapped["eventSource"] = item["EventSource"]
        return mapped
    return item


def _extract_records(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        if isinstance(payload.get("Records"), list):
            return [_unwrap_lookup_event(r) for r in payload["Records"] if isinstance(r, dict)]
        if isinstance(payload.get("Events"), list):
            return [_unwrap_lookup_event(r) for r in payload["Events"] if isinstance(r, dict)]
        if "eventID" in payload or "eventName" in payload or "EventId" in payload or "CloudTrailEvent" in payload:
            return [_unwrap_lookup_event(payload)]
        # Some exports nest records under "records" or "events"
        if isinstance(payload.get("records"), list):
            return [_unwrap_lookup_event(r) for r in payload["records"] if isinstance(r, dict)]
        if isinstance(payload.get("events"), list):
            return [_unwrap_lookup_event(r) for r in payload["events"] if isinstance(r, dict)]
        raise CollectorError(
            "Structure JSON non reconnue : objet sans clé 'Records'/'Events' ni événement unique."
        )
    if isinstance(payload, list):
        return [_unwrap_lookup_event(r) for r in payload if isinstance(r, dict)]
    raise CollectorError("Structure JSON non reconnue (type racine inattendu).")


def parse_cloudtrail_text(
    text: str,
    *,
    source_name: str = "payload",
    synthetic_override: bool | None = None,
    scenario_override: str | None = None,
) -> ParseReport:
    """Parse raw text into a list of validated CloudTrail records."""

    report = ParseReport(source_name=source_name)
    text = _strip_bom(text)
    if not text.strip():
        raise CollectorError("Fichier vide.")

    records: list[dict[str, Any]] = []
    if _looks_like_jsonl(text):
        for index, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                report.rejected += 1
                report.errors.append(f"ligne {index} : JSON invalide ({exc.msg})")
                continue
            if isinstance(item, dict) and isinstance(item.get("Records"), list):
                records.extend(r for r in item["Records"] if isinstance(r, dict))
            elif isinstance(item, dict):
                records.append(item)
    else:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CollectorError(f"JSON invalide : {exc.msg} (position {exc.pos}).") from exc
        records = _extract_records(payload)
        if isinstance(payload, dict):
            report.synthetic = bool(payload.get("synthetic", False))
            report.scenario_id = payload.get("scenarioId") or payload.get("scenario_id")

    if synthetic_override is not None:
        report.synthetic = synthetic_override
    if scenario_override:
        report.scenario_id = scenario_override

    if not records:
        raise CollectorError("Aucun enregistrement CloudTrail exploitable dans le fichier.")

    seen: set[str] = set()
    for index, record in enumerate(records, start=1):
        missing = [f for f in REQUIRED_FIELDS if not record.get(f)]
        if missing:
            report.rejected += 1
            report.errors.append(
                f"enregistrement #{index} : champs obligatoires absents ({', '.join(missing)})"
            )
            continue
        event_id = str(record.get("eventID"))
        if event_id in seen:
            report.duplicates += 1
            continue
        seen.add(event_id)
        record.setdefault("synthetic", bool(report.synthetic or record.get("synthetic")))
        if report.scenario_id and not record.get("scenarioId"):
            record["scenarioId"] = report.scenario_id
        report.records.append(record)
    return report


def parse_cloudtrail_file(
    path: str | Path,
    *,
    synthetic_override: bool | None = None,
    scenario_override: str | None = None,
) -> ParseReport:
    path = Path(path)
    if path.suffix.lower() == ".gz":
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    else:
        text = path.read_text(encoding="utf-8", errors="replace")
    return parse_cloudtrail_text(
        text,
        source_name=path.name,
        synthetic_override=synthetic_override,
        scenario_override=scenario_override,
    )
