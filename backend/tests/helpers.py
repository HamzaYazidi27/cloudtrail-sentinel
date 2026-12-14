"""Shared test helpers to build CloudTrail records and events."""

from __future__ import annotations

import json
from typing import Any

from app.models.db import CloudTrailEvent
from app.services.detection.engine import DetectionEngine
from app.services.detection.rules import load_rule_specs, load_sequences
from app.services.detection.runtime_settings import RuntimeSettings
from app.services.normalizer.normalizer import normalize_record

ACCOUNT = "111122223333"
CLI = "aws-cli/2.22.35 Python/3.12.6"


def user(name: str = "alice") -> dict[str, Any]:
    return {
        "type": "IAMUser",
        "principalId": "AIDAEXAMPLE",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "accountId": ACCOUNT,
        "userName": name,
    }


def root() -> dict[str, Any]:
    return {
        "type": "Root",
        "principalId": ACCOUNT,
        "arn": f"arn:aws:iam::{ACCOUNT}:root",
        "accountId": ACCOUNT,
    }


def assumed_role(role: str = "security-admin") -> dict[str, Any]:
    return {
        "type": "AssumedRole",
        "principalId": "AROAEXAMPLE:Session",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/Session",
        "accountId": ACCOUNT,
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "principalId": "AROAEXAMPLE",
                "arn": f"arn:aws:iam::{ACCOUNT}:role/{role}",
                "accountId": ACCOUNT,
                "userName": role,
            },
            "attributes": {"mfaAuthenticated": "false"},
        },
    }


def record(
    name: str = "CreateUser",
    *,
    source: str = "iam.amazonaws.com",
    identity: dict[str, Any] | None = None,
    ip: str = "203.0.113.10",
    when: str = "2026-11-18T10:00:00Z",
    params: dict[str, Any] | None = None,
    resp: dict[str, Any] | None = None,
    error: str | None = None,
    read_only: bool = False,
    event_id: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "eventVersion": "1.09",
        "userIdentity": identity or user(),
        "eventTime": when,
        "eventSource": source,
        "eventName": name,
        "awsRegion": "eu-west-1",
        "sourceIPAddress": ip,
        "userAgent": CLI,
        "requestParameters": params or {},
        "responseElements": resp or {},
        "eventID": event_id or f"test-{name}-{when}",
        "eventType": "AwsApiCall",
        "readOnly": read_only,
        "managementEvent": True,
        "recipientAccountId": ACCOUNT,
    }
    if error:
        payload["errorCode"] = error
    if extra:
        payload.update(extra)
    return payload


def make_event(name: str = "CreateUser", **kwargs) -> CloudTrailEvent:
    """Normalise a record into an ORM object without touching the database."""

    data = normalize_record(record(name, **kwargs))
    assert data is not None
    event = CloudTrailEvent(**{k: v for k, v in data.items() if k != "raw_event"})
    event.raw_event = data["raw_event"]
    event.id = 1
    return event


def load_rules() -> list:
    from app.core.config import settings

    return load_rule_specs(settings.rules_dir)


def run_rules(events: list[CloudTrailEvent], rule_ids: set[str] | None = None):
    specs = load_rules()
    if rule_ids:
        specs = [s for s in specs if s.rule_id in rule_ids]
    engine = DetectionEngine(specs, [], RuntimeSettings({}))
    return engine.analyse(events).detections


def run_engine(events: list[CloudTrailEvent], *, sequences: bool = False):
    from app.core.config import settings

    engine = DetectionEngine(
        load_rules(),
        load_sequences(settings.rules_dir) if sequences else [],
        RuntimeSettings({}),
    )
    return engine.analyse(events)


def rule_by_id(rule_id: str):
    for spec in load_rules():
        if spec.rule_id == rule_id:
            return spec
    raise AssertionError(f"Règle {rule_id} introuvable.")
