"""Unit tests for the CloudTrail collector/parser."""

from __future__ import annotations

import json

import pytest

from app.services.collector.parser import (
    CollectorError,
    parse_cloudtrail_file,
    parse_cloudtrail_text,
)
from tests.helpers import record


def test_parses_records_object():
    payload = {"Records": [record(event_id="e1"), record(event_id="e2")]}
    report = parse_cloudtrail_text(json.dumps(payload))
    assert len(report.records) == 2
    assert report.rejected == 0
    assert report.duplicates == 0


def test_parses_bare_array():
    report = parse_cloudtrail_text(json.dumps([record(event_id="a"), record(event_id="b")]))
    assert len(report.records) == 2


def test_parses_jsonl():
    lines = "\n".join(
        json.dumps(record(event_id=f"l{i}")) for i in range(3)
    )
    report = parse_cloudtrail_text(lines)
    assert len(report.records) == 3


def test_parses_single_record():
    report = parse_cloudtrail_text(json.dumps(record(event_id="single")))
    assert len(report.records) == 1


def test_rejects_records_missing_mandatory_fields():
    payload = {"Records": [{"eventID": "x", "eventTime": "2026-11-18T10:00:00Z"}]}
    report = parse_cloudtrail_text(json.dumps(payload))
    assert report.records == []
    assert report.rejected == 1
    assert "eventName" in report.errors[0]


def test_deduplicates_inside_a_file():
    duplicate = record(event_id="same")
    report = parse_cloudtrail_text(json.dumps({"Records": [duplicate, duplicate]}))
    assert len(report.records) == 1
    assert report.duplicates == 1


def test_malformed_json_raises():
    with pytest.raises(CollectorError):
        parse_cloudtrail_text("{not json")


def test_empty_payload_raises():
    with pytest.raises(CollectorError):
        parse_cloudtrail_text("   ")


def test_unknown_structure_raises():
    with pytest.raises(CollectorError):
        parse_cloudtrail_text(json.dumps({"foo": "bar"}))


def test_synthetic_and_scenario_flags_are_propagated():
    payload = {
        "synthetic": True,
        "scenarioId": "99-test",
        "Records": [record(event_id="s1")],
    }
    report = parse_cloudtrail_text(json.dumps(payload))
    assert report.synthetic is True
    assert report.scenario_id == "99-test"
    assert report.records[0]["synthetic"] is True
    assert report.records[0]["scenarioId"] == "99-test"


def test_handles_bom(tmp_path):
    path = tmp_path / "events.json"
    path.write_text("﻿" + json.dumps({"Records": [record(event_id="bom")]}), encoding="utf-8")
    report = parse_cloudtrail_file(path)
    assert len(report.records) == 1


def test_parses_aws_cli_lookup_events_envelope():
    inner = record("CreateAccessKey", event_id="lookup-1")
    cli_payload = {
        "Events": [
            {
                "EventId": "lookup-1",
                "EventName": "CreateAccessKey",
                "EventTime": "2026-11-23T18:00:00Z",
                "Username": "voclabs",
                "CloudTrailEvent": json.dumps(inner),
            }
        ]
    }
    report = parse_cloudtrail_text(json.dumps(cli_payload))
    assert len(report.records) == 1
    assert report.records[0]["eventID"] == "lookup-1"
    assert report.records[0]["eventName"] == "CreateAccessKey"
    assert report.records[0]["userIdentity"]["userName"] == inner["userIdentity"]["userName"]


def test_policy_document_extracts_urlencoded_assume_role_policy():
    from urllib.parse import quote
    from app.services.normalizer.normalizer import policy_document_of

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}
    rec = record(
        "CreateRole",
        params={"roleName": "BadRole", "assumeRolePolicyDocument": quote(json.dumps(trust))},
    )
    extracted = policy_document_of(rec)
    assert extracted is not None
    assert extracted["Statement"][0]["Principal"] == "*"


def test_rejects_executable_payload():
    with pytest.raises(CollectorError):
        parse_cloudtrail_text("MZ\x00\x00binary")
