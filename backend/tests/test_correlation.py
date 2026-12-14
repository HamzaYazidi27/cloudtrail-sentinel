"""Unit tests for the temporal correlation engine."""

from __future__ import annotations

from datetime import datetime

from app.services.detection.engine import correlate
from app.services.detection.rules import load_sequences
from app.services.detection.runtime_settings import RuntimeSettings
from app.core.config import settings
from tests.helpers import make_event


def _sequences():
    return load_sequences(settings.rules_dir)


def test_sequence_matches_in_order():
    events = [
        make_event("CreateAccessKey", params={"userName": "svc"}, when="2026-11-18T14:00:00Z", event_id="a1"),
        make_event("AttachUserPolicy", params={"userName": "svc", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, when="2026-11-18T14:12:00Z", event_id="a2"),
    ]
    results = correlate(events, _sequences(), RuntimeSettings({}))
    seq_001 = [r for r in results if r.sequence.sequence_id == "SEQ-001"]
    assert len(seq_001) == 1
    assert [e.event_id for e in seq_001[0].events] == ["a1", "a2"]
    assert seq_001[0].identity == "alice"


def test_sequence_requires_order():
    events = [
        make_event("AttachUserPolicy", params={"userName": "svc", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, when="2026-11-18T14:00:00Z", event_id="b1"),
        make_event("CreateAccessKey", params={"userName": "svc"}, when="2026-11-18T14:12:00Z", event_id="b2"),
    ]
    results = correlate(events, _sequences(), RuntimeSettings({}))
    assert not [r for r in results if r.sequence.sequence_id == "SEQ-001"]


def test_sequence_respects_window():
    events = [
        make_event("CreateAccessKey", params={"userName": "svc"}, when="2026-11-18T14:00:00Z", event_id="c1"),
        make_event("AttachUserPolicy", params={"userName": "svc", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, when="2026-11-18T16:00:00Z", event_id="c2"),
    ]
    results = correlate(events, _sequences(), RuntimeSettings({}))
    assert not [r for r in results if r.sequence.sequence_id == "SEQ-001"]


def test_three_step_sequence_is_detected():
    events = [
        make_event("CreateUser", params={"userName": "svc"}, when="2026-11-18T13:50:00Z", event_id="d1"),
        make_event("CreateAccessKey", params={"userName": "svc"}, when="2026-11-18T14:00:00Z", event_id="d2"),
        make_event("AttachUserPolicy", params={"userName": "svc", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, when="2026-11-18T14:12:00Z", event_id="d3"),
    ]
    results = correlate(events, _sequences(), RuntimeSettings({}))
    seq_002 = [r for r in results if r.sequence.sequence_id == "SEQ-002"]
    assert len(seq_002) == 1
    assert len(seq_002[0].events) == 3


def test_sequences_are_isolated_per_identity():
    events = [
        make_event("CreateAccessKey", params={"userName": "a"}, when="2026-11-18T14:00:00Z", event_id="e1"),
        make_event(
            "AttachUserPolicy",
            params={"userName": "a", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
            when="2026-11-18T14:12:00Z",
            event_id="e2",
            identity={"type": "IAMUser", "arn": "arn:aws:iam::1:user/b", "accountId": "1", "userName": "b"},
        ),
    ]
    results = correlate(events, _sequences(), RuntimeSettings({}))
    assert not [r for r in results if r.sequence.sequence_id == "SEQ-001"]


def test_group_keys_are_unique_per_identity():
    events = [
        make_event("CreateAccessKey", params={"userName": "a"}, when="2026-11-18T14:00:00Z", event_id="f1"),
        make_event("AttachUserPolicy", params={"userName": "a", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, when="2026-11-18T14:12:00Z", event_id="f2"),
        make_event("CreateAccessKey", params={"userName": "a"}, when="2026-11-18T14:30:00Z", event_id="f3"),
    ]
    results = correlate(events, _sequences(), RuntimeSettings({}))
    keys = {r.group_key for r in results if r.sequence.sequence_id == "SEQ-001"}
    assert len(keys) >= 1


def test_chronological_order_is_used():
    events = [
        make_event("AttachUserPolicy", params={"userName": "a", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, when="2026-11-18T14:12:00Z", event_id="g2"),
        make_event("CreateAccessKey", params={"userName": "a"}, when="2026-11-18T14:00:00Z", event_id="g1"),
    ]
    results = correlate(events, _sequences(), RuntimeSettings({}))
    assert len([r for r in results if r.sequence.sequence_id == "SEQ-001"]) == 1
