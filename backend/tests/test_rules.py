"""Validation of the YAML rule definitions."""

from __future__ import annotations

from app.core.config import settings
from app.services.detection.engine import AGGREGATE_MATCHERS, PER_EVENT_MATCHERS
from app.services.detection.rules import load_rule_specs, load_sequences
from tests.helpers import load_rules

EXPECTED_RULES = {
    "IAM-001", "IAM-002", "IAM-003", "IAM-004", "IAM-005", "IAM-006", "IAM-007",
    "IAM-008", "IAM-009", "IAM-010", "IAM-011", "IAM-012", "IAM-013", "IAM-014",
    "IAM-015",
}


def test_fifteen_rules_are_declared():
    specs = load_rules()
    assert {s.rule_id for s in specs} == EXPECTED_RULES
    assert len(specs) == 15


def test_rule_identifiers_are_unique():
    specs = load_rules()
    assert len({s.rule_id for s in specs}) == len(specs)


def test_every_rule_has_a_known_matcher():
    specs = load_rules()
    known = set(PER_EVENT_MATCHERS) | set(AGGREGATE_MATCHERS) | {"sequence"}
    for spec in specs:
        assert spec.matcher in known, spec.rule_id


def test_every_rule_is_documented():
    for spec in load_rules():
        assert spec.name
        assert spec.description
        assert spec.explanation
        assert spec.remediation
        assert 0 <= spec.base_score <= 100
        assert spec.severity in {"informational", "low", "medium", "high", "critical"}


def test_rule_categories_are_coherent():
    for spec in load_rules():
        assert spec.category
        assert isinstance(spec.parameters, dict)


def test_sequences_reference_existing_rules():
    specs = {s.rule_id for s in load_rules()}
    sequences = load_sequences(settings.rules_dir)
    assert sequences
    for sequence in sequences:
        assert sequence.rule_id in specs
        assert sequence.window_minutes > 0
        assert len(sequence.steps) >= 2


def test_yaml_is_parseable_and_stable():
    first = load_rules()
    second = load_rules()
    assert [r.rule_id for r in first] == [r.rule_id for r in second]
