"""Scenario-based acceptance tests: each synthetic scenario behaves as documented."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCENARIO_DIR = PROJECT_ROOT / "data" / "scenarios"
SCENARIO_FILES = sorted(SCENARIO_DIR.glob("*/events.json"))

SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _wipe_data() -> None:
    from app.database import SessionLocal
    from app.models.db import Base

    with SessionLocal() as db:
        for table in reversed(Base.metadata.sorted_tables):
            if table.name in {"system_settings", "detection_rules"}:
                continue
            db.execute(table.delete())
        db.commit()


def _import_and_analyse(client, path: Path):
    payload = path.read_bytes()
    response = client.post(
        "/api/events/import",
        files={"file": (path.name, payload, "application/json")},
    )
    assert response.status_code == 201, response.text
    analysis = client.post("/api/events/analyze")
    assert analysis.status_code == 200
    scenario = json.loads(payload)
    alerts = client.get(
        "/api/alerts",
        params={"scenario_id": scenario["scenarioId"], "page_size": 200},
    ).json()["items"]
    return scenario, alerts


@pytest.mark.parametrize("scenario_file", SCENARIO_FILES, ids=lambda p: p.parent.name)
def test_scenario_triggers_expected_rules(scenario_file, client, clean_db):
    scenario, alerts = _import_and_analyse(client, scenario_file)
    detected = {alert["rule_id"] for alert in alerts}
    for expected in scenario["expected"]:
        if expected["severity"] == "none":
            continue
        assert expected["rule_id"] in detected, (
            f"{scenario['scenarioId']}: règle {expected['rule_id']} attendue, "
            f"alertes détectées = {sorted(detected)}"
        )
    assert alerts, f"{scenario['scenarioId']}: aucune alerte produite"


def test_ten_scenarios_are_available():
    assert len(SCENARIO_FILES) == 10


def test_scenario_files_are_flagged_synthetic():
    for path in SCENARIO_FILES:
        payload = json.loads(path.read_text())
        assert payload["synthetic"] is True
        assert payload["scenarioId"]
        for record in payload["Records"]:
            assert record["recipientAccountId"] == "111122223333"


@pytest.mark.parametrize(
    "scenario_name",
    ["01-normal-activity", "10-legit-lookalike"],
)
def test_legitimate_scenarios_do_not_raise_high_alerts(scenario_name, client, clean_db):
    path = SCENARIO_DIR / scenario_name / "events.json"
    scenario, alerts = _import_and_analyse(client, path)
    high = [a for a in alerts if SEVERITY_RANK[a["severity"]] >= SEVERITY_RANK["high"]]
    assert not high, f"{scenario_name}: faux positifs = {[(a['rule_id'], a['severity']) for a in high]}"


@pytest.mark.parametrize(
    "scenario_name",
    ["02-admin-privilege", "06-logging-tampering", "07-sequence", "08-root-activity"],
)
def test_attack_scenarios_raise_critical_alerts(scenario_name, client, clean_db):
    path = SCENARIO_DIR / scenario_name / "events.json"
    scenario, alerts = _import_and_analyse(client, path)
    assert any(a["severity"] == "critical" for a in alerts), [
        (a["rule_id"], a["severity"]) for a in alerts
    ]


def test_every_rule_is_exercised_by_the_dataset(client):
    seen: set[str] = set()
    for path in SCENARIO_FILES:
        _wipe_data()
        _, alerts = _import_and_analyse(client, path)
        seen.update(a["rule_id"] for a in alerts)
    expected = {f"IAM-{index:03d}" for index in range(1, 16)}
    assert seen == expected, f"Règles non couvertes : {sorted(expected - seen)}"


def test_all_scenarios_together(client, clean_db):
    payload = (PROJECT_ROOT / "data" / "samples" / "cloudtrail_sentinel_demo.json").read_bytes()
    response = client.post(
        "/api/events/import", files={"file": ("demo.json", payload, "application/json")}
    )
    assert response.status_code == 201
    analysis = client.post("/api/events/analyze")
    assert analysis.json()["events_analysed"] == 42
    assert analysis.json()["alerts_created"] == 27
