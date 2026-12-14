"""Integration tests for the REST API (import, analysis, alerts, settings)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.config import settings

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEMO_FILE = PROJECT_ROOT / "data" / "samples" / "cloudtrail_sentinel_demo.json"
EXPECTED_ALERTS = 27


def _upload_demo(client):
    payload = DEMO_FILE.read_bytes()
    return client.post(
        "/api/events/import",
        files={"file": ("demo.json", payload, "application/json")},
    )


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"] == "sqlite"
    assert body["aws_integration_enabled"] is False


def test_import_then_analyse(client, clean_db):
    response = _upload_demo(client)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["events_imported"] == 42
    assert body["status"] == "completed"

    response = client.post("/api/events/analyze")
    assert response.status_code == 200
    assert response.json()["alerts_created"] == EXPECTED_ALERTS
    assert response.json()["correlation_groups"] == 3


def test_reimport_is_idempotent(client, clean_db):
    assert _upload_demo(client).status_code == 201
    second = _upload_demo(client)
    assert second.status_code == 201
    assert second.json()["events_imported"] == 0
    assert second.json()["events_skipped"] == 42


def test_dashboard_summary(client, clean_db):
    _upload_demo(client)
    client.post("/api/events/analyze")
    summary = client.get("/api/dashboard/summary").json()
    assert summary["total_events"] == 42
    assert summary["total_alerts"] == EXPECTED_ALERTS
    assert summary["critical_alerts"] >= 5
    assert summary["identities_count"] == 10
    assert summary["synthetic_events"] == 42
    assert summary["aws_events"] == 0
    assert len(summary["recent_alerts"]) == 6
    assert summary["severity_breakdown"]["critical"] == summary["critical_alerts"]


def test_dashboard_trends(client, clean_db):
    _upload_demo(client)
    client.post("/api/events/analyze")
    trends = client.get("/api/dashboard/trends", params={"days": 10}).json()
    assert len(trends) == 10
    assert sum(point["events"] for point in trends) == 42


def test_events_pagination_and_filters(client, clean_db):
    _upload_demo(client)
    page = client.get("/api/events", params={"page": 1, "page_size": 10}).json()
    assert len(page["items"]) == 10
    assert page["total"] == 42
    assert page["pages"] == 5

    filtered = client.get("/api/events", params={"event_name": "CreateAccessKey"}).json()
    assert filtered["total"] == 7
    assert all("CreateAccessKey" in e["event_name"] for e in filtered["items"])

    by_identity = client.get("/api/events", params={"identity": "alice", "page_size": 50}).json()
    assert by_identity["total"] > 0
    assert all(e["identity_name"] == "alice" for e in by_identity["items"])

    search = client.get("/api/events", params={"search": "203.0.113.10"}).json()
    assert search["total"] > 0

    ordered = client.get(
        "/api/events", params={"sort": "event_name", "order": "asc", "page_size": 5}
    ).json()
    names = [e["event_name"] for e in ordered["items"]]
    assert names == sorted(names)


def test_event_detail_and_404(client, clean_db):
    _upload_demo(client)
    listing = client.get("/api/events", params={"page_size": 1}).json()
    event_id = listing["items"][0]["id"]
    detail = client.get(f"/api/events/{event_id}").json()
    assert detail["raw_event"]["eventID"] == listing["items"][0]["event_id"]
    assert "request_parameters" in detail
    assert client.get("/api/events/999999").status_code == 404


def test_alerts_filters(client, clean_db):
    _upload_demo(client)
    client.post("/api/events/analyze")
    critical = client.get("/api/alerts", params={"severity": "critical", "page_size": 100}).json()
    assert critical["total"] > 0
    assert all(a["severity"] == "critical" for a in critical["items"])

    by_rule = client.get("/api/alerts", params={"rule_id": "IAM-009"}).json()
    assert by_rule["total"] == 2

    by_status = client.get("/api/alerts", params={"status": "new", "page_size": 100}).json()
    assert by_status["total"] == EXPECTED_ALERTS


def test_alert_detail_contains_explanation_and_timeline(client, clean_db):
    _upload_demo(client)
    client.post("/api/events/analyze")
    alerts = client.get("/api/alerts", params={"page_size": 100}).json()["items"]
    target = next(a for a in alerts if a["rule_id"] == "IAM-014")
    detail = client.get(f"/api/alerts/{target['id']}").json()
    assert detail["score_breakdown"]
    assert len(detail["evidence"]) >= 2
    assert detail["remediation"]
    assert detail["correlation_group_id"]
    assert detail["justification"].endswith(".")


def test_alert_status_transition_is_audited(client, clean_db):
    _upload_demo(client)
    client.post("/api/events/analyze")
    alert = client.get("/api/alerts", params={"page_size": 1}).json()["items"][0]
    response = client.patch(
        f"/api/alerts/{alert['id']}/status",
        json={"status": "investigating", "note": "Analyse en cours"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "investigating"

    response = client.patch(
        f"/api/alerts/{alert['id']}/status", json={"status": "invalid"}
    )
    assert response.status_code == 422

    logs = client.get("/api/audit-logs").json()
    assert any(entry["action"] == "alert.status" for entry in logs)


def test_analysis_preserves_manual_status(client, clean_db):
    _upload_demo(client)
    client.post("/api/events/analyze")
    alert = client.get("/api/alerts", params={"page_size": 1}).json()["items"][0]
    client.patch(f"/api/alerts/{alert['id']}/status", json={"status": "resolved"})
    result = client.post("/api/events/analyze").json()
    assert result["alerts_updated"] == 0  # Aucun recalcul si les entrées sont inchangées.
    assert result["events_analysed"] == 0
    assert result["alerts_created"] == 0
    status = client.get(f"/api/alerts/{alert['id']}").json()["status"]
    assert status == "resolved"


def test_rule_toggle_changes_detection(client, clean_db):
    _upload_demo(client)
    client.post("/api/events/analyze")
    before = client.get("/api/dashboard/summary").json()["total_alerts"]
    response = client.patch("/api/rules/IAM-001/status", json={"enabled": False})
    assert response.status_code == 200
    assert response.json()["enabled"] is False
    try:
        client.post("/api/events/analyze")
        after = client.get("/api/dashboard/summary").json()["total_alerts"]
        assert after < before
    finally:
        client.patch("/api/rules/IAM-001/status", json={"enabled": True})


def test_rules_listing(client):
    rules = client.get("/api/rules").json()
    assert len(rules) == 15
    assert {r["rule_id"] for r in rules} >= {"IAM-001", "IAM-015"}
    assert all(r["description"] for r in rules)
    assert client.get("/api/rules/IAM-404").status_code == 404


def test_identities_endpoint(client, clean_db):
    _upload_demo(client)
    client.post("/api/events/analyze")
    identities = client.get("/api/identities").json()
    assert len(identities) == 10
    assert any(i["name"] == "root" for i in identities)
    assert identities[0]["max_risk_score"] >= identities[-1]["max_risk_score"]


def test_settings_validation(client):
    current = client.get("/api/settings").json()
    assert current["settings"]["correlation_window_minutes"] == 60

    response = client.put("/api/settings", json={"settings": {"correlation_window_minutes": 120}})
    assert response.status_code == 200
    assert response.json()["settings"]["correlation_window_minutes"] == 120

    invalid = client.put("/api/settings", json={"settings": {"risk_thresholds": {"low": 90, "medium": 40}}})
    assert invalid.status_code == 422

    unknown = client.put("/api/settings", json={"settings": {"not_a_setting": 1}})
    assert unknown.status_code == 422

    client.put("/api/settings", json={"settings": {"correlation_window_minutes": 60}})


def test_exports(client, clean_db):
    _upload_demo(client)
    client.post("/api/events/analyze")
    csv_events = client.get("/api/events/export", params={"format": "csv"})
    assert csv_events.status_code == 200
    assert csv_events.headers["content-type"].startswith("text/csv")
    assert "event_id" in csv_events.text.splitlines()[0]
    assert len(csv_events.text.splitlines()) == 43

    json_alerts = client.get("/api/alerts/export", params={"format": "json"})
    assert json_alerts.status_code == 200
    assert len(json.loads(json_alerts.text)) == EXPECTED_ALERTS

    csv_alerts = client.get("/api/alerts/export", params={"format": "csv"})
    assert csv_alerts.status_code == 200
    assert "alert_ref" in csv_alerts.text.splitlines()[0]


def test_sources_endpoint(client, clean_db):
    _upload_demo(client)
    sources = client.get("/api/sources").json()
    assert len(sources["modes"]) == 3
    assert sources["counts"]["total_events"] == 42
    assert sources["recent_jobs"]


def test_simulation_endpoint(client, clean_db):
    response = client.post("/api/sources/simulation")
    assert response.status_code == 200
    assert response.json()["events_analysed"] == 42
    assert response.json()["alerts_created"] == EXPECTED_ALERTS


def test_clear_events_requires_confirmation(client, clean_db):
    _upload_demo(client)
    assert client.delete("/api/events").status_code == 400
    response = client.delete("/api/events", params={"confirm": True})
    assert response.status_code == 200
    assert response.json()["deleted"] == 42


def test_openapi_documentation_is_available(client):
    response = client.get("/api/openapi.json")
    assert response.status_code == 200
    paths = response.json()["paths"]
    for expected in ("/api/health", "/api/events", "/api/alerts", "/api/rules"):
        assert expected in paths
