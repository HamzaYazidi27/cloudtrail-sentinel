"""Security tests: upload validation, injection resistance, secret hygiene."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from app.core.config import settings

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEMO_FILE = PROJECT_ROOT / "data" / "samples" / "cloudtrail_sentinel_demo.json"


def _upload(client, filename: str, content: bytes, content_type: str = "application/json"):
    return client.post(
        "/api/events/import", files={"file": (filename, content, content_type)}
    )


def test_upload_rejects_unauthorized_extension(client, clean_db):
    response = _upload(client, "payload.exe", b'{"Records": []}')
    assert response.status_code == 400
    assert "Extension" in response.json()["detail"]


def test_upload_rejects_path_traversal(client, clean_db):
    response = _upload(client, "../../etc/passwd.json", b'{"Records": []}')
    assert response.status_code == 400


def test_upload_rejects_executable_content(client, clean_db):
    response = _upload(client, "innocent.json", b"MZ\x90\x00\x03\x00\x00\x00")
    assert response.status_code == 400


def test_upload_rejects_empty_file(client, clean_db):
    response = _upload(client, "empty.json", b"   ")
    assert response.status_code == 400


def test_upload_rejects_malformed_json(client, clean_db):
    response = _upload(client, "broken.json", b"{not json")
    assert response.status_code == 400


def test_upload_rejects_oversized_file(client, clean_db, monkeypatch):
    monkeypatch.setattr(settings, "max_upload_mb", 1)
    response = _upload(client, "big.json", b"x" * (2 * 1024 * 1024))
    assert response.status_code == 413


def test_upload_accepts_jsonl(client, clean_db):
    lines = [
        json.dumps(
            {
                "eventID": f"jsonl-{index}",
                "eventTime": "2026-11-18T10:00:00Z",
                "eventName": "ListBuckets",
                "eventSource": "s3.amazonaws.com",
                "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/a", "accountId": "1", "userName": "a"},
            }
        )
        for index in range(3)
    ]
    response = _upload(client, "events.jsonl", ("\n".join(lines)).encode())
    assert response.status_code == 201
    assert response.json()["events_imported"] == 3


def test_sql_injection_in_search_is_harmless(client, clean_db):
    assert _upload(client, "demo.json", DEMO_FILE.read_bytes()).status_code == 201
    payload = "' OR '1'='1'; DROP TABLE cloudtrail_events; --"
    response = client.get("/api/events", params={"search": payload})
    assert response.status_code == 200
    assert client.get("/api/health").json()["events"] == 42


def test_xss_payload_is_not_interpreted(client, clean_db):
    assert _upload(client, "demo.json", DEMO_FILE.read_bytes()).status_code == 201
    response = client.get("/api/events", params={"search": "<script>alert(1)</script>"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")


def test_invalid_query_parameters_return_422(client):
    assert client.get("/api/events", params={"page": 0}).status_code == 422
    assert client.get("/api/events", params={"page_size": 0}).status_code == 422
    assert client.get("/api/alerts", params={"status": "bogus"}).status_code == 422
    assert client.get("/api/events", params={"from": "not-a-date"}).status_code == 422


def test_security_headers_are_present(client):
    response = client.get("/api/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"


def test_aws_collection_is_disabled_by_default(client):
    response = client.post("/api/sources/aws/collect")
    assert response.status_code == 400
    assert "désactivée" in response.json()["detail"]


def test_no_aws_secret_is_committed():
    patterns = [
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"ASIA[0-9A-Z]{16}"),
        re.compile(r"aws_secret_access_key\s*=\s*[A-Za-z0-9/+=]{20,}"),
        re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"),
    ]
    ignored_dirs = {".git", "node_modules", ".venv", "__pycache__", "build", "dist", ".pytest_cache"}
    offenders: list[str] = []
    for path in PROJECT_ROOT.rglob("*"):
        if not path.is_file() or any(part in ignored_dirs for part in path.parts):
            continue
        if path.suffix.lower() in {".db", ".png", ".jpg", ".mp4", ".mp3", ".pdf", ".pptx", ".woff2"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pattern in patterns:
            if pattern.search(text):
                offenders.append(f"{path.relative_to(PROJECT_ROOT)} :: {pattern.pattern}")
    assert not offenders, offenders


def test_no_env_file_is_committed():
    assert not (PROJECT_ROOT / ".env").exists()
    assert (PROJECT_ROOT / ".env.example").exists()
    example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "AWS_SECRET_ACCESS_KEY=" not in example.replace("AWS_SECRET_ACCESS_KEY=\n", "")


def test_api_token_is_not_hardcoded():
    source = (PROJECT_ROOT / "backend" / "app").rglob("*.py")
    for path in source:
        text = path.read_text(encoding="utf-8")
        assert "supersecret" not in text.lower()
        assert "password = " not in text


def test_import_job_is_recorded_for_failed_upload(client, clean_db):
    response = _upload(client, "broken.json", b"{oops")
    assert response.status_code == 400
    sources = client.get("/api/sources").json()
    assert any(job["status"] == "failed" for job in sources["recent_jobs"])
