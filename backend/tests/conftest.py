"""Pytest configuration: isolated SQLite database and reusable clients."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="cloudtrail-sentinel-tests-"))
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP / 'test.db'}"
os.environ["CLOUDTRAIL_SENTINEL_API_TOKEN"] = "test-token-only-for-pytest"

os.environ.update(ENVIRONMENT="test",AUTH_ENABLED="false",AWS_ENABLED="false",SENTINEL_HOME=str(_TMP/"cache"))
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.database import SessionLocal, reset_database  # noqa: E402
from app.main import app  # noqa: E402
from app.models.db import Base  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _initialise_database():
    reset_database()
    yield


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def clean_db():
    """Empty every table (structure and settings are preserved)."""

    with SessionLocal() as db:
        for table in reversed(Base.metadata.sorted_tables):
            if table.name in {"system_settings", "detection_rules"}:
                continue
            db.execute(table.delete())
        db.commit()
    yield
