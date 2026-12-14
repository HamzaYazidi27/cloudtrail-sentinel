"""Database engine, session factory and initialisation helpers."""

from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.models.db import Base, DetectionRule, SystemSetting, utcnow

# SQLite needs check_same_thread=False because FastAPI may use several threads.
_connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}

engine = create_engine(
    settings.database_url,
    connect_args=_connect_args,
    pool_pre_ping=True,
    hide_parameters=True,
    future=True,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


if settings.database_url.startswith("sqlite"):

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _record):  # pragma: no cover - driver specific
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


DEFAULT_SETTINGS: dict[str, dict] = {
    "risk_thresholds": {
        "value": {"informational": 25, "low": 50, "medium": 70, "high": 85},
        "description": "Bornes supérieures (exclusives) des niveaux de sévérité.",
    },
    "correlation_window_minutes": {
        "value": settings.default_correlation_window_minutes,
        "description": "Fenêtre temporelle maximale entre deux événements corrélés.",
    },
    "alert_retention_days": {
        "value": settings.default_alert_retention_days,
        "description": "Durée de conservation des alertes (informationnelle).",
    },
    "multiple_keys_window_minutes": {
        "value": 60,
        "description": "Fenêtre d'observation pour IAM-004 (créations multiples de clés).",
    },
    "multiple_keys_threshold": {
        "value": 2,
        "description": "Nombre de créations de clés déclenchant IAM-004.",
    },
    "console_failure_threshold": {
        "value": 3,
        "description": "Nombre d'échecs ConsoleLogin déclenchant IAM-011.",
    },
    "console_failure_window_minutes": {
        "value": 30,
        "description": "Fenêtre d'observation des échecs ConsoleLogin.",
    },
    "business_hours": {
        "value": {"start": 8, "end": 19, "timezone": "UTC"},
        "description": "Plage horaire considérée comme normale (UTC).",
    },
    "known_source_ips": {
        "value": settings.known_ip_list,
        "description": "Adresses IP considérées comme fiables pour IAM-013.",
    },
    "data_import": {
        "value": {
            "max_upload_mb": settings.max_upload_mb,
            "allowed_extensions": settings.allowed_extension_list,
            "deduplicate": True,
        },
        "description": "Paramètres d'importation des fichiers CloudTrail.",
    },
    "aws_integration": {
        "value": {
            "enabled": settings.aws_enabled,
            "region": settings.aws_region,
            "profile": settings.aws_profile,
            "mode": "read-only (LookupEvents)",
        },
        "description": "Intégration AWS facultative, lecture seule, désactivée par défaut.",
    },
}


def init_db() -> None:
    """Create tables and seed default settings (idempotent)."""

    if settings.environment=="test":
        Base.metadata.create_all(bind=engine)
    else:
        from sqlalchemy import inspect
        if "operators" not in inspect(engine).get_table_names():
            raise RuntimeError("Exécuter la migration Alembic")
    with SessionLocal() as db:
        tag=db.get(SystemSetting,"workspace")
        if tag and tag.value!=settings.workspace:
            raise RuntimeError("Base réservée à un autre périmètre")
        if not tag: db.add(SystemSetting(key="workspace",value=settings.workspace))
        for key, payload in DEFAULT_SETTINGS.items():
            if db.get(SystemSetting, key) is None:
                db.add(
                    SystemSetting(
                        key=key,
                        value=json.dumps(payload["value"]),
                        description=payload["description"],
                    )
                )
        db.commit()


def reset_database() -> None:
    """Drop and recreate every table (used by tests and the reset script)."""

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    init_db()


def ensure_schema(db: Session) -> None:
    """Guarantee that the rules/settings rows exist even on a fresh database."""

    Base.metadata.create_all(bind=engine)
    if db.query(DetectionRule).count() == 0:
        from app.services.detection.rules import load_rule_specs, sync_rules_to_db

        sync_rules_to_db(db, load_rule_specs(settings.rules_dir))


def database_path() -> str:
    if settings.database_url.startswith("sqlite:///"):
        return str(Path(settings.database_url.replace("sqlite:///", "", 1)))
    return settings.database_url
