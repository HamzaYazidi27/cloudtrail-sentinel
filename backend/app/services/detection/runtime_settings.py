"""Runtime settings read from the ``system_settings`` table."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from app.database import DEFAULT_SETTINGS, SessionLocal
from app.models.db import SystemSetting


class RuntimeSettings:
    """Typed access to user editable settings with safe defaults."""

    def __init__(self, data: dict[str, Any] | None = None):
        self.data: dict[str, Any] = dict(data or {})

    # ------------------------------------------------------------------ reads
    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    @property
    def thresholds(self) -> dict[str, int]:
        raw = self.get("risk_thresholds") or {}
        thresholds = {"informational": 25, "low": 50, "medium": 70, "high": 85}
        if isinstance(raw, dict):
            for key in thresholds:
                if key in raw:
                    try:
                        thresholds[key] = int(raw[key])
                    except (TypeError, ValueError):
                        continue
        return thresholds

    @property
    def correlation_window_minutes(self) -> int:
        try:
            return max(1, int(self.get("correlation_window_minutes", 60)))
        except (TypeError, ValueError):
            return 60

    @property
    def known_source_ips(self) -> list[str]:
        raw = self.get("known_source_ips") or []
        if isinstance(raw, str):
            return [ip.strip() for ip in raw.split(",") if ip.strip()]
        return [str(ip) for ip in raw]

    @property
    def business_hours(self) -> tuple[int, int]:
        raw = self.get("business_hours") or {}
        if not isinstance(raw, dict):
            return 8, 19
        try:
            start = int(raw.get("start", 8))
            end = int(raw.get("end", 19))
        except (TypeError, ValueError):
            return 8, 19
        return max(0, min(23, start)), max(1, min(24, end))

    @property
    def multiple_keys_window(self) -> int:
        try:
            return max(1, int(self.get("multiple_keys_window_minutes", 60)))
        except (TypeError, ValueError):
            return 60

    @property
    def multiple_keys_threshold(self) -> int:
        try:
            return max(2, int(self.get("multiple_keys_threshold", 2)))
        except (TypeError, ValueError):
            return 2

    @property
    def console_failure_threshold(self) -> int:
        try:
            return max(2, int(self.get("console_failure_threshold", 3)))
        except (TypeError, ValueError):
            return 3

    @property
    def console_failure_window(self) -> int:
        try:
            return max(1, int(self.get("console_failure_window_minutes", 30)))
        except (TypeError, ValueError):
            return 30

    def is_off_hours(self, hour: int) -> bool:
        start, end = self.business_hours
        return hour < start or hour >= end

    def is_known_ip(self, ip: str | None) -> bool:
        if not ip:
            return False
        allowed = self.known_source_ips
        return "*" in allowed or ip in allowed


def load_settings(db: Session | None = None) -> RuntimeSettings:
    if db is None:
        with SessionLocal() as session:
            return _load(session)
    return _load(db)


def _load(db: Session) -> RuntimeSettings:
    data: dict[str, Any] = {}
    for key, payload in DEFAULT_SETTINGS.items():
        data[key] = payload["value"]
    for row in db.query(SystemSetting).all():
        try:
            data[row.key] = json.loads(row.value) if row.value else None
        except json.JSONDecodeError:
            continue
    return RuntimeSettings(data)


def update_settings(db: Session, patch: dict[str, Any]) -> RuntimeSettings:
    """Validate and persist a settings patch."""

    errors = validate_settings(patch)
    if errors:
        raise ValueError("; ".join(errors))
    for key, value in patch.items():
        row = db.get(SystemSetting, key)
        if row is None:
            db.add(SystemSetting(key=key, value=json.dumps(value)))
        else:
            row.value = json.dumps(value)
    db.commit()
    return _load(db)


def validate_settings(patch: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    allowed = set(DEFAULT_SETTINGS)
    for key in patch:
        if key not in allowed:
            errors.append(f"Paramètre inconnu : {key}")
    if "risk_thresholds" in patch:
        thresholds = patch["risk_thresholds"]
        if not isinstance(thresholds, dict):
            errors.append("risk_thresholds doit être un objet.")
        else:
            values = []
            for name in ("informational", "low", "medium", "high"):
                if name in thresholds:
                    try:
                        values.append(int(thresholds[name]))
                    except (TypeError, ValueError):
                        errors.append(f"risk_thresholds.{name} doit être un entier.")
            if values and values != sorted(values):
                errors.append("Les seuils de risque doivent être croissants.")
            if values and (values[0] < 0 or values[-1] > 99):
                errors.append("Les seuils de risque doivent rester entre 0 et 99.")
    for key, low, high in (
        ("correlation_window_minutes", 1, 1440),
        ("multiple_keys_window_minutes", 1, 1440),
        ("multiple_keys_threshold", 2, 20),
        ("console_failure_threshold", 2, 20),
        ("console_failure_window_minutes", 1, 1440),
        ("alert_retention_days", 1, 3650),
    ):
        if key in patch:
            try:
                value = int(patch[key])
                if not low <= value <= high:
                    errors.append(f"{key} doit être compris entre {low} et {high}.")
            except (TypeError, ValueError):
                errors.append(f"{key} doit être un entier.")
    if "known_source_ips" in patch and not isinstance(patch["known_source_ips"], list):
        errors.append("known_source_ips doit être une liste d'adresses IP.")
    if "business_hours" in patch:
        hours = patch["business_hours"]
        if not isinstance(hours, dict) or "start" not in hours or "end" not in hours:
            errors.append("business_hours doit contenir start et end.")
    return errors
