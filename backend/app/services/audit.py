"""Audit trail helper: every sensitive operation is recorded locally."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import log_event
from app.models.db import AuditLog, utcnow


def audit(
    db: Session,
    action: str,
    *,
    actor: str | None = "system",
    resource: str | None = None,
    detail: dict[str, Any] | None = None,
    ip_address: str | None = None,
    status: str = "success",
) -> None:
    db.add(
        AuditLog(
            timestamp=utcnow(),
            action=action[:80],
            actor=(actor or "system")[:120],
            resource=(resource or "")[:200] or None,
            detail=json.dumps(detail, ensure_ascii=False, default=str) if detail else None,
            ip_address=(ip_address or "")[:80] or None,
            status=status[:16],
        )
    )
    # The audit trail must survive even if the caller forgets to commit: it is
    # written by design as the last operation of each sensitive endpoint.
    db.commit()
    log_event(
        f"audit:{action}",
        actor=actor,
        resource=resource,
        status_code=status,
    )
