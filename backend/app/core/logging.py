"""Structured application logging with secret masking.

Every log record emitted by the application goes through `mask_payload`, which
removes the value of well-known sensitive keys (tokens, passwords, access keys,
session identifiers) before the record is written to stdout.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from typing import Any

SENSITIVE_KEY_PATTERN = re.compile(
    r"(token|password|secret|access_?key|session_?key|authorization|"
    r"credentials|private_?key|x_?api_?key)",
    re.IGNORECASE,
)
SENSITIVE_VALUE_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+"),
]

MASK = "***MASKED***"


def mask_value(value: Any) -> Any:
    if isinstance(value, str):
        masked = value
        for pattern in SENSITIVE_VALUE_PATTERNS:
            masked = pattern.sub(MASK, masked)
        return masked
    if isinstance(value, dict):
        return {
            k: (MASK if SENSITIVE_KEY_PATTERN.search(str(k)) else mask_value(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [mask_value(v) for v in value]
    return value


def mask_payload(payload: Any) -> Any:
    """Return a deep copy of ``payload`` with sensitive values masked."""

    if isinstance(payload, dict):
        return {
            k: (MASK if SENSITIVE_KEY_PATTERN.search(str(k)) else mask_payload(v))
            for k, v in payload.items()
        }
    if isinstance(payload, (list, tuple)):
        return [mask_payload(v) for v in payload]
    if isinstance(payload, str):
        return mask_value(payload)
    return payload


class JsonLogFormatter(logging.Formatter):
    """Minimal JSON line formatter (no third-party dependency)."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        for key in ("event_id", "rule_id", "path", "method", "status_code", "actor"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        return json.dumps(mask_payload(payload), ensure_ascii=False, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    root.addHandler(handler)
    for noisy in ("uvicorn.access", "uvicorn.error", "sqlalchemy.engine"):
        logging.getLogger(noisy).handlers = [handler]
        logging.getLogger(noisy).propagate = False


logger = logging.getLogger("cloudtrail_sentinel")


def log_event(message: str, level: int = logging.INFO, **extra: Any) -> None:
    """Emit an application log entry with structured context."""

    logger.log(level, message, extra=extra)
