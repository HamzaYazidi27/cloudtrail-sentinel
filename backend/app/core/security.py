"""Local application security helpers.

This module deliberately contains **no** AWS write capability. It provides:
  * optional local API-token authentication (PBKDF2 hash, no hard-coded secret);
  * upload validation helpers (extension, size, magic bytes, path traversal);
  * input sanitisation helpers used by the import pipeline.

AWS credentials are never handled here: the optional AWS integration relies on
boto3's standard credential chain and remains read-only.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, status

from app.core.config import settings

FORBIDDEN_NAME_PATTERN = ("..", "/", "\\")
_MAX_DEPTH = 12


class UploadValidationError(ValueError):
    """Raised when an uploaded file does not pass validation."""


def validate_filename(filename: str) -> str:
    if not filename or len(filename) > 255:
        raise UploadValidationError("Nom de fichier manquant ou trop long.")
    for token in FORBIDDEN_NAME_PATTERN:
        if token in filename:
            raise UploadValidationError("Nom de fichier non autorisé.")
    if filename.startswith("."):
        raise UploadValidationError("Fichier caché non autorisé.")
    suffix = Path(filename).suffix.lower()
    if suffix not in settings.allowed_extension_list:
        raise UploadValidationError(
            f"Extension non autorisée '{suffix}'. Extensions acceptées : "
            f"{', '.join(settings.allowed_extension_list)}"
        )
    return filename


def validate_upload_size(size: int) -> None:
    limit = settings.max_upload_mb * 1024 * 1024
    if size <= 0:
        raise UploadValidationError("Fichier vide.")
    if size > limit:
        raise UploadValidationError(
            f"Fichier trop volumineux ({size} octets). Limite : {settings.max_upload_mb} Mo."
        )


def sniff_json_bytes(payload: bytes) -> None:
    """Reject obviously non textual payloads (executable magic numbers)."""

    if not payload.strip():
        raise UploadValidationError("Fichier vide.")
    dangerous = (b"MZ", b"\x7fELF", b"PK\x03\x04", b"#!", b"<?xml", b"<script")
    head = payload[:64].lstrip().lower()
    if head.startswith(tuple(d.lower() for d in dangerous)):
        raise UploadValidationError("Type de fichier non autorisé (contenu exécutable).")


def hash_token(token: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", token.encode(), salt.encode(), 120_000).hex()


def constant_time_equals(candidate: str, reference: str) -> bool:
    return hmac.compare_digest(candidate, reference)


def resolve_expected_token() -> str | None:
    """Return the locally configured API token, if any."""

    return os.environ.get(settings.auth_token_env) or None


def verify_local_token(request: Request) -> None:
    """FastAPI dependency enforcing optional local authentication."""

    if not settings.auth_enabled:
        return
    if settings.auth_allow_localhost_without_token and request.client and request.client.host in (
        "127.0.0.1",
        "::1",
        "localhost",
    ):
        # Local demonstration mode: allow loopback callers without a token.
        return
    provided = request.headers.get("x-api-token") or ""
    provided = provided.removeprefix("Bearer ").strip()
    expected = resolve_expected_token()
    if not expected or not provided or not constant_time_equals(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentification locale requise (en-tête X-API-Token).",
        )


def safe_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, parsed))


def deep_limit(value: Any, depth: int = 0) -> Any:
    """Defensive helper: limit recursion depth of untrusted JSON structures."""

    if depth > _MAX_DEPTH:
        return None
    if isinstance(value, dict):
        return {str(k)[:256]: deep_limit(v, depth + 1) for k, v in list(value.items())[:500]}
    if isinstance(value, (list, tuple)):
        return [deep_limit(v, depth + 1) for v in list(value)[:500]]
    if isinstance(value, str):
        return value[:8000]
    return value


def generate_token() -> str:
    return secrets.token_urlsafe(32)
