"""Métadonnées de collecte. Exécution dans app.worker."""
from typing import Any
from app.core.config import settings

def aws_status() -> dict[str, Any]:
    return {
        "enabled": bool(settings.aws_enabled),
        "region": settings.aws_region,
        "profile": None,
        "mode": "read-only",
        "api": "cloudtrail:LookupEvents",
        "credentials_source": "chaîne d'identifiants standard boto3 (aucune clé stockée)",
    }


