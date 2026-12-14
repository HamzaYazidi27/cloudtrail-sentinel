"""Application configuration loaded from environment variables and `.env`.

No AWS credential is ever stored here: the optional AWS integration relies on
the standard boto3 credential chain (environment, shared credentials file,
SSO, instance profile) and is disabled by default.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    """Runtime settings (safe defaults for a local lab)."""

    model_config = SettingsConfigDict(
        env_file=(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "CloudTrail Sentinel"
    app_version: str = "2.0.0"
    workspace: str = "lab"
    aws_regions: str = ""
    s3_bucket: str = ""
    s3_prefix: str = ""
    collect_interval: int = Field(300,ge=60)
    environment: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"

    database_url: str = Field(
        default=f"sqlite:///{BACKEND_DIR / 'cloudtrail_sentinel.db'}"
    )
    rules_dir: Path = BACKEND_DIR / "rules"
    uploads_dir: Path = BACKEND_DIR / "uploads"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    cors_allow_all: bool = False

    # Upload hardening
    max_upload_mb: int = 80
    allowed_extensions: str = ".json,.jsonl,.txt,.gz"

    # Authenticated browser sessions
    auth_enabled: bool = True
    auth_token_env: str = "CLOUDTRAIL_SENTINEL_API_TOKEN"
    auth_allow_localhost_without_token: bool = False

    # Optional AWS integration (read-only, disabled by default)
    aws_enabled: bool = False
    aws_region: str = "eu-west-1"
    aws_profile: str | None = None
    aws_lookup_max_events: int = 50
    aws_lookup_max_pages: int = 2
    aws_lookup_timeout_seconds: int = 20

    # Data import defaults
    default_correlation_window_minutes: int = 60
    default_alert_retention_days: int = 365
    known_source_ips: str = ""  # comma separated allow-list of trusted CIDRs/IPs

    @field_validator("cors_origins")
    @classmethod
    def _strip_origins(cls, value: str) -> str:
        return ",".join(o.strip() for o in value.split(",") if o.strip())

    @property
    def cors_origin_list(self) -> list[str]:
        if self.cors_allow_all:
            return ["*"]
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def allowed_extension_list(self) -> list[str]:
        return [e.strip().lower() for e in self.allowed_extensions.split(",") if e.strip()]

    @property
    def known_ip_list(self) -> list[str]:
        return [ip.strip() for ip in self.known_source_ips.split(",") if ip.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
