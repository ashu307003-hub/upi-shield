from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = Field(default="", repr=False)
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = Field(default="", repr=False)
    redis_url: str = Field(default="", repr=False)
    mfa_encryption_key: str = Field(default="", repr=False)
    smtp_host: str = "localhost"
    smtp_port: int = 1025
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = False
    smtp_use_ssl: bool = False
    email_provider: Literal["smtp", "gmail_api"] = "smtp"
    gmail_client_id: str = ""
    gmail_client_secret: str = ""
    gmail_refresh_token: str = ""
    screenshot_storage: Literal["local", "google_drive"] = "local"
    google_drive_client_id: str = Field(default="", repr=False)
    google_drive_client_secret: str = Field(default="", repr=False)
    google_drive_refresh_token: str = Field(default="", repr=False)
    google_drive_folder_id: str = Field(default="", repr=False)
    report_from_email: str = "alerts@example.com"
    admin_api_key: str = ""
    admin_email: str = "upisheild03@gmail.com"
    frontend_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    browser_extension_origins: str = ""
    activity_retention_days: int = Field(default=180, gt=0)
    crawl_allowlist: str = "127.0.0.1,localhost"
    phishing_threshold: float = 0.6
    suspicious_threshold: float = 0.35
    max_upload_mb: int = Field(default=8, gt=0, le=128)

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @field_validator("database_url", mode="before")
    @classmethod
    def use_asyncpg_driver(cls, value: str) -> str:
        if not value:
            return value
        for prefix in ("postgres://", "postgresql://"):
            if value.startswith(prefix):
                return f"postgresql+asyncpg://{value[len(prefix):]}"
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()


def allowed_target(url: str) -> bool:
    allowlist = [item.strip().lower() for item in get_settings().crawl_allowlist.split(",") if item.strip()]
    if not allowlist:
        return False
    from urllib.parse import urlparse
    hostname = (urlparse(url).hostname or "").lower()
    return any(hostname == domain or hostname.endswith(f".{domain}") for domain in allowlist)
