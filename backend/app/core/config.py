from functools import lru_cache
from typing import Optional

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "PHISHPRINT API"
    api_v1_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./phishprint.db"
    csrf_secret: Optional[SecretStr] = None
    session_lifetime_seconds: int = Field(default=28800, ge=300, le=604800)
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:5173",
            "http://127.0.0.1:5174",
        ]
    )

    @field_validator("csrf_secret")
    @classmethod
    def validate_csrf_secret(
        cls, value: Optional[SecretStr]
    ) -> Optional[SecretStr]:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError("PHISHPRINT_CSRF_SECRET must be at least 32 characters")
        return value

    model_config = SettingsConfigDict(
        env_prefix="PHISHPRINT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
