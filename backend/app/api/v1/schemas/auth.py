from __future__ import annotations

import re
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

_USERNAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}\Z")


def _normalize_username(value: str) -> str:
    if not value.isascii():
        raise ValueError("Username must use ASCII letters and digits.")
    normalized = value.strip().casefold()
    if _USERNAME_PATTERN.fullmatch(normalized) is None:
        raise ValueError("Username must be 3-32 valid characters.")
    return normalized


class RegistrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(strict=True, min_length=3, max_length=64)
    password: SecretStr

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        return _normalize_username(value)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: SecretStr) -> SecretStr:
        password = value.get_secret_value()
        if not 12 <= len(password) <= 128:
            raise ValueError("Password must contain 12-128 characters.")
        return value


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(strict=True, min_length=1, max_length=64)
    password: SecretStr

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        return _normalize_username(value)

    @field_validator("password")
    @classmethod
    def validate_password_size(cls, value: SecretStr) -> SecretStr:
        if not 1 <= len(value.get_secret_value()) <= 128:
            raise ValueError("Invalid credentials.")
        return value


class UserResponse(BaseModel):
    id: UUID
    username: str
    created_at: datetime
    disabled: bool


