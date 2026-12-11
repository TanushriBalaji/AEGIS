from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_CONFIG_FILE = Path(__file__).resolve()
ROOT_ENV_FILE = (
    _CONFIG_FILE.parents[3] / ".env"
    if len(_CONFIG_FILE.parents) > 3
    else _CONFIG_FILE.parent / ".env"
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(default="AEGIS", min_length=1)
    app_env: str = Field(default="development", min_length=1)
    debug: bool = False

    database_url: str = Field(..., min_length=1, repr=False)

    jwt_secret_key: str = Field(..., min_length=32, repr=False)
    jwt_algorithm: Literal["HS256"] = "HS256"
    access_token_expire_minutes: int = Field(default=30, gt=0)

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("database_url must not be empty")
        return cleaned

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret_key(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 32:
            raise ValueError("jwt_secret_key must be at least 32 characters long")
        return cleaned


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
