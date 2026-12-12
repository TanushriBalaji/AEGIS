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

    # Core application
    app_name: str = Field(default="AEGIS", min_length=1)
    app_env: str = Field(default="development", min_length=1)
    debug: bool = False

    # PostgreSQL
    database_url: str = Field(..., min_length=1, repr=False)

    # User JWT Auth (Phase 1)
    jwt_secret_key: str = Field(..., min_length=32, repr=False)
    jwt_algorithm: Literal["HS256"] = "HS256"
    access_token_expire_minutes: int = Field(default=30, gt=0)

    # RabbitMQ
    rabbitmq_user: str = Field(default="aegis_mq", min_length=1)
    rabbitmq_password: str = Field(..., min_length=1, repr=False)
    rabbitmq_vhost: str = Field(default="aegis", min_length=1)
    rabbitmq_url: str = Field(..., min_length=1, repr=False)

    # Ingestion limits
    ingest_max_body_bytes: int = Field(default=1_048_576, gt=0)
    ingest_max_batch_size: int = Field(default=100, gt=0, le=1000)
    max_message_chars: int = Field(default=8192, gt=0)
    max_stack_trace_chars: int = Field(default=16384, gt=0)
    max_metadata_bytes: int = Field(default=16384, gt=0)
    max_metadata_depth: int = Field(default=5, gt=0)
    max_metadata_keys: int = Field(default=100, gt=0)
    max_future_skew_seconds: int = Field(default=300, ge=0)
    ingest_rate_limit_per_minute: int = Field(default=600, gt=0)

    # Worker & retry policy
    worker_concurrency: int = Field(default=10, gt=0)
    max_retries: int = Field(default=5, ge=0)
    retry_base_delays_seconds: str = Field(default="5,30,120", min_length=1)

    # Redaction policy
    redact_pii: bool = True

    # WebSocket streaming
    ws_max_connections: int = Field(default=100, gt=0)
    ws_max_connections_per_user: int = Field(default=5, gt=0)
    ws_client_queue_size: int = Field(default=100, gt=0)
    ws_heartbeat_seconds: int = Field(default=30, gt=0)
    ws_idle_timeout_seconds: int = Field(default=120, gt=0)
    ws_auth_timeout_seconds: int = Field(default=5, gt=0)
    ws_max_client_message_bytes: int = Field(default=4096, gt=0)
    ws_allowed_origins: str = Field(
        default="http://localhost:3000,http://127.0.0.1:3000,http://localhost:8000,http://127.0.0.1:8000",
    )

    # OpenTelemetry
    otel_enabled: bool = True
    otel_exporter_otlp_endpoint: str = Field(
        default="http://otel-collector:4318/v1/traces",
        min_length=1,
    )
    otel_service_name: str = Field(default="aegis-backend", min_length=1)

    @field_validator("database_url", "rabbitmq_url", "rabbitmq_password", "rabbitmq_user", "rabbitmq_vhost")
    @classmethod
    def validate_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("configuration value must not be empty")
        return cleaned

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret_key(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 32:
            raise ValueError("jwt_secret_key must be at least 32 characters long")
        return cleaned

    @field_validator("retry_base_delays_seconds")
    @classmethod
    def validate_retry_delays(cls, value: str) -> str:
        parts = [part.strip() for part in value.split(",") if part.strip()]
        if not parts:
            raise ValueError("retry_base_delays_seconds must contain at least one positive integer")
        parsed: list[int] = []
        for part in parts:
            try:
                num = int(part)
            except ValueError as exc:
                raise ValueError("retry_base_delays_seconds values must be integers") from exc
            if num <= 0:
                raise ValueError("retry_base_delays_seconds values must be positive")
            parsed.append(num)
        if parsed != sorted(parsed):
            raise ValueError("retry_base_delays_seconds must be in ascending order")
        return ",".join(str(num) for num in parsed)

    @property
    def retry_delays_tuple(self) -> tuple[int, ...]:
        return tuple(int(part) for part in self.retry_base_delays_seconds.split(","))

    @property
    def ws_allowed_origins_list(self) -> list[str]:
        return [
            origin.strip().rstrip("/")
            for origin in self.ws_allowed_origins.split(",")
            if origin.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
