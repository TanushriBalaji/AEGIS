from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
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
    db_pool_size: int = Field(default=10, gt=0, le=50)
    db_max_overflow: int = Field(default=5, ge=0, le=50)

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

    # Detection and incident controls
    detection_eval_interval_seconds: int = Field(default=30, gt=0, le=3600)
    detection_window_grace_seconds: int = Field(default=30, ge=0, le=3600)
    detection_late_event_max_age_seconds: int = Field(default=86_400, ge=0, le=31_536_000)
    detection_baseline_lookback_windows: int = Field(default=60, gt=0, le=1440)
    detection_min_baseline_windows: int = Field(default=10, gt=0)
    detection_min_requests_per_window: int = Field(default=20, gt=0)
    detection_max_linked_events_per_incident: int = Field(default=500, gt=0, le=500)
    detection_max_incident_evidence_bytes: int = Field(default=32_768, gt=0, le=32_768)
    detection_max_correlation_events: int = Field(default=2000, gt=0, le=2000)
    detection_reopen_window_seconds: int = Field(default=3600, ge=0, le=31_536_000)
    detection_notify_interval_seconds: int = Field(default=300, gt=0, le=86_400)
    detection_auto_downgrade_hold: int = Field(default=3, gt=0, le=1000)
    detection_heartbeat_stale_multiplier: float = Field(default=3.0, ge=1.0, le=100.0)
    detection_exception_top_k: int = Field(default=20, gt=0, le=100)
    detection_mutation_rate_limit_per_minute: int = Field(default=60, gt=0, le=3600)
    detection_inactive_service_cutoff_seconds: int = Field(default=86_400, ge=0, le=31_536_000)
    detection_inactive_test_service_cutoff_seconds: int = Field(default=1_800, ge=0, le=31_536_000)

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
    # The incident WebSocket uses the same limits as the Phase 2 telemetry stream.

    # OpenTelemetry
    otel_enabled: bool = True
    otel_exporter_otlp_endpoint: str = Field(
        default="http://otel-collector:4318/v1/traces",
        min_length=1,
    )
    otel_service_name: str = Field(default="aegis-backend", min_length=1)

    # Phase 4: Investigation engine & budgets
    investigation_repo_root: str = Field(default="/repos", min_length=1)
    investigation_max_graph_steps: int = Field(default=20, gt=0, le=100)
    investigation_max_llm_calls: int = Field(default=2, gt=0, le=10)
    investigation_max_prompt_tokens: int = Field(default=8000, gt=0, le=100_000)
    investigation_max_output_tokens: int = Field(default=2000, gt=0, le=16_000)
    investigation_max_prompt_bytes: int = Field(default=65_536, gt=0, le=524_288)
    investigation_wall_clock_timeout_seconds: int = Field(default=120, gt=0, le=600)
    investigation_max_evidence_items: int = Field(default=50, gt=0, le=200)
    investigation_max_context_events: int = Field(default=100, gt=0, le=500)
    investigation_max_context_bytes: int = Field(default=65_536, gt=0, le=262_144)
    investigation_rate_limit_per_minute: int = Field(default=10, gt=0, le=300)
    investigation_daily_cap_per_user: int = Field(default=50, gt=0, le=1000)
    investigation_worker_concurrency: int = Field(default=2, gt=0, le=16)
    investigation_max_repo_size_mb: int = Field(default=200, gt=0, le=2000)
    investigation_max_file_bytes: int = Field(default=524_288, gt=0, le=5_242_880)
    investigation_git_timeout_seconds: int = Field(default=10, gt=0, le=60)
    investigation_git_max_output_bytes: int = Field(default=262_144, gt=0, le=2_097_152)

    # Phase 4: LLM provider (no hardcoded model default; disabled until configured)
    llm_enabled: bool = False
    llm_provider: Literal["none", "openai", "fake"] = "none"
    llm_model: str = ""
    openai_api_key: str | None = Field(default=None, repr=False)
    llm_timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)
    llm_max_retries: int = Field(default=2, ge=0, le=5)
    llm_retry_base_delay_seconds: float = Field(default=1.0, gt=0.0, le=30.0)
    llm_temperature: float = Field(default=0.0, ge=0.0, le=1.0)

    # Phase 4: Qdrant vector store (internal network only)
    qdrant_url: str = Field(default="http://qdrant:6333", min_length=1)
    qdrant_timeout_seconds: float = Field(default=10.0, gt=0.0, le=120.0)
    qdrant_collection_prefix: str = Field(default="aegis_code", min_length=1)

    # Phase 4: Embeddings (fastembed ONNX)
    embedding_model: str = Field(default="BAAI/bge-small-en-v1.5", min_length=1)
    embedding_dimension: int = Field(default=384, gt=0, le=4096)
    embedding_cache_dir: str = Field(default="/var/cache/aegis/fastembed", min_length=1)
    embedding_batch_size: int = Field(default=32, gt=0, le=256)
    embedding_similarity_threshold: float = Field(default=0.25, ge=0.0, le=1.0)

    # Phase 5: Remediation proposal engine & budgets (non-secret defaults)
    remediation_max_files: int = Field(default=5, gt=0, le=50)
    remediation_max_changed_lines: int = Field(default=200, gt=0, le=2000)
    remediation_max_patch_bytes: int = Field(default=65_536, gt=0, le=524_288)
    remediation_max_generation_attempts: int = Field(default=3, gt=0, le=10)
    remediation_max_llm_calls: int = Field(default=2, gt=0, le=10)
    remediation_max_prompt_tokens: int = Field(default=12_000, gt=0, le=100_000)
    remediation_max_output_tokens: int = Field(default=4_000, gt=0, le=32_000)
    remediation_max_prompt_bytes: int = Field(default=98_304, gt=0, le=524_288)
    remediation_wall_clock_timeout_seconds: int = Field(default=180, gt=0, le=600)
    remediation_max_graph_steps: int = Field(default=20, gt=0, le=100)
    remediation_rate_limit_per_minute: int = Field(default=10, gt=0, le=300)
    remediation_daily_cap_per_user: int = Field(default=25, gt=0, le=1000)
    remediation_worker_concurrency: int = Field(default=2, gt=0, le=16)
    remediation_max_source_file_bytes: int = Field(default=262_144, gt=0, le=2_097_152)
    remediation_require_separate_reviewer: bool = True
    remediation_allowed_extensions: str = Field(
        default=".py,.pyi,.md,.txt,.json,.yaml,.yml,.toml",
        min_length=1,
    )
    remediation_forbidden_paths: str = Field(
        default=(
            ".github/,.gitlab-ci.yml,.circleci/,Jenkinsfile,"
            "Dockerfile,docker-compose,k8s/,kubernetes/,helm/,terraform/,.tf,deploy/,"
            "requirements.txt,requirements-,pyproject.toml,setup.py,setup.cfg,"
            "poetry.lock,Pipfile.lock,uv.lock,package.json,package-lock.json,pnpm-lock.yaml,yarn.lock,"
            ".env,.pem,.key,.p12,.pfx,.crt,id_rsa,id_ed25519,secrets/,"
            "alembic/versions/,migrations/"
        ),
        min_length=1,
    )
    remediation_sensitive_path_patterns: str = Field(
        default=(
            "auth,authorization,rbac,permission,crypto,cipher,token,jwt,"
            "payment,billing,secret,credential,migration,alembic,deploy,ci,workflow,k8s,terraform"
        ),
        min_length=1,
    )
    remediation_sensitive_symbol_patterns: str = Field(
        default=(
            "auth,login,password,token,jwt,secret,encrypt,decrypt,sign,verify_signature,"
            "payment,charge,refund,grant,revoke,drop_table,truncate,delete_all"
        ),
        min_length=1,
    )
    remediation_handoff_signing_key: str | None = Field(default=None, repr=False)

    # Phase 6: Sandbox Execution & Patch Validation (non-secret defaults)
    sandbox_docker_proxy_url: str = Field(default="tcp://docker-socket-proxy:2375", min_length=1)
    sandbox_docker_timeout_seconds: int = Field(default=30, gt=0, le=300)
    aegis_sandbox_require_gvisor: bool = False
    sandbox_default_profile: str = Field(default="python-demo-shop", min_length=1)
    sandbox_allowed_profiles: str = Field(
        default="python-demo-shop,python-3.12-base",
        min_length=1,
    )
    sandbox_python_profile_image: str = Field(
        default="aegis-sandbox-python-demo-shop:1.0.0",
        min_length=1,
    )
    sandbox_scanner_image: str = Field(
        default="aegis-sandbox-scanner:1.0.0",
        min_length=1,
    )
    sandbox_user_uid: int = Field(default=65534, gt=0, le=65534)
    sandbox_user_gid: int = Field(default=65534, gt=0, le=65534)
    sandbox_cpu_quota_cores: float = Field(default=1.0, gt=0.0, le=8.0)
    sandbox_memory_mb: int = Field(default=512, ge=256, le=4096)
    sandbox_tmpfs_tmp_mb: int = Field(default=64, ge=16, le=512)
    sandbox_workspace_mb: int = Field(default=128, ge=32, le=1024)
    sandbox_scanner_memory_mb: int = Field(default=1024, ge=512, le=4096)
    sandbox_pids_limit: int = Field(default=128, ge=16, le=1024)
    sandbox_ulimit_nofile: int = Field(default=256, ge=64, le=4096)
    sandbox_ulimit_fsize_bytes: int = Field(default=10_485_760, ge=1_048_576, le=104_857_600)
    sandbox_checkout_timeout_seconds: int = Field(default=30, gt=0, le=300)
    sandbox_regression_test_timeout_seconds: int = Field(default=60, gt=0, le=300)
    sandbox_full_suite_timeout_seconds: int = Field(default=120, gt=0, le=600)
    sandbox_scanner_timeout_seconds: int = Field(default=120, gt=0, le=600)
    sandbox_max_execution_lifetime_seconds: int = Field(default=600, ge=60, le=3600)
    sandbox_max_log_bytes: int = Field(default=131_072, ge=4096, le=1_048_576)
    sandbox_max_archive_bytes: int = Field(default=52_428_800, ge=1_048_576, le=209_715_200)
    sandbox_max_archive_files: int = Field(default=5000, ge=100, le=50_000)
    sandbox_max_concurrent_executions: int = Field(default=2, ge=1, le=16)
    validation_max_concurrent_per_user: int = Field(default=2, ge=1, le=16)
    validation_max_concurrent_per_repo: int = Field(default=1, ge=1, le=8)
    validation_rate_limit_per_minute: int = Field(default=10, gt=0, le=300)
    validation_daily_cap_per_user: int = Field(default=25, gt=0, le=1000)
    validation_worker_concurrency: int = Field(default=2, gt=0, le=16)
    validation_reconciler_interval_seconds: int = Field(default=60, ge=10, le=3600)

    # Phase 7: GitHub Integration & Pull Request Publishing (disabled cleanly when unset)
    github_api_base_url: str = Field(default="https://api.github.com", min_length=1)
    github_app_id: int | None = Field(default=None, gt=0)
    github_app_private_key: str | None = Field(default=None, repr=False)
    github_app_private_key_path: str | None = Field(default=None)
    github_webhook_secret: str | None = Field(default=None, repr=False)
    github_bot_name: str = Field(default="aegis-bot[bot]", min_length=1)
    github_bot_email: str = Field(default="aegis-bot[bot]@users.noreply.github.com", min_length=3)
    github_http_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    github_max_retries: int = Field(default=3, ge=0, le=10)
    github_webhook_max_body_bytes: int = Field(default=1_048_576, ge=4096, le=10_485_760)
    publish_allow_warnings: bool = False
    publish_max_validation_age_hours: int = Field(default=24, ge=1, le=720)
    publish_authorization_ttl_hours: int = Field(default=24, ge=1, le=168)
    publish_require_separate_phase5_reviewer: bool = True
    publish_rate_limit_per_minute: int = Field(default=10, gt=0, le=300)
    publish_daily_cap_per_user: int = Field(default=20, gt=0, le=1000)
    publish_branch_prefix: str = Field(default="aegis/fix", min_length=1, max_length=64)

    @field_validator(
        "database_url",
        "rabbitmq_url",
        "rabbitmq_password",
        "rabbitmq_user",
        "rabbitmq_vhost",
        "investigation_repo_root",
        "qdrant_url",
        "qdrant_collection_prefix",
        "embedding_model",
        "embedding_cache_dir",
        "remediation_allowed_extensions",
        "remediation_forbidden_paths",
        "remediation_sensitive_path_patterns",
        "remediation_sensitive_symbol_patterns",
        "sandbox_docker_proxy_url",
        "sandbox_default_profile",
        "sandbox_allowed_profiles",
        "sandbox_python_profile_image",
        "sandbox_scanner_image",
        "github_api_base_url",
        "github_bot_name",
        "github_bot_email",
        "publish_branch_prefix",
    )
    @classmethod
    def validate_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("configuration value must not be empty")
        return cleaned

    @field_validator(
        "openai_api_key",
        "github_app_private_key",
        "github_app_private_key_path",
        "github_webhook_secret",
    )
    @classmethod
    def normalize_optional_openai_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("github_api_base_url")
    @classmethod
    def validate_github_api_base_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not (cleaned.startswith("https://") or cleaned.startswith("http://")):
            raise ValueError("github_api_base_url must start with http:// or https://")
        return cleaned

    @field_validator("remediation_handoff_signing_key")
    @classmethod
    def validate_remediation_handoff_signing_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned.encode("utf-8")) < 32:
            raise ValueError("remediation_handoff_signing_key must be at least 32 bytes long")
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

    @model_validator(mode="after")
    def validate_detection_baseline_bounds(self) -> "Settings":
        if self.detection_min_baseline_windows > self.detection_baseline_lookback_windows:
            raise ValueError(
                "detection_min_baseline_windows cannot exceed detection_baseline_lookback_windows"
            )
        if self.llm_enabled:
            if self.llm_provider == "none":
                raise ValueError("llm_provider must not be 'none' when llm_enabled is true")
            if not self.llm_model.strip():
                raise ValueError("llm_model must be configured when llm_enabled is true")
            if self.llm_provider == "openai" and not (self.openai_api_key and self.openai_api_key.strip()):
                raise ValueError("openai_api_key must be set when llm_provider is 'openai' and llm_enabled is true")
        if self.sandbox_tmpfs_tmp_mb + self.sandbox_workspace_mb + 128 > self.sandbox_memory_mb:
            raise ValueError(
                "sandbox_memory_mb must exceed sandbox_tmpfs_tmp_mb + sandbox_workspace_mb by at least 128 MiB"
            )
        allowed_profiles = self.sandbox_allowed_profiles_tuple
        if self.sandbox_default_profile.strip() not in allowed_profiles:
            raise ValueError("sandbox_default_profile must be listed in sandbox_allowed_profiles")
        return self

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

    @property
    def remediation_allowed_extensions_tuple(self) -> tuple[str, ...]:
        items: list[str] = []
        for part in self.remediation_allowed_extensions.split(","):
            cleaned = part.strip().lower()
            if not cleaned:
                continue
            if not cleaned.startswith("."):
                cleaned = f".{cleaned}"
            items.append(cleaned)
        return tuple(items)

    @property
    def remediation_forbidden_paths_tuple(self) -> tuple[str, ...]:
        return tuple(
            part.strip()
            for part in self.remediation_forbidden_paths.split(",")
            if part.strip()
        )

    @property
    def remediation_sensitive_path_patterns_tuple(self) -> tuple[str, ...]:
        return tuple(
            part.strip().lower()
            for part in self.remediation_sensitive_path_patterns.split(",")
            if part.strip()
        )

    @property
    def remediation_sensitive_symbol_patterns_tuple(self) -> tuple[str, ...]:
        return tuple(
            part.strip().lower()
            for part in self.remediation_sensitive_symbol_patterns.split(",")
            if part.strip()
        )

    @property
    def sandbox_allowed_profiles_tuple(self) -> tuple[str, ...]:
        return tuple(
            part.strip()
            for part in self.sandbox_allowed_profiles.split(",")
            if part.strip()
        )

    @property
    def is_github_configured(self) -> bool:
        """True only when GitHub App ID and private key (inline or file path) are configured."""
        has_key = bool(self.github_app_private_key or self.github_app_private_key_path)
        return bool(self.github_app_id is not None and has_key)


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
