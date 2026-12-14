from dataclasses import dataclass
import os


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class DemoAppConfig:
    env: str
    service_name: str
    aegis_ingest_url: str
    ingest_api_key: str
    ship_min_level: str
    inventory_service_url: str
    otel_enabled: bool
    otel_exporter_otlp_endpoint: str
    otel_service_name: str


def load_config(*, env_override: str | None = None) -> DemoAppConfig:
    env = (env_override if env_override is not None else os.environ.get("DEMO_APP_ENV", "development")).strip().lower()
    service_name = os.environ.get("DEMO_APP_SERVICE_NAME", "demo-app").strip().lower()
    return DemoAppConfig(
        env=env,
        service_name=service_name,
        aegis_ingest_url=os.environ.get("AEGIS_INGEST_URL", "").strip(),
        ingest_api_key=os.environ.get("DEMO_APP_INGEST_API_KEY", "").strip(),
        ship_min_level=os.environ.get("SHIP_MIN_LEVEL", "WARNING").strip().upper(),
        inventory_service_url=os.environ.get("DEMO_APP_INVENTORY_URL", "").strip().rstrip("/"),
        otel_enabled=_parse_bool(os.environ.get("OTEL_ENABLED"), default=True),
        otel_exporter_otlp_endpoint=os.environ.get(
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "http://otel-collector:4318/v1/traces",
        ).strip(),
        otel_service_name=os.environ.get("OTEL_SERVICE_NAME", service_name).strip(),
    )
