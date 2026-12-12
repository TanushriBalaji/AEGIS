import argparse
from pathlib import Path
import sys

from sqlalchemy import select

from app.core.config import ROOT_ENV_FILE
from app.database.connection import SessionLocal
from app.ingestion.auth import generate_ingestion_api_key
from app.models.ingestion_client import IngestionClient
from app.processing.normalization import normalize_service_name


def _read_env_lines(env_path: Path) -> list[str]:
    if not env_path.exists():
        return []
    return env_path.read_text(encoding="utf-8").splitlines()


def _find_env_var_index(lines: list[str], var_name: str) -> int | None:
    prefix = f"{var_name}="
    for idx, line in enumerate(lines):
        if line.startswith(prefix):
            return idx
    return None


def _write_env_var(env_path: Path, var_name: str, value: str, *, rotate: bool) -> None:
    lines = _read_env_lines(env_path)
    idx = _find_env_var_index(lines, var_name)
    if idx is not None:
        existing_val = lines[idx].split("=", 1)[1].strip()
        if existing_val and not rotate:
            raise ValueError(
                f"Environment variable {var_name} already exists in {env_path.name}; "
                "pass --rotate to overwrite."
            )
        lines[idx] = f"{var_name}={value}"
    else:
        lines.append(f"{var_name}={value}")
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def create_or_rotate_client(
    *,
    name: str,
    service_name: str,
    env_var: str,
    rotate: bool = False,
    env_path: Path = ROOT_ENV_FILE,
) -> tuple[str, str, str]:
    normalized_service = normalize_service_name(service_name)
    cleaned_name = name.strip()
    if not cleaned_name:
        raise ValueError("Client name must not be empty")
    cleaned_env_var = env_var.strip()
    if not cleaned_env_var or "=" in cleaned_env_var or " " in cleaned_env_var:
        raise ValueError("Invalid environment variable name")

    # Check .env conflict before mutating DB so failures remain clean
    existing_lines = _read_env_lines(env_path)
    existing_idx = _find_env_var_index(existing_lines, cleaned_env_var)
    if existing_idx is not None:
        existing_val = existing_lines[existing_idx].split("=", 1)[1].strip()
        if existing_val and not rotate:
            raise ValueError(
                f"Environment variable {cleaned_env_var} is already set in {env_path.name}; "
                "pass --rotate to replace it."
            )

    raw_key, key_prefix, key_hash = generate_ingestion_api_key()

    with SessionLocal() as db:
        client = db.scalar(select(IngestionClient).where(IngestionClient.name == cleaned_name))
        if client is not None:
            if not rotate:
                raise ValueError(
                    f"Ingestion client '{cleaned_name}' already exists; pass --rotate to rotate key."
                )
            client.service_name = normalized_service
            client.key_prefix = key_prefix
            client.key_hash = key_hash
            client.is_active = True
        else:
            client = IngestionClient(
                name=cleaned_name,
                service_name=normalized_service,
                key_prefix=key_prefix,
                key_hash=key_hash,
                is_active=True,
            )
            db.add(client)

        _write_env_var(env_path, cleaned_env_var, raw_key, rotate=rotate)
        db.commit()

    return cleaned_name, normalized_service, key_prefix


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create or rotate an AEGIS ingestion API key and write it to .env without printing it."
    )
    parser.add_argument("--name", required=True, help="Unique ingestion client name")
    parser.add_argument("--service-name", required=True, help="Bound telemetry service_name")
    parser.add_argument("--env-var", required=True, help="Target variable name in root .env")
    parser.add_argument(
        "--rotate",
        action="store_true",
        help="Rotate an existing client key and overwrite the existing .env variable",
    )
    args = parser.parse_args(argv)

    try:
        name, service_name, key_prefix = create_or_rotate_client(
            name=args.name,
            service_name=args.service_name,
            env_var=args.env_var,
            rotate=args.rotate,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    action = "Rotated" if args.rotate else "Created"
    print(
        f"{action} ingestion client '{name}' for service '{service_name}' "
        f"(key_prefix={key_prefix}). Key written to {ROOT_ENV_FILE.name} as {args.env_var}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
