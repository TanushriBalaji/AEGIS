"""GitHub App RS256 JWT signing and in-memory-only installation token cache (D2).

Security invariants:
- Private keys are loaded only from settings (inline PEM or mounted file path)
  and NEVER persisted to the database, logged, or returned by any API.
- Installation access tokens are cached strictly in process memory with a
  thread lock and refreshed before expiry; they are NEVER persisted or logged.
- When GitHub settings are absent, ``require_github_configured()`` fails closed
  with HTTP 503 ``GITHUB_NOT_CONFIGURED`` while the rest of AEGIS runs normally.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
import threading

from fastapi import HTTPException, status
import httpx
import jwt

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]

_APP_JWT_BACKDATE_SECONDS = 60
_APP_JWT_LIFETIME_SECONDS = 540  # 9 minutes (GitHub maximum is 10 minutes)
_TOKEN_REFRESH_MARGIN_SECONDS = 120


class GitHubNotConfiguredError(RuntimeError):
    """Raised when Phase 7 GitHub App settings are not configured."""

    code = "GITHUB_NOT_CONFIGURED"


class GitHubAuthError(RuntimeError):
    """Raised when GitHub App JWT creation or installation token exchange fails."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class _CachedInstallationToken:
    value: str
    expires_at: datetime


def require_github_configured(cfg: Settings | None = None) -> Settings:
    """FastAPI/service guard: fail closed with 503 GITHUB_NOT_CONFIGURED when unset."""
    resolved = cfg or get_settings()
    if not resolved.is_github_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error": "GITHUB_NOT_CONFIGURED",
                "message": "GitHub App integration is not configured on this server.",
            },
        )
    return resolved


def _load_private_key_pem(cfg: Settings) -> str:
    if cfg.github_app_private_key:
        # Support single-line env values using literal '\n' escapes
        return cfg.github_app_private_key.replace("\\n", "\n")
    if cfg.github_app_private_key_path:
        path = Path(cfg.github_app_private_key_path)
        if not path.exists():
            raise GitHubNotConfiguredError("Configured GITHUB_APP_PRIVATE_KEY_PATH does not exist.")
        if not path.is_file():
            raise GitHubAuthError("Configured GITHUB_APP_PRIVATE_KEY_PATH is not a regular file.")
        try:
            content = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise GitHubAuthError(
                f"Configured GITHUB_APP_PRIVATE_KEY_PATH is unreadable: {type(exc).__name__}"
            ) from exc
        if not content.strip():
            raise GitHubAuthError("Configured GITHUB_APP_PRIVATE_KEY_PATH is empty.")
        return content
    raise GitHubNotConfiguredError("GitHub App private key is not configured.")


def _parse_github_iso(raw: str | None, fallback: datetime) -> datetime:
    if not raw:
        return fallback
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return fallback


class GitHubAppAuthService:
    """RS256 GitHub App JWT signer + in-memory installation token cache."""

    def __init__(
        self,
        cfg: Settings | None = None,
        *,
        clock: Clock | None = None,
    ) -> None:
        self._cfg = cfg or get_settings()
        self._clock: Clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._cache: dict[int, _CachedInstallationToken] = {}

    @property
    def is_configured(self) -> bool:
        return self._cfg.is_github_configured

    def create_app_jwt(self, *, now: datetime | None = None) -> str:
        """Mint a short-lived RS256 GitHub App JWT (iat=-60s, exp=+9m)."""
        if not self._cfg.is_github_configured or self._cfg.github_app_id is None:
            raise GitHubNotConfiguredError("GitHub App credentials are not configured.")
        pem = _load_private_key_pem(self._cfg)
        ts = now or self._clock()
        ts_utc = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        epoch = int(ts_utc.timestamp())
        claims = {
            "iat": epoch - _APP_JWT_BACKDATE_SECONDS,
            "exp": epoch + _APP_JWT_LIFETIME_SECONDS,
            "iss": str(self._cfg.github_app_id),
        }
        try:
            encoded = jwt.encode(claims, pem, algorithm="RS256")
        except Exception as exc:
            raise GitHubAuthError(f"Failed to sign GitHub App JWT: {type(exc).__name__}") from exc
        return encoded if isinstance(encoded, str) else encoded.decode("utf-8")

    def invalidate_installation_token(self, installation_id: int) -> None:
        with self._lock:
            self._cache.pop(int(installation_id), None)

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()

    def get_installation_token(
        self,
        installation_id: int,
        *,
        http_client: httpx.Client | None = None,
        now: datetime | None = None,
    ) -> str:
        """Return a valid in-memory installation token, refreshing before expiry."""
        inst_id = int(installation_id)
        ts = now or self._clock()
        ts_utc = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)

        with self._lock:
            cached = self._cache.get(inst_id)
            if cached is not None and cached.expires_at - timedelta(seconds=_TOKEN_REFRESH_MARGIN_SECONDS) > ts_utc:
                return cached.value

        app_jwt = self.create_app_jwt(now=ts_utc)
        url = f"{self._cfg.github_api_base_url}/app/installations/{inst_id}/access_tokens"
        headers = {
            "Authorization": f"Bearer {app_jwt}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        own_client = http_client is None
        client = http_client or httpx.Client(timeout=self._cfg.github_http_timeout_seconds)
        try:
            resp = client.post(url, headers=headers)
        except httpx.HTTPError as exc:
            logger.warning(
                "github_installation_token_transport_error",
                extra={"installation_id": inst_id, "error_class": type(exc).__name__},
            )
            raise GitHubAuthError(f"Transport error exchanging installation token: {type(exc).__name__}") from exc
        finally:
            if own_client:
                client.close()

        if resp.status_code not in (200, 201):
            logger.warning(
                "github_installation_token_exchange_failed",
                extra={"installation_id": inst_id, "status_code": resp.status_code},
            )
            raise GitHubAuthError(
                f"Installation token exchange failed with HTTP {resp.status_code}",
                status_code=resp.status_code,
            )

        body = resp.json()
        raw_token = body.get("token")
        if not isinstance(raw_token, str) or not raw_token:
            raise GitHubAuthError("GitHub token response missing non-empty token field")

        expires_at = _parse_github_iso(
            body.get("expires_at"),
            fallback=ts_utc + timedelta(hours=1),
        )
        with self._lock:
            self._cache[inst_id] = _CachedInstallationToken(value=raw_token, expires_at=expires_at)

        logger.info(
            "github_installation_token_refreshed",
            extra={
                "installation_id": inst_id,
                "expires_at": expires_at.isoformat(),
            },
        )
        return raw_token
