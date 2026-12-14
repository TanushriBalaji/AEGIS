from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.core.security import decode_access_token
from app.database.connection import get_db
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.models.user import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

CREDENTIALS_EXCEPTION = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)

_VALID_ROLES = frozenset({"analyst", "admin"})


def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    subject = decode_access_token(token)
    if subject is None:
        raise CREDENTIALS_EXCEPTION

    try:
        user_id = int(subject)
    except ValueError as exc:
        raise CREDENTIALS_EXCEPTION from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise CREDENTIALS_EXCEPTION

    return user


def require_role(*allowed_roles: str) -> Callable[..., User]:
    """Require one of the named roles; admins inherit analyst permissions."""
    if not allowed_roles:
        raise ValueError("require_role needs at least one role")
    unknown_roles = set(allowed_roles) - _VALID_ROLES
    if unknown_roles:
        raise ValueError("require_role received an unsupported role")

    def authorize(
        current_user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        if current_user.role != "admin" and current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return current_user

    return authorize


def rate_limit_user_mutation(
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
) -> User:
    """Apply the shared token bucket to a mutating API action, isolated by user ID."""
    limiter = getattr(request.app.state, "user_mutation_rate_limiter", None)
    if not isinstance(limiter, TokenBucketRateLimiter):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Mutation rate limiter unavailable",
        )

    allowed, retry_after = limiter.allow(f"user:{current_user.id}")
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return current_user
