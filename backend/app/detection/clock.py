"""Clock interface for deterministic detection and lifecycle evaluation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, runtime_checkable


@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime:
        """Return the current instant in UTC."""


@dataclass(frozen=True)
class FixedClock:
    """Test clock; production callers inject their own clock implementation."""

    instant: datetime

    def now(self) -> datetime:
        if self.instant.tzinfo is None:
            return self.instant.replace(tzinfo=timezone.utc)
        return self.instant.astimezone(timezone.utc)
