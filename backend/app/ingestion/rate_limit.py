import math
import threading
import time


class TokenBucketRateLimiter:
    """Single-instance in-memory per-client token-bucket rate limiter."""

    def __init__(self, *, requests_per_minute: int) -> None:
        self._capacity = float(max(1, requests_per_minute))
        self._refill_rate = self._capacity / 60.0
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, client_key: str, *, cost: float = 1.0) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            tokens, last_ts = self._buckets.get(client_key, (self._capacity, now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(self._capacity, tokens + elapsed * self._refill_rate)
            if tokens >= cost:
                self._buckets[client_key] = (tokens - cost, now)
                return True, 0
            deficit = cost - tokens
            retry_after = max(1, math.ceil(deficit / self._refill_rate))
            self._buckets[client_key] = (tokens, now)
            return False, retry_after

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
