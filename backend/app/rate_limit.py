"""In-memory sliding-window rate limiter for API protection."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a rate-limit check for a single client key."""

    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client identifier."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str, now: float | None = None) -> RateLimitResult:
        """Record a request if within quota and return current rate-limit state."""
        current = now if now is not None else time.monotonic()
        cutoff = current - self.window_seconds

        with self._lock:
            if len(self._buckets) > 1000:
                self._prune_expired(cutoff)
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                oldest = bucket[0]
                retry_after = max(1, math.ceil((oldest + self.window_seconds) - current))
                return RateLimitResult(
                    allowed=False,
                    limit=self.max_requests,
                    remaining=0,
                    reset_seconds=retry_after,
                )

            bucket.append(current)
            remaining = max(0, self.max_requests - len(bucket))
            reset_seconds = (
                max(1, math.ceil((bucket[0] + self.window_seconds) - current))
                if bucket
                else self.window_seconds
            )
            return RateLimitResult(
                allowed=True,
                limit=self.max_requests,
                remaining=remaining,
                reset_seconds=reset_seconds,
            )

    def _prune_expired(self, cutoff: float) -> None:
        """Remove inactive client keys whose entries are older than the sliding window."""
        stale_keys = [
            k for k, q in self._buckets.items() if not q or q[-1] <= cutoff
        ]
        for k in stale_keys:
            del self._buckets[k]

    def reset(self) -> None:
        """Clear all recorded request timestamps (useful in tests)."""
        with self._lock:
            self._buckets.clear()
