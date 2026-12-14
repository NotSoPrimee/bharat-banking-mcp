"""Sliding-window rate limiter backed by Redis with thread-safe in-memory fallback."""

from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Any

from app.core.config import get_settings
from app.core.exceptions import RateLimitExceededError


class SlidingWindowRateLimiter:
    """Per-identity sliding-window rate limiter."""

    def __init__(
        self,
        *,
        max_requests: int | None = None,
        window_seconds: int = 60,
        redis_url: str | None = None,
    ) -> None:
        settings = get_settings()
        self.max_requests = (
            max_requests if max_requests is not None else settings.rate_limit_requests_per_minute
        )
        self.window_seconds = window_seconds
        self._redis_url = redis_url if redis_url is not None else settings.redis_url
        self._redis_client: Any = None
        self._redis_checked = False
        self._lock = threading.Lock()
        self._windows: dict[str, deque[float]] = defaultdict(deque)

    def _get_redis(self) -> Any:
        if self._redis_checked:
            return self._redis_client
        self._redis_checked = True
        if not self._redis_url:
            return None
        try:
            import redis

            client = redis.Redis.from_url(
                self._redis_url,
                socket_connect_timeout=0.25,
                socket_timeout=0.25,
                decode_responses=True,
            )
            client.ping()
            self._redis_client = client
        except Exception:
            self._redis_client = None
        return self._redis_client

    def check(self, key: str, *, limit_override: int | None = None) -> int:
        """Record a request for `key` and return remaining quota, or raise RateLimitExceededError."""
        limit = limit_override if limit_override is not None else self.max_requests
        now = time.time()
        cutoff = now - self.window_seconds

        redis_client = self._get_redis()
        if redis_client is not None:
            try:
                rkey = f"bharat_mcp:rl:{key}"
                pipe = redis_client.pipeline()
                pipe.zremrangebyscore(rkey, 0, cutoff)
                pipe.zcard(rkey)
                _, current_count = pipe.execute()
                if int(current_count) >= limit:
                    raise RateLimitExceededError(
                        f"Rate limit exceeded ({limit} requests per {self.window_seconds}s). "
                        f"Please retry shortly."
                    )
                pipe2 = redis_client.pipeline()
                pipe2.zadd(rkey, {f"{now}:{uuid.uuid4().hex[:8]}": now})
                pipe2.expire(rkey, self.window_seconds + 5)
                pipe2.execute()
                return max(0, limit - int(current_count) - 1)
            except RateLimitExceededError:
                raise
            except Exception:
                # Gracefully degrade to local sliding-window enforcement
                self._redis_client = None

        with self._lock:
            bucket = self._windows[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                raise RateLimitExceededError(
                    f"Rate limit exceeded ({limit} requests per {self.window_seconds}s). "
                    f"Please retry shortly."
                )
            bucket.append(now)
            return max(0, limit - len(bucket))

    def reset(self) -> None:
        """Clear local rate-limit buckets (used in automated tests)."""
        with self._lock:
            self._windows.clear()


_default_limiter: SlidingWindowRateLimiter | None = None


def get_rate_limiter() -> SlidingWindowRateLimiter:
    """Return process-wide rate limiter instance."""
    global _default_limiter
    if _default_limiter is None:
        _default_limiter = SlidingWindowRateLimiter()
    return _default_limiter
