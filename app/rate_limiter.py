"""Lightweight in-memory rate limiter and benchmark cache for PromptShield."""

from collections import deque
import ipaddress
import math
import threading
import time
from typing import Any, Callable

from fastapi import Request


def extract_client_ip(
    request: Request, trust_proxy_headers: bool = False
) -> str:
    """Safely extract client IP; uses the LAST valid X-Forwarded-For IP when trusted."""
    if trust_proxy_headers:
        forwarded_for = request.headers.get("x-forwarded-for", "").strip()
        if forwarded_for:
            for candidate in reversed(forwarded_for.split(",")):
                cleaned = candidate.strip()
                if not cleaned:
                    continue
                try:
                    return str(ipaddress.ip_address(cleaned))
                except ValueError:
                    continue

    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class InMemoryRateLimiter:
    """Thread-safe sliding-window per-IP rate limiter using standard library only."""

    def __init__(
        self,
        max_requests: int = 20,
        window_seconds: int = 60,
        time_fn: Callable[[], float] = time.monotonic,
        max_tracked_ips: int = 10000,
    ) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self._time_fn = time_fn
        self._max_tracked_ips = max_tracked_ips
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check_and_record(self, client_key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for the given client IP key."""
        now = self._time_fn()
        cutoff = now - self.window_seconds

        with self._lock:
            if (
                client_key not in self._buckets
                and len(self._buckets) >= self._max_tracked_ips
            ):
                self._prune_expired(cutoff)
                if len(self._buckets) >= self._max_tracked_ips:
                    oldest_key = next(iter(self._buckets))
                    del self._buckets[oldest_key]

            bucket = self._buckets.setdefault(client_key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(
                    1, math.ceil(self.window_seconds - (now - bucket[0]))
                )
                return False, retry_after

            bucket.append(now)
            return True, 0

    def _prune_expired(self, cutoff: float) -> None:
        empty_keys = []
        for key, bucket in self._buckets.items():
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                empty_keys.append(key)
        for key in empty_keys:
            del self._buckets[key]


class BenchmarkCache:
    """Thread-safe TTL cache for /api/benchmark results."""

    def __init__(
        self,
        ttl_seconds: float = 60.0,
        time_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl_seconds = max(0.0, ttl_seconds)
        self._time_fn = time_fn
        self._lock = threading.Lock()
        self._key: tuple[Any, ...] | None = None
        self._expires_at: float = 0.0
        self._value: Any = None

    def get(self, key: tuple[Any, ...]) -> Any | None:
        """Return cached value if key matches and TTL has not expired."""
        if self.ttl_seconds <= 0:
            return None
        now = self._time_fn()
        with self._lock:
            if self._value is not None and self._key == key and now < self._expires_at:
                return self._value
            return None

    def set(self, key: tuple[Any, ...], value: Any) -> None:
        """Store value in cache for `ttl_seconds`."""
        if self.ttl_seconds <= 0:
            return
        now = self._time_fn()
        with self._lock:
            self._key = key
            self._value = value
            self._expires_at = now + self.ttl_seconds

    def clear(self) -> None:
        """Clear cached benchmark result."""
        with self._lock:
            self._key = None
            self._value = None
            self._expires_at = 0.0
