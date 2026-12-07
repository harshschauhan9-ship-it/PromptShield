"""Pytest test isolation fixtures for PromptShield."""

import pytest

from app.main import _cached_rate_limiter


@pytest.fixture(autouse=True)
def reset_global_rate_limiter() -> None:
    """Ensure global in-memory rate-limiter buckets do not leak across test cases."""
    _cached_rate_limiter.cache_clear()
    yield
    _cached_rate_limiter.cache_clear()
