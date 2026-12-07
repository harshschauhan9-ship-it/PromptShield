"""Environment-based configuration for PromptShield.

Loads optional settings from `.env` or environment variables.
Never hardcodes API keys or sensitive credentials.
"""

from dataclasses import dataclass
import os
from dotenv import load_dotenv

load_dotenv()


def _get_int_env(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _get_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return default


@dataclass(frozen=True)
class Settings:
    """Application settings loaded from environment variables."""

    llm_api_key: str = os.getenv("LLM_API_KEY", "").strip()
    llm_api_base: str = os.getenv("LLM_API_BASE", "https://api.openai.com/v1").strip()
    llm_model: str = os.getenv("LLM_MODEL", "gpt-4o-mini").strip()
    canary_token: str = os.getenv("PROMPTSHIELD_CANARY", "").strip()
    db_path: str = os.getenv("PROMPTSHIELD_DB_PATH", "promptshield.db").strip()
    admin_token: str = os.getenv("ADMIN_TOKEN", "").strip()
    rate_limit_requests: int = _get_int_env("RATE_LIMIT_REQUESTS", 20, minimum=1)
    rate_limit_window_seconds: int = _get_int_env(
        "RATE_LIMIT_WINDOW_SECONDS", 60, minimum=1
    )
    benchmark_cache_ttl_seconds: int = _get_int_env(
        "BENCHMARK_CACHE_TTL_SECONDS", 60, minimum=0
    )
    trust_proxy_headers: bool = _get_bool_env("TRUST_PROXY_HEADERS", False)


def get_settings() -> Settings:
    """Return a fresh Settings snapshot from environment variables."""
    return Settings(
        llm_api_key=os.getenv("LLM_API_KEY", "").strip(),
        llm_api_base=os.getenv("LLM_API_BASE", "https://api.openai.com/v1").strip(),
        llm_model=os.getenv("LLM_MODEL", "gpt-4o-mini").strip(),
        canary_token=os.getenv("PROMPTSHIELD_CANARY", "").strip(),
        db_path=os.getenv("PROMPTSHIELD_DB_PATH", "promptshield.db").strip(),
        admin_token=os.getenv("ADMIN_TOKEN", "").strip(),
        rate_limit_requests=_get_int_env("RATE_LIMIT_REQUESTS", 20, minimum=1),
        rate_limit_window_seconds=_get_int_env(
            "RATE_LIMIT_WINDOW_SECONDS", 60, minimum=1
        ),
        benchmark_cache_ttl_seconds=_get_int_env(
            "BENCHMARK_CACHE_TTL_SECONDS", 60, minimum=0
        ),
        trust_proxy_headers=_get_bool_env("TRUST_PROXY_HEADERS", False),
    )
