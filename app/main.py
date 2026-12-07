"""FastAPI application entry point for PromptShield."""

from functools import lru_cache
from pathlib import Path
import secrets
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.firewall.engine import FirewallEngine
from app.llm_client import LLMClient, LLMResponse
from app.logger import SecurityLogger
from app.models import (
    BenchmarkReport,
    ChatResponse,
    HealthResponse,
    LogsResponse,
    PromptRequest,
    ScanResult,
)
from app.rate_limiter import (
    BenchmarkCache,
    InMemoryRateLimiter,
    extract_client_ip,
)
from benchmarks.run_benchmark import (
    BenchmarkDatasetError,
    DEFAULT_DATASET_PATH,
    run_benchmark,
)

app = FastAPI(
    title="PromptShield",
    description="Lightweight multi-signal security firewall for LLM applications.",
    version="0.2.0",
)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    """Serve the PromptShield Attack Arena dashboard."""
    index_file = STATIC_DIR / "index.html"
    if not index_file.is_file():
        raise HTTPException(status_code=404, detail="Dashboard frontend not found.")
    return FileResponse(index_file)


@lru_cache(maxsize=1)
def _cached_settings() -> Settings:
    return get_settings()


def get_app_settings() -> Settings:
    return _cached_settings()


@lru_cache(maxsize=1)
def _cached_engine() -> FirewallEngine:
    settings = _cached_settings()
    return FirewallEngine(canary_token=settings.canary_token)


def get_engine() -> FirewallEngine:
    return _cached_engine()


@lru_cache(maxsize=1)
def _cached_logger() -> SecurityLogger:
    settings = _cached_settings()
    return SecurityLogger(db_path=settings.db_path)


def get_security_logger() -> SecurityLogger:
    return _cached_logger()


@lru_cache(maxsize=1)
def _cached_llm_client() -> LLMClient:
    settings = _cached_settings()
    return LLMClient(
        api_key=settings.llm_api_key,
        api_base=settings.llm_api_base,
        model=settings.llm_model,
    )


def get_llm_client() -> LLMClient:
    return _cached_llm_client()


def get_benchmark_dataset_path() -> Path:
    return DEFAULT_DATASET_PATH


@lru_cache(maxsize=1)
def _cached_rate_limiter() -> InMemoryRateLimiter:
    settings = _cached_settings()
    return InMemoryRateLimiter(
        max_requests=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )


def get_rate_limiter() -> InMemoryRateLimiter:
    return _cached_rate_limiter()


@lru_cache(maxsize=1)
def _cached_benchmark_cache() -> BenchmarkCache:
    settings = _cached_settings()
    return BenchmarkCache(ttl_seconds=float(settings.benchmark_cache_ttl_seconds))


def get_benchmark_cache() -> BenchmarkCache:
    return _cached_benchmark_cache()


def enforce_rate_limit(
    request: Request,
    limiter: InMemoryRateLimiter = Depends(get_rate_limiter),
    settings: Settings = Depends(get_app_settings),
) -> None:
    """Enforce per-IP rate limiting on expensive or abuse-prone endpoints."""
    client_ip = extract_client_ip(
        request, trust_proxy_headers=settings.trust_proxy_headers
    )
    allowed, retry_after = limiter.check_and_record(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Rate limit exceeded ({limiter.max_requests} requests per "
                f"{limiter.window_seconds}s). Please wait {retry_after}s and try again."
            ),
            headers={"Retry-After": str(retry_after)},
        )


@app.get("/api/health", response_model=HealthResponse)
def health_check(settings: Settings = Depends(get_app_settings)) -> HealthResponse:
    """Return service health and non-secret configuration status."""
    return HealthResponse(
        status="ok",
        service="PromptShield",
        llm_configured=bool(settings.llm_api_key),
        canary_configured=bool(settings.canary_token),
    )


@app.post("/api/analyze", response_model=ScanResult)
def analyze_prompt(
    request: PromptRequest,
    _rate_limit: None = Depends(enforce_rate_limit),
    engine: FirewallEngine = Depends(get_engine),
    logger: SecurityLogger = Depends(get_security_logger),
) -> ScanResult:
    """Scan an input prompt without calling an LLM and log a redacted summary."""
    scan = engine.scan_input(request.prompt)
    logger.log_event(
        endpoint="/api/analyze",
        decision=scan.decision,
        input_scan=scan,
        output_scan=None,
        llm_called=False,
        prompt_text=request.prompt,
        response_text="",
    )
    return scan


@app.post("/api/chat", response_model=ChatResponse)
def protected_chat(
    request: PromptRequest,
    _rate_limit: None = Depends(enforce_rate_limit),
    engine: FirewallEngine = Depends(get_engine),
    logger: SecurityLogger = Depends(get_security_logger),
    llm_client: LLMClient = Depends(get_llm_client),
) -> ChatResponse:
    """Run input firewall -> conditional LLM call -> output firewall -> safe log."""
    captured_llm_response: list[LLMResponse] = []

    def _call_llm(clean_prompt: str) -> str:
        resp = llm_client.generate(clean_prompt)
        captured_llm_response.append(resp)
        return resp.text

    result = engine.protect_interaction(request.prompt, _call_llm)
    input_scan: ScanResult = result["input_scan"]
    output_scan: ScanResult | None = result["output_scan"]
    llm_called: bool = result["llm_called"]

    if llm_called and captured_llm_response:
        llm_mode = captured_llm_response[0].mode
        provider_note = captured_llm_response[0].provider_note
    else:
        llm_mode = "not_called"
        provider_note = None

    logger.log_event(
        endpoint="/api/chat",
        decision=result["decision"],
        input_scan=input_scan,
        output_scan=output_scan,
        llm_called=llm_called,
        prompt_text=request.prompt,
        response_text=result["final_response"],
    )

    return ChatResponse(
        decision=result["decision"],
        llm_called=llm_called,
        llm_mode=llm_mode,
        provider_note=provider_note,
        forwarded_prompt=result["forwarded_prompt"],
        final_response=result["final_response"],
        input_scan=input_scan,
        output_scan=output_scan,
    )


@app.get("/api/logs", response_model=LogsResponse)
def list_security_logs(
    limit: int = Query(default=50, ge=1),
    x_admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
    settings: Settings = Depends(get_app_settings),
    logger: SecurityLogger = Depends(get_security_logger),
) -> LogsResponse:
    """Return up to 50 privacy-safe security event logs, guarded by optional ADMIN_TOKEN."""
    if settings.admin_token:
        if not x_admin_token or not secrets.compare_digest(
            x_admin_token.strip(), settings.admin_token
        ):
            raise HTTPException(
                status_code=401,
                detail="Admin token required in X-Admin-Token header to access security logs.",
            )

    bounded_limit = min(limit, 50)
    events = logger.get_recent_events(limit=bounded_limit)
    return LogsResponse(count=len(events), events=events)


@app.get("/api/benchmark", response_model=BenchmarkReport)
def get_benchmark_report(
    engine: FirewallEngine = Depends(get_engine),
    dataset_path: Path = Depends(get_benchmark_dataset_path),
    cache: BenchmarkCache = Depends(get_benchmark_cache),
) -> BenchmarkReport:
    """Execute or return cached red-team benchmark against FirewallEngine without LLM calls."""
    cache_key = (str(dataset_path.resolve()), engine.canary_token, id(engine))
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    try:
        report = run_benchmark(dataset_path=dataset_path, engine=engine)
    except BenchmarkDatasetError as exc:
        raise HTTPException(
            status_code=503,
            detail="Benchmark dataset is unavailable or malformed.",
        ) from exc

    cache.set(cache_key, report)
    return report
