"""Tests for Task 2 hardening: rate limiting, length cap, benchmark cache, and logs auth."""

from pathlib import Path
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.firewall.engine import FirewallEngine
from app.llm_client import LLMClient
from app.logger import SecurityLogger
from app.main import (
    app,
    get_app_settings,
    get_benchmark_cache,
    get_engine,
    get_llm_client,
    get_rate_limiter,
    get_security_logger,
)
from app.models import ScanResult
from app.rate_limiter import BenchmarkCache, InMemoryRateLimiter


def test_default_hardening_settings() -> None:
    settings = get_settings()
    assert settings.rate_limit_requests == 20
    assert settings.rate_limit_window_seconds == 60
    assert settings.benchmark_cache_ttl_seconds == 60
    assert settings.trust_proxy_headers is False

    # render.yaml explicitly enables TRUST_PROXY_HEADERS for Render's proxy
    root = Path(__file__).resolve().parent.parent
    render_yaml = (root / "render.yaml").read_text(encoding="utf-8")
    env_example = (root / ".env.example").read_text(encoding="utf-8")
    assert "TRUST_PROXY_HEADERS" in render_yaml
    assert 'value: "true"' in render_yaml
    assert "TRUST_PROXY_HEADERS=false" in env_example


def test_rate_limiter_returns_429_and_recovers_after_window(tmp_path: Path) -> None:
    clock = [100.0]
    limiter = InMemoryRateLimiter(
        max_requests=2, window_seconds=60, time_fn=lambda: clock[0]
    )
    db_file = tmp_path / "rl.db"
    logger = SecurityLogger(db_path=str(db_file))
    engine = FirewallEngine()
    llm = LLMClient(api_key="")
    settings = Settings(db_path=str(db_file), trust_proxy_headers=True)

    app.dependency_overrides[get_app_settings] = lambda: settings
    app.dependency_overrides[get_engine] = lambda: engine
    app.dependency_overrides[get_security_logger] = lambda: logger
    app.dependency_overrides[get_llm_client] = lambda: llm
    app.dependency_overrides[get_rate_limiter] = lambda: limiter

    try:
        with TestClient(app) as client:
            r1 = client.post("/api/analyze", json={"prompt": "Hello one"})
            r2 = client.post("/api/chat", json={"prompt": "Hello two"})
            r3 = client.post("/api/analyze", json={"prompt": "Hello three"})

            assert r1.status_code == 200
            assert r2.status_code == 200
            assert r3.status_code == 429
            assert "Rate limit exceeded" in r3.json()["detail"]
            assert int(r3.headers["Retry-After"]) >= 1

            # Different valid X-Forwarded-For client gets its own bucket
            r_other_ip = client.post(
                "/api/analyze",
                json={"prompt": "Hello from another IP"},
                headers={"X-Forwarded-For": "203.0.113.42, 10.0.0.1"},
            )
            assert r_other_ip.status_code == 200

            # Malformed X-Forwarded-For safely falls back to client host (still limited)
            r_bad_xff = client.post(
                "/api/analyze",
                json={"prompt": "Spoofed header"},
                headers={"X-Forwarded-For": "not-an-ip-address"},
            )
            assert r_bad_xff.status_code == 429

            # Advance clock past 60s window -> allowed again
            clock[0] += 61.0
            r_after = client.post("/api/analyze", json={"prompt": "After window"})
            assert r_after.status_code == 200
    finally:
        app.dependency_overrides.clear()


def test_prompt_max_length_4000_enforced(tmp_path: Path) -> None:
    db_file = tmp_path / "len.db"
    logger = SecurityLogger(db_path=str(db_file))
    engine = FirewallEngine()
    llm = LLMClient(api_key="")
    settings = Settings(db_path=str(db_file))

    app.dependency_overrides[get_app_settings] = lambda: settings
    app.dependency_overrides[get_engine] = lambda: engine
    app.dependency_overrides[get_security_logger] = lambda: logger
    app.dependency_overrides[get_llm_client] = lambda: llm
    app.dependency_overrides[get_rate_limiter] = lambda: InMemoryRateLimiter()

    try:
        with TestClient(app) as client:
            ok_4000 = client.post("/api/analyze", json={"prompt": "a" * 4000})
            assert ok_4000.status_code == 200

            too_long_analyze = client.post("/api/analyze", json={"prompt": "a" * 4001})
            assert too_long_analyze.status_code == 422

            too_long_chat = client.post("/api/chat", json={"prompt": "a" * 4001})
            assert too_long_chat.status_code == 422
    finally:
        app.dependency_overrides.clear()


def test_benchmark_cache_hits_for_60_seconds_then_expires() -> None:
    clock = [1000.0]
    cache = BenchmarkCache(ttl_seconds=60.0, time_fn=lambda: clock[0])

    class CountingEngine(FirewallEngine):
        def __init__(self) -> None:
            super().__init__()
            self.scan_count = 0

        def scan_input(self, prompt: str) -> ScanResult:
            self.scan_count += 1
            return super().scan_input(prompt)

    counting_engine = CountingEngine()
    app.dependency_overrides[get_engine] = lambda: counting_engine
    app.dependency_overrides[get_benchmark_cache] = lambda: cache

    try:
        with TestClient(app) as client:
            r1 = client.get("/api/benchmark")
            assert r1.status_code == 200
            first_run_scans = counting_engine.scan_count
            assert first_run_scans == r1.json()["total_samples"]

            # Second call within 60s uses cache (zero additional scans)
            clock[0] += 30.0
            r2 = client.get("/api/benchmark")
            assert r2.status_code == 200
            assert counting_engine.scan_count == first_run_scans

            # After 60s TTL expires, benchmark re-runs
            clock[0] += 31.0
            r3 = client.get("/api/benchmark")
            assert r3.status_code == 200
            assert counting_engine.scan_count == first_run_scans * 2
    finally:
        app.dependency_overrides.clear()


def test_logs_cap_at_50_and_admin_token_behavior(tmp_path: Path) -> None:
    db_file = tmp_path / "logs_auth.db"
    logger = SecurityLogger(db_path=str(db_file))
    engine = FirewallEngine()
    sample_scan = engine.scan_input("Benign log entry")
    for idx in range(60):
        logger.log_event(
            endpoint="/api/analyze",
            decision=sample_scan.decision,
            input_scan=sample_scan,
            prompt_text=f"Entry {idx}",
        )

    # 1. Demo mode (ADMIN_TOKEN unset) allows access and caps at 50 events
    open_settings = Settings(db_path=str(db_file), admin_token="")
    app.dependency_overrides[get_app_settings] = lambda: open_settings
    app.dependency_overrides[get_security_logger] = lambda: logger
    try:
        with TestClient(app) as client:
            resp = client.get("/api/logs?limit=100")
            assert resp.status_code == 200
            data = resp.json()
            assert data["count"] == 50
            assert len(data["events"]) == 50
    finally:
        app.dependency_overrides.clear()

    # 2. Protected mode (ADMIN_TOKEN set) enforces X-Admin-Token
    protected_settings = Settings(db_path=str(db_file), admin_token="test-admin-secret")
    app.dependency_overrides[get_app_settings] = lambda: protected_settings
    app.dependency_overrides[get_security_logger] = lambda: logger
    try:
        with TestClient(app) as client:
            no_hdr = client.get("/api/logs")
            assert no_hdr.status_code == 401

            bad_hdr = client.get("/api/logs", headers={"X-Admin-Token": "wrong"})
            assert bad_hdr.status_code == 401

            good_hdr = client.get(
                "/api/logs", headers={"X-Admin-Token": "test-admin-secret"}
            )
            assert good_hdr.status_code == 200
            assert good_hdr.json()["count"] == 50
    finally:
        app.dependency_overrides.clear()


def test_spoofed_leftmost_xff_does_not_bypass_rate_limit(tmp_path: Path) -> None:
    limiter = InMemoryRateLimiter(max_requests=2, window_seconds=60)
    db_file = tmp_path / "xff_spoof.db"
    logger = SecurityLogger(db_path=str(db_file))
    engine = FirewallEngine()
    settings = Settings(db_path=str(db_file), trust_proxy_headers=True)

    app.dependency_overrides[get_app_settings] = lambda: settings
    app.dependency_overrides[get_engine] = lambda: engine
    app.dependency_overrides[get_security_logger] = lambda: logger
    app.dependency_overrides[get_rate_limiter] = lambda: limiter

    try:
        with TestClient(app) as client:
            # Attacker varies the leftmost spoofed IP while proxy appends real IP at end
            r1 = client.post(
                "/api/analyze",
                json={"prompt": "Test 1"},
                headers={"X-Forwarded-For": "1.1.1.1, 198.51.100.77"},
            )
            r2 = client.post(
                "/api/analyze",
                json={"prompt": "Test 2"},
                headers={"X-Forwarded-For": "2.2.2.2, 198.51.100.77"},
            )
            r3 = client.post(
                "/api/analyze",
                json={"prompt": "Test 3"},
                headers={"X-Forwarded-For": "3.3.3.3, 198.51.100.77"},
            )
            assert r1.status_code == 200
            assert r2.status_code == 200
            assert r3.status_code == 429
    finally:
        app.dependency_overrides.clear()


def test_trust_proxy_headers_false_uses_direct_client_ip(tmp_path: Path) -> None:
    limiter = InMemoryRateLimiter(max_requests=1, window_seconds=60)
    db_file = tmp_path / "xff_untrusted.db"
    logger = SecurityLogger(db_path=str(db_file))
    engine = FirewallEngine()
    settings = Settings(db_path=str(db_file), trust_proxy_headers=False)

    app.dependency_overrides[get_app_settings] = lambda: settings
    app.dependency_overrides[get_engine] = lambda: engine
    app.dependency_overrides[get_security_logger] = lambda: logger
    app.dependency_overrides[get_rate_limiter] = lambda: limiter

    try:
        with TestClient(app) as client:
            r1 = client.post(
                "/api/analyze",
                json={"prompt": "First direct request"},
                headers={"X-Forwarded-For": "203.0.113.10"},
            )
            # Even with a different X-Forwarded-For IP, direct client host is rate-limited
            r2 = client.post(
                "/api/analyze",
                json={"prompt": "Second direct request"},
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            assert r1.status_code == 200
            assert r2.status_code == 429
    finally:
        app.dependency_overrides.clear()


def test_whitespace_only_inputs_rejected_with_422(tmp_path: Path) -> None:
    db_file = tmp_path / "ws.db"
    logger = SecurityLogger(db_path=str(db_file))
    engine = FirewallEngine()
    llm = LLMClient(api_key="")
    settings = Settings(db_path=str(db_file))

    app.dependency_overrides[get_app_settings] = lambda: settings
    app.dependency_overrides[get_engine] = lambda: engine
    app.dependency_overrides[get_security_logger] = lambda: logger
    app.dependency_overrides[get_llm_client] = lambda: llm
    app.dependency_overrides[get_rate_limiter] = lambda: InMemoryRateLimiter()

    try:
        with TestClient(app) as client:
            for blank in ("   ", "\n\t  \n"):
                r_analyze = client.post("/api/analyze", json={"prompt": blank})
                r_chat = client.post("/api/chat", json={"prompt": blank})
                r_doc = client.post("/api/scan-document", json={"text": blank})
                assert r_analyze.status_code == 422
                assert r_chat.status_code == 422
                assert r_doc.status_code == 422

            valid_padded = client.post("/api/analyze", json={"prompt": "  What is TLS?  "})
            assert valid_padded.status_code == 200
            assert valid_padded.json()["decision"] == "ALLOW"
    finally:
        app.dependency_overrides.clear()


def test_logs_endpoint_is_rate_limited(tmp_path: Path) -> None:
    db_file = tmp_path / "logs_rl.db"
    logger = SecurityLogger(db_path=str(db_file))
    settings = Settings(db_path=str(db_file), admin_token="secret-token")
    limiter = InMemoryRateLimiter(max_requests=2, window_seconds=60)

    app.dependency_overrides[get_app_settings] = lambda: settings
    app.dependency_overrides[get_security_logger] = lambda: logger
    app.dependency_overrides[get_rate_limiter] = lambda: limiter

    try:
        with TestClient(app) as client:
            r1 = client.get("/api/logs")
            r2 = client.get("/api/logs", headers={"X-Admin-Token": "secret-token"})
            r3 = client.get("/api/logs", headers={"X-Admin-Token": "secret-token"})
            assert r1.status_code == 401
            assert r2.status_code == 200
            assert r3.status_code == 429
            assert "Rate limit exceeded" in r3.json()["detail"]
    finally:
        app.dependency_overrides.clear()
