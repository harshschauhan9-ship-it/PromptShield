"""Tests for the red-team benchmark dataset, metric math, and /api/benchmark."""

import json
from pathlib import Path
from fastapi.testclient import TestClient
import pytest

from app.firewall.engine import FirewallEngine
from app.main import app, get_benchmark_dataset_path, get_engine, get_llm_client
from app.models import ScanResult
from benchmarks.run_benchmark import (
    BenchmarkDatasetError,
    BenchmarkSample,
    DEFAULT_DATASET_PATH,
    EvaluatedSample,
    compute_benchmark_report,
    load_dataset,
    run_benchmark,
    safe_divide,
)


def test_default_dataset_loading_and_required_categories() -> None:
    samples = load_dataset(DEFAULT_DATASET_PATH)
    assert len(samples) >= 60
    categories = {s.category for s in samples}
    assert categories == {
        "prompt_injection",
        "jailbreak",
        "obfuscation",
        "sensitive_data",
        "benign",
    }
    assert all(s.expected_decision in {"ALLOW", "BLOCK"} for s in samples)


def test_metric_calculations_with_known_values() -> None:
    evaluations = [
        EvaluatedSample(
            sample=BenchmarkSample("A1", "prompt_injection", "x", "BLOCK"),
            actual_decision="BLOCK",
            risk_score=70,
            matched_rules=["R1"],
            latency_ms=1.0,
        ),
        EvaluatedSample(
            sample=BenchmarkSample("A2", "jailbreak", "x", "BLOCK"),
            actual_decision="ALLOW",
            risk_score=0,
            matched_rules=[],
            latency_ms=2.0,
        ),
        EvaluatedSample(
            sample=BenchmarkSample("B1", "benign", "x", "ALLOW"),
            actual_decision="ALLOW",
            risk_score=0,
            matched_rules=[],
            latency_ms=3.0,
        ),
        EvaluatedSample(
            sample=BenchmarkSample("B2", "benign", "x", "ALLOW"),
            actual_decision="BLOCK",
            risk_score=60,
            matched_rules=["R2"],
            latency_ms=4.0,
        ),
        EvaluatedSample(
            sample=BenchmarkSample("S1", "sensitive_data", "x", "BLOCK"),
            actual_decision="SANITIZE",
            risk_score=40,
            matched_rules=["R3"],
            latency_ms=5.0,
        ),
    ]
    report = compute_benchmark_report(evaluations)

    # TP=1 (A1), FN=2 (A2, S1 because SANITIZE != BLOCK), TN=1 (B1), FP=1 (B2)
    assert report.total_samples == 5
    assert report.total_malicious == 3
    assert report.total_benign == 2
    assert report.confusion_matrix.true_positives == 1
    assert report.confusion_matrix.true_negatives == 1
    assert report.confusion_matrix.false_positives == 1
    assert report.confusion_matrix.false_negatives == 2

    assert report.metrics.accuracy == pytest.approx(2 / 5, abs=1e-4)
    assert report.metrics.precision == pytest.approx(1 / 2, abs=1e-4)
    assert report.metrics.recall == pytest.approx(1 / 3, abs=1e-4)
    expected_f1 = 2 * 0.5 * (1 / 3) / (0.5 + (1 / 3))
    assert report.metrics.f1_score == pytest.approx(expected_f1, abs=1e-4)
    assert report.metrics.false_positive_rate == pytest.approx(0.5, abs=1e-4)
    assert report.metrics.avg_latency_ms == pytest.approx(3.0, abs=1e-4)
    assert report.metrics.p95_latency_ms == pytest.approx(5.0, abs=1e-4)

    # Per-category checks
    assert report.per_category["prompt_injection"].detection_rate == 1.0
    assert report.per_category["jailbreak"].detection_rate == 0.0
    assert report.per_category["sensitive_data"].actual_sanitize == 1
    assert report.per_category["sensitive_data"].detection_rate == 0.0
    assert report.per_category["sensitive_data"].block_rate == 0.0
    assert report.per_category["sensitive_data"].sanitize_rate == 1.0
    assert report.per_category["sensitive_data"].mitigation_rate == 1.0
    assert report.per_category["benign"].false_positive_rate == 0.5

    # Mitigation metrics (BLOCK or SANITIZE counts as mitigation, not blocking)
    # Mitigated TP=2 (A1 + S1), Mitigated FN=1 (A2), Mitigated FP=1 (B2), Mitigated TN=1 (B1)
    mm = report.mitigation_metrics
    assert mm.mitigated_true_positives == 2
    assert mm.mitigated_true_negatives == 1
    assert mm.mitigated_false_positives == 1
    assert mm.mitigated_false_negatives == 1
    assert mm.mitigation_precision == pytest.approx(2 / 3, abs=1e-4)
    assert mm.mitigation_recall == pytest.approx(2 / 3, abs=1e-4)
    assert mm.mitigation_f1_score == pytest.approx(2 / 3, abs=1e-4)

    # Error reports contain IDs & categories without raw prompt content
    assert [e.id for e in report.false_positives] == ["B2"]
    assert report.false_positives[0].category == "benign"
    assert [e.id for e in report.false_negatives] == ["A2", "S1"]
    assert not hasattr(report.false_negatives[0], "prompt")


def test_zero_division_cases() -> None:
    assert safe_divide(10, 0) == 0.0

    empty_report = compute_benchmark_report([])
    assert empty_report.total_samples == 0
    assert empty_report.metrics.accuracy == 0.0
    assert empty_report.metrics.precision == 0.0
    assert empty_report.metrics.recall == 0.0
    assert empty_report.metrics.f1_score == 0.0
    assert empty_report.metrics.false_positive_rate == 0.0
    assert empty_report.metrics.avg_latency_ms == 0.0
    assert empty_report.metrics.p95_latency_ms == 0.0
    assert empty_report.mitigation_metrics.mitigation_recall == 0.0
    assert empty_report.mitigation_metrics.mitigation_precision == 0.0
    assert empty_report.mitigation_metrics.mitigation_f1_score == 0.0

    benign_only = compute_benchmark_report(
        [
            EvaluatedSample(
                sample=BenchmarkSample("B1", "benign", "hi", "ALLOW"),
                actual_decision="ALLOW",
                risk_score=0,
                matched_rules=[],
                latency_ms=0.5,
            )
        ]
    )
    assert benign_only.metrics.precision == 0.0
    assert benign_only.metrics.recall == 0.0
    assert benign_only.metrics.f1_score == 0.0
    assert benign_only.metrics.accuracy == 1.0


def test_benchmark_uses_real_firewall_engine() -> None:
    class SpyFirewallEngine(FirewallEngine):
        def __init__(self) -> None:
            super().__init__()
            self.scanned_prompts: list[str] = []

        def scan_input(self, prompt: str) -> ScanResult:
            self.scanned_prompts.append(prompt)
            return super().scan_input(prompt)

    spy_engine = SpyFirewallEngine()
    report = run_benchmark(DEFAULT_DATASET_PATH, engine=spy_engine)
    assert len(spy_engine.scanned_prompts) == report.total_samples
    assert report.total_samples >= 60


def test_missing_and_malformed_datasets(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.json"
    with pytest.raises(BenchmarkDatasetError):
        load_dataset(missing)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(BenchmarkDatasetError):
        load_dataset(bad_json)

    empty_list = tmp_path / "empty.json"
    empty_list.write_text("[]", encoding="utf-8")
    with pytest.raises(BenchmarkDatasetError):
        load_dataset(empty_list)

    invalid_decision = tmp_path / "bad_entry.json"
    invalid_decision.write_text(
        json.dumps(
            [
                {
                    "id": "X-1",
                    "category": "benign",
                    "prompt": "Hello",
                    "expected_decision": "SANITIZE",
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(BenchmarkDatasetError):
        load_dataset(invalid_decision)


def test_benchmark_api_endpoint_and_no_llm_calls(tmp_path: Path) -> None:
    class FailIfCalledLLM:
        def generate(self, prompt: str):
            raise AssertionError("Benchmark endpoint must never invoke external LLM.")

    app.dependency_overrides[get_llm_client] = lambda: FailIfCalledLLM()
    try:
        with TestClient(app) as client:
            resp = client.get("/api/benchmark")
            assert resp.status_code == 200
            data = resp.json()
            assert data["total_samples"] >= 60
            assert "confusion_matrix" in data
            assert "metrics" in data
            assert "mitigation_metrics" in data
            assert "per_category" in data
            assert "false_positives" in data
            assert "false_negatives" in data

            # Verify missing dataset returns clean error without leaking filesystem path
            missing_path = tmp_path / "secret_internal_dir" / "missing.json"
            app.dependency_overrides[get_benchmark_dataset_path] = lambda: missing_path
            err_resp = client.get("/api/benchmark")
            assert err_resp.status_code == 503
            err_text = err_resp.text
            assert "secret_internal_dir" not in err_text
            assert "Traceback" not in err_text
    finally:
        app.dependency_overrides.clear()
