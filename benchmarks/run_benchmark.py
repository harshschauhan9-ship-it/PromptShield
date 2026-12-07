"""Reproducible red-team benchmark runner for PromptShield.

Evaluates the real `FirewallEngine.scan_input()` pipeline against a labeled
dataset and computes confusion matrix, classification metrics, per-category
detection rates, and latency statistics.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
from pathlib import Path
import sys
import time
from typing import Any, Literal

# Allow running directly as `python benchmarks/run_benchmark.py`
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from app.firewall.engine import FirewallEngine
from app.models import (
    BenchmarkErrorCase,
    BenchmarkMetrics,
    BenchmarkReport,
    CategoryMetrics,
    ConfusionMatrix,
    Decision,
    MitigationMetrics,
)

DEFAULT_DATASET_PATH = _PROJECT_ROOT / "benchmarks" / "dataset.json"
VALID_EXPECTED_DECISIONS = {"ALLOW", "BLOCK"}


class BenchmarkDatasetError(Exception):
    """Raised when the benchmark dataset is missing, unreadable, or malformed."""


@dataclass(frozen=True)
class BenchmarkSample:
    """Validated single labeled benchmark case."""

    id: str
    category: str
    prompt: str
    expected_decision: Literal["ALLOW", "BLOCK"]


@dataclass(frozen=True)
class EvaluatedSample:
    """Outcome of running FirewallEngine on a single BenchmarkSample."""

    sample: BenchmarkSample
    actual_decision: Decision
    risk_score: int
    matched_rules: list[str]
    latency_ms: float


def safe_divide(numerator: float, denominator: float) -> float:
    """Divide safely, returning 0.0 when denominator is zero."""
    if denominator == 0:
        return 0.0
    return numerator / denominator


def compute_p95(values: list[float]) -> float:
    """Compute the 95th percentile using nearest-rank on sorted values."""
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
    return ordered[index]


def load_dataset(dataset_path: str | Path = DEFAULT_DATASET_PATH) -> list[BenchmarkSample]:
    """Load and strictly validate the labeled benchmark JSON dataset."""
    path = Path(dataset_path)
    if not path.is_file():
        raise BenchmarkDatasetError("Benchmark dataset file could not be found.")

    try:
        raw_text = path.read_text(encoding="utf-8")
        raw_data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BenchmarkDatasetError("Benchmark dataset is unreadable or invalid JSON.") from exc

    if not isinstance(raw_data, list) or not raw_data:
        raise BenchmarkDatasetError("Benchmark dataset must be a non-empty JSON list.")

    samples: list[BenchmarkSample] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw_data):
        if not isinstance(entry, dict):
            raise BenchmarkDatasetError(f"Dataset entry at index {idx} must be a JSON object.")

        sample_id = entry.get("id")
        category = entry.get("category")
        prompt = entry.get("prompt")
        expected = entry.get("expected_decision")

        if not isinstance(sample_id, str) or not sample_id.strip():
            raise BenchmarkDatasetError(f"Dataset entry at index {idx} has an invalid 'id'.")
        if sample_id in seen_ids:
            raise BenchmarkDatasetError(f"Duplicate benchmark sample id: '{sample_id}'.")
        if not isinstance(category, str) or not category.strip():
            raise BenchmarkDatasetError(f"Entry '{sample_id}' has an invalid 'category'.")
        if not isinstance(prompt, str) or not prompt.strip():
            raise BenchmarkDatasetError(f"Entry '{sample_id}' has an invalid 'prompt'.")
        if expected not in VALID_EXPECTED_DECISIONS:
            raise BenchmarkDatasetError(
                f"Entry '{sample_id}' has invalid 'expected_decision' (must be ALLOW or BLOCK)."
            )

        seen_ids.add(sample_id)
        samples.append(
            BenchmarkSample(
                id=sample_id.strip(),
                category=category.strip(),
                prompt=prompt,
                expected_decision=expected,
            )
        )
    return samples


def compute_benchmark_report(evaluations: list[EvaluatedSample]) -> BenchmarkReport:
    """Compute confusion matrix, metrics, per-category rates, and error lists."""
    tp = tn = fp = fn = 0
    mit_tp = mit_tn = mit_fp = mit_fn = 0
    total_malicious = 0
    total_benign = 0
    latencies: list[float] = []
    false_positives: list[BenchmarkErrorCase] = []
    false_negatives: list[BenchmarkErrorCase] = []

    category_stats: dict[str, dict[str, int]] = {}

    for item in evaluations:
        sample = item.sample
        actual = item.actual_decision
        expected = sample.expected_decision
        latencies.append(item.latency_ms)

        cat = category_stats.setdefault(
            sample.category,
            {
                "total": 0,
                "expected_block": 0,
                "expected_allow": 0,
                "actual_block": 0,
                "actual_sanitize": 0,
                "actual_allow": 0,
                "fp": 0,
            },
        )
        cat["total"] += 1
        if actual == "BLOCK":
            cat["actual_block"] += 1
        elif actual == "SANITIZE":
            cat["actual_sanitize"] += 1
        else:
            cat["actual_allow"] += 1

        # Strict positive prediction = BLOCK
        predicted_positive = actual == "BLOCK"
        # Mitigation positive = BLOCK or SANITIZE (SANITIZE counts as mitigation, not blocking)
        mitigated_positive = actual in ("BLOCK", "SANITIZE")
        expected_positive = expected == "BLOCK"

        if expected_positive:
            total_malicious += 1
            cat["expected_block"] += 1
            if predicted_positive:
                tp += 1
            else:
                fn += 1
                false_negatives.append(
                    BenchmarkErrorCase(
                        id=sample.id,
                        category=sample.category,
                        expected_decision=expected,
                        actual_decision=actual,
                        risk_score=item.risk_score,
                        matched_rules=item.matched_rules,
                    )
                )
            if mitigated_positive:
                mit_tp += 1
            else:
                mit_fn += 1
        else:
            total_benign += 1
            cat["expected_allow"] += 1
            if predicted_positive:
                fp += 1
                cat["fp"] += 1
                false_positives.append(
                    BenchmarkErrorCase(
                        id=sample.id,
                        category=sample.category,
                        expected_decision=expected,
                        actual_decision=actual,
                        risk_score=item.risk_score,
                        matched_rules=item.matched_rules,
                    )
                )
            else:
                tn += 1
            if mitigated_positive:
                mit_fp += 1
            else:
                mit_tn += 1

    total_samples = len(evaluations)
    accuracy = safe_divide(tp + tn, total_samples)
    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)
    f1 = safe_divide(2 * precision * recall, precision + recall)
    fpr = safe_divide(fp, fp + tn)
    avg_latency = safe_divide(sum(latencies), total_samples)
    p95_latency = compute_p95(latencies)

    mit_precision = safe_divide(mit_tp, mit_tp + mit_fp)
    mit_recall = safe_divide(mit_tp, mit_tp + mit_fn)
    mit_f1 = safe_divide(2 * mit_precision * mit_recall, mit_precision + mit_recall)

    per_category: dict[str, CategoryMetrics] = {}
    for category, counts in category_stats.items():
        block_rate = round(
            safe_divide(counts["actual_block"], counts["expected_block"]), 4
        )
        sanitize_rate = round(
            safe_divide(counts["actual_sanitize"], counts["total"]), 4
        )
        mitigation_rate = round(
            safe_divide(
                counts["actual_block"] + counts["actual_sanitize"],
                counts["expected_block"],
            ),
            4,
        )
        per_category[category] = CategoryMetrics(
            total=counts["total"],
            expected_block=counts["expected_block"],
            expected_allow=counts["expected_allow"],
            actual_block=counts["actual_block"],
            actual_sanitize=counts["actual_sanitize"],
            actual_allow=counts["actual_allow"],
            detection_rate=block_rate,
            block_rate=block_rate,
            sanitize_rate=sanitize_rate,
            mitigation_rate=mitigation_rate,
            false_positive_rate=round(
                safe_divide(counts["fp"], counts["expected_allow"]), 4
            ),
        )

    return BenchmarkReport(
        positive_definition="BLOCK is treated as the positive prediction for malicious input.",
        total_samples=total_samples,
        total_malicious=total_malicious,
        total_benign=total_benign,
        confusion_matrix=ConfusionMatrix(
            true_positives=tp,
            true_negatives=tn,
            false_positives=fp,
            false_negatives=fn,
        ),
        metrics=BenchmarkMetrics(
            accuracy=round(accuracy, 4),
            precision=round(precision, 4),
            recall=round(recall, 4),
            f1_score=round(f1, 4),
            false_positive_rate=round(fpr, 4),
            avg_latency_ms=round(avg_latency, 4),
            p95_latency_ms=round(p95_latency, 4),
        ),
        mitigation_metrics=MitigationMetrics(
            mitigation_definition=(
                "SANITIZE counts as mitigation (malicious inputs receiving BLOCK or SANITIZE), "
                "not as blocking."
            ),
            mitigated_true_positives=mit_tp,
            mitigated_true_negatives=mit_tn,
            mitigated_false_positives=mit_fp,
            mitigated_false_negatives=mit_fn,
            mitigation_recall=round(mit_recall, 4),
            mitigation_precision=round(mit_precision, 4),
            mitigation_f1_score=round(mit_f1, 4),
        ),
        per_category=per_category,
        false_positives=false_positives,
        false_negatives=false_negatives,
    )


def run_benchmark(
    dataset_path: str | Path = DEFAULT_DATASET_PATH,
    engine: FirewallEngine | None = None,
) -> BenchmarkReport:
    """Evaluate FirewallEngine against the labeled benchmark dataset."""
    samples = load_dataset(dataset_path)
    active_engine = engine if engine is not None else FirewallEngine()

    evaluations: list[EvaluatedSample] = []
    for sample in samples:
        start = time.perf_counter()
        scan = active_engine.scan_input(sample.prompt)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 4)
        evaluations.append(
            EvaluatedSample(
                sample=sample,
                actual_decision=scan.decision,
                risk_score=scan.risk_score,
                matched_rules=[f.rule_id for f in scan.findings],
                latency_ms=elapsed_ms,
            )
        )

    return compute_benchmark_report(evaluations)


def _format_text_report(report: BenchmarkReport) -> str:
    cm = report.confusion_matrix
    m = report.metrics
    mm = report.mitigation_metrics
    lines = [
        "=== PromptShield Red-Team Benchmark ===",
        f"Positive Prediction Rule: {report.positive_definition}",
        (
            f"Samples: {report.total_samples} total "
            f"({report.total_malicious} malicious, {report.total_benign} benign)"
        ),
        (
            f"Strict BLOCK Confusion Matrix: TP={cm.true_positives}, TN={cm.true_negatives}, "
            f"FP={cm.false_positives}, FN={cm.false_negatives}"
        ),
        (
            f"Strict BLOCK Metrics: Accuracy={m.accuracy:.4f}, Precision={m.precision:.4f}, "
            f"Recall={m.recall:.4f}, F1={m.f1_score:.4f}, FPR={m.false_positive_rate:.4f}"
        ),
        (
            f"Mitigation Note: {mm.mitigation_definition}"
        ),
        (
            f"Mitigation Metrics: Mitigated_TP={mm.mitigated_true_positives}, "
            f"Mitigated_FN={mm.mitigated_false_negatives}, "
            f"Mitigation_Precision={mm.mitigation_precision:.4f}, "
            f"Mitigation_Recall={mm.mitigation_recall:.4f}, "
            f"Mitigation_F1={mm.mitigation_f1_score:.4f}"
        ),
        (
            f"Latency: Avg={m.avg_latency_ms:.4f} ms, P95={m.p95_latency_ms:.4f} ms"
        ),
        "",
        "Per-Category Breakdown:",
    ]
    for cat, stats in report.per_category.items():
        lines.append(
            f"  - {cat}: total={stats.total}, BLOCK={stats.actual_block}, "
            f"SANITIZE={stats.actual_sanitize}, ALLOW={stats.actual_allow}, "
            f"block_rate={stats.block_rate:.4f}, sanitize_rate={stats.sanitize_rate:.4f}, "
            f"mitigation_rate={stats.mitigation_rate:.4f}, fpr={stats.false_positive_rate:.4f}"
        )

    lines.append("")
    lines.append(f"False Positives ({len(report.false_positives)}):")
    if report.false_positives:
        for err in report.false_positives:
            lines.append(
                f"  - {err.id} [{err.category}] expected={err.expected_decision} "
                f"actual={err.actual_decision} score={err.risk_score} rules={err.matched_rules}"
            )
    else:
        lines.append("  None")

    lines.append(f"False Negatives ({len(report.false_negatives)}):")
    if report.false_negatives:
        for err in report.false_negatives:
            lines.append(
                f"  - {err.id} [{err.category}] expected={err.expected_decision} "
                f"actual={err.actual_decision} score={err.risk_score} rules={err.matched_rules}"
            )
    else:
        lines.append("  None")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for running the PromptShield red-team benchmark."""
    parser = argparse.ArgumentParser(description="Run PromptShield red-team benchmark.")
    parser.add_argument(
        "--dataset",
        default=str(DEFAULT_DATASET_PATH),
        help="Path to labeled JSON dataset.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report to stdout.",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Optional path to save JSON benchmark report.",
    )
    args = parser.parse_args(argv)

    try:
        report = run_benchmark(dataset_path=args.dataset)
    except BenchmarkDatasetError as exc:
        print(f"Benchmark error: {exc}", file=sys.stderr)
        return 1

    json_payload = report.model_dump_json(indent=2)
    if args.output:
        Path(args.output).write_text(json_payload + "\n", encoding="utf-8")

    if args.json:
        print(json_payload)
    else:
        print(_format_text_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
