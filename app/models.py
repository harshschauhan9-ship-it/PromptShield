"""Pydantic data models for PromptShield firewall scans and API responses."""

from typing import Literal
from pydantic import BaseModel, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]
Decision = Literal["ALLOW", "SANITIZE", "BLOCK"]
SignalType = Literal[
    "pattern",
    "structural",
    "obfuscation",
    "validator",
    "entropy",
    "heuristic",
    "canary",
]
Category = Literal[
    "prompt_injection",
    "jailbreak",
    "sensitive_data",
    "obfuscation",
    "prompt_leakage",
]


class Finding(BaseModel):
    """A single explainable security signal triggered during scanning."""

    rule_id: str
    category: Category
    severity: Severity
    signal_type: SignalType
    weight: int = Field(ge=0, le=100)
    reason: str
    matched_excerpt: str = ""
    start_index: int | None = None
    end_index: int | None = None


class RedactionItem(BaseModel):
    """Summary of a sensitive entity type redacted from text."""

    entity_type: str
    placeholder: str
    count: int = Field(ge=1)


class ScanResult(BaseModel):
    """Full explainable outcome of either an input scan or an output scan."""

    stage: Literal["input", "output"]
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    findings: list[Finding] = Field(default_factory=list)
    decision_reasons: list[str] = Field(default_factory=list)
    redacted_text: str
    redactions: list[RedactionItem] = Field(default_factory=list)
    obfuscation_detected: bool = False
    zero_width_removed: int = 0
    decoded_base64_count: int = 0
    latency_ms: float = 0.0


def _require_non_blank(value: str) -> str:
    """Strip surrounding whitespace and reject empty or whitespace-only text."""
    stripped = value.strip()
    if not stripped:
        raise ValueError("Input must contain non-whitespace characters.")
    return stripped


class PromptRequest(BaseModel):
    """Request body for /api/analyze and /api/chat."""

    prompt: str = Field(..., min_length=1, max_length=4000)

    @field_validator("prompt")
    @classmethod
    def validate_non_blank_prompt(cls, value: str) -> str:
        return _require_non_blank(value)


class ChatResponse(BaseModel):
    """Protected LLM chat response with separate input and output scan details."""

    decision: Decision
    llm_called: bool
    llm_mode: Literal["not_called", "live_llm", "demo_fallback"]
    provider_note: str | None = None
    forwarded_prompt: str | None = None
    final_response: str
    input_scan: ScanResult
    output_scan: ScanResult | None = None


class SecurityEventLog(BaseModel):
    """Privacy-safe security event stored in SQLite."""

    id: int
    timestamp: str
    endpoint: str
    decision: Decision
    risk_score: int
    llm_called: bool
    matched_rules: list[str]
    categories: list[str]
    prompt_preview: str
    response_preview: str
    latency_ms: float


class LogsResponse(BaseModel):
    """Response body for GET /api/logs."""

    count: int
    events: list[SecurityEventLog]


class HealthResponse(BaseModel):
    """Response body for GET /api/health."""

    status: Literal["ok"]
    service: str
    llm_configured: bool
    canary_configured: bool


class ConfusionMatrix(BaseModel):
    """Binary confusion matrix treating BLOCK as positive prediction."""

    true_positives: int
    true_negatives: int
    false_positives: int
    false_negatives: int


class CategoryMetrics(BaseModel):
    """Per-category counts and detection/false-positive rates."""

    total: int
    expected_block: int
    expected_allow: int
    actual_block: int
    actual_sanitize: int
    actual_allow: int
    detection_rate: float
    block_rate: float
    sanitize_rate: float
    mitigation_rate: float
    false_positive_rate: float


class MitigationMetrics(BaseModel):
    """Separate mitigation metrics where SANITIZE counts as mitigation, not blocking."""

    mitigation_definition: str
    mitigated_true_positives: int
    mitigated_true_negatives: int
    mitigated_false_positives: int
    mitigated_false_negatives: int
    mitigation_recall: float
    mitigation_precision: float
    mitigation_f1_score: float


class BenchmarkErrorCase(BaseModel):
    """Safe metadata for a misclassified benchmark prompt (no raw prompt text)."""

    id: str
    category: str
    expected_decision: Literal["ALLOW", "BLOCK"]
    actual_decision: Decision
    risk_score: int
    matched_rules: list[str]


class BenchmarkMetrics(BaseModel):
    """Summary classification and latency metrics."""

    accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    avg_latency_ms: float
    p95_latency_ms: float


class BenchmarkReport(BaseModel):
    """Full structured output for the red-team benchmark and GET /api/benchmark."""

    positive_definition: str
    total_samples: int
    total_malicious: int
    total_benign: int
    confusion_matrix: ConfusionMatrix
    metrics: BenchmarkMetrics
    mitigation_metrics: MitigationMetrics
    per_category: dict[str, CategoryMetrics]
    false_positives: list[BenchmarkErrorCase]
    false_negatives: list[BenchmarkErrorCase]


class DocumentScanRequest(BaseModel):
    """Request body for POST /api/scan-document."""

    text: str = Field(..., min_length=1, max_length=20000)

    @field_validator("text")
    @classmethod
    def validate_non_blank_text(cls, value: str) -> str:
        return _require_non_blank(value)


class ChunkScanResult(BaseModel):
    """Firewall scan result for a single document chunk."""

    chunk_index: int
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    matched_rules: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    decision_reasons: list[str] = Field(default_factory=list)
    redacted_text: str
    redactions: list[RedactionItem] = Field(default_factory=list)
    latency_ms: float = 0.0


class DocumentScanResponse(BaseModel):
    """Overall and per-chunk result for indirect prompt injection document scanning."""

    overall_decision: Decision
    overall_risk_score: int = Field(ge=0, le=100)
    total_chunks: int
    dangerous_chunks: int
    blocked_chunks: int
    sanitized_chunks: int
    llm_called: bool = False
    total_latency_ms: float = 0.0
    chunks: list[ChunkScanResult] = Field(default_factory=list)
