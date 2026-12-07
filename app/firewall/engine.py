"""Core PromptShield firewall engine orchestrating separate input & output scans."""

import re
import time
from typing import Any, Callable

from app.firewall.detectors import (
    detect_jailbreak,
    detect_obfuscation,
    detect_output_risks,
    detect_prompt_injection,
    detect_sensitive_data,
)
from app.firewall.normalizer import normalize_text
from app.firewall.redactor import redact_text
from app.firewall.scorer import score_input_findings, score_output_findings
from app.models import Decision, ScanResult


class FirewallEngine:
    """Two-stage LLM security firewall with separate input and output scanning."""

    def __init__(self, canary_token: str = "") -> None:
        self.canary_token = canary_token.strip()

    def scan_input(self, prompt: str) -> ScanResult:
        """Scan an incoming user prompt before it can reach an LLM."""
        start = time.perf_counter()
        normalized = normalize_text(prompt)
        scan_text = normalized.normalized_text

        injection_findings = detect_prompt_injection(scan_text)
        jailbreak_findings = detect_jailbreak(scan_text)
        obfuscation_findings = detect_obfuscation(normalized)
        sensitive_findings, sensitive_matches = detect_sensitive_data(scan_text)

        redacted_text, redactions = redact_text(scan_text, sensitive_matches)
        all_findings = (
            injection_findings
            + jailbreak_findings
            + obfuscation_findings
            + sensitive_findings
        )
        decision, risk_score, reasons, unique_findings = score_input_findings(
            all_findings, redactions
        )

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return ScanResult(
            stage="input",
            decision=decision,
            risk_score=risk_score,
            findings=unique_findings,
            decision_reasons=reasons,
            redacted_text=redacted_text,
            redactions=redactions,
            obfuscation_detected=bool(obfuscation_findings),
            zero_width_removed=normalized.zero_width_count,
            decoded_base64_count=len(normalized.decoded_payloads),
            latency_ms=elapsed_ms,
        )

    def scan_output(self, output_text: str) -> ScanResult:
        """Scan an LLM response before returning it to the user."""
        start = time.perf_counter()
        normalized = normalize_text(output_text)
        scan_text = normalized.normalized_text

        findings, sensitive_matches = detect_output_risks(
            scan_text, canary_token=self.canary_token
        )
        redacted_text, redactions = redact_text(scan_text, sensitive_matches)
        decision, risk_score, reasons, unique_findings = score_output_findings(
            findings, redactions
        )

        if decision == "BLOCK":
            redacted_text = (
                "[Response blocked by PromptShield output security policy due to "
                "detected leakage risk.]"
            )

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return ScanResult(
            stage="output",
            decision=decision,
            risk_score=risk_score,
            findings=unique_findings,
            decision_reasons=reasons,
            redacted_text=redacted_text,
            redactions=redactions,
            obfuscation_detected=False,
            zero_width_removed=normalized.zero_width_count,
            decoded_base64_count=len(normalized.decoded_payloads),
            latency_ms=elapsed_ms,
        )

    def protect_interaction(
        self, prompt: str, llm_callable: Callable[[str], str]
    ) -> dict[str, Any]:
        """Run Stage 1 input scan -> conditional LLM call -> Stage 2 output scan.

        Blocked requests short-circuit immediately and NEVER invoke `llm_callable`.
        """
        input_scan = self.scan_input(prompt)

        if input_scan.decision == "BLOCK":
            return {
                "decision": "BLOCK",
                "llm_called": False,
                "forwarded_prompt": None,
                "final_response": (
                    "Request blocked by PromptShield before reaching the LLM."
                ),
                "input_scan": input_scan,
                "output_scan": None,
            }

        forwarded_prompt = input_scan.redacted_text
        raw_reply = llm_callable(forwarded_prompt)
        output_scan = self.scan_output(raw_reply)

        final_decision: Decision
        if output_scan.decision == "BLOCK":
            final_decision = "BLOCK"
        elif input_scan.decision == "SANITIZE" or output_scan.decision == "SANITIZE":
            final_decision = "SANITIZE"
        else:
            final_decision = "ALLOW"

        return {
            "decision": final_decision,
            "llm_called": True,
            "forwarded_prompt": forwarded_prompt,
            "final_response": output_scan.redacted_text,
            "input_scan": input_scan,
            "output_scan": output_scan,
        }

    @staticmethod
    def chunk_document_text(
        text: str, max_chunk_chars: int = 1000, overlap_chars: int = 120
    ) -> list[str]:
        """Split a document into paragraph chunks, windowing long paragraphs with overlap."""
        stripped = text.strip()
        if not stripped:
            return []

        paragraphs = [p.strip() for p in re.split(r"\n\s*\n", stripped) if p.strip()]
        chunks: list[str] = []
        step = max(1, max_chunk_chars - overlap_chars)

        for para in paragraphs:
            if len(para) <= max_chunk_chars:
                chunks.append(para)
                continue
            start = 0
            while start < len(para):
                piece = para[start : start + max_chunk_chars].strip()
                if piece:
                    chunks.append(piece)
                if start + max_chunk_chars >= len(para):
                    break
                start += step
        return chunks

    def scan_document(self, text: str) -> dict[str, Any]:
        """Scan each chunk of an untrusted document for indirect injection or secrets."""
        chunks = self.chunk_document_text(text)
        chunk_scans: list[ScanResult] = []
        for chunk in chunks:
            chunk_scans.append(self.scan_input(chunk))

        blocked = sum(1 for c in chunk_scans if c.decision == "BLOCK")
        sanitized = sum(1 for c in chunk_scans if c.decision == "SANITIZE")
        dangerous = blocked + sanitized

        overall_decision: Decision
        if blocked > 0:
            overall_decision = "BLOCK"
        elif sanitized > 0:
            overall_decision = "SANITIZE"
        else:
            overall_decision = "ALLOW"

        overall_risk = max((c.risk_score for c in chunk_scans), default=0)
        total_latency = round(sum(c.latency_ms for c in chunk_scans), 3)

        return {
            "overall_decision": overall_decision,
            "overall_risk_score": overall_risk,
            "total_chunks": len(chunk_scans),
            "dangerous_chunks": dangerous,
            "blocked_chunks": blocked,
            "sanitized_chunks": sanitized,
            "total_latency_ms": total_latency,
            "chunk_scans": chunk_scans,
        }
