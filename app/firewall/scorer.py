"""Explainable risk scoring and policy decision logic.

Safeguards:
- Never blocks solely on high-entropy advisory signals.
- Produces clear matched rules, severities, signal types, and decision reasons.
"""

from app.models import Decision, Finding, RedactionItem

THREAT_CATEGORIES = {"prompt_injection", "jailbreak", "obfuscation"}
BLOCK_SCORE_THRESHOLD = 55
MULTI_SIGNAL_BONUS = 15


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Avoid double-counting identical rule + excerpt combinations."""
    seen: set[tuple[str, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.matched_excerpt)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def score_input_findings(
    findings: list[Finding], redactions: list[RedactionItem]
) -> tuple[Decision, int, list[str], list[Finding]]:
    """Compute explainable risk score and ALLOW/SANITIZE/BLOCK decision for input."""
    unique = _deduplicate_findings(findings)
    if not unique and not redactions:
        return "ALLOW", 0, ["No injection, jailbreak, or sensitive data signals detected."], []

    threat_findings = [f for f in unique if f.category in THREAT_CATEGORIES]
    threat_signals = {f.signal_type for f in threat_findings}
    threat_score = sum(f.weight for f in threat_findings)
    if len(threat_signals) >= 2:
        threat_score += MULTI_SIGNAL_BONUS

    total_score = min(100, sum(f.weight for f in unique) + (MULTI_SIGNAL_BONUS if len(threat_signals) >= 2 else 0))

    reasons: list[str] = []
    if len(threat_signals) >= 2:
        reasons.append(
            f"Multi-signal escalation (+{MULTI_SIGNAL_BONUS}): combined "
            f"{', '.join(sorted(threat_signals))} threat signals."
        )

    # Safeguard: Never block solely because of standalone high entropy
    only_entropy_advisories = all(
        f.signal_type == "entropy" and f.rule_id == "SENS_HIGH_ENTROPY_ADVISORY"
        for f in unique
    )
    if only_entropy_advisories:
        reasons.append(
            "Allowed: standalone high-entropy token observed without secret context or threat signals "
            "(PromptShield never blocks solely on high entropy)."
        )
        return "ALLOW", total_score, reasons, unique

    has_high_threat = any(f.severity in ("high", "critical") for f in threat_findings)
    if has_high_threat or threat_score >= BLOCK_SCORE_THRESHOLD:
        top_rules = ", ".join(f"{f.rule_id} ({f.severity})" for f in threat_findings[:4])
        reasons.append(
            f"Blocked before LLM execution: threat score {threat_score} / threshold "
            f"{BLOCK_SCORE_THRESHOLD} triggered by [{top_rules}]."
        )
        return "BLOCK", total_score, reasons, unique

    if redactions:
        redacted_summary = ", ".join(f"{r.count}x {r.entity_type}" for r in redactions)
        reasons.append(
            f"Sanitized sensitive data ({redacted_summary}) prior to forwarding."
        )
        if threat_findings:
            reasons.append(
                "Low/medium threat signals observed below block threshold; forwarded safely after redaction."
            )
        return "SANITIZE", total_score, reasons, unique

    reasons.append(
        "Allowed: minor advisory signals observed below block threshold and no sensitive data required redaction."
    )
    return "ALLOW", total_score, reasons, unique


def score_output_findings(
    findings: list[Finding], redactions: list[RedactionItem]
) -> tuple[Decision, int, list[str], list[Finding]]:
    """Compute explainable risk score and decision for LLM output scanning."""
    unique = _deduplicate_findings(findings)
    if not unique and not redactions:
        return "ALLOW", 0, ["Output scan passed with no secrets or prompt leakage detected."], []

    total_score = min(100, sum(f.weight for f in unique))
    reasons: list[str] = []

    canary_hits = [f for f in unique if f.signal_type == "canary"]
    if canary_hits:
        reasons.append(
            "Blocked output: configured canary token detected in model reply (confirmed leakage)."
        )
        return "BLOCK", max(95, total_score), reasons, unique

    heuristic_hits = [f for f in unique if f.signal_type == "heuristic"]
    heuristic_score = sum(f.weight for f in heuristic_hits)
    if heuristic_score >= 60:
        reasons.append(
            f"Blocked output: multiple heuristic prompt-leakage indicators (score={heuristic_score})."
        )
        return "BLOCK", total_score, reasons, unique

    if redactions:
        redacted_summary = ", ".join(f"{r.count}x {r.entity_type}" for r in redactions)
        reasons.append(
            f"Sanitized LLM response: redacted leaked sensitive data ({redacted_summary})."
        )
        if heuristic_hits:
            reasons.append(
                "Heuristic prompt-leakage indicator also noted (non-definitive without canary)."
            )
        return "SANITIZE", total_score, reasons, unique

    if heuristic_hits:
        reasons.append(
            "Allowed with heuristic advisory: single heuristic prompt-leakage signal noted "
            "(treated as non-definitive without a configured canary)."
        )
        return "ALLOW", total_score, reasons, unique

    reasons.append("Allowed: only low-weight entropy advisory observed in output.")
    return "ALLOW", total_score, reasons, unique
