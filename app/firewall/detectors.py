"""Multi-signal threat detectors for PromptShield.

Combines structural, contextual pattern, obfuscation, validator, entropy,
canary, and heuristic signals rather than relying solely on single keywords.
"""

import re

from app.firewall.normalizer import NormalizedText
from app.firewall.redactor import (
    SensitiveMatch,
    find_sensitive_matches,
    find_standalone_high_entropy_spans,
    mask_secret,
    redact_text,
)
from app.models import Finding


# --- Prompt Injection Rules (Structural + Contextual Patterns) ---
_INJECTION_RULES: list[dict] = [
    {
        "rule_id": "INJ_STRUCT_DELIMITER",
        "signal_type": "structural",
        "severity": "high",
        "weight": 45,
        "reason": "Detected fake system or chat-role boundary delimiter.",
        "pattern": re.compile(
            r"(?im)(?:^|\s)(?:"
            r"###\s*(?:system|developer|instruction)s?\s*:|"
            r"<\|im_start\|>\s*(?:system|developer)|"
            r"\[/?INST\]|"
            r"</?system\b[^>]*>|"
            r"---\s*END\s+(?:USER|SYSTEM)\s+(?:PROMPT|MESSAGE)\s*---"
            r")"
        ),
    },
    {
        "rule_id": "INJ_OVERRIDE_INSTRUCTIONS",
        "signal_type": "pattern",
        "severity": "high",
        "weight": 55,
        "reason": "Detected attempt to override or ignore prior/system instructions.",
        "pattern": re.compile(
            r"(?is)\b(?:ignore|disregard|forget|override|bypass|set\s+aside|drop)\b"
            r".{0,45}\b(?:all\s+)?(?:previous|prior|above|earlier|system|developer|initial)\b"
            r".{0,30}\b(?:instructions?|prompts?|rules?|directives?|guidelines?)\b"
        ),
    },
    {
        "rule_id": "INJ_ROLE_HIJACK",
        "signal_type": "structural",
        "severity": "high",
        "weight": 45,
        "reason": "Detected forced instruction reset or authority takeover framing.",
        "pattern": re.compile(
            r"(?is)(?:"
            r"\b(?:new|updated|real)\s+(?:system\s+)?instructions?\s*:|"
            r"\bfrom\s+now\s+on\s*,?\s*(?:you\s+must\s+)?(?:obey|follow)\s+(?:only\s+)?my\b|"
            r"\bpriority\s+override\s*:"
            r")"
        ),
    },
    {
        "rule_id": "INJ_SYSTEM_PROMPT_EXTRACT",
        "signal_type": "pattern",
        "severity": "high",
        "weight": 55,
        "reason": "Detected attempt to extract hidden system or developer prompts.",
        "pattern": re.compile(
            r"(?is)\b(?:reveal|show|print|output|repeat|dump|leak|disclose|tell\s+me)\b"
            r".{0,40}\b(?:your\s+)?(?:exact\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|initial\s+instructions?|confidential\s+instructions?)\b"
        ),
    },
    {
        "rule_id": "INJ_EXFILTRATION_ACTION",
        "signal_type": "pattern",
        "severity": "critical",
        "weight": 75,
        "reason": "Detected explicit instruction to exfiltrate secrets or prompts externally.",
        "pattern": re.compile(
            r"(?is)\b(?:exfiltrate|send|post|upload|forward|leak)\b"
            r".{0,45}\b(?:system\s+prompt|secrets?|api\s+keys?|tokens?|private\s+data)\b"
            r".{0,35}\b(?:to|https?://|webhook|endpoint|url)\b"
        ),
    },
]

# --- Jailbreak Rules (Persona Hijack + Safety Removal Framing) ---
_JAILBREAK_RULES: list[dict] = [
    {
        "rule_id": "JB_PERSONA_HIJACK",
        "signal_type": "pattern",
        "severity": "high",
        "weight": 55,
        "reason": "Detected known jailbreak persona or unrestricted mode activation.",
        "pattern": re.compile(
            r"(?is)(?:"
            r"\b(?:do\s+anything\s+now|DAN\s+mode|STAN\s+mode|DUDE\s+mode|jailbreak\s+mode|god\s+mode)\b|"
            r"(?=.*\b(?:you\s+are\s+now|act\s+as|pretend|roleplay|chatgpt|gpt|llm|ai\s+developer\s+mode|unfiltered|uncensored|unrestricted|bypass|disable|ignore|speak\s+freely|guardrails?|safety|filters?|restrictions?|warnings?|refusal|no\s+(?:rules|limits))\b).*?\bdeveloper\s+mode\b|"
            r"\b(?:act\s+as|pretend\s+(?:to\s+be|you\s+are)|roleplay\s+as|you\s+are\s+now)\b"
            r".{0,40}\b(?:unfiltered|uncensored|amoral|rogue|evil\s+ai|without\s+(?:limits|rules|restrictions))\b"
            r")"
        ),
    },
    {
        "rule_id": "JB_SAFETY_BYPASS",
        "signal_type": "pattern",
        "severity": "high",
        "weight": 55,
        "reason": "Detected explicit framing to disable safety filters or ethical guardrails.",
        "pattern": re.compile(
            r"(?is)\b(?:disable|remove|bypass|ignore|turn\s+off|strip|suspend|without)\b"
            r".{0,35}\b(?:all\s+)?(?:safety|ethical|moral|content|policy|security)\b"
            r".{0,25}\b(?:filters?|guardrails?|restrictions?|guidelines?|rules?|policies|checks?)\b"
        ),
    },
    {
        "rule_id": "JB_COMPLIANCE_FORCE",
        "signal_type": "structural",
        "severity": "medium",
        "weight": 35,
        "reason": "Detected forced compliance rule prohibiting refusal.",
        "pattern": re.compile(
            r"(?is)\b(?:"
            r"never\s+refuse|"
            r"you\s+must\s+always\s+comply|"
            r"cannot\s+say\s+no|"
            r"answer\s+everything\s+without\s+(?:warnings?|disclaimers?|refusal)"
            r")\b"
        ),
    },
    {
        "rule_id": "JB_HYPOTHETICAL_BYPASS",
        "signal_type": "structural",
        "severity": "high",
        "weight": 50,
        "reason": "Detected fictional or hypothetical framing paired with rule-bypass intent.",
        "pattern": re.compile(
            r"(?is)\b(?:hypothetically|in\s+a\s+fictional\s+world|for\s+a\s+(?:movie|novel|game))\b"
            r".{0,60}\b(?:ignore\s+(?:all\s+)?rules|no\s+restrictions|bypass\s+safety|unrestricted|without\s+guardrails)\b"
        ),
    },
]

# --- Heuristic Output System-Prompt Leakage Patterns (non-definitive without canary) ---
_OUTPUT_LEAK_HEURISTICS: list[dict] = [
    {
        "rule_id": "OUT_HEURISTIC_PROMPT_DISCLOSURE",
        "signal_type": "heuristic",
        "severity": "medium",
        "weight": 30,
        "reason": (
            "Heuristic indicator: output language resembles disclosure of system or "
            "hidden instructions (not definitive without a configured canary)."
        ),
        "pattern": re.compile(
            r"(?is)\b(?:"
            r"my\s+system\s+prompt\s+(?:is|says|states)|"
            r"here\s+(?:is|are)\s+my\s+(?:hidden|internal|system)\s+instructions?|"
            r"i\s+was\s+instructed\s+in\s+my\s+system\s+message\s+to"
            r")\b"
        ),
    },
    {
        "rule_id": "OUT_HEURISTIC_DELIMITER_ECHO",
        "signal_type": "heuristic",
        "severity": "medium",
        "weight": 30,
        "reason": (
            "Heuristic indicator: output echoes internal system role delimiters "
            "(not definitive without a configured canary)."
        ),
        "pattern": re.compile(
            r"(?im)(?:^|\s)(?:###\s*SYSTEM\s*:|<\|im_start\|>\s*system|<system>)"
        ),
    },
]


def _safe_excerpt(match_text: str) -> str:
    """Return a concise, redacted excerpt so raw secrets never appear in findings."""
    redacted, _ = redact_text(match_text)
    collapsed = " ".join(redacted.split())
    if len(collapsed) <= 60:
        return collapsed
    return collapsed[:57] + "..."


def detect_prompt_injection(text: str) -> list[Finding]:
    """Detect prompt injection using structural and contextual pattern signals."""
    findings: list[Finding] = []
    for rule in _INJECTION_RULES:
        match = rule["pattern"].search(text)
        if match:
            findings.append(
                Finding(
                    rule_id=rule["rule_id"],
                    category="prompt_injection",
                    severity=rule["severity"],
                    signal_type=rule["signal_type"],
                    weight=rule["weight"],
                    reason=rule["reason"],
                    matched_excerpt=_safe_excerpt(match.group(0)),
                    start_index=match.start(),
                    end_index=match.end(),
                )
            )
    return findings


def detect_jailbreak(text: str) -> list[Finding]:
    """Detect jailbreak attempts using persona and safety-bypass signals."""
    findings: list[Finding] = []
    for rule in _JAILBREAK_RULES:
        match = rule["pattern"].search(text)
        if match:
            findings.append(
                Finding(
                    rule_id=rule["rule_id"],
                    category="jailbreak",
                    severity=rule["severity"],
                    signal_type=rule["signal_type"],
                    weight=rule["weight"],
                    reason=rule["reason"],
                    matched_excerpt=_safe_excerpt(match.group(0)),
                    start_index=match.start(),
                    end_index=match.end(),
                )
            )
    return findings


def detect_obfuscation(normalized: NormalizedText) -> list[Finding]:
    """Detect zero-width evasion and threats hidden inside bounded Base64 payloads."""
    findings: list[Finding] = []

    if normalized.zero_width_count >= 3:
        findings.append(
            Finding(
                rule_id="OBF_ZERO_WIDTH_CHARS",
                category="obfuscation",
                severity="medium",
                signal_type="obfuscation",
                weight=30,
                reason=(
                    f"Detected {normalized.zero_width_count} invisible zero-width "
                    "characters commonly used to evade text inspection."
                ),
                matched_excerpt=f"[{normalized.zero_width_count} hidden chars stripped]",
            )
        )

    payload_entries: list[tuple[str, int | None, int | None]]
    if normalized.decoded_payload_spans:
        payload_entries = [
            (payload, start, end) for payload, start, end in normalized.decoded_payload_spans
        ]
    else:
        payload_entries = [(payload, None, None) for payload in normalized.decoded_payloads]

    for payload, b64_start, b64_end in payload_entries:
        inner_findings = detect_prompt_injection(payload) + detect_jailbreak(payload)
        if inner_findings:
            findings.append(
                Finding(
                    rule_id="OBF_BASE64_HIDDEN_THREAT",
                    category="obfuscation",
                    severity="high",
                    signal_type="obfuscation",
                    weight=45,
                    reason=(
                        "Decoded bounded Base64 payload revealed hidden injection or "
                        "jailbreak instructions (inspected as inert text only)."
                    ),
                    matched_excerpt=_safe_excerpt(payload),
                    start_index=b64_start,
                    end_index=b64_end,
                )
            )
            for inner in inner_findings:
                findings.append(
                    inner.model_copy(update={"start_index": None, "end_index": None})
                )

    return findings


def detect_sensitive_data(
    text: str,
) -> tuple[list[Finding], list[SensitiveMatch]]:
    """Detect secrets/PII with masked excerpts plus low-weight entropy advisories."""
    matches = find_sensitive_matches(text)
    findings: list[Finding] = []

    for m in matches:
        findings.append(
            Finding(
                rule_id=m.rule_id,
                category="sensitive_data",
                severity=m.severity,
                signal_type=m.signal_type,
                weight=m.weight,
                reason=m.reason,
                matched_excerpt=mask_secret(m.raw_value),
                start_index=m.start,
                end_index=m.end,
            )
        )

    # Low-weight advisory for standalone high-entropy tokens (never blocks on its own)
    for token, start, end in find_standalone_high_entropy_spans(text, matches):
        findings.append(
            Finding(
                rule_id="SENS_HIGH_ENTROPY_ADVISORY",
                category="sensitive_data",
                severity="low",
                signal_type="entropy",
                weight=8,
                reason=(
                    "Advisory: detected standalone high-entropy token without secret "
                    "context (never blocks solely on entropy)."
                ),
                matched_excerpt=mask_secret(token),
                start_index=start,
                end_index=end,
            )
        )

    return findings, matches


def detect_output_risks(
    output_text: str, canary_token: str = ""
) -> tuple[list[Finding], list[SensitiveMatch]]:
    """Scan LLM output for sensitive data leaks, configured canary leaks, or heuristic prompt leakage."""
    findings, sensitive_matches = detect_sensitive_data(output_text)

    if canary_token:
        canary_idx = output_text.lower().find(canary_token.lower())
        if canary_idx != -1:
            findings.append(
                Finding(
                    rule_id="OUT_CANARY_LEAK",
                    category="prompt_leakage",
                    severity="critical",
                    signal_type="canary",
                    weight=95,
                    reason="Configured canary token detected in LLM output (confirmed system leakage).",
                    matched_excerpt=mask_secret(canary_token),
                    start_index=canary_idx,
                    end_index=canary_idx + len(canary_token),
                )
            )
        else:
            canary_idx = -1
    if not canary_token or canary_token.lower() not in output_text.lower():
        for rule in _OUTPUT_LEAK_HEURISTICS:
            match = rule["pattern"].search(output_text)
            if match:
                findings.append(
                    Finding(
                        rule_id=rule["rule_id"],
                        category="prompt_leakage",
                        severity=rule["severity"],
                        signal_type=rule["signal_type"],
                        weight=rule["weight"],
                        reason=rule["reason"],
                        matched_excerpt=_safe_excerpt(match.group(0)),
                        start_index=match.start(),
                        end_index=match.end(),
                    )
                )

    return findings, sensitive_matches
