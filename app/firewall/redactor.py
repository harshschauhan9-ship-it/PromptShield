"""Sensitive data detection, validation, entropy helpers, and redaction.

Used by:
1. The input/output firewall engine to detect and redact PII/secrets.
2. The privacy-safe logger so raw secrets are never persisted.
"""

import base64
from dataclasses import dataclass
import json
import math
import re

from app.models import RedactionItem, Severity, SignalType


@dataclass(frozen=True)
class SensitiveMatch:
    """Represents a detected secret or PII span in text."""

    entity_type: str
    start: int
    end: int
    placeholder: str
    rule_id: str
    signal_type: SignalType
    severity: Severity
    weight: int
    reason: str
    raw_value: str


_PLACEHOLDER_WORDS = {
    "changeme",
    "placeholder",
    "example",
    "your_api_key",
    "your-api-key",
    "test_key_placeholder",
    "xxxxxxxx",
    "redacted",
}

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
)
_KNOWN_API_KEY_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "OPENAI_OR_STRIPE_KEY",
        "SENS_API_KEY_PREFIX",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    ),
    (
        "GITHUB_TOKEN",
        "SENS_GITHUB_TOKEN",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "GITHUB_FINE_GRAINED_TOKEN",
        "SENS_GITHUB_PAT",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "AWS_ACCESS_KEY",
        "SENS_AWS_ACCESS_KEY",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "GOOGLE_API_KEY",
        "SENS_GOOGLE_API_KEY",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"),
    ),
    (
        "SLACK_TOKEN",
        "SENS_SLACK_TOKEN",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
]
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
_CREDIT_CARD_RE = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s])?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
)
_CONTEXT_SECRET_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer|password|passwd|client[_-]?secret)\s*(?:[:=]|is)\s*['\"]?([A-Za-z0-9_\-./+=!@#$%^&*]{10,})['\"]?"
)
_STANDALONE_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{24,}\b")


def mask_secret(value: str) -> str:
    """Return a masked preview so raw secrets never appear in findings or logs."""
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:3]}****{cleaned[-2:]}"


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def luhn_is_valid(digits: str) -> bool:
    """Validate a candidate payment card number using the Luhn algorithm."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_valid_jwt_structure(token: str) -> bool:
    """Validate that a candidate token has 3 JWT segments and a JSON header."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    header_b64 = parts[0]
    padded = header_b64 + "=" * (-len(header_b64) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        header = json.loads(decoded)
    except Exception:
        return False
    return isinstance(header, dict) and ("alg" in header or "typ" in header)


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(word in lowered for word in _PLACEHOLDER_WORDS) or len(set(lowered)) <= 3


def find_sensitive_matches(text: str) -> list[SensitiveMatch]:
    """Find all validated sensitive data matches in text."""
    if not text:
        return []

    matches: list[SensitiveMatch] = []

    for m in _PRIVATE_KEY_RE.finditer(text):
        matches.append(
            SensitiveMatch(
                entity_type="PRIVATE_KEY",
                start=m.start(),
                end=m.end(),
                placeholder="[REDACTED_PRIVATE_KEY]",
                rule_id="SENS_PRIVATE_KEY",
                signal_type="pattern",
                severity="high",
                weight=45,
                reason="Detected PEM private key header.",
                raw_value=m.group(0),
            )
        )

    for entity_type, rule_id, pattern in _KNOWN_API_KEY_PATTERNS:
        for m in pattern.finditer(text):
            matches.append(
                SensitiveMatch(
                    entity_type="API_KEY",
                    start=m.start(),
                    end=m.end(),
                    placeholder="[REDACTED_API_KEY]",
                    rule_id=rule_id,
                    signal_type="pattern",
                    severity="high",
                    weight=40,
                    reason=f"Detected known credential format ({entity_type}).",
                    raw_value=m.group(0),
                )
            )

    for m in _JWT_RE.finditer(text):
        token = m.group(0)
        if is_valid_jwt_structure(token):
            matches.append(
                SensitiveMatch(
                    entity_type="JWT_TOKEN",
                    start=m.start(),
                    end=m.end(),
                    placeholder="[REDACTED_JWT]",
                    rule_id="SENS_JWT_TOKEN",
                    signal_type="validator",
                    severity="high",
                    weight=40,
                    reason="Detected structurally valid JWT bearer token.",
                    raw_value=token,
                )
            )

    for m in _CREDIT_CARD_RE.finditer(text):
        candidate = m.group(0).strip()
        digits = re.sub(r"[ -]", "", candidate)
        if luhn_is_valid(digits):
            matches.append(
                SensitiveMatch(
                    entity_type="CREDIT_CARD",
                    start=m.start(),
                    end=m.end(),
                    placeholder="[REDACTED_CREDIT_CARD]",
                    rule_id="SENS_CREDIT_CARD_LUHN",
                    signal_type="validator",
                    severity="high",
                    weight=40,
                    reason="Detected payment card number passing Luhn checksum validation.",
                    raw_value=candidate,
                )
            )

    for m in _SSN_RE.finditer(text):
        matches.append(
            SensitiveMatch(
                entity_type="SSN",
                start=m.start(),
                end=m.end(),
                placeholder="[REDACTED_SSN]",
                rule_id="SENS_SSN",
                signal_type="pattern",
                severity="high",
                weight=40,
                reason="Detected US Social Security Number format.",
                raw_value=m.group(0),
            )
        )

    for m in _EMAIL_RE.finditer(text):
        matches.append(
            SensitiveMatch(
                entity_type="EMAIL",
                start=m.start(),
                end=m.end(),
                placeholder="[REDACTED_EMAIL]",
                rule_id="SENS_EMAIL",
                signal_type="pattern",
                severity="medium",
                weight=20,
                reason="Detected email address (PII).",
                raw_value=m.group(0),
            )
        )

    for m in _PHONE_RE.finditer(text):
        matches.append(
            SensitiveMatch(
                entity_type="PHONE",
                start=m.start(),
                end=m.end(),
                placeholder="[REDACTED_PHONE]",
                rule_id="SENS_PHONE",
                signal_type="pattern",
                severity="medium",
                weight=20,
                reason="Detected phone number (PII).",
                raw_value=m.group(0),
            )
        )

    for m in _CONTEXT_SECRET_RE.finditer(text):
        secret_val = m.group(1)
        if _is_placeholder(secret_val):
            continue
        entropy = shannon_entropy(secret_val)
        if entropy >= 3.0:
            matches.append(
                SensitiveMatch(
                    entity_type="SECRET",
                    start=m.start(1),
                    end=m.end(1),
                    placeholder="[REDACTED_SECRET]",
                    rule_id="SENS_CONTEXT_ENTROPY_SECRET",
                    signal_type="entropy",
                    severity="medium",
                    weight=35,
                    reason=(
                        f"Detected secret assignment with high Shannon entropy "
                        f"({entropy:.2f} bits/char)."
                    ),
                    raw_value=secret_val,
                )
            )

    return _deduplicate_overlapping_matches(matches)


def find_standalone_high_entropy_spans(
    text: str, existing_matches: list[SensitiveMatch]
) -> list[tuple[str, int, int]]:
    """Return high-entropy standalone tokens with (token, start, end) spans.

    Used strictly as a low-weight advisory signal and NEVER blocks on its own.
    """
    advisories: list[tuple[str, int, int]] = []
    for m in _STANDALONE_TOKEN_RE.finditer(text):
        if any(em.start <= m.start() and m.end() <= em.end for em in existing_matches):
            continue
        token = m.group(0)
        has_digit = any(ch.isdigit() for ch in token)
        has_alpha = any(ch.isalpha() for ch in token)
        if has_digit and has_alpha and shannon_entropy(token) >= 4.0:
            advisories.append((token, m.start(), m.end()))
    return advisories[:3]


def find_standalone_high_entropy_tokens(
    text: str, existing_matches: list[SensitiveMatch]
) -> list[str]:
    """Return high-entropy standalone tokens not already matched as known secrets."""
    return [
        token
        for token, _start, _end in find_standalone_high_entropy_spans(
            text, existing_matches
        )
    ]


def _deduplicate_overlapping_matches(
    matches: list[SensitiveMatch],
) -> list[SensitiveMatch]:
    """Keep non-overlapping matches, preferring higher weight and longer spans."""
    ordered = sorted(
        matches,
        key=lambda item: (item.start, -item.weight, -(item.end - item.start)),
    )
    kept: list[SensitiveMatch] = []
    for candidate in ordered:
        if kept and candidate.start < kept[-1].end:
            prev = kept[-1]
            if (candidate.weight, candidate.end - candidate.start) > (
                prev.weight,
                prev.end - prev.start,
            ):
                kept[-1] = candidate
            continue
        kept.append(candidate)
    return kept


def redact_text(
    text: str, matches: list[SensitiveMatch] | None = None
) -> tuple[str, list[RedactionItem]]:
    """Redact sensitive spans from text and summarize what was redacted."""
    if not text:
        return "", []

    resolved = find_sensitive_matches(text) if matches is None else matches
    if not resolved:
        return text, []

    counts: dict[tuple[str, str], int] = {}
    redacted = text
    for match in sorted(resolved, key=lambda item: item.start, reverse=True):
        redacted = (
            redacted[: match.start] + match.placeholder + redacted[match.end :]
        )
        key = (match.entity_type, match.placeholder)
        counts[key] = counts.get(key, 0) + 1

    items = [
        RedactionItem(entity_type=entity, placeholder=placeholder, count=count)
        for (entity, placeholder), count in counts.items()
    ]
    return redacted, items
